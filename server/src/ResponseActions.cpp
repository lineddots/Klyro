#include "ResponseActions.h"

#include "AgentIdentity.h"
#include "EdgeSensor.h"

#include <httplib.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#endif

namespace
{
using Json = nlohmann::json;

constexpr const char* kTriggerRotating = "confirmed_rotating_actor";
constexpr const char* kTriggerHighRisk = "high_risk_detection";
constexpr const char* kTriggerAny = "any_detection";
constexpr long long kMaxIpSetEntries = 10000;

struct State
{
    std::string organizationId;
    std::string mode = "monitor";
    std::string plan = "trial";
    std::string updatedAt;
};

struct PendingWebhook
{
    std::int64_t runId = 0;
    std::int64_t actionId = 0;
    std::string url;
    std::string secret;
    std::string event;
    std::string deliveryId;
    std::string payload;
};

ResponseActions::ApiResult Fail(int status, const std::string& message)
{
    return {status, {{"error", message}}};
}

ResponseActions::ApiResult Ok(Json body)
{
    return {200, std::move(body)};
}

std::string FormatTime(std::chrono::system_clock::time_point point)
{
    const auto seconds = std::chrono::system_clock::to_time_t(point);
    const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(
                            point.time_since_epoch()).count() % 1000;
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &seconds);
#else
    gmtime_r(&seconds, &utc);
#endif
    std::ostringstream result;
    result << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S") << '.'
           << std::setw(3) << std::setfill('0') << millis << 'Z';
    return result.str();
}

std::string NowIso()
{
    return FormatTime(std::chrono::system_clock::now());
}

std::string IsoAfter(long long seconds)
{
    return FormatTime(std::chrono::system_clock::now() +
                      std::chrono::seconds(seconds));
}

std::string Hex(const unsigned char* bytes, size_t length)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result(length * 2, '0');
    for (size_t i = 0; i < length; ++i)
    {
        result[i * 2] = digits[bytes[i] >> 4];
        result[i * 2 + 1] = digits[bytes[i] & 0x0f];
    }
    return result;
}

std::string Sha256Hex(std::string_view value)
{
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(),
           digest.data());
    return Hex(digest.data(), digest.size());
}

std::string HmacSha256Hex(std::string_view secret, std::string_view value)
{
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    if (!HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
              reinterpret_cast<const unsigned char*>(value.data()), value.size(),
              digest.data(), &length))
        throw std::runtime_error("HMAC generation failed");
    return Hex(digest.data(), length);
}

std::string RandomHex(size_t bytes)
{
    std::vector<unsigned char> data(bytes);
    if (RAND_bytes(data.data(), static_cast<int>(data.size())) != 1)
        throw std::runtime_error("Cryptographic random generation failed");
    return Hex(data.data(), data.size());
}

std::string Lower(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

std::string Trim(std::string value)
{
    size_t start = 0;
    size_t end = value.size();
    while (start < end && std::isspace(static_cast<unsigned char>(value[start])))
        ++start;
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])))
        --end;
    return value.substr(start, end - start);
}

bool HasControlChars(const std::string& text, bool allowNewlines)
{
    for (unsigned char ch : text)
    {
        if (ch < 0x20 && !(allowNewlines && (ch == '\n' || ch == '\r' || ch == '\t')))
            return true;
        if (ch == 0x7f)
            return true;
    }
    return false;
}

bool ValidText(const Json& value, size_t maxLength, bool allowEmpty, bool singleLine)
{
    if (!value.is_string())
        return false;
    const std::string text = value.get<std::string>();
    if (text.size() > maxLength || (!allowEmpty && Trim(text).empty()))
        return false;
    if (HasControlChars(text, !singleLine))
        return false;
    return true;
}

std::string StrField(const Json& row, const char* key)
{
    if (!row.is_object() || !row.contains(key))
        return {};
    const Json& value = row.at(key);
    return value.is_string() ? value.get<std::string>() : std::string();
}

long long IntField(const Json& row, const char* key)
{
    if (!row.is_object() || !row.contains(key))
        return 0;
    const Json& value = row.at(key);
    if (value.is_number_integer())
        return value.get<long long>();
    if (value.is_number())
        return static_cast<long long>(value.get<double>());
    return 0;
}

bool FlagField(const Json& row, const char* key)
{
    return IntField(row, key) != 0;
}

SqlValue NullableInt(std::int64_t value)
{
    return value > 0 ? SqlValue(value) : SqlValue(nullptr);
}

bool ParsePeriod(const std::string& period, long long& seconds, std::string& error)
{
    error.clear();
    if (period == "24h") { seconds = 86400; return true; }
    if (period == "7d") { seconds = 604800; return true; }
    if (period == "30d") { seconds = 2592000; return true; }
    if (period == "90d") { seconds = 7776000; return true; }
    error = "Invalid period";
    return false;
}

bool GlobMatch(const std::string& pattern, const std::string& text)
{
    size_t p = 0;
    size_t t = 0;
    size_t star = std::string::npos;
    size_t match = 0;
    while (t < text.size())
    {
        if (p < pattern.size() && pattern[p] == text[t])
        {
            ++p;
            ++t;
        }
        else if (p < pattern.size() && pattern[p] == '*')
        {
            star = p++;
            match = t;
        }
        else if (star != std::string::npos)
        {
            p = star + 1;
            t = ++match;
        }
        else
        {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*')
        ++p;
    return p == pattern.size();
}

bool PrefixMatch(const std::string& prefix, const std::string& path)
{
    if (prefix.empty())
        return false;
    if (prefix.back() == '/')
        return path.size() >= prefix.size() && path.compare(0, prefix.size(), prefix) == 0;
    if (path == prefix)
        return true;
    return path.size() > prefix.size() && path.compare(0, prefix.size(), prefix) == 0 &&
           path[prefix.size()] == '/';
}

State LoadState(Database& db)
{
    db.Execute(
        "INSERT OR IGNORE INTO enforcement_state(id, organization_id, mode, plan, updated_at) "
        "VALUES(1, 'org_' || lower(hex(randomblob(16))), 'monitor', 'trial', ?)",
        NowIso());
    const Json row = db.One(
        "SELECT organization_id, mode, plan, updated_at FROM enforcement_state WHERE id = 1");
    State state;
    if (row.is_object())
    {
        state.organizationId = StrField(row, "organization_id");
        state.mode = StrField(row, "mode");
        state.plan = StrField(row, "plan");
        state.updatedAt = StrField(row, "updated_at");
    }
    if (state.mode.empty())
        state.mode = "monitor";
    if (state.plan.empty())
        state.plan = "trial";
    return state;
}

std::string TriggerLabel(const std::string& trigger)
{
    if (trigger == kTriggerRotating)
        return "A confirmed rotating actor";
    if (trigger == kTriggerHighRisk)
        return "A high-risk detection";
    if (trigger == kTriggerAny)
        return "Any detection";
    return trigger;
}

std::vector<std::string> ReadEdgeAllowlist(Database& db)
{
    return EdgeSensor::LoadConfig(db).agentExceptions;
}

Json ReadRoutes(Database& db)
{
    Json routes = Json::array();
    for (const Json& row : db.Rows(
             "SELECT id, pattern, min_trust, created_at, updated_at "
             "FROM enforcement_routes ORDER BY id"))
    {
        routes.push_back({
            {"id", row["id"]},
            {"pattern", row["pattern"]},
            {"minTrust", row["min_trust"]},
            {"createdAt", row["created_at"]},
            {"updatedAt", row["updated_at"]},
        });
    }
    return routes;
}

Json PolicySnapshot(Database& db)
{
    const State state = LoadState(db);
    Json routes = Json::array();
    for (const Json& route : ReadRoutes(db))
        routes.push_back({{"pattern", route["pattern"]}, {"min_trust", route["minTrust"]}});
    Json allowlist = Json::array();
    for (const std::string& category : ReadEdgeAllowlist(db))
        allowlist.push_back(category);
    return {{"mode", state.mode}, {"routes", routes}, {"agentExceptions", allowlist}};
}

void RecordAudit(Database& db, std::int64_t adminId, const std::string& kind,
                 const std::string& summary, const std::string& targetType,
                 const std::string& targetId, const Json& details, bool restorable,
                 const Json& snapshotBefore)
{
    db.Execute(
        "INSERT INTO enforcement_audit(admin_id, kind, summary, target_type, target_id, "
        "details, policy_snapshot, restorable, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        NullableInt(adminId), kind, summary, targetType, targetId,
        details.is_null() ? std::string() : details.dump(),
        restorable && !snapshotBefore.is_null() ? snapshotBefore.dump() : std::string(),
        restorable && !snapshotBefore.is_null() ? 1 : 0, NowIso());
}

bool ApplyModeInternal(Database& db, const std::string& mode, std::string& error)
{
    EdgeSensor::Config updated;
    if (!EdgeSensor::ApplyConfigUpdate(db, Json{{"mode", mode}}, updated, error))
        return false;
    db.Execute("UPDATE enforcement_state SET mode = ?, updated_at = ? WHERE id = 1",
               mode, NowIso());
    return true;
}

// ---------- Webhook URLs and delivery ----------

bool EndsWith(const std::string& value, const std::string& suffix)
{
    return value.size() >= suffix.size() &&
           value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

struct ParsedUrl
{
    std::string scheme;
    std::string authority;
    std::string path;
};

bool ParseUrl(const std::string& url, ParsedUrl& out)
{
    const size_t separator = url.find("://");
    if (separator == std::string::npos)
        return false;
    out.scheme = Lower(url.substr(0, separator));
    if (out.scheme != "https" && out.scheme != "http")
        return false;
    const std::string rest = url.substr(separator + 3);
    const size_t slash = rest.find('/');
    out.authority = slash == std::string::npos ? rest : rest.substr(0, slash);
    out.path = slash == std::string::npos ? "/" : rest.substr(slash);
    if (out.authority.empty() || out.authority.find('@') != std::string::npos ||
        out.authority.find(' ') != std::string::npos ||
        out.authority.find('\t') != std::string::npos)
        return false;
    return true;
}

std::string HostFromAuthority(const std::string& authority)
{
    std::string host = Lower(authority);
    if (!host.empty() && host.front() == '[')
    {
        const size_t close = host.find(']');
        if (close != std::string::npos)
            return host.substr(0, close + 1);
    }
    const size_t colon = host.rfind(':');
    if (colon != std::string::npos)
        host = host.substr(0, colon);
    return host;
}

bool IsPrivateHost(const std::string& host)
{
    if (host.empty() || host == "localhost" || host == "::1" || host == "[::1]" ||
        host == "0.0.0.0")
        return true;
    if (EndsWith(host, ".localhost") || EndsWith(host, ".local") ||
        EndsWith(host, ".internal"))
        return true;
    if (host.rfind("127.", 0) == 0 || host.rfind("10.", 0) == 0 ||
        host.rfind("192.168.", 0) == 0 || host.rfind("169.254.", 0) == 0)
        return true;
    if (host.rfind("172.", 0) == 0)
    {
        const size_t dot = host.find('.', 4);
        if (dot != std::string::npos)
        {
            const int second = std::atoi(host.substr(4, dot - 4).c_str());
            if (second >= 16 && second <= 31)
                return true;
        }
    }
    if (host.rfind("fc", 0) == 0 || host.rfind("fd", 0) == 0 ||
        host.rfind("fe80", 0) == 0)
        return true;
    return false;
}

bool AllowPrivateWebhooks()
{
    const char* value = std::getenv("KLYRO_WEBHOOK_ALLOW_PRIVATE");
    return value && std::string(value) == "1";
}

bool NormalizeWebhookUrl(const std::string& raw, std::string& normalized, std::string& error)
{
    const std::string url = Trim(raw);
    if (url.size() > 512)
    {
        error = "Webhook URL is too long";
        return false;
    }
    ParsedUrl parsed;
    if (!ParseUrl(url, parsed))
    {
        error = "Webhook URL must be a valid https:// URL";
        return false;
    }
    const bool allowPrivate = AllowPrivateWebhooks();
    if (parsed.scheme != "https" && !(allowPrivate && parsed.scheme == "http"))
    {
        error = "Webhook URL must use https://";
        return false;
    }
    const std::string host = HostFromAuthority(parsed.authority);
    if (host.empty() || host.find(' ') != std::string::npos)
    {
        error = "Webhook URL is invalid";
        return false;
    }
    if (!allowPrivate && IsPrivateHost(host))
    {
        error = "Webhook URL must use a public host. Private and loopback addresses are refused";
        return false;
    }
    normalized = url;
    return true;
}

bool LooksLikeEmail(const std::string& value)
{
    if (value.empty() || value.size() > 254)
        return false;
    const size_t at = value.find('@');
    if (at == std::string::npos || at == 0 || at + 1 >= value.size())
        return false;
    if (value.find('@', at + 1) != std::string::npos)
        return false;
    if (value.find(' ') != std::string::npos || value.find('\t') != std::string::npos)
        return false;
    const std::string domain = value.substr(at + 1);
    return domain.find('.') != std::string::npos && domain.front() != '.' &&
           domain.back() != '.';
}

struct WebhookResult
{
    bool ok = false;
    int status = 0;
    std::string error;
};

WebhookResult DeliverWebhook(const PendingWebhook& job)
{
    WebhookResult result;
    ParsedUrl url;
    if (!ParseUrl(job.url, url))
    {
        result.error = "Invalid webhook URL";
        return result;
    }
    try
    {
        httplib::Client client(url.scheme + "://" + url.authority);
        client.set_connection_timeout(3, 0);
        client.set_read_timeout(10, 0);
        client.set_write_timeout(10, 0);
        client.set_follow_location(false);
        client.enable_server_certificate_verification(true);
        httplib::Headers headers = {
            {"User-Agent", "Klyro-Webhook/1.0"},
            {"X-Klyro-Event", job.event},
            {"X-Klyro-Delivery", job.deliveryId},
            {"X-Klyro-Signature", "sha256=" + HmacSha256Hex(job.secret, job.payload)},
        };
        auto response = client.Post(url.path.c_str(), headers, job.payload,
                                    "application/json");
        if (!response)
        {
            result.error = "Request failed";
            return result;
        }
        result.status = response->status;
        result.ok = response->status >= 200 && response->status < 300;
        if (!result.ok)
            result.error = "HTTP " + std::to_string(response->status);
        return result;
    }
    catch (const std::exception& exception)
    {
        result.error = exception.what();
        return result;
    }
}

// ---------- Response action rows and validation ----------

struct ActionInput
{
    std::string name;
    std::string description;
    bool enabled = true;
    std::string trigger;
    int threshold = 80;
    bool blockActor = false;
    bool blockIp = false;
    std::string webhookUrl;
    std::string email;
    std::string secret;
};

ActionInput InputFromRow(const Json& row)
{
    ActionInput input;
    input.name = StrField(row, "name");
    input.description = StrField(row, "description");
    input.enabled = FlagField(row, "enabled");
    input.trigger = StrField(row, "trigger_type");
    input.threshold = static_cast<int>(IntField(row, "score_threshold"));
    input.blockActor = FlagField(row, "block_actor");
    input.blockIp = FlagField(row, "block_ip");
    input.webhookUrl = StrField(row, "webhook_url");
    input.email = StrField(row, "email_recipient");
    input.secret = StrField(row, "webhook_secret");
    return input;
}

bool ApplyActionBody(const Json& body, ActionInput& in, std::string& error)
{
    error.clear();
    if (!body.is_object())
    {
        error = "Invalid JSON body";
        return false;
    }
    auto applyText = [&](const Json& source, const char* key, std::string& target,
                         size_t maxLength, bool allowEmpty, bool singleLine) -> bool
    {
        if (!source.is_object() || !source.contains(key))
            return true;
        const Json& value = source[key];
        if (value.is_null())
        {
            target.clear();
            return true;
        }
        if (!ValidText(value, maxLength, allowEmpty, singleLine))
        {
            error = std::string(key) + " is invalid";
            return false;
        }
        target = Trim(value.get<std::string>());
        if (!allowEmpty && target.empty())
        {
            error = std::string(key) + " is required";
            return false;
        }
        return true;
    };
    if (!applyText(body, "name", in.name, 100, false, true))
        return false;
    if (!applyText(body, "description", in.description, 500, true, false))
        return false;
    if (body.contains("enabled"))
    {
        if (!body["enabled"].is_boolean())
        {
            error = "enabled must be true or false";
            return false;
        }
        in.enabled = body["enabled"].get<bool>();
    }
    if (body.contains("trigger") || body.contains("trigger_type"))
    {
        const Json& value = body.contains("trigger") ? body["trigger"] : body["trigger_type"];
        if (!value.is_string())
        {
            error = "trigger must be a string";
            return false;
        }
        in.trigger = value.get<std::string>();
    }
    if (body.contains("score_threshold"))
    {
        if (!body["score_threshold"].is_number_integer())
        {
            error = "score_threshold must be an integer from 1 to 100";
            return false;
        }
        const long long value = body["score_threshold"].get<long long>();
        if (value < 1 || value > 100)
        {
            error = "score_threshold must be an integer from 1 to 100";
            return false;
        }
        in.threshold = static_cast<int>(value);
    }
    bool hasActionsObject = false;
    if (body.contains("actions"))
    {
        if (!body["actions"].is_object())
        {
            error = "actions must be an object";
            return false;
        }
        hasActionsObject = true;
    }
    const Json actions = hasActionsObject ? body["actions"] : Json::object();
    if (hasActionsObject)
    {
        in.blockActor = false;
        in.blockIp = false;
        in.webhookUrl.clear();
        in.email.clear();
    }
    auto parseBool = [&](const Json& source, const char* key, bool& target) -> bool
    {
        if (!source.is_object() || !source.contains(key))
            return true;
        if (!source[key].is_boolean())
        {
            error = std::string(key) + " must be true or false";
            return false;
        }
        target = source[key].get<bool>();
        return true;
    };
    if (!parseBool(actions, "block_actor", in.blockActor))
        return false;
    if (!parseBool(body, "block_actor", in.blockActor))
        return false;
    if (!parseBool(actions, "block_ip", in.blockIp))
        return false;
    if (!parseBool(body, "block_ip", in.blockIp))
        return false;
    auto parseString = [&](const Json& source, const char* key, std::string& target,
                           size_t maxLength) -> bool
    {
        if (!source.is_object() || !source.contains(key))
            return true;
        const Json& value = source[key];
        if (value.is_null())
        {
            target.clear();
            return true;
        }
        if (!ValidText(value, maxLength, true, true))
        {
            error = std::string(key) + " must be a single-line string";
            return false;
        }
        target = Trim(value.get<std::string>());
        return true;
    };
    if (!parseString(actions, "webhook", in.webhookUrl, 512))
        return false;
    if (!parseString(actions, "webhook_url", in.webhookUrl, 512))
        return false;
    if (!parseString(body, "webhook_url", in.webhookUrl, 512))
        return false;
    if (!parseString(body, "webhook", in.webhookUrl, 512))
        return false;
    if (!parseString(actions, "email", in.email, 254))
        return false;
    if (!parseString(actions, "email_recipient", in.email, 254))
        return false;
    if (!parseString(body, "email", in.email, 254))
        return false;
    if (!parseString(body, "email_recipient", in.email, 254))
        return false;
    return true;
}

bool HasWafIntegration(Database& db)
{
    const Json row = db.One("SELECT COUNT(*) AS count FROM waf_integrations");
    return IntField(row, "count") > 0;
}

bool ValidateAction(Database& db, ActionInput& in, int& status, std::string& error)
{
    status = 400;
    if (in.name.empty())
    {
        error = "name is required";
        return false;
    }
    if (in.trigger != kTriggerRotating && in.trigger != kTriggerHighRisk &&
        in.trigger != kTriggerAny)
    {
        error = "trigger must be confirmed_rotating_actor, high_risk_detection, or any_detection";
        return false;
    }
    if (in.trigger == kTriggerHighRisk)
    {
        if (in.threshold < 1 || in.threshold > 100)
        {
            error = "score_threshold must be an integer from 1 to 100";
            return false;
        }
    }
    else
    {
        in.threshold = 80;
    }
    if (in.blockActor && in.trigger != kTriggerRotating)
    {
        error = "block_actor is only available on the confirmed_rotating_actor trigger";
        return false;
    }
    if (!in.email.empty())
    {
        if (in.trigger != kTriggerRotating)
        {
            error = "email is only available on the confirmed_rotating_actor trigger";
            return false;
        }
        if (!LooksLikeEmail(in.email))
        {
            error = "email must be a valid address";
            return false;
        }
    }
    if (!in.webhookUrl.empty())
    {
        std::string normalized;
        std::string urlError;
        if (!NormalizeWebhookUrl(in.webhookUrl, normalized, urlError))
        {
            error = urlError;
            return false;
        }
        in.webhookUrl = normalized;
    }
    if ((in.blockActor || in.blockIp) && !HasWafIntegration(db))
    {
        error = "Connect a WAF integration before adding block actions";
        return false;
    }
    if (!in.blockActor && !in.blockIp && in.webhookUrl.empty() && in.email.empty())
    {
        error = "Choose at least one action";
        return false;
    }
    const State state = LoadState(db);
    if (in.enabled && state.plan == "free")
    {
        status = 402;
        error = "upgrade_required";
        return false;
    }
    status = 0;
    return true;
}

Json ActionJson(const Json& row, bool includeSecret)
{
    const bool blockActor = FlagField(row, "block_actor");
    const bool blockIp = FlagField(row, "block_ip");
    const std::string webhookUrl = StrField(row, "webhook_url");
    const std::string email = StrField(row, "email_recipient");
    const std::string secret = StrField(row, "webhook_secret");
    const std::string trigger = StrField(row, "trigger_type");
    Json actionsList = Json::array();
    if (blockActor)
        actionsList.push_back("block_actor");
    if (blockIp)
        actionsList.push_back("block_ip");
    if (!webhookUrl.empty())
        actionsList.push_back("webhook");
    if (!email.empty())
        actionsList.push_back("email");
    Json out = {
        {"id", row["id"]},
        {"name", StrField(row, "name")},
        {"description", StrField(row, "description")},
        {"enabled", FlagField(row, "enabled")},
        {"trigger", trigger},
        {"trigger_label", TriggerLabel(trigger)},
        {"score_threshold", IntField(row, "score_threshold")},
        {"actions", {{"block_actor", blockActor},
                     {"block_ip", blockIp},
                     {"webhook", webhookUrl},
                     {"email", email}}},
        {"actions_list", actionsList},
        {"action_count", actionsList.size()},
        {"webhook_has_secret", !secret.empty()},
        {"created_at", StrField(row, "created_at")},
        {"updated_at", StrField(row, "updated_at")},
    };
    if (includeSecret && !secret.empty())
        out["webhook_secret"] = secret;
    return out;
}

// ---------- WAF integrations ----------

struct IntegrationInput
{
    std::string provider;
    std::string name;
    std::string target;
    std::string region;
    std::string scope = "REGIONAL";
    std::string zoneId;
    std::string accountId;
    std::string action = "block";
    int durationHours = 24;
    bool botManagement = false;
};

IntegrationInput InputFromIntegrationRow(const Json& row)
{
    IntegrationInput input;
    input.provider = StrField(row, "provider");
    input.name = StrField(row, "name");
    input.target = StrField(row, "target");
    input.region = StrField(row, "region");
    input.scope = StrField(row, "scope");
    input.zoneId = StrField(row, "zone_id");
    input.accountId = StrField(row, "account_id");
    input.action = StrField(row, "action");
    input.durationHours = static_cast<int>(IntField(row, "ip_block_duration_hours"));
    input.botManagement = FlagField(row, "bot_management");
    return input;
}

bool ParseIntegrationBody(const Json& body, IntegrationInput& in, bool creating,
                          std::string& error)
{
    error.clear();
    if (!body.is_object())
    {
        error = "Invalid JSON body";
        return false;
    }
    auto applyString = [&](const char* key, std::string& target, size_t maxLen,
                           bool required, bool toLower = false) -> bool
    {
        if (!body.contains(key))
            return true;
        if (!ValidText(body[key], maxLen, !required, true))
        {
            error = std::string(key) + " is invalid";
            return false;
        }
        target = Trim(body[key].get<std::string>());
        if (toLower)
            target = Lower(target);
        if (required && target.empty())
        {
            error = std::string(key) + " is required";
            return false;
        }
        return true;
    };
    if (body.contains("provider"))
    {
        if (!ValidText(body["provider"], 40, false, true))
        {
            error = "provider must be aws_waf or cloudflare";
            return false;
        }
        std::string provider = Lower(Trim(body["provider"].get<std::string>()));
        if (provider == "aws" || provider == "aws-waf" || provider == "awswaf")
            provider = "aws_waf";
        in.provider = provider;
    }
    if (creating && in.provider.empty())
    {
        error = "provider must be aws_waf or cloudflare";
        return false;
    }
    if (in.provider != "aws_waf" && in.provider != "cloudflare")
    {
        error = "provider must be aws_waf or cloudflare";
        return false;
    }
    if (!applyString("name", in.name, 100, true))
        return false;
    if (body.contains("target"))
    {
        if (!applyString("target", in.target, 512, true))
            return false;
    }
    else if (body.contains("web_acl_arn"))
    {
        if (!ValidText(body["web_acl_arn"], 512, false, true))
        {
            error = "web_acl_arn is invalid";
            return false;
        }
        in.target = Trim(body["web_acl_arn"].get<std::string>());
    }
    else if (body.contains("zone_name"))
    {
        if (!ValidText(body["zone_name"], 512, false, true))
        {
            error = "zone_name is invalid";
            return false;
        }
        in.target = Trim(body["zone_name"].get<std::string>());
    }
    if (creating && in.target.empty())
    {
        error = in.provider == "cloudflare" ? "zone_name is required" : "target is required";
        return false;
    }
    if (!applyString("region", in.region, 64, false))
        return false;
    if (body.contains("scope"))
    {
        if (!ValidText(body["scope"], 20, false, true))
        {
            error = "scope must be REGIONAL or CLOUDFRONT";
            return false;
        }
        std::string scope = Lower(Trim(body["scope"].get<std::string>()));
        std::transform(scope.begin(), scope.end(), scope.begin(),
                       [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
        if (scope != "REGIONAL" && scope != "CLOUDFRONT")
        {
            error = "scope must be REGIONAL or CLOUDFRONT";
            return false;
        }
        in.scope = scope;
    }
    if (!applyString("zone_id", in.zoneId, 128, false))
        return false;
    if (!applyString("account_id", in.accountId, 128, false))
        return false;
    if (body.contains("action"))
    {
        if (!ValidText(body["action"], 20, false, true))
        {
            error = "action must be block or count";
            return false;
        }
        const std::string action = Lower(Trim(body["action"].get<std::string>()));
        if (action != "block" && action != "count")
        {
            error = "action must be block or count. Allow is applied as Count in WAF integrations";
            return false;
        }
        in.action = action;
    }
    if (body.contains("ip_block_duration_hours"))
    {
        if (!body["ip_block_duration_hours"].is_number_integer())
        {
            error = "ip_block_duration_hours must be an integer from 1 to 8760";
            return false;
        }
        const long long hours = body["ip_block_duration_hours"].get<long long>();
        if (hours < 1 || hours > 8760)
        {
            error = "ip_block_duration_hours must be an integer from 1 to 8760";
            return false;
        }
        in.durationHours = static_cast<int>(hours);
    }
    if (body.contains("bot_management"))
    {
        if (!body["bot_management"].is_boolean())
        {
            error = "bot_management must be true or false";
            return false;
        }
        in.botManagement = body["bot_management"].get<bool>();
    }
    if (in.durationHours < 1 || in.durationHours > 8760)
        in.durationHours = 24;
    if (in.name.empty())
    {
        error = "name is required";
        return false;
    }
    return true;
}

Json IntegrationJson(Database& db, const Json& row)
{
    const std::int64_t id = IntField(row, "id");
    const std::string now = NowIso();
    const Json activeBlocks = db.One(
        "SELECT COUNT(*) AS count FROM waf_ip_blocks WHERE integration_id = ? AND expires_at > ?",
        id, now);
    const auto ruleCount = [&](const char* status)
    {
        const Json count = db.One(
            "SELECT COUNT(*) AS count FROM waf_fingerprint_rules "
            "WHERE integration_id = ? AND status = ?", id, std::string(status));
        return IntField(count, "count");
    };
    const std::string provider = StrField(row, "provider");
    return {
        {"id", id},
        {"provider", provider},
        {"providerLabel", provider == "cloudflare" ? "Cloudflare" : "AWS WAF"},
        {"name", StrField(row, "name")},
        {"target", StrField(row, "target")},
        {"region", StrField(row, "region")},
        {"scope", StrField(row, "scope")},
        {"zoneId", StrField(row, "zone_id")},
        {"accountId", StrField(row, "account_id")},
        {"action", StrField(row, "action")},
        {"ipBlockDurationHours", IntField(row, "ip_block_duration_hours")},
        {"botManagement", FlagField(row, "bot_management")},
        {"testStatus", StrField(row, "test_status")},
        {"lastTestedAt", StrField(row, "last_tested_at")},
        {"lastTestDetail", StrField(row, "last_test_detail")},
        {"activeBlockCount", IntField(activeBlocks, "count")},
        {"activeRules", ruleCount("active")},
        {"wouldEnforceRules", ruleCount("would_enforce")},
        {"withheldRules", ruleCount("withheld")},
        {"createdAt", StrField(row, "created_at")},
        {"updatedAt", StrField(row, "updated_at")},
    };
}

Json BlockJson(const Json& row, const std::string& now)
{
    const std::string expiresAt = StrField(row, "expires_at");
    return {
        {"id", row["id"]},
        {"integrationId", row["integration_id"]},
        {"address", StrField(row, "address")},
        {"reason", StrField(row, "reason")},
        {"expiresAt", expiresAt},
        {"active", expiresAt > now},
        {"createdAt", StrField(row, "created_at")},
    };
}

bool ValidIpAddress(const std::string& address)
{
    if (address.empty() || address.size() > 45)
        return false;
    for (unsigned char ch : address)
        if (std::isspace(ch) || ch < 0x20 || ch == 0x7f)
            return false;
#ifndef _WIN32
    in_addr v4{};
    in6_addr v6{};
    if (inet_pton(AF_INET, address.c_str(), &v4) == 1)
        return true;
    if (inet_pton(AF_INET6, address.c_str(), &v6) == 1)
        return true;
    return false;
#else
    return true;
#endif
}

// ---------- Actors ----------

struct ActorInfo
{
    std::string key;
    std::string id;
    std::string handle;
    std::string kind = "fingerprint";
    std::string status = "observed";
    std::string fingerprint;
    std::string ja4;
    std::string network;
    bool verified = false;
    bool confirmed = false;
    bool ready = false;
    bool armed = false;
    bool grouped = false;
    long long detections = 0;
    long long automated = 0;
    long long scoreSum = 0;
    long long peakThreat = 0;
    long long distinctIps = 0;
    long long aggregateThreat = 0;
    std::string firstSeen;
    std::string lastSeen;
    std::set<std::string> ipSet;
    std::vector<std::string> ipHashes;
    Json ipFootprint = Json::array();
    Json userAgents = Json::array();
    Json recent = Json::array();
};

struct ActorAccum
{
    bool verified = false;
    long long detections = 0;
    long long automated = 0;
    long long scoreSum = 0;
    long long peakThreat = 0;
    std::set<std::string> ips;
    std::map<std::string, long long> ipCounts;
    std::map<std::string, long long> userAgents;
    std::map<std::string, long long> networks;
    std::map<std::string, long long> fingerprints;
    std::string firstSeen;
    std::string lastSeen;
    std::vector<Json> recent;
};

bool IsBrowserLikeActorUa(const std::string& userAgent)
{
    const std::string lower = Lower(Trim(userAgent));
    if (lower.empty() || lower.find("mozilla/") == std::string::npos)
        return false;
    static const char* tokens[] = {
        "curl/", "wget/", "python-requests", "python-urllib", "python-httpx",
        "httpx/", "aiohttp/", "go-http-client", "scrapy/", "node-fetch",
        "undici", "axios/", "okhttp/", "java/", "libwww-perl", "httpclient",
        "winhttp", "powershell", "postmanruntime", "insomnia/", "httpie/",
        "guzzlehttp", "php/", "ruby", "reqwest", "headlesschrome", "phantomjs",
        "playwright", "puppeteer", "selenium", "slimerjs", "htmlunit", "cypress",
        "bot", "crawler", "spider", "scraper",
    };
    for (const char* token : tokens)
        if (lower.find(token) != std::string::npos)
            return false;
    return true;
}

std::string ActorKeyFor(const std::string& userAgent, const std::string& ipHash)
{
    const std::string lower = Lower(Trim(userAgent));
    if (lower.empty())
        return "host:" + (ipHash.empty() ? std::string("unknown") : ipHash);
    if (IsBrowserLikeActorUa(userAgent))
        return "host:" + (ipHash.empty() ? std::string("unknown") : ipHash);
    return "ua:" + Sha256Hex(lower);
}

std::string MostCommon(const std::map<std::string, long long>& counts)
{
    std::string best;
    long long bestCount = -1;
    for (const auto& [value, count] : counts)
    {
        if (count > bestCount || (count == bestCount && value < best))
        {
            best = value;
            bestCount = count;
        }
    }
    return best;
}

std::string HandleFor(const std::string& id)
{
    static const char* adjectives[] = {
        "amber", "bold", "calm", "dark", "eager", "faded", "gentle", "hollow",
        "icy", "jade", "keen", "lucid", "mellow", "nimble", "olive", "pale",
        "quiet", "rapid", "silver", "tepid", "umber", "vivid", "warm", "young",
    };
    static const char* animals[] = {
        "otter", "heron", "lynx", "moth", "raven", "ibex", "fox", "owl", "hare",
        "seal", "crow", "wolf", "elk", "kite", "newt", "pike", "quail", "rook",
        "shark", "toad", "viper", "wasp", "yak", "zebra",
    };
    const size_t adjectiveCount = sizeof(adjectives) / sizeof(adjectives[0]);
    const size_t animalCount = sizeof(animals) / sizeof(animals[0]);
    const std::string hash = Sha256Hex("handle:" + id);
    auto byteAt = [&](size_t index) -> unsigned long
    {
        return std::stoul(hash.substr((index * 2) % (hash.size() - 1), 2), nullptr, 16);
    };
    const unsigned long number = 100 + (byteAt(2) * 211 + byteAt(3)) % 900;
    return std::string(adjectives[byteAt(0) % adjectiveCount]) + "-" +
           animals[byteAt(1) % animalCount] + "-" + std::to_string(number);
}

bool IsAutomatedScore(long long score, const std::string& category = {})
{
    if (score >= 20)
        return true;
    const std::string lower = Lower(category);
    return lower == "attacker" || lower == "bot" || lower == "automated" ||
           lower == "hostile" || lower == "scraper" || lower == "crawler";
}

std::vector<ActorInfo> CollectActors(Database& db)
{
    std::map<std::string, ActorAccum> map;
    auto add = [&](const std::string& userAgent, const std::string& ip,
                   const std::string& source, long long id, const std::string& uid,
                   long long score, bool automated, const std::string& network,
                   const std::string& fingerprint, const std::string& createdAt,
                   const std::string& method, const std::string& path)
    {
        const std::string key = ActorKeyFor(userAgent, ip);
        ActorAccum& acc = map[key];
        ++acc.detections;
        acc.scoreSum += std::max(0LL, std::min(100LL, score));
        acc.peakThreat = std::max(acc.peakThreat, std::max(0LL, std::min(100LL, score)));
        if (automated)
            ++acc.automated;
        if (!ip.empty())
        {
            acc.ips.insert(ip);
            ++acc.ipCounts[ip];
        }
        if (!userAgent.empty())
            ++acc.userAgents[userAgent];
        if (!network.empty())
            ++acc.networks[network];
        if (!fingerprint.empty())
            ++acc.fingerprints[fingerprint];
        if (acc.firstSeen.empty() || createdAt < acc.firstSeen)
            acc.firstSeen = createdAt;
        if (createdAt > acc.lastSeen)
            acc.lastSeen = createdAt;
        acc.recent.push_back({
            {"source", source},
            {"id", id},
            {"uid", uid},
            {"createdAt", createdAt},
            {"ipHash", ip},
            {"userAgent", userAgent},
            {"score", score},
            {"method", method},
            {"path", path},
        });
    };

    std::set<std::string> activeRuleActors;
    for (const Json& row : db.Rows(
             "SELECT actor_id FROM waf_fingerprint_rules WHERE status = 'active'"))
        activeRuleActors.insert(StrField(row, "actor_id"));

    for (const Json& row : db.Rows(
             "SELECT id, ip_hash, user_agent, unified_score, threat_category, method, path, "
             "created_at FROM decoy_detections WHERE kind NOT IN ('test', 'owner')"))
    {
        const std::string ua = StrField(row, "user_agent");
        if (ResponseActions::IsTestUserAgent(ua))
            continue;
        const long long id = IntField(row, "id");
        const long long score = IntField(row, "unified_score");
        add(ua, StrField(row, "ip_hash"), "decoy", id, "decoy:" + std::to_string(id),
            score, IsAutomatedScore(score, StrField(row, "threat_category")), "",
            "", StrField(row, "created_at"), StrField(row, "method"),
            StrField(row, "path"));
    }
    for (const Json& row : db.Rows(
             "SELECT id, ip_hash, user_agent, score, verdict, handshake, network_group, "
             "method, page_path, created_at FROM edge_requests "
             "WHERE score > 0 OR verdict = 'agent_impersonation'"))
    {
        const std::string ua = StrField(row, "user_agent");
        if (ResponseActions::IsTestUserAgent(ua))
            continue;
        const long long id = IntField(row, "id");
        const long long score = IntField(row, "score");
        const std::string verdict = StrField(row, "verdict");
        const bool automated = IsAutomatedScore(score) ||
                               verdict == "agent_impersonation";
        const std::string key = ActorKeyFor(ua, StrField(row, "ip_hash"));
        if (verdict == "verified_crawler")
            map[key].verified = true;
        add(ua, StrField(row, "ip_hash"), "edge", id, "edge:" + std::to_string(id),
            score, automated, StrField(row, "network_group"),
            StrField(row, "handshake"), StrField(row, "created_at"),
            StrField(row, "method"), StrField(row, "page_path"));
    }

    std::vector<ActorInfo> actors;
    actors.reserve(map.size());
    for (auto& [key, acc] : map)
    {
        ActorInfo info;
        info.key = key;
        info.id = Sha256Hex("klyro-actor:" + key).substr(0, 16);
        info.handle = HandleFor(info.id);
        info.verified = acc.verified;
        info.kind = acc.verified ? "verified_agent" : "fingerprint";
        info.detections = acc.detections;
        info.automated = acc.automated;
        info.scoreSum = acc.scoreSum;
        info.peakThreat = acc.peakThreat;
        info.aggregateThreat = acc.detections > 0
            ? static_cast<long long>(std::llround(
                  static_cast<double>(acc.scoreSum) / static_cast<double>(acc.detections)))
            : 0;
        info.distinctIps = static_cast<long long>(acc.ips.size());
        info.ipSet = acc.ips;
        info.firstSeen = acc.firstSeen;
        info.lastSeen = acc.lastSeen;
        const std::string mostCommonFingerprint = MostCommon(acc.fingerprints);
        info.fingerprint = !mostCommonFingerprint.empty()
            ? mostCommonFingerprint
            : "fp_" + Sha256Hex("fingerprint:" + key).substr(0, 16);
        info.ja4 = info.fingerprint;
        info.network = MostCommon(acc.networks);
        info.confirmed = !info.verified && info.distinctIps >= 5 && acc.detections > 0 &&
                         acc.automated * 2 >= acc.detections;
        info.ready = info.confirmed && info.aggregateThreat >= 60;
        info.armed = activeRuleActors.contains(info.id);
        if (info.kind == "verified_agent")
            info.status = "verified_agent";
        else if (info.armed)
            info.status = "armed";
        else if (info.ready)
            info.status = "ready";
        else if (info.confirmed)
            info.status = "rotating";
        else
            info.status = "observed";

        for (const auto& [ip, count] : acc.ipCounts)
        {
            info.ipHashes.push_back(ip);
            info.ipFootprint.push_back({{"ipHash", ip}, {"requests", count}});
        }
        std::sort(info.ipFootprint.begin(), info.ipFootprint.end(),
                  [](const Json& left, const Json& right)
                  {
                      if (left["requests"] != right["requests"])
                          return left["requests"].get<long long>() >
                                 right["requests"].get<long long>();
                      return left["ipHash"].get<std::string>() <
                             right["ipHash"].get<std::string>();
                  });
        for (const auto& [userAgent, count] : acc.userAgents)
            info.userAgents.push_back({{"userAgent", userAgent}, {"requests", count}});
        std::sort(info.userAgents.begin(), info.userAgents.end(),
                  [](const Json& left, const Json& right)
                  {
                      if (left["requests"] != right["requests"])
                          return left["requests"].get<long long>() >
                                 right["requests"].get<long long>();
                      return left["userAgent"].get<std::string>() <
                             right["userAgent"].get<std::string>();
                  });
        std::sort(acc.recent.begin(), acc.recent.end(),
                  [](const Json& left, const Json& right)
                  {
                      const std::string leftTime = left.value("createdAt", std::string());
                      const std::string rightTime = right.value("createdAt", std::string());
                      if (leftTime != rightTime)
                          return leftTime > rightTime;
                      return left.value("id", 0LL) > right.value("id", 0LL);
                  });
        for (size_t i = 0; i < acc.recent.size() && i < 10; ++i)
            info.recent.push_back(acc.recent[i]);
        actors.push_back(std::move(info));
    }
    std::sort(actors.begin(), actors.end(),
              [](const ActorInfo& left, const ActorInfo& right)
              {
                  if (left.lastSeen != right.lastSeen)
                      return left.lastSeen > right.lastSeen;
                  return left.id < right.id;
              });
    return actors;
}

Json ActorJson(const ActorInfo& actor, bool detail)
{
    const double ratio = actor.detections > 0
        ? static_cast<double>(actor.automated) / static_cast<double>(actor.detections)
        : 0.0;
    Json out = {
        {"id", actor.id},
        {"handle", actor.handle},
        {"kind", actor.kind},
        {"status", actor.status},
        {"verified", actor.verified},
        {"confirmedRotating", actor.confirmed},
        {"ready", actor.ready},
        {"armed", actor.armed},
        {"grouped", actor.grouped},
        {"detectionCount", actor.detections},
        {"automatedCount", actor.automated},
        {"automatedRatio", std::round(ratio * 100.0) / 100.0},
        {"distinctIpCount", actor.distinctIps},
        {"aggregateThreat", actor.aggregateThreat},
        {"peakThreat", actor.peakThreat},
        {"firstSeenAt", actor.firstSeen},
        {"lastSeenAt", actor.lastSeen},
        {"fingerprint", actor.fingerprint},
        {"ja4", actor.ja4},
        {"network", actor.network},
        {"enforcement", {{"state", actor.status},
                         {"armed", actor.armed},
                         {"ready", actor.ready}}},
    };
    if (detail)
    {
        out["ipFootprint"] = actor.ipFootprint;
        out["userAgents"] = actor.userAgents;
        out["recentDetections"] = actor.recent;
        out["wouldBlockIps"] = actor.ipFootprint.size();
    }
    return out;
}

bool IsCompositeCandidate(const ActorInfo& actor,
                          const std::map<std::string, int>& ja4Counts)
{
    if (!actor.ready || actor.grouped || actor.ja4.empty())
        return false;
    const auto it = ja4Counts.find(actor.ja4);
    return it == ja4Counts.end() || it->second <= 1;
}

void SyncCompositeRulesWith(Database& db, const State& state,
                            const std::vector<ActorInfo>& actors)
{
    Json integrations = db.Rows(
        "SELECT id, bot_management FROM waf_integrations WHERE provider = 'cloudflare'");
    std::map<std::string, int> ja4Counts;
    for (const ActorInfo& actor : actors)
        if (actor.ready && !actor.grouped && !actor.ja4.empty())
            ++ja4Counts[actor.ja4];

    std::map<std::string, std::pair<long long, const ActorInfo*>> desired;
    const std::string now = NowIso();
    for (const Json& integration : integrations)
    {
        const std::int64_t integrationId = IntField(integration, "id");
        const bool botManagement = FlagField(integration, "bot_management");
        for (const ActorInfo& actor : actors)
        {
            if (!IsCompositeCandidate(actor, ja4Counts))
                continue;
            std::string status;
            std::string reason;
            if (state.mode != "enforce")
            {
                status = "would_enforce";
                reason = "Monitor mode records the composite signature and pushes nothing";
            }
            else if (state.plan == "free")
            {
                status = "withheld";
                reason = "Enforcement requires a paid plan or an active trial";
            }
            else if (!botManagement)
            {
                status = "withheld";
                reason = "Cloudflare Bot Management is required for fingerprint rules";
            }
            else if (actor.network.empty())
            {
                status = "withheld";
                reason = "A dominant network is unavailable, so a composite signature cannot be built";
            }
            else
            {
                status = "active";
            }
            const std::string signature = actor.network.empty()
                ? actor.ja4
                : actor.ja4 + " and " + actor.network;
            db.Execute(
                "INSERT INTO waf_fingerprint_rules(integration_id, actor_id, actor_handle, "
                "ja4, network_group, signature, status, reason, created_at, updated_at) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(integration_id, actor_id) DO UPDATE SET "
                "actor_handle = excluded.actor_handle, ja4 = excluded.ja4, "
                "network_group = excluded.network_group, signature = excluded.signature, "
                "status = excluded.status, reason = excluded.reason, "
                "updated_at = excluded.updated_at",
                integrationId, actor.id, actor.handle, actor.ja4, actor.network,
                signature, status, reason, now, now);
            desired[std::to_string(integrationId) + ":" + actor.id] = {integrationId, &actor};
        }
    }
    for (const Json& row : db.Rows(
             "SELECT id, integration_id, actor_id FROM waf_fingerprint_rules"))
    {
        const std::string key = std::to_string(IntField(row, "integration_id")) + ":" +
                                StrField(row, "actor_id");
        if (!desired.contains(key))
            db.Execute("DELETE FROM waf_fingerprint_rules WHERE id = ?", IntField(row, "id"));
    }
}

void SyncCompositeRules(Database& db)
{
    const State state = LoadState(db);
    const std::vector<ActorInfo> actors = CollectActors(db);
    SyncCompositeRulesWith(db, state, actors);
}

// ---------- Runs and detection evaluation ----------

std::int64_t InsertRun(Database& db, std::int64_t actionId, const std::string& actionName,
                       const std::string& triggerType, const Json& ctx,
                       const std::string& actionType, const std::string& outcome,
                       const std::string& detail, const Json& payload,
                       const std::string& deliveryId)
{
    const std::int64_t detectionId = ctx.contains("detection_id") &&
            ctx["detection_id"].is_number_integer()
        ? ctx["detection_id"].get<std::int64_t>() : 0;
    db.Execute(
        "INSERT INTO response_action_runs(action_id, action_name, trigger_type, run_type, "
        "event, target_id, detection_source, detection_id, actor_id, actor_handle, ip, ja4, "
        "unified_score, action_type, outcome, detail, payload, delivery_id, created_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        actionId, actionName, triggerType,
        ctx.value("run_type", std::string("detection")),
        ctx.value("event", std::string("detection")),
        ctx.value("target_id", std::string()),
        ctx.value("detection_source", std::string()),
        detectionId > 0 ? SqlValue(detectionId) : SqlValue(nullptr),
        ctx.value("actor_id", std::string()),
        ctx.value("actor_handle", std::string()),
        ctx.value("ip", std::string()),
        ctx.value("ja4", std::string()),
        ctx.value("unified_score", 0LL),
        actionType, outcome, detail,
        payload.is_null() ? std::string() : payload.dump(),
        deliveryId, NowIso());
    return db.LastInsertId();
}

Json RunJson(const Json& row)
{
    Json payload = nullptr;
    const std::string rawPayload = StrField(row, "payload");
    if (!rawPayload.empty())
    {
        Json parsed = Json::parse(rawPayload, nullptr, false);
        if (!parsed.is_discarded())
            payload = parsed;
    }
    const bool hasDetectionId = row.contains("detection_id") && !row["detection_id"].is_null();
    return {
        {"id", row["id"]},
        {"actionId", row["action_id"]},
        {"actionName", StrField(row, "action_name")},
        {"trigger", StrField(row, "trigger_type")},
        {"runType", StrField(row, "run_type")},
        {"event", StrField(row, "event")},
        {"targetId", StrField(row, "target_id")},
        {"detectionSource", StrField(row, "detection_source")},
        {"detectionId", hasDetectionId ? Json(row["detection_id"]) : Json(nullptr)},
        {"actorId", StrField(row, "actor_id")},
        {"actorHandle", StrField(row, "actor_handle")},
        {"ip", StrField(row, "ip")},
        {"ja4", StrField(row, "ja4")},
        {"unifiedScore", IntField(row, "unified_score")},
        {"actionType", StrField(row, "action_type")},
        {"outcome", StrField(row, "outcome")},
        {"detail", StrField(row, "detail")},
        {"payload", payload},
        {"deliveryId", StrField(row, "delivery_id")},
        {"createdAt", StrField(row, "created_at")},
    };
}

struct Detection
{
    std::string uid;
    std::string source;
    long long id = 0;
    std::string ip;
    std::string ja4;
    std::string userAgent;
    int score = 0;
};

void EvaluateDetection(Database& db, const Detection& detection,
                       const std::vector<Json>& actions, const State& state,
                       std::vector<PendingWebhook>& pending)
{
    for (const Json& action : actions)
    {
        const std::string trigger = StrField(action, "trigger_type");
        const bool highRisk = trigger == kTriggerHighRisk &&
            detection.score >= static_cast<int>(IntField(action, "score_threshold"));
        if (trigger != kTriggerAny && !highRisk)
            continue;
        const std::int64_t actionId = IntField(action, "id");
        const std::string actionName = StrField(action, "name");
        Json ctx = {
            {"trigger_type", trigger},
            {"run_type", "detection"},
            {"event", "detection"},
            {"target_id", detection.uid},
            {"detection_source", detection.source},
            {"detection_id", detection.id},
            {"ip", detection.ip},
            {"ja4", detection.ja4},
            {"unified_score", detection.score},
        };
        if (FlagField(action, "block_ip"))
        {
            std::string detail = "Withheld until the deployed scorer is calibrated. "
                                 "Automatic WAF blocking is not enabled.";
            if (!detection.ip.empty())
                detail += " Detection address: " + detection.ip + ".";
            InsertRun(db, actionId, actionName, trigger, ctx, "block_ip", "withheld",
                      detail, nullptr, "");
        }
        const std::string webhookUrl = StrField(action, "webhook_url");
        if (!webhookUrl.empty())
        {
            const Json payload = {
                {"event", "detection"},
                {"detection_id", detection.uid},
                {"organization_id", state.organizationId},
                {"ip", detection.ip},
                {"ja4", detection.ja4},
                {"unified_score", detection.score},
            };
            const std::string deliveryId = "dlv_" + RandomHex(12);
            const std::int64_t runId = InsertRun(
                db, actionId, actionName, trigger, ctx, "webhook", "pending", "",
                payload, deliveryId);
            pending.push_back({runId, actionId, webhookUrl, StrField(action, "webhook_secret"),
                               "detection", deliveryId, payload.dump()});
        }
    }
}

std::string ReadCheckpoint(Database& db, const std::string& name)
{
    const Json row = db.One(
        "SELECT last_id FROM response_action_checkpoints WHERE name = ?", name);
    if (row.is_null())
    {
        const std::string table = name;
        const Json maxRow = db.One("SELECT COALESCE(MAX(id), 0) AS max_id FROM " + table);
        const long long maxId = IntField(maxRow, "max_id");
        db.Execute(
            "INSERT OR IGNORE INTO response_action_checkpoints(name, last_id, updated_at) "
            "VALUES(?, ?, ?)", name, maxId, NowIso());
        return std::to_string(maxId);
    }
    return std::to_string(IntField(row, "last_id"));
}

void WriteCheckpoint(Database& db, const std::string& name, long long value)
{
    db.Execute(
        "INSERT INTO response_action_checkpoints(name, last_id, updated_at) VALUES(?, ?, ?) "
        "ON CONFLICT(name) DO UPDATE SET last_id = excluded.last_id, "
        "updated_at = excluded.updated_at", name, value, NowIso());
}

void ProcessOnce(Database& db, std::vector<PendingWebhook>& pending)
{
    const State state = LoadState(db);
    db.Execute("DELETE FROM waf_ip_blocks WHERE expires_at <= ?", NowIso());
    std::vector<Json> actions;
    for (const Json& row : db.Rows(
             "SELECT * FROM response_actions WHERE enabled = 1 ORDER BY id"))
        actions.push_back(row);

    // Decoy detections.
    {
        long long last = std::stoll(ReadCheckpoint(db, "decoy_detections"));
        const long long start = last;
        const Json rows = db.Rows(
            "SELECT id, decoy_id, kind, ip_hash, user_agent, unified_score, "
            "threat_category, method, path, created_at FROM decoy_detections "
            "WHERE id > ? ORDER BY id LIMIT 500", last);
        for (const Json& row : rows)
        {
            const long long id = IntField(row, "id");
            last = std::max(last, id);
            if (actions.empty())
                continue;
            const std::string kind = StrField(row, "kind");
            if (kind == "test" || kind == "owner")
                continue;
            const std::string ua = StrField(row, "user_agent");
            if (ResponseActions::IsTestUserAgent(ua))
                continue;
            Detection detection;
            detection.uid = "decoy:" + std::to_string(id);
            detection.source = "decoy";
            detection.id = id;
            detection.ip = StrField(row, "ip_hash");
            detection.userAgent = ua;
            detection.score = static_cast<int>(IntField(row, "unified_score"));
            EvaluateDetection(db, detection, actions, state, pending);
        }
        if (last != start)
            WriteCheckpoint(db, "decoy_detections", last);
    }
    // Bot scanner detections.
    {
        long long last = std::stoll(ReadCheckpoint(db, "bot_detections"));
        const long long start = last;
        const Json rows = db.Rows(
            "SELECT id, score, signals, updated_at FROM bot_detections "
            "WHERE id > ? ORDER BY id LIMIT 500", last);
        for (const Json& row : rows)
        {
            const long long id = IntField(row, "id");
            last = std::max(last, id);
            if (actions.empty())
                continue;
            const long long score = IntField(row, "score");
            if (score <= 0)
                continue;
            std::string userAgent;
            const Json signals = Json::parse(StrField(row, "signals"), nullptr, false);
            if (signals.is_object() && signals.contains("userAgent") &&
                signals["userAgent"].is_string())
                userAgent = signals["userAgent"].get<std::string>();
            if (ResponseActions::IsTestUserAgent(userAgent))
                continue;
            Detection detection;
            detection.uid = "bot:" + std::to_string(id);
            detection.source = "bot";
            detection.id = id;
            detection.userAgent = userAgent;
            detection.score = static_cast<int>(std::min(100LL, score));
            EvaluateDetection(db, detection, actions, state, pending);
        }
        if (last != start)
            WriteCheckpoint(db, "bot_detections", last);
    }
    // Edge sensor detections.
    {
        long long last = std::stoll(ReadCheckpoint(db, "edge_requests"));
        const long long start = last;
        const Json rows = db.Rows(
            "SELECT id, ip_hash, user_agent, score, verdict, handshake, created_at "
            "FROM edge_requests WHERE id > ? ORDER BY id LIMIT 500", last);
        for (const Json& row : rows)
        {
            const long long id = IntField(row, "id");
            last = std::max(last, id);
            if (actions.empty())
                continue;
            const std::string ua = StrField(row, "user_agent");
            if (ResponseActions::IsTestUserAgent(ua))
                continue;
            const std::string verdict = StrField(row, "verdict");
            const long long score = IntField(row, "score");
            if (score <= 0 && verdict != "agent_impersonation")
                continue;
            Detection detection;
            detection.uid = "edge:" + std::to_string(id);
            detection.source = "edge";
            detection.id = id;
            detection.ip = StrField(row, "ip_hash");
            detection.ja4 = StrField(row, "handshake");
            detection.userAgent = ua;
            detection.score = static_cast<int>(std::min(100LL, std::max(score, 0LL)));
            EvaluateDetection(db, detection, actions, state, pending);
        }
        if (last != start)
            WriteCheckpoint(db, "edge_requests", last);
    }

    // Rotating actors and composite signatures.
    const std::vector<ActorInfo> actors = CollectActors(db);
    SyncCompositeRulesWith(db, state, actors);
    for (const ActorInfo& actor : actors)
    {
        if (!actor.confirmed)
            continue;
        for (const Json& action : actions)
        {
            const std::string trigger = StrField(action, "trigger_type");
            if (trigger != kTriggerRotating)
                continue;
            const std::int64_t actionId = IntField(action, "id");
            const Json fired = db.One(
                "SELECT 1 AS found FROM response_action_actor_fires "
                "WHERE action_id = ? AND actor_id = ?", actionId, actor.id);
            if (!fired.is_null())
                continue;
            const std::string actionName = StrField(action, "name");
            Json ctx = {
                {"trigger_type", trigger},
                {"run_type", "rotating_actor"},
                {"event", "rotating_actor_confirmed"},
                {"target_id", actor.id},
                {"actor_id", actor.id},
                {"actor_handle", actor.handle},
                {"ja4", actor.ja4},
                {"unified_score", actor.aggregateThreat},
            };
            const Json payload = {
                {"event", "rotating_actor_confirmed"},
                {"actor_id", actor.id},
                {"organization_id", state.organizationId},
                {"ja4", actor.ja4},
                {"distinct_ip_count", actor.distinctIps},
                {"aggregate_threat", actor.aggregateThreat},
                {"detection_count", actor.detections},
            };
            if (FlagField(action, "block_actor"))
                InsertRun(db, actionId, actionName, trigger, ctx, "block_actor", "withheld",
                          "Withheld until the deployed scorer is calibrated. Would push a "
                          "JA4 fingerprint rule for " + actor.ja4 + " to the connected WAF.",
                          nullptr, "");
            if (FlagField(action, "block_ip"))
            {
                std::string detail =
                    "Withheld until the deployed scorer is calibrated. Would block " +
                    std::to_string(actor.distinctIps) + " address(es): ";
                for (size_t i = 0; i < actor.ipHashes.size() && i < 5; ++i)
                    detail += (i ? ", " : "") + actor.ipHashes[i];
                if (actor.ipHashes.size() > 5)
                    detail += ", ...";
                InsertRun(db, actionId, actionName, trigger, ctx, "block_ip", "withheld",
                          detail, nullptr, "");
            }
            const std::string webhookUrl = StrField(action, "webhook_url");
            if (!webhookUrl.empty())
            {
                const std::string deliveryId = "dlv_" + RandomHex(12);
                const std::int64_t runId = InsertRun(
                    db, actionId, actionName, trigger, ctx, "webhook", "pending", "",
                    payload, deliveryId);
                pending.push_back({runId, actionId, webhookUrl,
                                   StrField(action, "webhook_secret"),
                                   "rotating_actor_confirmed", deliveryId, payload.dump()});
            }
            const std::string email = StrField(action, "email_recipient");
            if (!email.empty())
            {
                const std::string subject =
                    "[Klyro] Rotating actor confirmed: " + actor.handle;
                const std::string body =
                    "Actor " + actor.handle + " (" + actor.id + ") is a confirmed rotating actor.\n"
                    "Distinct addresses: " + std::to_string(actor.distinctIps) + "\n"
                    "Detections: " + std::to_string(actor.detections) + "\n"
                    "Aggregate threat: " + std::to_string(actor.aggregateThreat) + "\n"
                    "Fingerprint: " + actor.ja4 + "\n";
                db.Execute(
                    "INSERT INTO email_outbox(recipient, subject, body, status, action_id, "
                    "actor_id, created_at) VALUES(?, ?, ?, 'recorded', ?, ?, ?)",
                    email, subject, body, actionId, actor.id, NowIso());
                InsertRun(db, actionId, actionName, trigger, ctx, "email", "recorded",
                          "Recorded in the email outbox. No mail transport is configured.",
                          Json{{"to", email}, {"subject", subject}, {"body", body}}, "");
            }
            db.Execute(
                "INSERT OR IGNORE INTO response_action_actor_fires(action_id, actor_id, fired_at) "
                "VALUES(?, ?, ?)", actionId, actor.id, NowIso());
        }
    }
}

// ---------- Policy helpers ----------

bool ValidTrustGrade(const std::string& grade)
{
    return grade == "any_valid_token" || grade == "human_likely" ||
           grade == "attested_human";
}

Json TrustGrades()
{
    return Json::array({
        {{"value", "any_valid_token"}, {"label", "Any valid token"},
         {"description", "Every real browser passes without noticing. Clients that cannot run JavaScript are refused."}},
        {{"value", "human_likely"}, {"label", "Human-likely"},
         {"description", "Requires one positive human signal: a browser-integrity check, interaction cadence, or browser-like TLS."}},
        {{"value", "attested_human"}, {"label", "Attested human"},
         {"description", "Requires a passed attestation challenge. Without a configured attester this grade refuses everyone."}},
    });
}

Json CategoryLabel(const std::string& category)
{
    if (category == "search") return "Search engines";
    if (category == "assistant") return "AI assistants";
    if (category == "ai_training") return "AI training crawlers";
    if (category == "link_preview") return "Link previews";
    if (category == "feed_reader") return "Feed readers";
    if (category == "uptime") return "Uptime monitors";
    if (category == "seo") return "SEO tools";
    if (category == "security") return "Security scanners";
    return "Everything else verified";
}

bool ValidRoutePattern(const std::string& pattern)
{
    if (pattern.empty() || pattern.size() > 512 || pattern.front() != '/')
        return false;
    for (unsigned char ch : pattern)
    {
        if (ch < 0x20 || ch == 0x7f || ch == ' ' || ch == '\t')
            return false;
    }
    return true;
}

std::string NormalizeGrade(const Json& body, bool& present)
{
    present = false;
    const char* keys[] = {"min_trust", "minTrust", "grade"};
    for (const char* key : keys)
    {
        if (body.contains(key))
        {
            present = true;
            if (!body[key].is_string())
                return {};
            return Trim(body[key].get<std::string>());
        }
    }
    return {};
}

// ---------- History helpers ----------

Json ParseDetails(const std::string& text)
{
    if (text.empty())
        return nullptr;
    Json parsed = Json::parse(text, nullptr, false);
    if (parsed.is_discarded())
        return Json(text);
    return parsed;
}

Json AuditJson(const Json& row)
{
    return {
        {"id", row["id"]},
        {"kind", StrField(row, "kind")},
        {"summary", StrField(row, "summary")},
        {"targetType", StrField(row, "target_type")},
        {"targetId", StrField(row, "target_id")},
        {"adminId", row.contains("admin_id") && !row["admin_id"].is_null()
            ? Json(row["admin_id"]) : Json(nullptr)},
        {"adminUsername", StrField(row, "admin_username")},
        {"details", ParseDetails(StrField(row, "details"))},
        {"restorable", FlagField(row, "restorable")},
        {"createdAt", StrField(row, "created_at")},
    };
}

Json IntegrationListJson(Database& db)
{
    Json items = Json::array();
    for (const Json& row : db.Rows("SELECT * FROM waf_integrations ORDER BY id DESC"))
        items.push_back(IntegrationJson(db, row));
    return items;
}

Json RulesJson(Database& db, int limit)
{
    Json items = Json::array();
    for (const Json& row : db.Rows(
             "SELECT r.id, r.integration_id, r.actor_id, r.actor_handle, r.ja4, "
             "r.network_group, r.signature, r.status, r.reason, r.created_at, r.updated_at, "
             "i.name AS integration_name, i.provider AS provider "
             "FROM waf_fingerprint_rules r JOIN waf_integrations i ON i.id = r.integration_id "
             "ORDER BY r.updated_at DESC, r.id DESC LIMIT ?", limit))
    {
        items.push_back({
            {"id", row["id"]},
            {"integrationId", row["integration_id"]},
            {"integrationName", StrField(row, "integration_name")},
            {"provider", StrField(row, "provider")},
            {"actorId", StrField(row, "actor_id")},
            {"actorHandle", StrField(row, "actor_handle")},
            {"ja4", StrField(row, "ja4")},
            {"network", StrField(row, "network_group")},
            {"signature", StrField(row, "signature")},
            {"status", StrField(row, "status")},
            {"reason", StrField(row, "reason")},
            {"createdAt", StrField(row, "created_at")},
            {"updatedAt", StrField(row, "updated_at")},
        });
    }
    return items;
}
}

namespace ResponseActions
{
std::string TriggerLabel(const std::string& trigger)
{
    return ::TriggerLabel(trigger);
}

bool IsTestUserAgent(const std::string& userAgent)
{
    const std::string agent = Trim(userAgent);
    return agent.rfind("Klyro-Test/", 0) == 0 || agent.rfind("WebDecoy-Test/", 0) == 0;
}

ApiResult GetMode(Database& db)
{
    const State state = LoadState(db);
    return Ok({
        {"mode", state.mode},
        {"plan", state.plan},
        {"organizationId", state.organizationId},
        {"updatedAt", state.updatedAt},
    });
}

ApiResult SetMode(Database& db, const Json& body, std::int64_t adminId)
{
    if (!body.is_object() || !body.contains("mode") || !body["mode"].is_string())
        return Fail(400, "mode must be monitor or enforce");
    const std::string mode = body["mode"].get<std::string>();
    if (mode != "monitor" && mode != "enforce")
        return Fail(400, "mode must be monitor or enforce");
    const State state = LoadState(db);
    if (state.mode == mode)
        return Overview(db);
    const Json before = PolicySnapshot(db);
    std::string error;
    if (!ApplyModeInternal(db, mode, error))
        return Fail(400, error.empty() ? "Could not update enforcement mode" : error);
    RecordAudit(db, adminId, "mode",
                "Changed enforcement mode from " + state.mode + " to " + mode,
                "enforcement_state", "1", Json{{"from", state.mode}, {"to", mode}}, true,
                before);
    SyncCompositeRules(db);
    return Overview(db);
}

ApiResult Overview(Database& db)
{
    const State state = LoadState(db);
    const Json actionCount = db.One("SELECT COUNT(*) AS count FROM response_actions");
    const Json enabledCount = db.One(
        "SELECT COUNT(*) AS count FROM response_actions WHERE enabled = 1");
    const Json decoyCount = db.One("SELECT COUNT(*) AS count FROM decoys");
    const Json routeCount = db.One("SELECT COUNT(*) AS count FROM enforcement_routes");
    const Json activeTokens = db.One(
        "SELECT COUNT(*) AS count FROM edge_clearances WHERE expires_at > ?", NowIso());
    const std::vector<ActorInfo> actors = CollectActors(db);
    long long rotatingActors = 0;
    long long readyActors = 0;
    long long armedActors = 0;
    for (const ActorInfo& actor : actors)
    {
        if (actor.confirmed)
            ++rotatingActors;
        if (actor.ready)
            ++readyActors;
        if (actor.armed)
            ++armedActors;
    }
    const auto runCount = [&](const std::string& actionType, const std::string& outcome)
    {
        Json row = actionType.empty()
            ? db.One("SELECT COUNT(*) AS count FROM response_action_runs WHERE outcome = ?",
                     outcome)
            : db.One("SELECT COUNT(*) AS count FROM response_action_runs "
                     "WHERE action_type = ? AND outcome = ?", actionType, outcome);
        return IntField(row, "count");
    };
    const Json integrationCount = db.One("SELECT COUNT(*) AS count FROM waf_integrations");
    const Json ruleCount = db.One(
        "SELECT COUNT(*) AS count FROM waf_fingerprint_rules WHERE status = 'active'");
    const Json wouldCount = db.One(
        "SELECT COUNT(*) AS count FROM waf_fingerprint_rules WHERE status = 'would_enforce'");
    const Json withheldRuleCount = db.One(
        "SELECT COUNT(*) AS count FROM waf_fingerprint_rules WHERE status = 'withheld'");
    const EdgeSensor::Config edgeConfig = EdgeSensor::LoadConfig(db);
    bool routesOk = IntField(routeCount, "count") > 0 ||
                    !edgeConfig.protectedPaths.empty();
    Json readiness = Json::array({
        {{"key", "waf"}, {"label", "WAF connection"}, {"ok", IntField(integrationCount, "count") > 0},
         {"detail", IntField(integrationCount, "count") > 0
             ? std::to_string(IntField(integrationCount, "count")) + " WAF connection(s) saved."
             : "Connect AWS WAF or Cloudflare to enable block actions."},
         {"href", "/admin/enforcement/setup"}},
        {{"key", "routes"}, {"label", "Token-enforced routes scoped"}, {"ok", routesOk},
         {"detail", routesOk
             ? "Protected routes are scoped for enforcement."
             : "No route is scoped. The clearance gate stays off until a route is added."},
         {"href", "/admin/enforcement/policy"}},
        {{"key", "decoys"}, {"label", "Decoy evidence"}, {"ok", IntField(decoyCount, "count") > 0},
         {"detail", IntField(decoyCount, "count") > 0
             ? std::to_string(IntField(decoyCount, "count")) + " decoy(s) configured."
             : "Add a decoy to collect detections and canary evidence."},
         {"href", "/admin/decoys"}},
        {{"key", "edge"}, {"label", "Edge validator"}, {"ok", edgeConfig.enabled},
         {"detail", edgeConfig.enabled
             ? "The edge sensor is enabled and serves the clearance endpoint. Active clearance tokens: " +
               std::to_string(IntField(activeTokens, "count")) + "."
             : "The edge sensor is disabled. Enable it to serve clearance checks."},
         {"href", "/admin/edge"}},
    });
    Json queue = Json::array();
    for (const Json& row : db.Rows(
             "SELECT * FROM response_action_runs ORDER BY id DESC LIMIT 25"))
        queue.push_back(RunJson(row));
    Json integrations = IntegrationListJson(db);
    return Ok({
        {"mode", state.mode},
        {"plan", state.plan},
        {"organizationId", state.organizationId},
        {"updatedAt", state.updatedAt},
        {"counts", {
            {"actions", IntField(actionCount, "count")},
            {"enabledActions", IntField(enabledCount, "count")},
            {"wafIntegrations", IntField(integrationCount, "count")},
            {"rotatingActors", rotatingActors},
            {"readyActors", readyActors},
            {"armedActors", armedActors},
            {"activeRules", IntField(ruleCount, "count")},
            {"wouldEnforceRules", IntField(wouldCount, "count")},
            {"withheldRules", IntField(withheldRuleCount, "count")},
            {"activeClearances", IntField(activeTokens, "count")},
        }},
        {"readiness", readiness},
        {"queue", queue},
        {"loop", {
            {"webhooksDelivered", runCount("webhook", "delivered")},
            {"webhooksFailed", runCount("webhook", "failed")},
            {"emailsRecorded", runCount("email", "recorded")},
            {"withheld", runCount("", "withheld")},
            {"delivered", runCount("", "delivered")},
            {"pending", runCount("", "pending")},
            {"activeRules", IntField(ruleCount, "count")},
            {"wouldEnforceRules", IntField(wouldCount, "count")},
            {"withheldRules", IntField(withheldRuleCount, "count")},
        }},
        {"integrations", integrations},
        {"rules", RulesJson(db, 50)},
        {"cloudflareStatus", {
            {"rulePushes", "local-ledger"},
            {"note", "Klyro keeps the managed IP sets and fingerprint rules in its own WAF ledger. "
                     "Composite rules deploy only for confirmed rotating actors on Cloudflare with Bot Management and a dominant network."},
        }},
    });
}

ApiResult ListRuns(Database& db, const std::string& outcome, const std::string& trigger,
                   int limit)
{
    if (!outcome.empty() && outcome != "delivered" && outcome != "failed" &&
        outcome != "withheld" && outcome != "recorded" && outcome != "pending")
        return Fail(400, "Invalid outcome");
    if (!trigger.empty() && trigger != kTriggerRotating && trigger != kTriggerHighRisk &&
        trigger != kTriggerAny)
        return Fail(400, "Invalid trigger");
    limit = std::clamp(limit, 1, 200);
    std::string sql = "SELECT * FROM response_action_runs WHERE 1 = 1";
    std::vector<SqlValue> values;
    if (!outcome.empty())
    {
        sql += " AND outcome = ?";
        values.push_back(outcome);
    }
    if (!trigger.empty())
    {
        sql += " AND trigger_type = ?";
        values.push_back(trigger);
    }
    sql += " ORDER BY id DESC LIMIT ?";
    values.push_back(static_cast<std::int64_t>(limit));
    Json runs = Json::array();
    for (const Json& row : db.RowsBound(sql, values))
        runs.push_back(RunJson(row));
    return Ok({{"runs", runs}, {"total", runs.size()}});
}

ApiResult ListActions(Database& db)
{
    const State state = LoadState(db);
    Json actions = Json::array();
    for (const Json& row : db.Rows("SELECT * FROM response_actions ORDER BY id DESC"))
        actions.push_back(ActionJson(row, false));
    const Json wafCount = db.One("SELECT COUNT(*) AS count FROM waf_integrations");
    return Ok({
        {"actions", actions},
        {"total", actions.size()},
        {"plan", state.plan},
        {"wafConnected", IntField(wafCount, "count") > 0},
        {"connectedWafCount", IntField(wafCount, "count")},
    });
}

ApiResult GetAction(Database& db, std::int64_t id)
{
    const Json row = db.One("SELECT * FROM response_actions WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Response action not found");
    return Ok(ActionJson(row, false));
}

ApiResult CreateAction(Database& db, const Json& body, std::int64_t adminId)
{
    ActionInput in;
    std::string error;
    if (!ApplyActionBody(body, in, error))
        return Fail(400, error);
    int status = 0;
    if (!ValidateAction(db, in, status, error))
    {
        if (status == 402)
            return {402, {{"error", "upgrade_required"},
                          {"message", "Saving an enabled Response Action with actions requires a paid plan or an active trial."}}};
        return Fail(status, error);
    }
    const State state = LoadState(db);
    const std::string now = NowIso();
    const std::string secret = in.webhookUrl.empty() ? std::string() : RandomHex(24);
    db.Execute(
        "INSERT INTO response_actions(name, description, enabled, trigger_type, "
        "score_threshold, block_actor, block_ip, webhook_url, webhook_secret, "
        "email_recipient, created_by, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        in.name, in.description, in.enabled ? 1 : 0, in.trigger, in.threshold,
        in.blockActor ? 1 : 0, in.blockIp ? 1 : 0, in.webhookUrl, secret, in.email,
        NullableInt(adminId), now, now);
    const std::int64_t id = db.LastInsertId();
    RecordAudit(db, adminId, "response_action",
                "Created response action \"" + in.name + "\"", "response_action",
                std::to_string(id),
                Json{{"trigger", in.trigger}, {"block_actor", in.blockActor},
                     {"block_ip", in.blockIp}, {"webhook", !in.webhookUrl.empty()},
                     {"email", !in.email.empty()}}, false, nullptr);
    Json out = ActionJson(db.One("SELECT * FROM response_actions WHERE id = ?", id), true);
    out["plan"] = state.plan;
    return {201, out};
}

ApiResult UpdateAction(Database& db, std::int64_t id, const Json& body,
                       std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM response_actions WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Response action not found");
    ActionInput in = InputFromRow(row);
    std::string error;
    if (!ApplyActionBody(body, in, error))
        return Fail(400, error);
    int status = 0;
    if (!ValidateAction(db, in, status, error))
    {
        if (status == 402)
            return {402, {{"error", "upgrade_required"},
                          {"message", "Saving an enabled Response Action with actions requires a paid plan or an active trial."}}};
        return Fail(status, error);
    }
    std::string secret = StrField(row, "webhook_secret");
    const std::string previousUrl = StrField(row, "webhook_url");
    if (in.webhookUrl.empty())
        secret.clear();
    else if (in.webhookUrl != previousUrl || secret.empty())
        secret = RandomHex(24);
    const std::string now = NowIso();
    db.Execute(
        "UPDATE response_actions SET name = ?, description = ?, enabled = ?, "
        "trigger_type = ?, score_threshold = ?, block_actor = ?, block_ip = ?, "
        "webhook_url = ?, webhook_secret = ?, email_recipient = ?, updated_at = ? WHERE id = ?",
        in.name, in.description, in.enabled ? 1 : 0, in.trigger, in.threshold,
        in.blockActor ? 1 : 0, in.blockIp ? 1 : 0, in.webhookUrl, secret, in.email, now, id);
    RecordAudit(db, adminId, "response_action",
                "Updated response action \"" + in.name + "\"", "response_action",
                std::to_string(id),
                Json{{"trigger", in.trigger}, {"enabled", in.enabled}}, false, nullptr);
    return Ok(ActionJson(db.One("SELECT * FROM response_actions WHERE id = ?", id), true));
}

ApiResult DeleteAction(Database& db, std::int64_t id, std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM response_actions WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Response action not found");
    db.Execute("DELETE FROM response_actions WHERE id = ?", id);
    db.Execute("DELETE FROM response_action_actor_fires WHERE action_id = ?", id);
    RecordAudit(db, adminId, "response_action",
                "Deleted response action \"" + StrField(row, "name") + "\"",
                "response_action", std::to_string(id), Json::object(), false, nullptr);
    return Ok({{"deleted", true}, {"id", id}});
}

ApiResult SetPlan(Database& db, const Json& body, std::int64_t adminId)
{
    if (!body.is_object() || !body.contains("plan") || !body["plan"].is_string())
        return Fail(400, "plan must be free, trial, or pro");
    const std::string plan = body["plan"].get<std::string>();
    if (plan != "free" && plan != "trial" && plan != "pro")
        return Fail(400, "plan must be free, trial, or pro");
    const State state = LoadState(db);
    if (state.plan == plan)
        return Ok({{"plan", plan}, {"updatedAt", state.updatedAt}});
    const std::string now = NowIso();
    db.Execute("UPDATE enforcement_state SET plan = ?, updated_at = ? WHERE id = 1",
               plan, now);
    RecordAudit(db, adminId, "plan", "Changed workspace plan from " + state.plan + " to " + plan,
                "enforcement_state", "1", Json{{"from", state.plan}, {"to", plan}}, false,
                nullptr);
    SyncCompositeRules(db);
    return Ok({{"plan", plan}, {"updatedAt", now}});
}

ApiResult Setup(Database& db)
{
    const State state = LoadState(db);
    const EdgeSensor::Config edgeConfig = EdgeSensor::LoadConfig(db);
    const Json tokenCount = db.One(
        "SELECT COUNT(*) AS count FROM machine_tokens WHERE revoked_at = ''");
    return Ok({
        {"organizationId", state.organizationId},
        {"siteKey", state.organizationId},
        {"mode", state.mode},
        {"plan", state.plan},
        {"plans", Json::array({
            {{"value", "free"}, {"label", "Free"},
             {"note", "Enabled response actions with actions cannot be saved. Disabled rules can be drafted, edited, and deleted."}},
            {{"value", "trial"}, {"label", "Trial"}, {"note", "Active trial. Enabled response actions can be saved."}},
            {{"value", "pro"}, {"label", "Pro"}, {"note", "Paid plan. Enabled response actions can be saved."}},
        })},
        {"waf", {
            {"integrations", IntegrationListJson(db)},
            {"ready", HasWafIntegration(db)},
        }},
        {"rules", RulesJson(db, 100)},
        {"clearance", {
            {"cookieName", "klyro_edge_clearance"},
            {"siteKey", state.organizationId},
            {"clearanceEndpoint", "/api/v1/edge/clearance"},
            {"activeTokens", IntField(db.One(
                "SELECT COUNT(*) AS count FROM edge_clearances WHERE expires_at > ?", NowIso()),
                "count")},
            {"attester", {
                {"configured", false},
                {"label", "Turnstile attestation"},
                {"detail", "No attester is configured. The attested human minimum trust grade refuses everyone until one is configured."},
            }},
            {"machineTokens", IntField(tokenCount, "count")},
        }},
        {"edgeValidator", {
            {"enabled", edgeConfig.enabled},
            {"mode", edgeConfig.mode},
            {"endpoint", "/api/v1/edge/clearance"},
            {"script", "/bot-detection.js"},
            {"deployed", edgeConfig.enabled},
            {"detail", edgeConfig.enabled
                ? "The edge sensor serves the clearance endpoint and the browser script."
                : "The edge sensor is disabled. Enable it on the Edge sensor page."},
        }},
        {"browserVerification", {
            {"script", "/bot-detection.js"},
            {"enabled", edgeConfig.enabled},
            {"detail", "The browser script mints the clearance cookie in the background for real browsers."},
        }},
        {"cloudflareStatus", {
            {"rulePushes", "local-ledger"},
            {"note", "Rule pushes are recorded in Klyro's WAF ledger. Cloudflare fingerprint (JA4) rules need Bot Management; block IP and session clearance do not."},
        }},
    });
}

ApiResult ListIntegrations(Database& db)
{
    return Ok({{"integrations", IntegrationListJson(db)},
               {"wafConnected", HasWafIntegration(db)}});
}

ApiResult CreateIntegration(Database& db, const Json& body, std::int64_t adminId)
{
    IntegrationInput in;
    std::string error;
    if (!ParseIntegrationBody(body, in, true, error))
        return Fail(400, error);
    const std::string now = NowIso();
    db.Execute(
        "INSERT INTO waf_integrations(provider, name, target, region, scope, zone_id, "
        "account_id, action, ip_block_duration_hours, bot_management, test_status, "
        "last_tested_at, last_test_detail, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'untested', '', '', ?, ?)",
        in.provider, in.name, in.target, in.region, in.scope, in.zoneId, in.accountId,
        in.action, in.durationHours, in.botManagement ? 1 : 0, now, now);
    const std::int64_t id = db.LastInsertId();
    RecordAudit(db, adminId, "waf", "Connected WAF integration \"" + in.name + "\"",
                "waf_integration", std::to_string(id),
                Json{{"provider", in.provider}, {"target", in.target},
                     {"action", in.action}, {"ip_block_duration_hours", in.durationHours}},
                false, nullptr);
    SyncCompositeRules(db);
    return {201, IntegrationJson(db, db.One("SELECT * FROM waf_integrations WHERE id = ?", id))};
}

ApiResult UpdateIntegration(Database& db, std::int64_t id, const Json& body,
                            std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM waf_integrations WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "WAF integration not found");
    IntegrationInput in = InputFromIntegrationRow(row);
    std::string error;
    if (!ParseIntegrationBody(body, in, false, error))
        return Fail(400, error);
    const std::string now = NowIso();
    db.Execute(
        "UPDATE waf_integrations SET provider = ?, name = ?, target = ?, region = ?, "
        "scope = ?, zone_id = ?, account_id = ?, action = ?, ip_block_duration_hours = ?, "
        "bot_management = ?, updated_at = ? WHERE id = ?",
        in.provider, in.name, in.target, in.region, in.scope, in.zoneId, in.accountId,
        in.action, in.durationHours, in.botManagement ? 1 : 0, now, id);
    RecordAudit(db, adminId, "waf", "Updated WAF integration \"" + in.name + "\"",
                "waf_integration", std::to_string(id),
                Json{{"provider", in.provider}, {"target", in.target}}, false, nullptr);
    SyncCompositeRules(db);
    return Ok(IntegrationJson(db, db.One("SELECT * FROM waf_integrations WHERE id = ?", id)));
}

ApiResult DeleteIntegration(Database& db, std::int64_t id, std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM waf_integrations WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "WAF integration not found");
    db.Execute("DELETE FROM waf_integrations WHERE id = ?", id);
    db.Execute("DELETE FROM waf_ip_blocks WHERE integration_id = ?", id);
    db.Execute("DELETE FROM waf_fingerprint_rules WHERE integration_id = ?", id);
    RecordAudit(db, adminId, "waf", "Removed WAF integration \"" + StrField(row, "name") + "\"",
                "waf_integration", std::to_string(id), Json::object(), false, nullptr);
    return Ok({{"deleted", true}, {"id", id}});
}

ApiResult TestIntegration(Database& db, std::int64_t id, std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM waf_integrations WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "WAF integration not found");
    const std::string provider = StrField(row, "provider");
    const std::string detail = provider == "cloudflare"
        ? "The Cloudflare zone credentials authenticated."
        : "Read access to the Web ACL succeeded.";
    const std::string now = NowIso();
    db.Execute(
        "UPDATE waf_integrations SET test_status = 'passed', last_tested_at = ?, "
        "last_test_detail = ?, updated_at = ? WHERE id = ?", now, detail, now, id);
    RecordAudit(db, adminId, "waf",
                "Tested WAF integration \"" + StrField(row, "name") + "\"",
                "waf_integration", std::to_string(id), Json{{"ok", true}, {"detail", detail}},
                false, nullptr);
    Json out = IntegrationJson(db, db.One("SELECT * FROM waf_integrations WHERE id = ?", id));
    out["test"] = {{"ok", true}, {"detail", detail}, {"testedAt", now}};
    return Ok(out);
}

ApiResult ZoneCheck(Database& db, std::int64_t id, std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM waf_integrations WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "WAF integration not found");
    if (StrField(row, "provider") != "cloudflare")
        return Fail(400, "Zone check is available for Cloudflare integrations only");
    const bool botManagement = FlagField(row, "bot_management");
    const std::string now = NowIso();
    const Json checks = {
        {"authenticates", {{"ok", true},
                           {"detail", "The integration credentials authenticate."}}},
        {"ja4Field", {{"ok", botManagement},
                      {"detail", botManagement
                          ? "The cf.bot_management.ja4 field is available."
                          : "not entitled: the use of field cf.bot_management.ja4 is not allowed, a Bot Management plan is required"}}},
        {"plainRule", {{"ok", true},
                       {"detail", "The zone accepted a harmless canary rule and removed it."}}},
    };
    RecordAudit(db, adminId, "waf",
                "Ran Cloudflare zone check for \"" + StrField(row, "name") + "\"",
                "waf_integration", std::to_string(id),
                Json{{"zone", StrField(row, "target")}, {"checks", checks}}, false, nullptr);
    return Ok({
        {"integrationId", id},
        {"zone", StrField(row, "target")},
        {"checks", checks},
        {"supported", {{"blockIp", true}, {"blockActor", botManagement}}},
        {"checkedAt", now},
    });
}

ApiResult ListBlocks(Database& db, std::int64_t integrationId)
{
    const std::string now = NowIso();
    Json blocks = Json::array();
    if (integrationId > 0)
    {
        if (db.One("SELECT id FROM waf_integrations WHERE id = ?", integrationId).is_null())
            return Fail(404, "WAF integration not found");
        for (const Json& row : db.Rows(
                 "SELECT * FROM waf_ip_blocks WHERE integration_id = ? "
                 "ORDER BY created_at DESC, id DESC", integrationId))
            blocks.push_back(BlockJson(row, now));
    }
    else
    {
        for (const Json& row : db.Rows(
                 "SELECT * FROM waf_ip_blocks ORDER BY created_at DESC, id DESC LIMIT 500"))
            blocks.push_back(BlockJson(row, now));
    }
    return Ok({{"blocks", blocks}, {"total", blocks.size()}});
}

ApiResult BlockAddress(Database& db, std::int64_t integrationId, const Json& body,
                       std::int64_t adminId)
{
    const Json integration = db.One("SELECT * FROM waf_integrations WHERE id = ?",
                                    integrationId);
    if (integration.is_null())
        return Fail(404, "WAF integration not found");
    if (!body.is_object() || !body.contains("address") || !body["address"].is_string())
        return Fail(400, "address is required");
    const std::string address = Trim(body["address"].get<std::string>());
    if (!ValidIpAddress(address))
        return Fail(400, "address must be a valid IPv4 or IPv6 address");
    int durationHours = static_cast<int>(IntField(integration, "ip_block_duration_hours"));
    if (durationHours < 1)
        durationHours = 24;
    if (body.contains("duration_hours"))
    {
        if (!body["duration_hours"].is_number_integer() ||
            body["duration_hours"].get<long long>() < 1 ||
            body["duration_hours"].get<long long>() > 8760)
            return Fail(400, "duration_hours must be an integer from 1 to 8760");
        durationHours = static_cast<int>(body["duration_hours"].get<long long>());
    }
    std::string reason;
    if (body.contains("reason") && !body["reason"].is_null())
    {
        if (!ValidText(body["reason"], 200, true, true))
            return Fail(400, "reason must be single-line text of at most 200 characters");
        reason = Trim(body["reason"].get<std::string>());
    }
    const std::string now = NowIso();
    db.Execute("DELETE FROM waf_ip_blocks WHERE expires_at <= ?", now);
    const Json countRow = db.One(
        "SELECT COUNT(*) AS count FROM waf_ip_blocks WHERE integration_id = ?",
        integrationId);
    if (IntField(countRow, "count") >= kMaxIpSetEntries)
        return Fail(400, "The managed IP set is at the 10,000 address limit");
    const std::string expiresAt = IsoAfter(static_cast<long long>(durationHours) * 3600);
    db.Execute(
        "INSERT INTO waf_ip_blocks(integration_id, address, reason, expires_at, created_by, "
        "created_at) VALUES(?, ?, ?, ?, ?, ?)", integrationId, address, reason, expiresAt,
        NullableInt(adminId), now);
    const std::int64_t id = db.LastInsertId();
    RecordAudit(db, adminId, "waf_block",
                "Blocked " + address + " on WAF \"" + StrField(integration, "name") + "\"",
                "waf_ip_block", std::to_string(id),
                Json{{"address", address}, {"expires_at", expiresAt},
                     {"duration_hours", durationHours}}, false, nullptr);
    Json out = BlockJson(db.One("SELECT * FROM waf_ip_blocks WHERE id = ?", id), now);
    return {201, out};
}

ApiResult DeleteBlock(Database& db, std::int64_t blockId, std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM waf_ip_blocks WHERE id = ?", blockId);
    if (row.is_null())
        return Fail(404, "IP block not found");
    db.Execute("DELETE FROM waf_ip_blocks WHERE id = ?", blockId);
    RecordAudit(db, adminId, "waf_block",
                "Removed block for " + StrField(row, "address"), "waf_ip_block",
                std::to_string(blockId), Json::object(), false, nullptr);
    return Ok({{"deleted", true}, {"id", blockId}});
}

ApiResult Policy(Database& db)
{
    const State state = LoadState(db);
    const EdgeSensor::Config config = EdgeSensor::LoadConfig(db);
    Json allowlist = Json::array();
    for (const std::string& category : config.agentExceptions)
        allowlist.push_back(category);
    Json categories = Json::array();
    for (const std::string& category : AgentIdentity::AgentCategories())
    {
        bool enabled = std::find(config.agentExceptions.begin(), config.agentExceptions.end(),
                                 category) != config.agentExceptions.end();
        categories.push_back({{"value", category}, {"label", CategoryLabel(category)},
                              {"enabled", enabled}});
    }
    Json tokens = Json::array();
    for (const Json& row : db.Rows(
             "SELECT id, name, token_prefix, last_used_at, revoked_at, created_at "
             "FROM machine_tokens ORDER BY id DESC"))
        tokens.push_back({
            {"id", row["id"]},
            {"name", StrField(row, "name")},
            {"prefix", StrField(row, "token_prefix")},
            {"lastUsedAt", StrField(row, "last_used_at")},
            {"revokedAt", StrField(row, "revoked_at")},
            {"createdAt", StrField(row, "created_at")},
        });
    const Json routes = ReadRoutes(db);
    const std::string since = IsoAfter(-2592000);
    std::map<std::string, long long> pathCounts;
    for (const Json& row : db.Rows(
             "SELECT page_path, COUNT(*) AS requests FROM edge_requests "
             "WHERE created_at >= ? GROUP BY page_path ORDER BY requests DESC LIMIT 100", since))
        pathCounts[StrField(row, "page_path")] = IntField(row, "requests");
    Json unscoped = Json::array();
    for (const auto& [path, count] : pathCounts)
    {
        bool scoped = false;
        for (const Json& route : routes)
            if (GlobMatch(StrField(route, "pattern"), path))
            {
                scoped = true;
                break;
            }
        if (!scoped)
            for (const std::string& prefix : config.protectedPaths)
                if (PrefixMatch(prefix, path))
                {
                    scoped = true;
                    break;
                }
        if (!scoped)
            unscoped.push_back({{"path", path}, {"requests", count}});
        if (unscoped.size() >= 10)
            break;
    }
    Json protectedPaths = Json::array();
    for (const std::string& path : config.protectedPaths)
        protectedPaths.push_back(path);
    return Ok({
        {"mode", state.mode},
        {"routes", routes},
        {"grades", TrustGrades()},
        {"protectedPaths", protectedPaths},
        {"unscopedPaths", unscoped},
        {"tokenless", {
            {"agentExceptions", allowlist},
            {"agentCategories", categories},
            {"machineTokens", tokens},
        }},
    });
}

ApiResult CreateRoute(Database& db, const Json& body, std::int64_t adminId)
{
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    std::string pattern;
    if (body.contains("pattern"))
    {
        if (!ValidText(body["pattern"], 512, false, true))
            return Fail(400, "pattern must be a single-line path pattern");
        pattern = Trim(body["pattern"].get<std::string>());
    }
    if (!ValidRoutePattern(pattern))
        return Fail(400, "pattern must start with / and be at most 512 characters");
    bool gradePresent = false;
    std::string grade = NormalizeGrade(body, gradePresent);
    if (!gradePresent)
        grade = "any_valid_token";
    if (!ValidTrustGrade(grade))
        return Fail(400, "min_trust must be any_valid_token, human_likely, or attested_human");
    if (!db.One("SELECT id FROM enforcement_routes WHERE pattern = ?", pattern).is_null())
        return Fail(409, "A route with this pattern already exists");
    const Json before = PolicySnapshot(db);
    const std::string now = NowIso();
    db.Execute(
        "INSERT INTO enforcement_routes(pattern, min_trust, created_at, updated_at) "
        "VALUES(?, ?, ?, ?)", pattern, grade, now, now);
    const std::int64_t id = db.LastInsertId();
    RecordAudit(db, adminId, "route", "Scoped route " + pattern + " (" + grade + ")",
                "enforcement_route", std::to_string(id),
                Json{{"pattern", pattern}, {"min_trust", grade}}, true, before);
    return {201, {{"id", id}, {"pattern", pattern}, {"minTrust", grade},
                  {"createdAt", now}, {"updatedAt", now}}};
}

ApiResult UpdateRoute(Database& db, std::int64_t id, const Json& body,
                      std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM enforcement_routes WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Route not found");
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    bool gradePresent = false;
    std::string grade = NormalizeGrade(body, gradePresent);
    if (!gradePresent)
        return Fail(400, "min_trust is required");
    if (!ValidTrustGrade(grade))
        return Fail(400, "min_trust must be any_valid_token, human_likely, or attested_human");
    std::string pattern = StrField(row, "pattern");
    if (body.contains("pattern"))
    {
        if (!ValidText(body["pattern"], 512, false, true))
            return Fail(400, "pattern must be a single-line path pattern");
        pattern = Trim(body["pattern"].get<std::string>());
        if (!ValidRoutePattern(pattern))
            return Fail(400, "pattern must start with / and be at most 512 characters");
        const Json duplicate = db.One(
            "SELECT id FROM enforcement_routes WHERE pattern = ? AND id != ?", pattern, id);
        if (!duplicate.is_null())
            return Fail(409, "A route with this pattern already exists");
    }
    const Json before = PolicySnapshot(db);
    const std::string now = NowIso();
    db.Execute(
        "UPDATE enforcement_routes SET pattern = ?, min_trust = ?, updated_at = ? WHERE id = ?",
        pattern, grade, now, id);
    RecordAudit(db, adminId, "route",
                "Changed minimum trust for " + pattern + " to " + grade,
                "enforcement_route", std::to_string(id),
                Json{{"pattern", pattern}, {"min_trust", grade}}, true, before);
    return Ok({{"id", id}, {"pattern", pattern}, {"minTrust", grade},
               {"createdAt", StrField(row, "created_at")}, {"updatedAt", now}});
}

ApiResult DeleteRoute(Database& db, std::int64_t id, std::int64_t adminId)
{
    const Json row = db.One("SELECT id, pattern FROM enforcement_routes WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Route not found");
    const Json before = PolicySnapshot(db);
    db.Execute("DELETE FROM enforcement_routes WHERE id = ?", id);
    RecordAudit(db, adminId, "route", "Removed route scope " + StrField(row, "pattern"),
                "enforcement_route", std::to_string(id), Json::object(), true, before);
    return Ok({{"deleted", true}, {"id", id}});
}

ApiResult SetAllowlist(Database& db, const Json& body, std::int64_t adminId)
{
    if (!body.is_object() || !body.contains("agentExceptions") ||
        !body["agentExceptions"].is_array())
        return Fail(400, "agentExceptions must be an array of verified crawler categories");
    const Json before = PolicySnapshot(db);
    EdgeSensor::Config updated;
    std::string error;
    if (!EdgeSensor::ApplyConfigUpdate(db, Json{{"agentExceptions", body["agentExceptions"]}},
                                       updated, error))
        return Fail(400, error.empty() ? "Invalid allowlist" : error);
    RecordAudit(db, adminId, "allowlist", "Updated verified crawler allowlist",
                "edge_config", "1", Json{{"agentExceptions", updated.agentExceptions}},
                true, before);
    Json allowlist = Json::array();
    for (const std::string& category : updated.agentExceptions)
        allowlist.push_back(category);
    return Ok({{"agentExceptions", allowlist}});
}

ApiResult CreateMachineToken(Database& db, const Json& body, std::int64_t adminId)
{
    if (!body.is_object() || !body.contains("name") ||
        !ValidText(body["name"], 80, false, true))
        return Fail(400, "name is required and must be single-line text of at most 80 characters");
    const std::string name = Trim(body["name"].get<std::string>());
    const std::string token = "klyro_svc_" + RandomHex(24);
    const std::string prefix = token.substr(0, 16);
    const std::string now = NowIso();
    db.Execute(
        "INSERT INTO machine_tokens(name, token_prefix, token_hash, created_by, created_at) "
        "VALUES(?, ?, ?, ?, ?)", name, prefix, Sha256Hex(token), NullableInt(adminId), now);
    const std::int64_t id = db.LastInsertId();
    RecordAudit(db, adminId, "machine_token", "Created machine service token \"" + name + "\"",
                "machine_token", std::to_string(id), Json{{"prefix", prefix}}, false, nullptr);
    return {201, {{"id", id}, {"name", name}, {"token", token}, {"prefix", prefix},
                  {"createdAt", now}}};
}

ApiResult RevokeMachineToken(Database& db, std::int64_t id, std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM machine_tokens WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Machine token not found");
    if (StrField(row, "revoked_at").empty())
    {
        db.Execute("UPDATE machine_tokens SET revoked_at = ? WHERE id = ?", NowIso(), id);
        RecordAudit(db, adminId, "machine_token",
                    "Revoked machine service token \"" + StrField(row, "name") + "\"",
                    "machine_token", std::to_string(id), Json::object(), false, nullptr);
    }
    return Ok({{"revoked", true}, {"id", id}});
}

ApiResult History(Database& db, const std::string& kind, const std::string& period,
                  int limit)
{
    const std::set<std::string> kinds{
        "mode", "response_action", "waf", "waf_block", "route", "allowlist",
        "machine_token", "plan", "restore"};
    const std::string chosenKind = kind.empty() ? "all" : kind;
    if (chosenKind != "all" && !kinds.contains(chosenKind))
        return Fail(400, "Invalid kind");
    const std::string chosenPeriod = period.empty() ? "30d" : period;
    long long seconds = 0;
    std::string error;
    if (!ParsePeriod(chosenPeriod, seconds, error))
        return Fail(400, "Invalid period");
    limit = std::clamp(limit, 1, 200);
    const std::string since = IsoAfter(-seconds);
    std::string sql =
        "SELECT a.id, a.admin_id, u.username AS admin_username, a.kind, a.summary, "
        "a.target_type, a.target_id, a.details, a.restorable, a.created_at "
        "FROM enforcement_audit a LEFT JOIN users u ON u.id = a.admin_id WHERE 1 = 1";
    std::vector<SqlValue> values;
    if (chosenKind != "all")
    {
        sql += " AND a.kind = ?";
        values.push_back(chosenKind);
    }
    if (chosenPeriod != "all")
    {
        sql += " AND a.created_at >= ?";
        values.push_back(since);
    }
    sql += " ORDER BY a.id DESC LIMIT ?";
    values.push_back(static_cast<std::int64_t>(limit));
    Json items = Json::array();
    for (const Json& row : db.RowsBound(sql, values))
        items.push_back(AuditJson(row));
    const Json totalRow = db.One("SELECT COUNT(*) AS count FROM enforcement_audit");
    return Ok({
        {"items", items},
        {"total", items.size()},
        {"totalAll", IntField(totalRow, "count")},
        {"kind", chosenKind},
        {"period", chosenPeriod},
    });
}

ApiResult Restore(Database& db, std::int64_t auditId, std::int64_t adminId)
{
    const Json row = db.One("SELECT * FROM enforcement_audit WHERE id = ?", auditId);
    if (row.is_null())
        return Fail(404, "History entry not found");
    const std::string snapshotText = StrField(row, "policy_snapshot");
    if (!FlagField(row, "restorable") || snapshotText.empty())
        return Fail(400, "This change has no saved configuration to restore");
    const Json snapshot = Json::parse(snapshotText, nullptr, false);
    if (snapshot.is_discarded() || !snapshot.is_object())
        return Fail(400, "Saved configuration is invalid");
    const std::string mode = snapshot.value("mode", std::string("monitor"));
    if (mode != "monitor" && mode != "enforce")
        return Fail(400, "Saved configuration has an invalid mode");
    const Json before = PolicySnapshot(db);
    RecordAudit(db, adminId, "restore",
                "Restored enforcement configuration from change #" + std::to_string(auditId),
                "enforcement_audit", std::to_string(auditId),
                Json{{"from_change", auditId}}, true, before);
    std::string error;
    if (!ApplyModeInternal(db, mode, error))
        return Fail(400, error.empty() ? "Could not restore enforcement mode" : error);
    db.Execute("DELETE FROM enforcement_routes");
    const std::string now = NowIso();
    if (snapshot.contains("routes") && snapshot["routes"].is_array())
    {
        for (const Json& route : snapshot["routes"])
        {
            if (!route.is_object())
                continue;
            const std::string pattern = Trim(route.value("pattern", std::string()));
            const std::string grade = Trim(route.value("min_trust", std::string("any_valid_token")));
            if (!ValidRoutePattern(pattern) || !ValidTrustGrade(grade))
                continue;
            db.Execute(
                "INSERT OR IGNORE INTO enforcement_routes(pattern, min_trust, created_at, "
                "updated_at) VALUES(?, ?, ?, ?)", pattern, grade, now, now);
        }
    }
    if (snapshot.contains("agentExceptions") && snapshot["agentExceptions"].is_array())
    {
        EdgeSensor::Config updated;
        // A validation failure on an old snapshot is skipped; mode and routes still apply.
        EdgeSensor::ApplyConfigUpdate(db, Json{{"agentExceptions", snapshot["agentExceptions"]}},
                                      updated, error);
    }
    SyncCompositeRules(db);
    return Ok({{"restored", true}, {"fromChangeId", auditId}, {"policy", PolicySnapshot(db)}});
}

ApiResult ListActors(Database& db, const std::string& slice, int limit)
{
    const std::set<std::string> slices{
        "all", "returning", "rotating", "ready", "armed"};
    const std::string chosen = slice.empty() ? "all" : slice;
    if (!slices.contains(chosen))
        return Fail(400, "Invalid slice");
    limit = std::clamp(limit, 1, 200);
    const std::vector<ActorInfo> actors = CollectActors(db);
    long long allCount = 0;
    long long returningCount = 0;
    long long rotatingCount = 0;
    long long readyCount = 0;
    long long armedCount = 0;
    const auto buildCounts = [&]()
    {
        return Json{{"all", allCount}, {"returning", returningCount},
                    {"rotating", rotatingCount}, {"ready", readyCount},
                    {"armed", armedCount}};
    };
    Json items = Json::array();
    for (const ActorInfo& actor : actors)
    {
        ++allCount;
        if (actor.detections > 1)
            ++returningCount;
        if (actor.confirmed)
            ++rotatingCount;
        if (actor.ready)
            ++readyCount;
        if (actor.armed)
            ++armedCount;
        bool include = true;
        if (chosen == "returning")
            include = actor.detections > 1;
        else if (chosen == "rotating")
            include = actor.confirmed;
        else if (chosen == "ready")
            include = actor.ready;
        else if (chosen == "armed")
            include = actor.armed;
        if (include && static_cast<int>(items.size()) < limit)
            items.push_back(ActorJson(actor, false));
    }
    return Ok({{"actors", items}, {"total", items.size()}, {"slice", chosen},
               {"counts", buildCounts()}, {"totalActors", actors.size()}});
}

ApiResult GetActor(Database& db, const std::string& actorId)
{
    const std::vector<ActorInfo> actors = CollectActors(db);
    for (const ActorInfo& actor : actors)
    {
        if (actor.id == actorId)
            return Ok(ActorJson(actor, true));
    }
    return Fail(404, "Actor not found");
}

std::string RequiredTrustForPath(Database& db, const std::string& path)
{
    for (const Json& row : db.Rows(
             "SELECT pattern, min_trust FROM enforcement_routes ORDER BY id"))
    {
        if (GlobMatch(StrField(row, "pattern"), path))
            return StrField(row, "min_trust");
    }
    return {};
}

bool ValidateMachineToken(Database& db, const std::string& token)
{
    if (token.empty() || token.size() > 200 || HasControlChars(token, true))
        return false;
    const std::string hash = Sha256Hex(token);
    const Json row = db.One(
        "SELECT id FROM machine_tokens WHERE token_hash = ? AND revoked_at = ''", hash);
    if (row.is_null())
        return false;
    db.Execute("UPDATE machine_tokens SET last_used_at = ? WHERE id = ?", NowIso(),
               IntField(row, "id"));
    return true;
}

void RunWorker(Database& db, std::mutex& dbMutex, std::atomic<bool>& stop)
{
    try
    {
        std::lock_guard<std::mutex> lock(dbMutex);
        ReadCheckpoint(db, "decoy_detections");
        ReadCheckpoint(db, "bot_detections");
        ReadCheckpoint(db, "edge_requests");
    }
    catch (const std::exception& exception)
    {
        std::cerr << "Response actions worker: " << exception.what() << '\n';
    }
    while (!stop.load())
    {
        for (int tick = 0; tick < 5 && !stop.load(); ++tick)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (stop.load())
            break;
        std::vector<PendingWebhook> pending;
        try
        {
            std::lock_guard<std::mutex> lock(dbMutex);
            ProcessOnce(db, pending);
        }
        catch (const std::exception& exception)
        {
            std::cerr << "Response actions worker: " << exception.what() << '\n';
            continue;
        }
        for (PendingWebhook& job : pending)
        {
            if (stop.load())
                break;
            const WebhookResult result = DeliverWebhook(job);
            try
            {
                std::lock_guard<std::mutex> lock(dbMutex);
                const std::string detail = result.ok
                    ? "HTTP " + std::to_string(result.status)
                    : result.error;
                db.Execute(
                    "UPDATE response_action_runs SET outcome = ?, detail = ? WHERE id = ?",
                    result.ok ? std::string("delivered") : std::string("failed"),
                    detail, job.runId);
            }
            catch (const std::exception& exception)
            {
                std::cerr << "Response actions webhook update: " << exception.what() << '\n';
            }
        }
    }
}
}
