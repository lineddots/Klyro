#include "EdgeSensor.h"

#include "AgentIdentity.h"
#include "AiDetections.h"
#include "Database.h"
#include "ResponseActions.h"

#include <httplib.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#endif

namespace
{
using Json = nlohmann::json;

constexpr int kConfigCacheSeconds = 60;
constexpr int kVerifiedCrawlerDays = 30;

const std::vector<std::string>& ScriptedClientTokens()
{
    static const std::vector<std::string> tokens{
        "curl/", "wget/", "python-requests", "python-urllib", "python-httpx",
        "httpx/", "aiohttp/", "go-http-client", "scrapy/", "node-fetch",
        "undici", "axios/", "okhttp/", "java/", "libwww-perl", "httpclient",
        "winhttp", "powershell", "postmanruntime", "insomnia/", "httpie/",
        "guzzlehttp", "php/", "ruby", "reqwest",
    };
    return tokens;
}

const std::vector<std::string>& HeadlessClientTokens()
{
    static const std::vector<std::string> tokens{
        "headlesschrome", "phantomjs", "playwright", "puppeteer",
        "selenium", "slimerjs", "htmlunit", "cypress",
    };
    return tokens;
}

const std::map<std::string, int>& EdgeFlagWeights()
{
    static const std::map<std::string, int> weights{
        {"known_crawler_ua", 20},
        {"ai_crawler_ua", 30},
        {"crawler_path", 25},
        {"scripted_http_client", 45},
        {"empty_user_agent", 25},
        {"headless_ua", 50},
        {"browser_without_client_hints", 35},
        {"browser_accept_mismatch", 10},
        {"agent_proof_failed", 85},
    };
    return weights;
}

const std::set<std::string>& WeakEdgeFlags()
{
    static const std::set<std::string> weak{"browser_accept_mismatch"};
    return weak;
}

std::vector<std::string> DefaultExcludedPrefixes()
{
    return {"/assets/", "/bot-detection.js", "/favicon.ico", "/static/", "/_next/",
            "/_nuxt/", "/build/", "/dist/", "/wp-content/", "/wp-includes/"};
}

std::string Lower(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

std::string TrimLower(const std::string& value)
{
    size_t start = 0;
    size_t end = value.size();
    while (start < end && std::isspace(static_cast<unsigned char>(value[start])))
        ++start;
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])))
        --end;
    return Lower(value.substr(start, end - start));
}

std::string CleanText(const std::string& text, size_t maxLength)
{
    std::string out;
    out.reserve(std::min(text.size(), maxLength));
    for (unsigned char ch : text)
    {
        if (out.size() >= maxLength)
            break;
        out.push_back((ch < 0x20 || ch == 0x7f) ? ' ' : static_cast<char>(ch));
    }
    return out;
}

std::string FormatUtc(std::chrono::system_clock::time_point point)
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

std::string CurrentTimestamp()
{
    return FormatUtc(std::chrono::system_clock::now());
}

std::string TimestampAfter(long long seconds)
{
    return FormatUtc(std::chrono::system_clock::now() + std::chrono::seconds(seconds));
}

std::string Sha256Hex(std::string_view value)
{
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(), digest.data());
    static constexpr char digits[] = "0123456789abcdef";
    std::string result(digest.size() * 2, '0');
    for (size_t i = 0; i < digest.size(); ++i)
    {
        result[i * 2] = digits[digest[i] >> 4];
        result[i * 2 + 1] = digits[digest[i] & 0x0f];
    }
    return result;
}

std::vector<std::string> ParseStringList(const std::string& text)
{
    std::vector<std::string> out;
    const Json value = Json::parse(text, nullptr, false);
    if (value.is_array())
    {
        for (const Json& item : value)
            if (item.is_string())
                out.push_back(item.get<std::string>());
    }
    return out;
}

bool PathMatchesPrefix(const std::string& path, const std::string& prefix)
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

bool MatchesPathPolicy(const std::vector<std::string>& paths, const std::string& path)
{
    for (const std::string& prefix : paths)
        if (PathMatchesPrefix(path, prefix))
            return true;
    return false;
}

std::string NetworkGroup(const std::string& address)
{
    if (address.empty())
        return {};
#ifndef _WIN32
    in_addr v4{};
    if (inet_pton(AF_INET, address.c_str(), &v4) == 1)
    {
        const std::uint32_t host = ntohl(static_cast<std::uint32_t>(v4.s_addr));
        in_addr network{};
        network.s_addr = htonl(host & 0xFFFFFF00u);
        char buffer[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &network, buffer, sizeof(buffer)))
            return std::string(buffer) + "/24";
        return {};
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, address.c_str(), &v6) == 1)
    {
        for (int index = 8; index < 16; ++index)
            v6.s6_addr[index] = 0;
        char buffer[INET6_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET6, &v6, buffer, sizeof(buffer)))
            return std::string(buffer) + "/64";
    }
#endif
    return {};
}

bool IsCrawlerPath(const std::string& path)
{
    const std::string lower = Lower(path);
    if (lower == "/robots.txt" || lower == "/llms.txt")
        return true;
    return lower.rfind("/sitemap", 0) == 0 && lower.size() >= 4 &&
           lower.compare(lower.size() - 4, 4, ".xml") == 0;
}

int ChromeFamilyVersion(const std::string& lowerUserAgent)
{
    const std::string needle = "chrome/";
    const size_t position = lowerUserAgent.find(needle);
    if (position == std::string::npos)
        return 0;
    size_t index = position + needle.size();
    int version = 0;
    while (index < lowerUserAgent.size() &&
           std::isdigit(static_cast<unsigned char>(lowerUserAgent[index])))
    {
        version = version * 10 + (lowerUserAgent[index] - '0');
        if (version > 10000)
            break;
        ++index;
    }
    return version;
}

bool SecureRequest(const httplib::Request& request, const std::string& publicBaseUrl)
{
    std::string proto = TrimLower(request.get_header_value("X-Forwarded-Proto"));
    const size_t comma = proto.find(',');
    if (comma != std::string::npos)
        proto = proto.substr(0, comma);
    if (!proto.empty())
        return proto == "https";
    return publicBaseUrl.rfind("https://", 0) == 0;
}

bool MatchesAnyToken(const std::string& lowerUserAgent,
                     const std::vector<std::string>& tokens)
{
    for (const std::string& token : tokens)
        if (lowerUserAgent.find(token) != std::string::npos)
            return true;
    return false;
}

bool ValidPathList(const Json& value, size_t maxItems, size_t maxLength,
                   std::string& error, std::vector<std::string>& out,
                   const std::string& field)
{
    if (!value.is_array() || value.size() > maxItems)
    {
        error = field + " must be an array of at most " + std::to_string(maxItems) + " paths";
        return false;
    }
    std::vector<std::string> paths;
    for (const Json& item : value)
    {
        if (!item.is_string())
        {
            error = field + " must contain only paths";
            return false;
        }
        const std::string text = item.get<std::string>();
        if (text.empty() || text.size() > maxLength || text[0] != '/')
        {
            error = field + " paths must start with / and be at most " +
                    std::to_string(maxLength) + " characters";
            return false;
        }
        bool clean = true;
        for (unsigned char ch : text)
            if (ch < 0x20 || ch == 0x7f)
            {
                clean = false;
                break;
            }
        if (!clean)
        {
            error = field + " paths must be single-line text";
            return false;
        }
        if (std::find(paths.begin(), paths.end(), text) == paths.end())
            paths.push_back(text);
    }
    out = paths;
    return true;
}

std::string CookieValue(const httplib::Request& request, const std::string& name)
{
    const std::string header = request.get_header_value("Cookie");
    size_t position = 0;
    while (position < header.size())
    {
        size_t end = header.find(';', position);
        if (end == std::string::npos)
            end = header.size();
        std::string part = header.substr(position, end - position);
        const size_t start = part.find_first_not_of(" \t");
        if (start != std::string::npos)
        {
            part = part.substr(start);
            const size_t equals = part.find('=');
            if (equals != std::string::npos && part.substr(0, equals) == name)
                return part.substr(equals + 1);
        }
        position = end + 1;
    }
    return {};
}

bool HasValidClearance(Database& db, const httplib::Request& request)
{
    std::string token = CookieValue(request, EdgeSensor::ClearanceCookieName);
    if (token.size() != 64)
        return false;
    for (unsigned char ch : token)
        if (!std::isxdigit(ch))
            return false;
    token = Lower(token);
    const std::string tokenHash = Sha256Hex(token);
    const std::string userAgentHash = Sha256Hex(request.get_header_value("User-Agent"));
    const Json row = db.One(
        "SELECT token_hash FROM edge_clearances WHERE token_hash = ? AND user_agent_hash = ? "
        "AND expires_at > ?", tokenHash, userAgentHash, CurrentTimestamp());
    return !row.is_null();
}

bool IsVerifiedCrawler(Database& db, const std::string& ipHash, const std::string& agent)
{
    const Json row = db.One(
        "SELECT id FROM edge_requests WHERE ip_hash = ? AND agent = ? "
        "AND verdict = 'verified_crawler' AND created_at >= ? ORDER BY id DESC LIMIT 1",
        ipHash, agent, TimestampAfter(-static_cast<long long>(kVerifiedCrawlerDays) * 86400));
    return !row.is_null();
}

std::string ReverseHostname(const std::string& ip)
{
#ifdef _WIN32
    (void)ip;
    return {};
#else
    sockaddr_storage address{};
    socklen_t length = 0;
    if (inet_pton(AF_INET, ip.c_str(),
                  &reinterpret_cast<sockaddr_in*>(&address)->sin_addr) == 1)
    {
        reinterpret_cast<sockaddr_in*>(&address)->sin_family = AF_INET;
        length = sizeof(sockaddr_in);
    }
    else if (inet_pton(AF_INET6, ip.c_str(),
                       &reinterpret_cast<sockaddr_in6*>(&address)->sin6_addr) == 1)
    {
        reinterpret_cast<sockaddr_in6*>(&address)->sin6_family = AF_INET6;
        length = sizeof(sockaddr_in6);
    }
    else
        return {};
    char host[NI_MAXHOST] = {};
    if (getnameinfo(reinterpret_cast<sockaddr*>(&address), length, host, sizeof(host),
                    nullptr, 0, NI_NAMEREQD) != 0)
        return {};
    std::string result = Lower(host);
    while (!result.empty() && result.back() == '.')
        result.pop_back();
    return result;
#endif
}

bool ForwardConfirms(const std::string& ip, const std::string& host)
{
#ifdef _WIN32
    (void)ip;
    (void)host;
    return false;
#else
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* results = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &results) != 0)
        return false;
    std::array<unsigned char, 16> target{};
    int family = AF_INET;
    if (inet_pton(AF_INET, ip.c_str(), target.data()) != 1)
    {
        if (inet_pton(AF_INET6, ip.c_str(), target.data()) != 1)
        {
            freeaddrinfo(results);
            return false;
        }
        family = AF_INET6;
    }
    bool match = false;
    for (addrinfo* item = results; item && !match; item = item->ai_next)
    {
        if (item->ai_family != family)
            continue;
        if (family == AF_INET)
        {
            const auto* address = reinterpret_cast<const sockaddr_in*>(item->ai_addr);
            match = std::memcmp(&address->sin_addr, target.data(), sizeof(in_addr)) == 0;
        }
        else
        {
            const auto* address = reinterpret_cast<const sockaddr_in6*>(item->ai_addr);
            match = std::memcmp(&address->sin6_addr, target.data(), sizeof(in6_addr)) == 0;
        }
    }
    freeaddrinfo(results);
    return match;
#endif
}

bool HostMatchesDomains(const std::string& host, const std::vector<std::string>& domains)
{
    for (const std::string& domain : domains)
    {
        if (host == domain)
            return true;
        if (host.size() > domain.size() && host[host.size() - domain.size() - 1] == '.' &&
            host.compare(host.size() - domain.size(), domain.size(), domain) == 0)
            return true;
    }
    return false;
}

std::string VerifyCrawler(const std::string& ip, const std::vector<std::string>& domains,
                          const std::vector<std::string>& ranges, std::string& rdnsHost,
                          std::string& proofMethod)
{
    proofMethod.clear();
#ifdef _WIN32
    (void)ip;
    (void)domains;
    (void)ranges;
    rdnsHost.clear();
    return "unverified_crawler";
#else
    if (!ranges.empty() && !AgentIdentity::IpInRanges(ip, ranges))
    {
        rdnsHost.clear();
        return "agent_impersonation";
    }
    const std::string host = ReverseHostname(ip);
    rdnsHost = host;
    if (host.empty())
        return "unverified_crawler";
    if (!HostMatchesDomains(host, domains))
        return "agent_impersonation";
    if (!ForwardConfirms(ip, host))
        return "agent_impersonation";
    proofMethod = ranges.empty() ? "reverse_dns" : "ip_range";
    return "verified_crawler";
#endif
}

struct Classification
{
    std::vector<std::string> flags;
    int score = 0;
    std::string agent;
    std::string claimedAgent;
    std::string verdict;
};

Classification Classify(const httplib::Request& request, const std::string& path,
                        const EdgeSensor::Config& config, const std::string& publicBaseUrl)
{
    const std::string rawUserAgent = request.get_header_value("User-Agent");
    const std::string userAgent = Lower(rawUserAgent);
    const std::set<std::string> disabled(config.disabledFlags.begin(), config.disabledFlags.end());
    std::vector<std::string> flags;
    const auto addFlag = [&](const std::string& flag)
    {
        if (disabled.contains(flag) || !EdgeFlagWeights().contains(flag))
            return;
        if (std::find(flags.begin(), flags.end(), flag) == flags.end())
            flags.push_back(flag);
    };

    const AgentIdentity::AgentInfo* agent = AgentIdentity::MatchAgent(userAgent);
    if (rawUserAgent.empty())
        addFlag("empty_user_agent");
    if (agent)
    {
        addFlag("known_crawler_ua");
        if (agent->ai)
            addFlag("ai_crawler_ua");
    }
    else
    {
        const bool scripted = MatchesAnyToken(userAgent, ScriptedClientTokens()) ||
            userAgent.rfind("curl", 0) == 0 || userAgent.rfind("wget", 0) == 0;
        if (!rawUserAgent.empty() && scripted)
            addFlag("scripted_http_client");
        if (MatchesAnyToken(userAgent, HeadlessClientTokens()))
            addFlag("headless_ua");
    }
    if (IsCrawlerPath(path))
        addFlag("crawler_path");

    const bool navigation = request.method == "GET" || request.method == "HEAD";
    if (navigation && ChromeFamilyVersion(userAgent) >= 89 &&
        SecureRequest(request, publicBaseUrl) && request.get_header_value("sec-ch-ua").empty())
        addFlag("browser_without_client_hints");
    if (navigation && !agent && userAgent.find("mozilla/") != std::string::npos)
    {
        const std::string accept = TrimLower(request.get_header_value("Accept"));
        if (accept.empty() || accept == "*/*")
            addFlag("browser_accept_mismatch");
    }

    int strong = 0;
    int weak = 0;
    for (const std::string& flag : flags)
    {
        const int weight = EdgeFlagWeights().at(flag);
        if (WeakEdgeFlags().contains(flag))
            weak += weight;
        else
            strong += weight;
    }
    Classification result;
    result.flags = flags;
    result.score = strong > 0 ? std::min(100, strong + weak) : 0;
    result.agent = agent ? agent->name : std::string();
    result.claimedAgent = result.agent;
    return result;
}

bool SampleHit(int sampleRate)
{
    if (sampleRate >= 100)
        return true;
    if (sampleRate <= 0)
        return false;
    unsigned char value = 0;
    if (RAND_bytes(&value, 1) != 1)
        return true;
    return static_cast<int>(value % 100) < sampleRate;
}

struct PendingVerification
{
    std::int64_t id = 0;
    std::int64_t requestId = 0;
    std::string ip;
    std::string agent;
};

std::mutex gConfigMutex;
bool gConfigCached = false;
std::chrono::steady_clock::time_point gConfigCachedAt;
EdgeSensor::Config gCachedConfig;
}

namespace EdgeSensor
{
Config LoadConfig(Database& db)
{
    const auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(gConfigMutex);
        if (gConfigCached &&
            now - gConfigCachedAt < std::chrono::seconds(kConfigCacheSeconds))
            return gCachedConfig;
    }
    Config config;
    const Json row = db.One(
        "SELECT enabled, mode, sample_rate, protected_paths, excluded_prefixes, "
        "disabled_flags, agent_exceptions, updated_at FROM edge_config WHERE id = 1");
    if (row.is_object())
    {
        config.enabled = row.value("enabled", 1LL) != 0;
        config.mode = row.value("mode", std::string("monitor")) == "enforce"
            ? "enforce" : "monitor";
        config.sampleRate = static_cast<int>(std::clamp<long long>(
            row.value("sample_rate", 100LL), 0, 100));
        config.protectedPaths = ParseStringList(row.value("protected_paths", std::string("[]")));
        config.excludedPrefixes = ParseStringList(
            row.value("excluded_prefixes", std::string("[]")));
        config.disabledFlags = ParseStringList(row.value("disabled_flags", std::string("[]")));
        config.agentExceptions = ParseStringList(
            row.value("agent_exceptions", std::string("[]")));
        config.updatedAt = row.value("updated_at", std::string());
    }
    else
    {
        config.excludedPrefixes = DefaultExcludedPrefixes();
    }
    {
        std::lock_guard<std::mutex> lock(gConfigMutex);
        gCachedConfig = config;
        gConfigCached = true;
        gConfigCachedAt = std::chrono::steady_clock::now();
    }
    return config;
}

Json ConfigJson(const Config& config)
{
    Json flagWeights = Json::object();
    for (const auto& [flag, weight] : EdgeFlagWeights())
        flagWeights[flag] = weight;
    return {
        {"enabled", config.enabled},
        {"mode", config.mode},
        {"sampleRate", config.sampleRate},
        {"protectedPaths", config.protectedPaths},
        {"excludedPrefixes", config.excludedPrefixes},
        {"disabledFlags", config.disabledFlags},
        {"agentExceptions", config.agentExceptions},
        {"agentExceptionCategories", AgentIdentity::AgentCategories()},
        {"updatedAt", config.updatedAt},
        {"configCacheSeconds", kConfigCacheSeconds},
        {"flagWeights", flagWeights},
    };
}

bool ApplyConfigUpdate(Database& db, const Json& body, Config& updated, std::string& error)
{
    error.clear();
    if (!body.is_object())
    {
        error = "Invalid edge sensor config";
        return false;
    }
    static const std::set<std::string> allowedFields{
        "enabled", "mode", "sampleRate", "protectedPaths", "excludedPrefixes",
        "disabledFlags", "agentExceptions"};
    for (auto it = body.begin(); it != body.end(); ++it)
    {
        if (!allowedFields.contains(it.key()))
        {
            error = "Unknown edge sensor config field: " + it.key();
            return false;
        }
    }
    Config config = LoadConfig(db);
    if (body.contains("enabled"))
    {
        if (!body["enabled"].is_boolean())
        {
            error = "enabled must be true or false";
            return false;
        }
        config.enabled = body["enabled"].get<bool>();
    }
    if (body.contains("mode"))
    {
        if (!body["mode"].is_string() ||
            (body["mode"].get<std::string>() != "monitor" &&
             body["mode"].get<std::string>() != "enforce"))
        {
            error = "mode must be monitor or enforce";
            return false;
        }
        config.mode = body["mode"].get<std::string>();
    }
    if (body.contains("sampleRate"))
    {
        if (!body["sampleRate"].is_number_integer() ||
            body["sampleRate"].get<long long>() < 0 ||
            body["sampleRate"].get<long long>() > 100)
        {
            error = "sampleRate must be an integer from 0 to 100";
            return false;
        }
        config.sampleRate = static_cast<int>(body["sampleRate"].get<long long>());
    }
    if (body.contains("protectedPaths") &&
        !ValidPathList(body["protectedPaths"], 32, 512, error, config.protectedPaths,
                       "protectedPaths"))
        return false;
    if (body.contains("excludedPrefixes") &&
        !ValidPathList(body["excludedPrefixes"], 64, 256, error, config.excludedPrefixes,
                       "excludedPrefixes"))
        return false;
    if (body.contains("disabledFlags"))
    {
        if (!body["disabledFlags"].is_array() || body["disabledFlags"].size() > 32)
        {
            error = "disabledFlags must be an array of at most 32 flags";
            return false;
        }
        std::vector<std::string> flags;
        for (const Json& item : body["disabledFlags"])
        {
            if (!item.is_string() || !EdgeFlagWeights().contains(item.get<std::string>()))
            {
                error = "disabledFlags contains an unknown flag";
                return false;
            }
            if (std::find(flags.begin(), flags.end(), item.get<std::string>()) == flags.end())
                flags.push_back(item.get<std::string>());
        }
        config.disabledFlags = flags;
    }
    if (body.contains("agentExceptions"))
    {
        const std::vector<std::string> categories = AgentIdentity::AgentCategories();
        if (!body["agentExceptions"].is_array() || body["agentExceptions"].size() > 16)
        {
            error = "agentExceptions must be an array of at most 16 categories";
            return false;
        }
        std::vector<std::string> exceptions;
        for (const Json& item : body["agentExceptions"])
        {
            if (!item.is_string() ||
                std::find(categories.begin(), categories.end(), item.get<std::string>()) ==
                    categories.end())
            {
                error = "agentExceptions contains an unknown category";
                return false;
            }
            if (std::find(exceptions.begin(), exceptions.end(), item.get<std::string>()) ==
                exceptions.end())
                exceptions.push_back(item.get<std::string>());
        }
        config.agentExceptions = exceptions;
    }
    const std::string now = CurrentTimestamp();
    db.Execute(
        "INSERT INTO edge_config(id, enabled, mode, sample_rate, protected_paths, "
        "excluded_prefixes, disabled_flags, agent_exceptions, updated_at) "
        "VALUES(1, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, mode = excluded.mode, "
        "sample_rate = excluded.sample_rate, protected_paths = excluded.protected_paths, "
        "excluded_prefixes = excluded.excluded_prefixes, "
        "disabled_flags = excluded.disabled_flags, agent_exceptions = excluded.agent_exceptions, "
        "updated_at = excluded.updated_at",
        config.enabled, config.mode, config.sampleRate, Json(config.protectedPaths).dump(),
        Json(config.excludedPrefixes).dump(), Json(config.disabledFlags).dump(),
        Json(config.agentExceptions).dump(), now);
    config.updatedAt = now;
    {
        std::lock_guard<std::mutex> lock(gConfigMutex);
        gCachedConfig = config;
        gConfigCached = true;
        gConfigCachedAt = std::chrono::steady_clock::now();
    }
    updated = config;
    return true;
}

bool BrowserLikeUserAgent(const std::string& userAgent)
{
    const std::string lower = Lower(userAgent);
    if (lower.empty() || lower.find("mozilla/") == std::string::npos)
        return false;
    if (AgentIdentity::MatchAgent(lower))
        return false;
    if (MatchesAnyToken(lower, ScriptedClientTokens()) ||
        MatchesAnyToken(lower, HeadlessClientTokens()))
        return false;
    return lower.rfind("curl", 0) != 0 && lower.rfind("wget", 0) != 0;
}

bool Observe(Database& db, const httplib::Request& request, httplib::Response& response,
             const std::string& ipHash, const std::string& publicBaseUrl,
             const std::string& telemetrySecret)
{
    try
    {
        const std::string& path = request.path;
        if (request.method == "OPTIONS" || path == "/health" ||
            path == "/api" || path.rfind("/api/", 0) == 0)
            return false;
        const Config config = LoadConfig(db);
        if (!config.enabled || MatchesPathPolicy(config.excludedPrefixes, path))
            return false;

        Classification classification = Classify(request, path, config, publicBaseUrl);
        const AgentIdentity::ProofAssessment proof = AgentIdentity::AssessRequest(
            db, request, publicBaseUrl, classification.agent);

        std::string agent = classification.agent;
        std::string verdict;
        std::string proofMethod;
        bool delegated = false;
        if (proof.verdict == "verified_crawler")
        {
            verdict = proof.verdict;
            agent = proof.agent.empty() ? classification.agent : proof.agent;
            proofMethod = proof.proofMethod;
            delegated = proof.delegated;
        }
        else if (proof.verdict == "agent_impersonation")
        {
            verdict = proof.verdict;
            agent = proof.agent.empty() ? classification.agent : proof.agent;
            const bool disabled = std::find(config.disabledFlags.begin(),
                                            config.disabledFlags.end(),
                                            "agent_proof_failed") != config.disabledFlags.end();
            if (!disabled)
            {
                classification.flags.push_back("agent_proof_failed");
                classification.score = std::min(100, classification.score + 85);
            }
            classification.score = std::max(classification.score, 85);
        }
        else if (proof.verdict == "pending")
        {
            verdict = proof.verdict;
            agent = proof.agent.empty() ? classification.agent : proof.agent;
        }

        const bool browserClaimed = classification.agent.empty() &&
            BrowserLikeUserAgent(request.get_header_value("User-Agent"));
        const AgentIdentity::HandshakeInfo handshake = AgentIdentity::InspectHandshake(
            request, telemetrySecret, browserClaimed);
        const bool handshakeOutlier = handshake.handshakeClass == "non_browser";

        const std::string routeGrade = ResponseActions::RequiredTrustForPath(db, path);
        const bool protectedPath = MatchesPathPolicy(config.protectedPaths, path) ||
                                   !routeGrade.empty();
        bool clearanceValid = false;
        bool allowedAgent = false;
        bool machineAllowed = false;
        if (protectedPath)
        {
            clearanceValid = HasValidClearance(db, request);
            // No attester is configured, so the highest grade refuses everyone.
            if (routeGrade == "attested_human")
                clearanceValid = false;
            if (!clearanceValid)
            {
                const std::string serviceToken =
                    request.get_header_value("X-Klyro-Service-Token");
                if (!serviceToken.empty() &&
                    ResponseActions::ValidateMachineToken(db, serviceToken))
                    machineAllowed = true;
                const std::string candidate = verdict == "verified_crawler"
                    ? agent
                    : (verdict == "pending" ? classification.agent : std::string());
                if (!candidate.empty())
                {
                    const std::string category = AgentIdentity::CategoryForAgent(candidate);
                    const bool categoryAllowed = std::find(
                        config.agentExceptions.begin(), config.agentExceptions.end(),
                        category) != config.agentExceptions.end();
                    if (categoryAllowed)
                        allowedAgent = verdict == "verified_crawler" ||
                                       IsVerifiedCrawler(db, ipHash, candidate);
                }
            }
        }
        std::string action = "allow";
        bool block = false;
        if (protectedPath && !clearanceValid && !allowedAgent && !machineAllowed)
        {
            if (config.mode == "enforce")
            {
                action = "blocked";
                block = true;
            }
            else
            {
                action = "would_block";
            }
        }

        const bool suspicious = classification.score > 0;
        const bool agentRelated = !agent.empty() || !verdict.empty() ||
                                  !classification.agent.empty();
        const std::string rawUserAgent = request.get_header_value("User-Agent");
        const std::string refererHeader = request.get_header_value("Referer");
        const AiDetections::ScraperClassification scraper =
            AiDetections::ClassifyScraper(rawUserAgent, !refererHeader.empty());
        const std::string referrerOrigin = AiDetections::OriginFromUrl(refererHeader);
        const std::string landingPath = CleanText(
            request.target.empty() ? path : request.target, 512);
        const AiDetections::ReferralInfo referral =
            AiDetections::ClassifyReferral(referrerOrigin, landingPath);
        const bool aiRelated = scraper.matched || referral.matched();
        bool record = protectedPath || suspicious || agentRelated || handshakeOutlier ||
                      aiRelated;
        if (record && !protectedPath && !agentRelated && !handshakeOutlier &&
            !aiRelated && !SampleHit(config.sampleRate))
            record = false;
        if (!record)
            return false;

        const std::string now = CurrentTimestamp();
        const std::string networkGroup = NetworkGroup(request.remote_addr);
        db.Execute(
            "INSERT INTO edge_requests(ip_hash, method, page_path, user_agent, agent, "
            "flags, score, verdict, proof_method, delegated, rdns_host, action, mode, "
            "handshake_class, handshake, created_at, updated_at, ai_scraper_name, "
            "ai_scraper_operator, ai_scraper_category, ai_scraper_score, "
            "ai_scraper_confidence, referrer_origin, landing_path, llm_platform, "
            "llm_category, llm_referral_signal, network_group) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ipHash, CleanText(request.method, 8), CleanText(path, 512),
            CleanText(rawUserAgent, 300), agent,
            Json(classification.flags).dump(), classification.score, verdict, proofMethod,
            delegated ? 1 : 0, action, config.mode, handshake.handshakeClass,
            handshake.handshake, now, now, scraper.name, scraper.operatorName,
            scraper.category, scraper.score, scraper.confidence, referrerOrigin,
            landingPath, referral.platform, referral.category, referral.signal,
            networkGroup);
        if (verdict == "pending" && !classification.agent.empty())
        {
            const std::int64_t requestId = db.LastInsertId();
            const std::string ip = CleanText(request.remote_addr, 64);
            if (!ip.empty())
                db.Execute(
                    "INSERT INTO edge_verifications(request_id, ip, agent, created_at) "
                    "VALUES(?, ?, ?, ?)",
                    requestId, ip, classification.agent, now);
        }
        if (block)
        {
            response.status = 403;
            response.set_content(Json{{"error", "Verification required"}}.dump(),
                                 "application/json; charset=utf-8");
            return true;
        }
    }
    catch (const std::exception& exception)
    {
        // Monitoring fails open: never change the response when the sensor fails.
        std::cerr << "Edge sensor: " << exception.what() << '\n';
    }
    catch (...)
    {
        std::cerr << "Edge sensor: unknown failure\n";
    }
    return false;
}

void RunVerificationWorker(Database& db, std::mutex& dbMutex, std::atomic<bool>& stop)
{
    while (!stop.load())
    {
        for (int tick = 0; tick < 20 && !stop.load(); ++tick)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (stop.load())
            break;
        std::vector<PendingVerification> pending;
        try
        {
            std::lock_guard<std::mutex> lock(dbMutex);
            for (const Json& row : db.Rows(
                     "SELECT id, request_id, ip, agent FROM edge_verifications "
                     "ORDER BY id LIMIT 20"))
            {
                PendingVerification item;
                item.id = row.value("id", 0LL);
                item.requestId = row.value("request_id", 0LL);
                item.ip = row.value("ip", std::string());
                item.agent = row.value("agent", std::string());
                pending.push_back(item);
            }
        }
        catch (const std::exception& exception)
        {
            std::cerr << "Edge sensor verification queue: " << exception.what() << '\n';
            continue;
        }
        for (const PendingVerification& item : pending)
        {
            if (stop.load())
                break;
            std::string rdnsHost;
            std::string proofMethod;
            std::string verdict = "unverified_crawler";
            try
            {
                std::vector<std::string> ranges;
                {
                    std::lock_guard<std::mutex> lock(dbMutex);
                    ranges = AgentIdentity::RangesForAgent(db, item.agent);
                }
                if (const AgentIdentity::AgentInfo* agent =
                        AgentIdentity::FindAgent(item.agent))
                    verdict = VerifyCrawler(item.ip, agent->domains, ranges, rdnsHost,
                                            proofMethod);
            }
            catch (...)
            {
                verdict = "unverified_crawler";
            }
            try
            {
                std::lock_guard<std::mutex> lock(dbMutex);
                const std::string now = CurrentTimestamp();
                if (verdict == "agent_impersonation")
                    db.Execute(
                        "UPDATE edge_requests SET verdict = ?, proof_method = '', "
                        "rdns_host = ?, score = MAX(score, 85), updated_at = ? WHERE id = ?",
                        verdict, rdnsHost, now, item.requestId);
                else if (verdict == "verified_crawler")
                    db.Execute(
                        "UPDATE edge_requests SET verdict = ?, proof_method = ?, "
                        "rdns_host = ?, updated_at = ? WHERE id = ?",
                        verdict, proofMethod, rdnsHost, now, item.requestId);
                else
                    db.Execute(
                        "UPDATE edge_requests SET verdict = ?, rdns_host = ?, updated_at = ? "
                        "WHERE id = ?",
                        verdict, rdnsHost, now, item.requestId);
                db.Execute("DELETE FROM edge_verifications WHERE id = ?", item.id);
            }
            catch (const std::exception& exception)
            {
                std::cerr << "Edge sensor verification update: " << exception.what() << '\n';
            }
        }
    }
}
}
