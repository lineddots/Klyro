#include "Decoys.h"

#include "Database.h"

#include <httplib.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace
{
using Json = nlohmann::json;

constexpr int kClickCacheSeconds = 10;
constexpr size_t kMaxPoisonBytes = 16384;
constexpr size_t kDeliveryBatchBytes = 32768;
constexpr std::int64_t kReceiptsPerMinute = 60;
constexpr std::int64_t kReceiptsPerDay = 10000;
constexpr std::int64_t kCheckpointsPerMinute = 60;
constexpr std::int64_t kCheckpointsPerDay = 10000;
constexpr std::int64_t kDedupeSeconds = 7 * 86400;
constexpr std::int64_t kRetentionDays = 30;

std::string Lower(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

std::string TrimCopy(const std::string& value)
{
    size_t start = 0;
    size_t end = value.size();
    while (start < end && std::isspace(static_cast<unsigned char>(value[start])))
        ++start;
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])))
        --end;
    return value.substr(start, end - start);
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

bool ValidText(const std::string& text, size_t maxLength, bool allowEmpty, bool singleLine)
{
    if (text.size() > maxLength || (!allowEmpty && text.empty()))
        return false;
    for (unsigned char ch : text)
    {
        if (ch < 0x20 && ch != '\n' && ch != '\r' && ch != '\t')
            return false;
        if (ch == 0x7f || (singleLine && (ch == '\n' || ch == '\r')))
            return false;
    }
    return true;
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

std::string RandomHex(size_t bytes)
{
    std::vector<unsigned char> data(bytes);
    if (RAND_bytes(data.data(), static_cast<int>(data.size())) != 1)
        throw std::runtime_error("Cryptographic random generation failed");
    return Hex(data.data(), data.size());
}

std::string Sha256Hex(std::string_view value)
{
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(), digest.data());
    return Hex(digest.data(), digest.size());
}

std::int64_t Timegm(struct tm* tm)
{
#ifdef _WIN32
    return _mkgmtime(tm);
#else
    return timegm(tm);
#endif
}

std::string FormatUtc(std::time_t seconds, int millis)
{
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
    using namespace std::chrono;
    const auto now = system_clock::now();
    const auto seconds = system_clock::to_time_t(now);
    const int millis = static_cast<int>(
        duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000);
    return FormatUtc(seconds, millis);
}

std::int64_t NowEpoch()
{
    return static_cast<std::int64_t>(std::time(nullptr));
}

std::string IsoMs(std::int64_t epoch)
{
    return FormatUtc(static_cast<std::time_t>(epoch), 0);
}

std::string IsoSeconds(std::int64_t epoch)
{
    const std::string withMillis = IsoMs(epoch);
    return withMillis.substr(0, 19) + "Z";
}

std::string DayOf(std::int64_t epoch)
{
    return IsoMs(epoch).substr(0, 10);
}

std::string DayStartIso(const std::string& day)
{
    return day + "T00:00:00.000Z";
}

std::string AddDaysToDay(const std::string& day, int delta)
{
    if (day.size() != 10)
        return day;
    int year = 0, month = 0, dom = 0;
    if (std::sscanf(day.c_str(), "%4d-%2d-%2d", &year, &month, &dom) != 3)
        return day;
    struct tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = dom;
    const std::time_t shifted = static_cast<std::time_t>(Timegm(&tm) + delta * 86400);
    return DayOf(static_cast<std::int64_t>(shifted));
}

bool DigitsAt(const std::string& text, size_t pos, size_t count)
{
    if (pos + count > text.size())
        return false;
    for (size_t i = pos; i < pos + count; ++i)
        if (!std::isdigit(static_cast<unsigned char>(text[i])))
            return false;
    return true;
}

int NumberAt(const std::string& text, size_t pos, size_t count)
{
    int value = 0;
    for (size_t i = pos; i < pos + count; ++i)
        value = value * 10 + (text[i] - '0');
    return value;
}

bool ParseIsoTimestamp(const std::string& raw, bool allowDateOnly, std::int64_t& epoch,
                       std::string& normalized)
{
    int year = 0, month = 0, dom = 0, hour = 0, minute = 0, second = 0;
    if (allowDateOnly && raw.size() == 10)
    {
        if (!DigitsAt(raw, 0, 4) || raw[4] != '-' || !DigitsAt(raw, 5, 2) ||
            raw[7] != '-' || !DigitsAt(raw, 8, 2))
            return false;
        year = NumberAt(raw, 0, 4);
        month = NumberAt(raw, 5, 2);
        dom = NumberAt(raw, 8, 2);
    }
    else
    {
        if (raw.size() < 20)
            return false;
        if (!DigitsAt(raw, 0, 4) || raw[4] != '-' || !DigitsAt(raw, 5, 2) ||
            raw[7] != '-' || !DigitsAt(raw, 8, 2) || raw[10] != 'T' ||
            !DigitsAt(raw, 11, 2) || raw[13] != ':' || !DigitsAt(raw, 14, 2) ||
            raw[16] != ':' || !DigitsAt(raw, 17, 2))
            return false;
        year = NumberAt(raw, 0, 4);
        month = NumberAt(raw, 5, 2);
        dom = NumberAt(raw, 8, 2);
        hour = NumberAt(raw, 11, 2);
        minute = NumberAt(raw, 14, 2);
        second = NumberAt(raw, 17, 2);
        size_t pos = 19;
        if (raw[pos] == '.')
        {
            ++pos;
            const size_t start = pos;
            while (pos < raw.size() && std::isdigit(static_cast<unsigned char>(raw[pos])))
                ++pos;
            if (pos == start)
                return false;
        }
        const std::string tail = raw.substr(pos);
        if (tail != "Z" && tail != "+00:00")
            return false;
    }
    if (year < 1970 || year > 9999 || month < 1 || month > 12 || dom < 1 || dom > 31 ||
        hour > 23 || minute > 59 || second > 59)
        return false;
    struct tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = dom;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    const std::time_t converted = static_cast<std::time_t>(Timegm(&tm));
    struct tm check{};
#ifdef _WIN32
    gmtime_s(&check, &converted);
#else
    gmtime_r(&converted, &check);
#endif
    if (check.tm_year != year - 1900 || check.tm_mon != month - 1 || check.tm_mday != dom ||
        check.tm_hour != hour || check.tm_min != minute || check.tm_sec != second)
        return false;
    epoch = static_cast<std::int64_t>(converted);
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02d.000Z",
                  year, month, dom, hour, minute, second);
    normalized = buffer;
    return true;
}

bool PositiveInt(const Json& value, std::int64_t& out)
{
    if (value.is_number_unsigned())
    {
        const auto number = value.get<std::uint64_t>();
        if (number > 9007199254740991ULL)
            return false;
        out = static_cast<std::int64_t>(number);
        return true;
    }
    if (value.is_number_integer())
    {
        out = value.get<std::int64_t>();
        return true;
    }
    return false;
}

bool IsNullField(const Json& row, const char* key)
{
    return !row.contains(key) || row[key].is_null();
}

bool ValidOpaqueToken(const std::string& value, size_t minLength, size_t maxLength)
{
    if (value.size() < minLength || value.size() > maxLength)
        return false;
    for (unsigned char ch : value)
    {
        const bool ok = std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.' || ch == ':';
        if (!ok)
            return false;
    }
    return true;
}

bool NormalizeDecoyType(const Json& value, std::string& out, std::string& error)
{
    if (!value.is_string())
    {
        error = "decoy_type must be link or endpoint";
        return false;
    }
    const std::string type = Lower(TrimCopy(value.get<std::string>()));
    if (type != "link" && type != "endpoint")
    {
        error = "decoy_type must be link or endpoint";
        return false;
    }
    out = type;
    return true;
}

bool NormalizeAllowedMethods(const Json& value, std::string& out, std::string& error)
{
    if (!value.is_array() || value.size() > 5)
    {
        error = "allowed_methods must be an array of GET, POST, PUT, DELETE, or PATCH";
        return false;
    }
    static const std::vector<std::string> order{"GET", "POST", "PUT", "DELETE", "PATCH"};
    std::set<std::string> selected;
    for (const Json& item : value)
    {
        if (!item.is_string())
        {
            error = "allowed_methods must be an array of GET, POST, PUT, DELETE, or PATCH";
            return false;
        }
        const std::string method = Lower(TrimCopy(item.get<std::string>()));
        std::string canonical;
        for (const std::string& candidate : order)
            if (Lower(candidate) == method)
                canonical = candidate;
        if (canonical.empty())
        {
            error = "allowed_methods must be an array of GET, POST, PUT, DELETE, or PATCH";
            return false;
        }
        selected.insert(canonical);
    }
    Json methods = Json::array();
    for (const std::string& method : order)
        if (selected.contains(method))
            methods.push_back(method);
    out = methods.dump();
    return true;
}

bool NormalizeCaptureBody(const Json& value, bool& out, std::string& error)
{
    if (!value.is_boolean())
    {
        error = "capture_body must be a boolean";
        return false;
    }
    out = value.get<bool>();
    return true;
}

bool NormalizeExpectedContentType(const Json& value, std::string& out, std::string& error)
{
    if (value.is_null())
    {
        out.clear();
        return true;
    }
    if (!value.is_string())
    {
        error = "expected_content_type must be any, application/json, text/xml, "
                "application/x-www-form-urlencoded, or multipart/form-data";
        return false;
    }
    const std::string text = Lower(TrimCopy(value.get<std::string>()));
    if (text.empty() || text == "any")
    {
        out.clear();
        return true;
    }
    if (text != "application/json" && text != "text/xml" &&
        text != "application/x-www-form-urlencoded" && text != "multipart/form-data")
    {
        error = "expected_content_type must be any, application/json, text/xml, "
                "application/x-www-form-urlencoded, or multipart/form-data";
        return false;
    }
    out = text;
    return true;
}

Json ReadJsonBody(const httplib::Request& request)
{
    if (request.body.empty())
        return Json::object();
    Json body = Json::parse(request.body, nullptr, false);
    if (body.is_discarded())
        return Json(nullptr);
    return body;
}

// Convert captured bytes to JSON-safe UTF-8. Control bytes become spaces and
// invalid UTF-8 sequences become '?'. The result is capped at maxBytes.
std::string SanitizeBodyText(const std::string& input, size_t maxBytes)
{
    std::string out;
    out.reserve(std::min(input.size(), maxBytes));
    size_t i = 0;
    while (i < input.size() && out.size() < maxBytes)
    {
        const unsigned char ch = static_cast<unsigned char>(input[i]);
        if (ch < 0x80)
        {
            if (ch == 0x09 || ch == 0x0a || ch == 0x0d || (ch >= 0x20 && ch != 0x7f))
                out.push_back(static_cast<char>(ch));
            else
                out.push_back(' ');
            ++i;
            continue;
        }
        size_t length = 0;
        if ((ch & 0xe0) == 0xc0)
            length = 2;
        else if ((ch & 0xf0) == 0xe0)
            length = 3;
        else if ((ch & 0xf8) == 0xf0)
            length = 4;
        bool valid = length != 0 && i + length <= input.size();
        if (valid)
        {
            for (size_t k = 1; k < length; ++k)
            {
                if ((static_cast<unsigned char>(input[i + k]) & 0xc0) != 0x80)
                {
                    valid = false;
                    break;
                }
            }
        }
        if (valid && length > 1)
        {
            const unsigned char second = static_cast<unsigned char>(input[i + 1]);
            if ((length == 2 && second < 0xa0) ||
                (length == 3 && ch == 0xe0 && second < 0xa0) ||
                (length == 3 && ch == 0xed && second >= 0xa0) ||
                (length == 4 && ch == 0xf0 && second < 0x90) ||
                (length == 4 && ch > 0xf4))
                valid = false;
        }
        if (!valid)
        {
            out.push_back('?');
            ++i;
            continue;
        }
        if (out.size() + length > maxBytes)
            break;
        out.append(input, i, length);
        i += length;
    }
    return out;
}

bool ContainsLower(const std::string& lower, const char* pattern)
{
    return lower.find(pattern) != std::string::npos;
}

bool ContainsStandaloneId(const std::string& lower, const std::string& raw)
{
    const std::string trimmed = Lower(TrimCopy(raw));
    if (trimmed == "id")
        return true;
    for (const char* pattern : {"; id", ";id", "| id", "|id", "$(id", "&& id", "\nid\n"})
        if (lower.find(pattern) != std::string::npos)
            return true;
    return false;
}

bool HasShellCommand(const std::string& lower)
{
    static const std::vector<std::string> commands{"cat", "ls", "id", "whoami", "pwd", "uname"};
    for (const char* separator : {";", "|", "&&", "$(", "`"})
    {
        const std::string marker(separator);
        size_t pos = 0;
        while ((pos = lower.find(marker, pos)) != std::string::npos)
        {
            size_t index = pos + marker.size();
            while (index < lower.size() && std::isspace(static_cast<unsigned char>(lower[index])))
                ++index;
            for (const std::string& command : commands)
            {
                if (lower.compare(index, command.size(), command) != 0)
                    continue;
                const size_t after = index + command.size();
                if (after >= lower.size() ||
                    !(std::isalnum(static_cast<unsigned char>(lower[after])) ||
                      lower[after] == '_'))
                    return true;
            }
            pos += marker.size();
        }
    }
    return false;
}

bool HasTemplateExpression(const std::string& lower)
{
    size_t pos = 0;
    while ((pos = lower.find("${", pos)) != std::string::npos)
    {
        const size_t close = lower.find('}', pos + 2);
        if (close != std::string::npos && close > pos + 2)
            return true;
        pos += 2;
    }
    return false;
}

bool IsReservedTestUserAgent(const std::string& value)
{
    const std::string agent = TrimCopy(value);
    for (const char* prefix : {"Klyro-Test/", "WebDecoy-Test/"})
        if (agent.rfind(prefix, 0) == 0)
            return true;
    return false;
}

std::vector<std::string> ScanAttackSignatures(const std::string& rawBody,
                                              const std::string& contentType)
{
    std::vector<std::string> found;
    if (rawBody.empty())
        return found;
    const std::string lower = Lower(rawBody);
    const std::string type = Lower(contentType);
    const bool json = type.find("application/json") != std::string::npos;
    const bool xml = type.find("xml") != std::string::npos;

    bool sql = false;
    for (const char* pattern : {"' or '1'='1", "' or 1=1", "' and '1'='1", "' and 1=1",
                               "\" or \"1\"=\"1\"", "' or 'a'='a", "' or ''='",
                               "union select", "union all select", "union%20select",
                               "union+select", "drop table", "drop database", "insert into",
                               "delete from", "; drop ", "'; drop", "; truncate ",
                               "; delete from ", "waitfor delay", "sleep(", "benchmark(",
                               "xp_cmdshell", "sp_executesql", "'--", "\"--"})
        if (ContainsLower(lower, pattern))
            sql = true;
    if (!sql && ContainsLower(lower, "/*") && ContainsLower(lower, "*/"))
        sql = true;
    if (!sql && ContainsLower(lower, "select ") &&
        (ContainsLower(lower, " from") || ContainsLower(lower, "from ")))
        sql = true;
    if (sql)
        found.push_back("sql_injection");

    bool command = HasShellCommand(lower);
    if (!command)
        for (const char* pattern : {"/bin/bash", "/bin/sh", "bash -c", "sh -c", "cmd.exe",
                                   "powershell ", "eval(", "; curl ", "; wget ", "| curl ",
                                   "| wget "})
            if (ContainsLower(lower, pattern))
                command = true;
    if (!command && HasTemplateExpression(lower))
        command = true;
    if (ContainsStandaloneId(lower, rawBody))
        command = true;
    if (command)
        found.push_back("command_injection");

    const bool xss = ContainsLower(lower, "<script") || ContainsLower(lower, "javascript:") ||
                     ContainsLower(lower, "data:text/html") || ContainsLower(lower, "<iframe") ||
                     ContainsLower(lower, "onerror=") || ContainsLower(lower, "onload=") ||
                     ContainsLower(lower, "onclick=") || ContainsLower(lower, "onmouseover=") ||
                     ContainsLower(lower, "onfocus=") || ContainsLower(lower, "expression(") ||
                     (ContainsLower(lower, "<img") && ContainsLower(lower, "onerror")) ||
                     (ContainsLower(lower, "<svg") && ContainsLower(lower, "onload"));
    if (xss)
        found.push_back("xss");

    const bool traversal = ContainsLower(lower, "../") || rawBody.find("..\\") != std::string::npos ||
                           ContainsLower(lower, "%2e%2e%2f") || ContainsLower(lower, "%2e%2e%5c") ||
                           ContainsLower(lower, "%252e%252e%252f") ||
                           ContainsLower(lower, "%252e%252e%255c") ||
                           ContainsLower(lower, "..%c0%af") || ContainsLower(lower, "..%c1%9c") ||
                           ContainsLower(lower, "/etc/passwd") || ContainsLower(lower, "/etc/shadow") ||
                           ContainsLower(lower, "c:\\windows") || ContainsLower(lower, "c:\\boot.ini");
    if (traversal)
        found.push_back("path_traversal");

    if (json)
    {
        std::string compact;
        compact.reserve(lower.size());
        for (unsigned char ch : lower)
            if (!std::isspace(ch))
                compact.push_back(static_cast<char>(ch));
        if (compact.find("\"role\":\"admin\"") != std::string::npos ||
            compact.find("\"isadmin\":true") != std::string::npos ||
            compact.find("\"is_admin\":true") != std::string::npos ||
            compact.find("\"admin\":true") != std::string::npos ||
            compact.find("\"permissions\":") != std::string::npos ||
            compact.find("\"user_type\":\"administrator\"") != std::string::npos ||
            compact.find("\"privilege\":") != std::string::npos ||
            compact.find("\"access_level\":") != std::string::npos)
            found.push_back("mass_assignment");
    }

    if (xml)
    {
        const bool xxe = (ContainsLower(lower, "<!doctype") && ContainsLower(lower, "<!entity")) ||
                         (ContainsLower(lower, "system") &&
                          (ContainsLower(lower, "file:") || ContainsLower(lower, "http:")));
        if (xxe)
            found.push_back("xxe");
    }

    if (rawBody.find("O:") != std::string::npos && rawBody.find(":{") != std::string::npos)
        found.push_back("php_serialization");

    const size_t start = rawBody.find_first_not_of(" \t\r\n");
    if (start != std::string::npos && rawBody.compare(start, 5, "rO0AB") == 0)
        found.push_back("java_serialization");
    return found;
}

int AttackSignatureScore(const std::vector<std::string>& signatures)
{
    if (signatures.empty())
        return 0;
    static const std::map<std::string, int> points{
        {"sql_injection", 50}, {"command_injection", 60}, {"xss", 40},
        {"path_traversal", 50}, {"mass_assignment", 45}, {"xxe", 55},
        {"php_serialization", 60}, {"java_serialization", 60}};
    int best = 0;
    for (const std::string& signature : signatures)
    {
        const auto found = points.find(signature);
        if (found != points.end())
            best = std::max(best, found->second);
    }
    return std::min(100, best + 20 * (static_cast<int>(signatures.size()) - 1));
}

Json MitreForPath(const std::string& path)
{
    struct Tactic
    {
        const char* id;
        const char* name;
        std::vector<std::pair<const char*, const char*>> techniques;
    };
    static const std::vector<Tactic> tactics{
        {"TA0006", "Credential Access",
         {{"T1110", "Brute Force"},
          {"T1078", "Valid Accounts"},
          {"T1556", "Modify Authentication Process"}}},
        {"TA0007", "Discovery",
         {{"T1082", "System Information Discovery"},
          {"T1083", "File and Directory Discovery"},
          {"T1046", "Network Service Discovery"}}},
        {"TA0009", "Collection",
         {{"T1005", "Data from Local System"},
          {"T1213", "Data from Information Repositories"},
          {"T1530", "Data from Cloud Storage"}}},
        {"TA0043", "Reconnaissance",
         {{"T1595", "Active Scanning"},
          {"T1592", "Gather Victim Host Information"},
          {"T1590", "Gather Victim Network Information"}}},
    };
    const std::string lower = Lower(path);
    const auto has = [&](const char* token) { return lower.find(token) != std::string::npos; };
    const Tactic* chosen = &tactics[3];
    if (has("admin") || has("backup") || has("phpmyadmin") || has("wp-"))
        chosen = &tactics[3];
    else if (has("login") || has("auth") || has("token") || has("oauth") ||
             has("password") || has("signin") || has("session"))
        chosen = &tactics[0];
    else if (has("debug") || has("config") || has("health") || has("status") ||
             has("info") || has("env") || has("metrics") || has("internal"))
        chosen = &tactics[1];
    else if (has("export") || has("download") || has("files") || has("sql") ||
             has("query") || has("users"))
        chosen = &tactics[2];
    Json techniques = Json::array();
    for (const auto& [id, name] : chosen->techniques)
        techniques.push_back({{"id", id}, {"name", name}});
    return {{"tactic", {{"id", chosen->id}, {"name", chosen->name}}},
            {"confidence", "high"},
            {"techniques", techniques}};
}

std::vector<std::string> AllowedScopes()
{
    return {"detections:read", "detections:write", "domains:read", "domains:write",
            "decoy-delivery:write", "automation:read"};
}

bool ValidSourceToken(const std::string& value)
{
    if (value.empty() || value.size() > 32)
        return false;
    for (unsigned char ch : value)
    {
        const bool ok = std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.';
        if (!ok)
            return false;
    }
    return true;
}

std::string StripPort(std::string host)
{
    host = Lower(TrimCopy(host));
    if (host.rfind("[", 0) == 0)
    {
        const size_t close = host.find(']');
        if (close != std::string::npos)
            host = host.substr(1, close - 1);
    }
    else
    {
        const size_t colon = host.find(':');
        if (colon != std::string::npos)
            host = host.substr(0, colon);
    }
    while (!host.empty() && host.back() == '.')
        host.pop_back();
    return host;
}

struct DecoyState
{
    std::string state = "live";
    std::vector<std::string> resumeClears;
};

struct ClickCacheEntry
{
    std::int64_t count = 0;
    std::chrono::steady_clock::time_point at;
};

std::mutex gClickCacheMutex;
std::map<std::int64_t, ClickCacheEntry> gClickCache;

void InvalidateClickCache(std::int64_t decoyId)
{
    std::lock_guard<std::mutex> lock(gClickCacheMutex);
    gClickCache.erase(decoyId);
}

std::int64_t RecordedNonTestCount(Database& db, std::int64_t decoyId)
{
    const Json row = db.One(
        "SELECT COUNT(*) AS count FROM decoy_detections "
        "WHERE decoy_id = ? AND kind != 'test'", decoyId);
    return row.is_null() ? 0 : row.value("count", 0LL);
}

// The click-limit decision uses a cached count that refreshes about every 10
// seconds, so a busy decoy can record a few extra clicks before it stops.
std::int64_t NonTestCount(Database& db, std::int64_t decoyId)
{
    const auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(gClickCacheMutex);
        const auto found = gClickCache.find(decoyId);
        if (found != gClickCache.end() &&
            std::chrono::duration_cast<std::chrono::seconds>(now - found->second.at).count() <
                kClickCacheSeconds)
            return found->second.count;
    }
    const std::int64_t count = RecordedNonTestCount(db, decoyId);
    std::lock_guard<std::mutex> lock(gClickCacheMutex);
    gClickCache[decoyId] = ClickCacheEntry{count, now};
    return count;
}

DecoyState ComputeState(const Json& row, std::int64_t nonTestCount, std::int64_t nowEpoch)
{
    bool expired = false;
    const std::string expires = row.value("expires_at", std::string());
    if (!expires.empty())
    {
        std::int64_t expiresEpoch = 0;
        std::string normalized;
        if (ParseIsoTimestamp(expires, true, expiresEpoch, normalized))
            expired = nowEpoch >= expiresEpoch;
    }
    bool limitReached = false;
    if (!IsNullField(row, "click_limit"))
    {
        const std::int64_t limit = row["click_limit"].get<std::int64_t>();
        limitReached = nonTestCount >= limit;
    }
    DecoyState result;
    if (expired)
        result.resumeClears.push_back("expires_at");
    if (limitReached)
        result.resumeClears.push_back("click_limit");
    if (expired)
        result.state = "expired";
    else if (limitReached)
        result.state = "click_limit_reached";
    else if (row.value("paused", 0LL) != 0)
        result.state = "paused";
    else
        result.state = "live";
    return result;
}

std::int64_t TallyCount(Database& db, std::optional<std::int64_t> propertyId,
                        const std::string& day, const std::string& kind)
{
    if (!propertyId)
        return 0;
    const Json row = db.One(
        "SELECT count FROM decoy_rejection_tallies "
        "WHERE property_id = ? AND day = ? AND kind = ?",
        *propertyId, day, kind);
    return row.is_null() ? 0 : row.value("count", 0LL);
}

void IncrementTally(Database& db, std::int64_t propertyId, const std::string& day,
                    const std::string& kind)
{
    db.Execute(
        "INSERT INTO decoy_rejection_tallies(property_id, day, kind, count) VALUES(?, ?, ?, 1) "
        "ON CONFLICT(property_id, day, kind) DO UPDATE SET count = count + 1",
        propertyId, day, kind);
}

Json ActivityUnavailable()
{
    return {
        {"exposure_status", "unknown"},
        {"trap_containing_responses", nullptr},
        {"access_counts_status", "unavailable"},
        {"recorded_trap_accesses", nullptr},
        {"recorded_test_accesses", nullptr},
        {"recorded_owner_accesses", nullptr},
        {"count_basis", "retained_detection_records"},
        {"enforcement_status", "not_attributed"},
        {"confirmed_enforcement_outcomes", nullptr},
        {"access_rate", nullptr},
    };
}

Json BuildActivity(Database& db, std::int64_t decoyId, std::optional<std::int64_t> propertyId,
                   bool countsAvailable)
{
    if (!countsAvailable)
        return ActivityUnavailable();
    try
    {
        const std::int64_t nowEpoch = NowEpoch();
        const std::string today = DayOf(nowEpoch);
        const Json counts = db.One(
            "SELECT COALESCE(SUM(CASE WHEN kind = 'access' THEN 1 ELSE 0 END), 0) AS accesses, "
            "COALESCE(SUM(CASE WHEN kind = 'test' THEN 1 ELSE 0 END), 0) AS tests, "
            "COALESCE(SUM(CASE WHEN kind = 'owner' THEN 1 ELSE 0 END), 0) AS owners "
            "FROM decoy_detections WHERE decoy_id = ?", decoyId);
        Json activity = {
            {"exposure_status", "unknown"},
            {"trap_containing_responses", nullptr},
            {"access_counts_status", "available"},
            {"recorded_trap_accesses", counts.value("accesses", 0LL)},
            {"recorded_test_accesses", counts.value("tests", 0LL)},
            {"recorded_owner_accesses", counts.value("owners", 0LL)},
            {"count_basis", "retained_detection_records"},
            {"enforcement_status", "not_attributed"},
            {"confirmed_enforcement_outcomes", nullptr},
            {"access_rate", nullptr},
        };
        const std::string startDay = AddDaysToDay(today, -29);
        const std::string allowNextDay = AddDaysToDay(today, 1);
        const Json buckets = db.One(
            "SELECT COALESCE(SUM(receipts), 0) AS total, COUNT(*) AS buckets "
            "FROM decoy_delivery_buckets WHERE decoy_id = ? AND bucket_day >= ? "
            "AND bucket_day <= ?", decoyId, startDay, allowNextDay);
        if (buckets.is_null() || buckets.value("buckets", 0LL) <= 0)
            return activity;
        activity["exposure_status"] = "measured_lower_bound";
        activity["trap_containing_responses"] = buckets.value("total", 0LL);
        std::set<std::string> coverageSet;
        std::set<std::string> reporterSet;
        std::string lastAck;
        for (const Json& event : db.Rows(
                 "SELECT reporter_id, coverage, received_at FROM decoy_delivery_events "
                 "WHERE decoy_id = ? AND bucket_day >= ? AND bucket_day <= ?",
                 decoyId, startDay, allowNextDay))
        {
            const std::string reporter = event.value("reporter_id", std::string());
            if (!reporter.empty())
                reporterSet.insert(reporter);
            const std::string received = event.value("received_at", std::string());
            if (received > lastAck)
                lastAck = received;
            const Json coverage = Json::parse(
                event.value("coverage", std::string("[]")), nullptr, false);
            if (coverage.is_array())
                for (const Json& item : coverage)
                    if (item.is_string())
                        coverageSet.insert(item.get<std::string>());
        }
        Json coverageOut = Json::array();
        for (const char* known : {"origin_responses_only", "cache_serving_point"})
            if (coverageSet.contains(known))
                coverageOut.push_back(known);
        activity["delivery_coverage"] = coverageOut;
        activity["delivery_window_start"] = startDay + "T00:00:00Z";
        activity["delivery_window_end"] = allowNextDay + "T00:00:00Z";
        activity["delivery_last_acknowledged_at"] =
            lastAck.empty() ? Json(nullptr) : Json(lastAck);
        activity["delivery_property_rejected_attempts_utc_day"] =
            TallyCount(db, propertyId, today, "receipt");
        activity["delivery_producer_rejected_attempts_utc_day"] =
            TallyCount(db, propertyId, today, "checkpoint");
        std::int64_t offered = 0, droppedOverflow = 0, droppedStale = 0, failedFlushes = 0;
        std::string lastProducer;
        if (propertyId)
        {
            const Json producer = db.One(
                "SELECT COALESCE(MAX(offered), 0) AS offered, "
                "COALESCE(MAX(dropped_overflow), 0) AS dropped_overflow, "
                "COALESCE(MAX(dropped_stale), 0) AS dropped_stale, "
                "COALESCE(MAX(failed_flushes), 0) AS failed_flushes, "
                "COALESCE(MAX(received_at), '') AS last_reported "
                "FROM decoy_producer_checkpoints WHERE property_id = ?", *propertyId);
            offered = producer.value("offered", 0LL);
            droppedOverflow = producer.value("dropped_overflow", 0LL);
            droppedStale = producer.value("dropped_stale", 0LL);
            failedFlushes = producer.value("failed_flushes", 0LL);
            lastProducer = producer.value("last_reported", std::string());
            for (const Json& row : db.Rows(
                     "SELECT DISTINCT reporter_id FROM decoy_producer_checkpoints "
                     "WHERE property_id = ? AND reporter_id != ''", *propertyId))
                reporterSet.insert(row.value("reporter_id", std::string()));
        }
        activity["delivery_producer_offered_lower_bound"] = offered;
        activity["delivery_producer_dropped_overflow_lower_bound"] = droppedOverflow;
        activity["delivery_producer_dropped_stale_lower_bound"] = droppedStale;
        activity["delivery_producer_failed_flushes_lower_bound"] = failedFlushes;
        activity["delivery_producer_last_reported_at"] =
            lastProducer.empty() ? Json(nullptr) : Json(lastProducer);
        activity["delivery_reporter_ids"] = Json::array();
        for (const std::string& reporter : reporterSet)
            activity["delivery_reporter_ids"].push_back(reporter);
        const std::string cutoff = IsoMs(nowEpoch - 6 * 86400);
        activity["access_breakdown_window_start"] = IsoSeconds(nowEpoch - 6 * 86400);
        std::map<std::string, std::int64_t> breakdown{
            {"delivered_link", 0}, {"late_delivered_link", 0},
            {"unmatched_delivery_id", 0}, {"host_probe", 0}, {"unlinked", 0}};
        for (const Json& row : db.Rows(
                 "SELECT arrival, COUNT(*) AS count FROM decoy_detections "
                 "WHERE decoy_id = ? AND kind = 'access' AND created_at >= ? GROUP BY arrival",
                 decoyId, cutoff))
        {
            const std::string arrival = row.value("arrival", std::string());
            if (breakdown.contains(arrival))
                breakdown[arrival] = row.value("count", 0LL);
        }
        activity["delivered_link_accesses"] =
            breakdown["delivered_link"] + breakdown["late_delivered_link"];
        activity["late_delivered_link_accesses"] = breakdown["late_delivered_link"];
        activity["unmatched_delivery_id_accesses"] = breakdown["unmatched_delivery_id"];
        activity["host_probe_accesses"] = breakdown["host_probe"];
        activity["unlinked_accesses"] = breakdown["unlinked"];
        return activity;
    }
    catch (const std::exception&)
    {
        return ActivityUnavailable();
    }
}

Json DecoyJson(Database& db, const Json& row, const Decoys::Runtime& runtime,
               bool countsAvailable)
{
    const std::int64_t id = row.value("id", 0LL);
    const std::int64_t nowEpoch = NowEpoch();
    const std::int64_t count = RecordedNonTestCount(db, id);
    const DecoyState state = ComputeState(row, count, nowEpoch);
    const std::string shortCode = row.value("short_code", std::string());
    const std::string hosting = row.value("hosting", std::string("shared"));
    const std::string customDomain = row.value("custom_domain", std::string());
    const std::string decoyPath = row.value("page_path", std::string("/"));
    const std::string decoyType = row.value("decoy_type", std::string("link"));
    Json allowedMethods = Json::parse(row.value("allowed_methods", std::string("[]")),
                                      nullptr, false);
    if (allowedMethods.is_discarded() || !allowedMethods.is_array())
        allowedMethods = Json::array();
    const bool captureBody = row.value("capture_body", 0LL) != 0;
    const std::string expectedContentType = row.value("expected_content_type", std::string());
    std::string url;
    if (hosting == "custom" && !customDomain.empty())
        url = "https://" + customDomain + decoyPath;
    else if (!runtime.sharedBase.empty())
        url = "https://" + shortCode + "." + runtime.sharedBase + decoyPath;
    Json poison = nullptr;
    const std::string poisonText = row.value("poison_content", std::string());
    if (!poisonText.empty())
    {
        Json parsed = Json::parse(poisonText, nullptr, false);
        poison = parsed.is_discarded() ? Json(poisonText) : parsed;
    }
    const std::string expires = row.value("expires_at", std::string());
    const std::string redirect = row.value("redirect_url", std::string());
    std::optional<std::int64_t> propertyId;
    if (!IsNullField(row, "property_id"))
        propertyId = row["property_id"].get<std::int64_t>();
    std::optional<std::int64_t> customDomainId;
    if (!IsNullField(row, "custom_domain_id"))
        customDomainId = row["custom_domain_id"].get<std::int64_t>();
    return {
        {"id", id},
        {"name", row.value("name", std::string())},
        {"short_code", shortCode},
        {"decoy_type", decoyType},
        {"hosting", hosting},
        {"custom_domain_id", customDomainId ? Json(*customDomainId) : Json(nullptr)},
        {"custom_domain", customDomain.empty() ? Json(nullptr) : Json(customDomain)},
        {"path", decoyPath},
        {"url", url.empty() ? Json(nullptr) : Json(url)},
        {"allowed_methods", allowedMethods},
        {"capture_body", captureBody},
        {"expected_content_type",
         expectedContentType.empty() ? Json(nullptr) : Json(expectedContentType)},
        {"trigger_action", row.value("trigger_action", std::string("log"))},
        {"redirect_url", redirect.empty() ? Json(nullptr) : Json(redirect)},
        {"poison_content", poison},
        {"description", row.value("description", std::string())},
        {"click_limit", IsNullField(row, "click_limit")
             ? Json(nullptr) : Json(row["click_limit"].get<std::int64_t>())},
        {"expires_at", expires.empty() ? Json(nullptr) : Json(expires)},
        {"is_active", state.state == "live"},
        {"state", state.state},
        {"resume_clears", state.resumeClears},
        {"clearance", "detection_only"},
        {"clicks_count", count},
        {"property_id", propertyId ? Json(*propertyId) : Json(nullptr)},
        {"created_at", row.value("created_at", std::string())},
        {"updated_at", row.value("updated_at", std::string())},
        {"activity", BuildActivity(db, id, propertyId, countsAvailable)},
    };
}

Decoys::ApiResult Ok(Json body, int status = 200)
{
    return Decoys::ApiResult{status, std::move(body)};
}

Decoys::ApiResult Fail(int status, const std::string& message)
{
    return Decoys::ApiResult{status, {{"error", message}}};
}

struct PageParams
{
    int page = 1;
    int pageSize = 50;
};

bool ParsePage(const httplib::Request& request, int maxPageSize, PageParams& out,
               std::string& error)
{
    int page = 1;
    int pageSize = 50;
    if (request.has_param("page"))
    {
        const std::string raw = request.get_param_value("page");
        if (raw.empty() || raw.size() > 9 || !DigitsAt(raw, 0, raw.size()))
        {
            error = "page must be a positive integer";
            return false;
        }
        page = std::atoi(raw.c_str());
        if (page < 1)
        {
            error = "page must be a positive integer";
            return false;
        }
    }
    if (request.has_param("page_size"))
    {
        const std::string raw = request.get_param_value("page_size");
        if (raw.empty() || raw.size() > 9 || !DigitsAt(raw, 0, raw.size()))
        {
            error = "page_size must be between 1 and " + std::to_string(maxPageSize);
            return false;
        }
        pageSize = std::atoi(raw.c_str());
        if (pageSize < 1 || pageSize > maxPageSize)
        {
            error = "page_size must be between 1 and " + std::to_string(maxPageSize);
            return false;
        }
    }
    out.page = page;
    out.pageSize = pageSize;
    return true;
}

Json Paged(Json items, std::int64_t total, const PageParams& page)
{
    return {
        {"items", std::move(items)},
        {"total", total},
        {"page", page.page},
        {"page_size", page.pageSize},
        {"has_more", static_cast<std::int64_t>(page.page) * page.pageSize < total},
    };
}

bool NormalizeName(const Json& value, std::string& out, std::string& error)
{
    if (!value.is_string() ||
        !ValidText(value.get<std::string>(), 100, false, true) ||
        TrimCopy(value.get<std::string>()).empty())
    {
        error = "name must be a non-empty string of at most 100 characters";
        return false;
    }
    out = TrimCopy(value.get<std::string>());
    return true;
}

bool NormalizeDescription(const Json& value, std::string& out, std::string& error)
{
    if (value.is_null())
    {
        out.clear();
        return true;
    }
    if (!value.is_string() || !ValidText(value.get<std::string>(), 1000, true, false))
    {
        error = "description must be a string of at most 1000 characters";
        return false;
    }
    out = value.get<std::string>();
    return true;
}

bool NormalizePath(const Json& value, std::string& out, std::string& error)
{
    if (!value.is_string())
    {
        error = "path must start with /";
        return false;
    }
    const std::string text = value.get<std::string>();
    if (text.empty() || text.size() > 512 || text.front() != '/' ||
        text.find('?') != std::string::npos || text.find('#') != std::string::npos ||
        text.find('\\') != std::string::npos)
    {
        error = "path must be an absolute URL path without a query or fragment";
        return false;
    }
    for (unsigned char ch : text)
    {
        if (ch <= 0x20 || ch >= 0x7f)
        {
            error = "path must be an absolute URL path without a query or fragment";
            return false;
        }
    }
    size_t pos = 0;
    while (pos <= text.size())
    {
        const size_t slash = text.find('/', pos);
        const std::string segment =
            text.substr(pos, slash == std::string::npos ? std::string::npos : slash - pos);
        if (segment == "..")
        {
            error = "path must not contain .. segments";
            return false;
        }
        if (slash == std::string::npos)
            break;
        pos = slash + 1;
    }
    out = text;
    return true;
}

bool NormalizeAction(const Json& value, std::string& out, std::string& error)
{
    if (!value.is_string())
    {
        error = "trigger_action must be log, block, poison, or redirect";
        return false;
    }
    const std::string action = Lower(TrimCopy(value.get<std::string>()));
    if (action != "log" && action != "block" && action != "poison" && action != "redirect")
    {
        error = "trigger_action must be log, block, poison, or redirect";
        return false;
    }
    out = action;
    return true;
}

bool NormalizeRedirect(const Json& value, std::string& out, std::string& error)
{
    if (value.is_null())
    {
        out.clear();
        return true;
    }
    if (!value.is_string())
    {
        error = "redirect_url must be an http or https URL";
        return false;
    }
    const std::string text = value.get<std::string>();
    if (text.empty())
    {
        out.clear();
        return true;
    }
    if (text.size() > 2048 ||
        (text.rfind("http://", 0) != 0 && text.rfind("https://", 0) != 0))
    {
        error = "redirect_url must be an http or https URL";
        return false;
    }
    for (unsigned char ch : text)
    {
        if (ch <= 0x20 || ch >= 0x7f)
        {
            error = "redirect_url must be an http or https URL";
            return false;
        }
    }
    const size_t scheme = text.find("://");
    const std::string rest = text.substr(scheme + 3);
    const size_t slash = rest.find('/');
    const std::string host = rest.substr(0, slash == std::string::npos ? rest.size() : slash);
    if (host.empty())
    {
        error = "redirect_url must be an http or https URL";
        return false;
    }
    out = text;
    return true;
}

bool NormalizePoison(const Json& value, std::string& out, std::string& error)
{
    if (value.is_null())
    {
        out.clear();
        return true;
    }
    std::string dumped;
    if (value.is_string())
    {
        const std::string text = value.get<std::string>();
        if (TrimCopy(text).empty())
        {
            out.clear();
            return true;
        }
        const Json parsed = Json::parse(text, nullptr, false);
        if (parsed.is_discarded())
        {
            error = "poison_content must be valid JSON";
            return false;
        }
        dumped = parsed.dump();
    }
    else
    {
        dumped = value.dump();
    }
    if (dumped.size() > kMaxPoisonBytes)
    {
        error = "poison_content is too large";
        return false;
    }
    out = dumped;
    return true;
}

bool NormalizeExpiry(const Json& value, std::int64_t nowEpoch, std::string& out,
                     std::string& error)
{
    if (value.is_null())
    {
        out.clear();
        return true;
    }
    if (!value.is_string())
    {
        error = "expires_at must be an ISO 8601 timestamp in UTC";
        return false;
    }
    const std::string text = value.get<std::string>();
    if (text.empty())
    {
        out.clear();
        return true;
    }
    std::int64_t epoch = 0;
    std::string normalized;
    if (!ParseIsoTimestamp(text, true, epoch, normalized))
    {
        error = "expires_at must be an ISO 8601 timestamp in UTC";
        return false;
    }
    if (epoch <= nowEpoch)
    {
        error = "expires_at must be in the future";
        return false;
    }
    out = normalized;
    return true;
}

bool NormalizeClickLimit(const Json& value, std::optional<std::int64_t>& out,
                         std::string& error)
{
    if (value.is_null())
    {
        out.reset();
        return true;
    }
    std::int64_t number = 0;
    if (!PositiveInt(value, number) || number < 1 || number > 1000000)
    {
        error = "click_limit must be an integer between 1 and 1000000";
        return false;
    }
    out = number;
    return true;
}

bool NormalizePropertyId(Database& db, const Json& value,
                         std::optional<std::int64_t>& out, std::string& error)
{
    if (value.is_null())
    {
        out.reset();
        return true;
    }
    std::int64_t id = 0;
    if (!PositiveInt(value, id) || id <= 0)
    {
        error = "property_id must be an integer";
        return false;
    }
    if (db.One("SELECT id FROM properties WHERE id = ?", id).is_null())
    {
        error = "Unknown property";
        return false;
    }
    out = id;
    return true;
}

bool NormalizeDomainName(const std::string& input, std::string& out, std::string& error)
{
    std::string text = Lower(TrimCopy(input));
    if (!text.empty() && text.back() == '.')
        text.pop_back();
    if (text.empty() || text.size() > 253)
    {
        error = "Invalid domain name";
        return false;
    }
    size_t labels = 0;
    size_t pos = 0;
    bool onlyDigitsAndDots = true;
    for (char ch : text)
        if (!(std::isdigit(static_cast<unsigned char>(ch)) || ch == '.'))
            onlyDigitsAndDots = false;
    if (onlyDigitsAndDots)
    {
        error = "Invalid domain name";
        return false;
    }
    while (pos <= text.size())
    {
        const size_t dot = text.find('.', pos);
        const std::string label =
            text.substr(pos, dot == std::string::npos ? std::string::npos : dot - pos);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-')
        {
            error = "Invalid domain name";
            return false;
        }
        for (char ch : label)
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'))
            {
                error = "Invalid domain name";
                return false;
            }
        ++labels;
        if (dot == std::string::npos)
            break;
        pos = dot + 1;
    }
    if (labels < 2)
    {
        error = "Invalid domain name";
        return false;
    }
    out = text;
    return true;
}

bool CustomDomainConflict(Database& db, const std::string& domain, const std::string& path,
                          std::int64_t ignoreId, std::string& error)
{
    const Json existing = db.One(
        "SELECT id FROM decoys WHERE hosting = 'custom' AND custom_domain = ? "
        "AND page_path = ? AND id != ? LIMIT 1", domain, path, ignoreId);
    if (!existing.is_null())
    {
        error = "A decoy already uses this custom domain and path";
        return true;
    }
    return false;
}

bool ResolveCustomDomain(Database& db, std::int64_t domainId, std::string& domain,
                         std::string& error)
{
    const Json row = db.One(
        "SELECT domain, verified FROM decoy_domains WHERE id = ?", domainId);
    if (row.is_null())
    {
        error = "Unknown custom domain";
        return false;
    }
    if (row.value("verified", 0LL) == 0)
    {
        error = "Custom domain is not verified";
        return false;
    }
    domain = row.value("domain", std::string());
    return true;
}

std::string FindShortCode(Database& db)
{
    for (int attempt = 0; attempt < 20; ++attempt)
    {
        std::string code = RandomHex(4);
        if (db.One("SELECT id FROM decoys WHERE short_code = ?", code).is_null())
            return code;
    }
    throw std::runtime_error("Could not generate a unique decoy short code");
}

Json DomainJson(const Json& row, const Decoys::Runtime& runtime)
{
    const std::string type = row.value("record_type", std::string("CNAME"));
    const std::string token = row.value("verification_token", std::string());
    const std::string verifiedAt = row.value("verified_at", std::string());
    const std::string domain = row.value("domain", std::string());
    const bool verified = row.value("verified", 0LL) != 0;
    const std::string target =
        runtime.customTarget.empty() ? runtime.publicHost : runtime.customTarget;
    Json records = Json::array();
    records.push_back({{"type", type}, {"name", domain}, {"value", target}});
    records.push_back({{"type", "TXT"}, {"name", "_klyro." + domain}, {"value", token}});
    return {
        {"id", row.value("id", 0LL)},
        {"domain", domain},
        {"record_type", type},
        {"status", verified ? "verified" : "pending"},
        {"verified", verified},
        {"verification_token", token},
        {"dns_records", records},
        {"created_at", row.value("created_at", std::string())},
        {"verified_at", verifiedAt.empty() ? Json(nullptr) : Json(verifiedAt)},
    };
}

Json ApiKeyJson(const Json& row)
{
    Json scopes = Json::parse(row.value("scopes", std::string("[]")), nullptr, false);
    if (scopes.is_discarded() || !scopes.is_array())
        scopes = Json::array();
    const std::string expires = row.value("expires_at", std::string());
    const std::string revoked = row.value("revoked_at", std::string());
    const std::string lastUsed = row.value("last_used_at", std::string());
    std::optional<std::int64_t> propertyId;
    if (!IsNullField(row, "property_id"))
        propertyId = row["property_id"].get<std::int64_t>();
    return {
        {"id", row.value("id", 0LL)},
        {"name", row.value("name", std::string())},
        {"key_prefix", row.value("key_prefix", std::string())},
        {"scopes", scopes},
        {"property_id", propertyId ? Json(*propertyId) : Json(nullptr)},
        {"expires_at", expires.empty() ? Json(nullptr) : Json(expires)},
        {"revoked_at", revoked.empty() ? Json(nullptr) : Json(revoked)},
        {"last_used_at", lastUsed.empty() ? Json(nullptr) : Json(lastUsed)},
        {"created_at", row.value("created_at", std::string())},
    };
}

struct ApiKeyAuth
{
    std::int64_t id = 0;
    std::string name;
    std::vector<std::string> scopes;
    std::optional<std::int64_t> propertyId;
    std::string expiresAt;
    std::string lastUsedAt;
};

std::vector<std::string> ParseStoredScopes(const Json& row)
{
    std::vector<std::string> scopes;
    const Json parsed = Json::parse(row.value("scopes", std::string("[]")), nullptr, false);
    if (parsed.is_array())
        for (const Json& item : parsed)
            if (item.is_string())
                scopes.push_back(item.get<std::string>());
    return scopes;
}

std::optional<ApiKeyAuth> AuthenticateApiKey(Database& db, const httplib::Request& request,
                                              const std::string& requiredScope,
                                              bool requireProperty, int& status,
                                              std::string& message)
{
    status = 401;
    message = "Invalid API key";
    const std::string authorization = request.get_header_value("Authorization");
    if (authorization.rfind("Bearer sk_live_", 0) != 0)
        return std::nullopt;
    const std::string token = TrimCopy(authorization.substr(7));
    if (token.size() < 12 || token.size() > 128)
        return std::nullopt;
    const Json row = db.One(
        "SELECT id, name, scopes, property_id, expires_at, revoked_at, last_used_at "
        "FROM api_keys WHERE key_hash = ?", Sha256Hex(token));
    if (row.is_null())
        return std::nullopt;
    const std::string revoked = row.value("revoked_at", std::string());
    const std::string expires = row.value("expires_at", std::string());
    if (!revoked.empty() || (!expires.empty() && expires <= NowIso()))
        return std::nullopt;
    ApiKeyAuth auth;
    auth.id = row.value("id", 0LL);
    auth.name = row.value("name", std::string());
    auth.scopes = ParseStoredScopes(row);
    auth.expiresAt = expires;
    auth.lastUsedAt = row.value("last_used_at", std::string());
    if (!IsNullField(row, "property_id"))
        auth.propertyId = row["property_id"].get<std::int64_t>();
    if (!requiredScope.empty() &&
        std::find(auth.scopes.begin(), auth.scopes.end(), requiredScope) == auth.scopes.end())
    {
        status = 403;
        message = "API key lacks " + requiredScope + " scope";
        return std::nullopt;
    }
    if (requireProperty && !auth.propertyId)
    {
        status = 403;
        message = "API key is not bound to a property";
        return std::nullopt;
    }
    if (auth.propertyId &&
        db.One("SELECT id FROM properties WHERE id = ?", *auth.propertyId).is_null())
    {
        status = 403;
        message = "API key property is not available";
        return std::nullopt;
    }
    const std::string now = NowIso();
    db.Execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", now, auth.id);
    auth.lastUsedAt = now;
    return auth;
}

Json DetectionJson(const Json& row)
{
    std::optional<std::int64_t> decoyId;
    if (!IsNullField(row, "decoy_id"))
        decoyId = row["decoy_id"].get<std::int64_t>();
    std::optional<std::int64_t> propertyId;
    if (!IsNullField(row, "property_id"))
        propertyId = row["property_id"].get<std::int64_t>();
    const std::string source = row.value("source", std::string("decoy_link"));
    const std::string method = row.value("method", std::string());
    const std::string path = row.value("path", std::string());
    const std::string requestBody = row.value("request_body", std::string());
    Json signatures = Json::parse(row.value("attack_signatures", std::string("[]")),
                                  nullptr, false);
    if (signatures.is_discarded() || !signatures.is_array())
        signatures = Json::array();
    Json mitre = nullptr;
    const std::string mitreText = row.value("mitre", std::string());
    if (!mitreText.empty())
    {
        Json parsed = Json::parse(mitreText, nullptr, false);
        if (!parsed.is_discarded())
            mitre = parsed;
    }
    Json metadata = nullptr;
    if (source == "endpoint")
    {
        metadata = {{"path", path},
                    {"request_method", method},
                    {"request_body", requestBody},
                    {"attack_signatures", signatures}};
    }
    else
    {
        const std::string metaText = row.value("metadata", std::string());
        if (!metaText.empty())
        {
            Json parsed = Json::parse(metaText, nullptr, false);
            if (!parsed.is_discarded())
                metadata = parsed;
        }
    }
    return {
        {"id", row.value("id", 0LL)},
        {"decoy_id", decoyId ? Json(*decoyId) : Json(nullptr)},
        {"decoy_name", row.value("decoy_name", std::string())},
        {"kind", row.value("kind", std::string())},
        {"source", source},
        {"arrival", row.value("arrival", std::string())},
        {"delivery_id", row.value("delivery_id", std::string())},
        {"ip_hash", row.value("ip_hash", std::string())},
        {"user_agent", row.value("user_agent", std::string())},
        {"method", method},
        {"request_method", method},
        {"path", path},
        {"host", row.value("host", std::string())},
        {"content_type", row.value("content_type", std::string())},
        {"request_body_size", row.value("request_body_size", 0LL)},
        {"has_auth_header", row.value("has_auth_header", 0LL) != 0},
        {"attack_signatures", signatures},
        {"attack_signature_score", row.value("attack_signature_score", 0LL)},
        {"unified_score", row.value("unified_score", 0LL)},
        {"threat_category", row.value("threat_category", std::string())},
        {"mitre", mitre},
        {"metadata", metadata},
        {"property_id", propertyId ? Json(*propertyId) : Json(nullptr)},
        {"created_at", row.value("created_at", std::string())},
    };
}
}

namespace Decoys
{
Runtime MakeRuntime(const std::string& publicBaseUrl)
{
    Runtime runtime;
    std::string base = TrimCopy(publicBaseUrl);
    const size_t scheme = base.find("://");
    if (scheme != std::string::npos)
        base = base.substr(scheme + 3);
    const size_t slash = base.find('/');
    if (slash != std::string::npos)
        base = base.substr(0, slash);
    runtime.publicHost = StripPort(base);
    const char* sharedEnv = std::getenv("KLYRO_DECOY_SHARED_DOMAIN");
    std::string shared = sharedEnv && *sharedEnv ? Lower(TrimCopy(sharedEnv)) : std::string();
    while (!shared.empty() && shared.front() == '.')
        shared.erase(shared.begin());
    while (!shared.empty() && shared.back() == '.')
        shared.pop_back();
    runtime.sharedBase = !shared.empty()
        ? shared
        : (runtime.publicHost.empty() ? std::string() : "d." + runtime.publicHost);
    const char* targetEnv = std::getenv("KLYRO_DECOY_CUSTOM_DOMAIN_TARGET");
    runtime.customTarget = targetEnv && *targetEnv ? TrimCopy(targetEnv) : runtime.publicHost;
    return runtime;
}

Json SharedInfo(const Runtime& runtime)
{
    return {{"publicHost", runtime.publicHost},
            {"sharedDomain", runtime.sharedBase},
            {"customDomainTarget", runtime.customTarget}};
}

bool ParseId(const std::string& text, std::int64_t& id)
{
    if (text.empty() || text.size() > 18 || !DigitsAt(text, 0, text.size()))
        return false;
    const std::int64_t parsed = std::atoll(text.c_str());
    if (parsed <= 0)
        return false;
    id = parsed;
    return true;
}

bool Serve(Database& db, const httplib::Request& request, httplib::Response& response,
           const std::string& ipHash, const Runtime& runtime)
{
    if (request.method == "OPTIONS")
        return false;
    const std::string host = StripPort(request.get_header_value("Host"));
    if (host.empty())
        return false;

    // Optional delivery-ID path prefix: /r/<delivery_id>/<decoy path>. The
    // prefix names the delivery that carried the trap address. The rest of the
    // path is the effective decoy path on every host, shared or custom.
    std::string deliveryId;
    std::string effectivePath = request.path;
    if (request.path.rfind("/r/", 0) == 0)
    {
        const std::string rest = request.path.substr(3);
        const size_t slash = rest.find('/');
        const std::string candidate =
            rest.substr(0, slash == std::string::npos ? rest.size() : slash);
        if (ValidOpaqueToken(candidate, 8, 64))
        {
            deliveryId = candidate;
            effectivePath = slash == std::string::npos ? "/" : rest.substr(slash);
            if (effectivePath.empty())
                effectivePath = "/";
        }
    }

    bool shared = false;
    Json row;
    if (!runtime.sharedBase.empty())
    {
        const std::string suffix = "." + runtime.sharedBase;
        if (host.size() > suffix.size() &&
            host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0)
        {
            const std::string prefix = host.substr(0, host.size() - suffix.size());
            if (prefix.find('.') == std::string::npos)
            {
                row = db.One(
                    "SELECT * FROM decoys WHERE short_code = ? AND hosting = 'shared'", prefix);
                if (!row.is_null())
                    shared = true;
            }
        }
    }
    if (row.is_null())
    {
        row = db.One(
            "SELECT d.* FROM decoys d JOIN decoy_domains cd ON cd.id = d.custom_domain_id "
            "WHERE d.hosting = 'custom' AND cd.verified = 1 AND cd.domain = ? "
            "AND d.page_path = ? ORDER BY d.id LIMIT 1", host, effectivePath);
    }
    if (row.is_null())
    {
        // Hosts under the decoy namespace never serve the main site. Unknown
        // short codes, unverified paths, and pending custom domains answer 404.
        bool decoyHost = false;
        if (!runtime.sharedBase.empty())
        {
            const std::string suffix = "." + runtime.sharedBase;
            if (host == runtime.sharedBase ||
                (host.size() > suffix.size() &&
                 host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0))
                decoyHost = true;
        }
        if (!decoyHost)
            decoyHost = !db.One("SELECT id FROM decoy_domains WHERE domain = ?", host).is_null();
        if (!decoyHost)
            return false;
        response.set_header("Cache-Control", "no-store");
        response.set_header("X-Content-Type-Options", "nosniff");
        response.status = 404;
        response.set_content(Json{{"error", "Not found"}}.dump(),
                             "application/json; charset=utf-8");
        return true;
    }

    response.set_header("Cache-Control", "no-store");
    response.set_header("X-Content-Type-Options", "nosniff");

    const std::string decoyType = row.value("decoy_type", std::string("link"));
    // Shared endpoint decoys answer only their exact path. Shared link decoys
    // keep answering any path on the shared subdomain.
    if (shared && decoyType == "endpoint" &&
        effectivePath != row.value("page_path", std::string("/")))
    {
        response.status = 404;
        response.set_content(Json{{"error", "Not found"}}.dump(),
                             "application/json; charset=utf-8");
        return true;
    }

    const std::int64_t decoyId = row.value("id", 0LL);
    const std::int64_t nowEpoch = NowEpoch();
    const std::int64_t nonTestCount = NonTestCount(db, decoyId);
    const DecoyState state = ComputeState(row, nonTestCount, nowEpoch);
    if (state.state != "live")
    {
        response.status = 404;
        response.set_content(Json{{"error", "Not found"}}.dump(),
                             "application/json; charset=utf-8");
        return true;
    }

    if (decoyType == "endpoint")
    {
        const Json allowed = Json::parse(row.value("allowed_methods", std::string("[]")),
                                         nullptr, false);
        bool methodAllowed = true;
        if (allowed.is_array() && !allowed.empty())
        {
            methodAllowed = false;
            for (const Json& item : allowed)
                if (item.is_string() && item.get<std::string>() == request.method)
                    methodAllowed = true;
        }
        if (!methodAllowed)
        {
            response.status = 405;
            response.set_content(Json{{"error", "method not allowed"}}.dump(),
                                 "application/json; charset=utf-8");
            return true;
        }
    }

    bool admin = false;
    const std::string authorization = request.get_header_value("Authorization");
    if (authorization.rfind("Bearer ", 0) == 0)
    {
        const Json user = db.One(
            "SELECT u.role AS role FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash = ? AND s.expires_at > ?",
            Sha256Hex(authorization.substr(7)), NowIso());
        admin = !user.is_null() && user.value("role", std::string()) == "admin";
    }
    std::string kind = "access";
    if (admin)
        kind = request.get_header_value("X-Klyro-Decoy-Test") == "1" ? "test" : "owner";
    else if (IsReservedTestUserAgent(request.get_header_value("User-Agent")))
        kind = "test";

    std::string arrival;
    if (kind == "access")
    {
        if (!deliveryId.empty())
        {
            const std::string cutoff = IsoMs(nowEpoch - kDedupeSeconds);
            const Json receipt = db.One(
                "SELECT received_at FROM decoy_delivery_events WHERE decoy_id = ? "
                "AND delivery_id = ? AND received_at >= ? ORDER BY received_at DESC LIMIT 1",
                decoyId, deliveryId, cutoff);
            if (receipt.is_null())
            {
                arrival = "unmatched_delivery_id";
            }
            else
            {
                std::int64_t receivedEpoch = 0;
                std::string normalized;
                const bool parsed = ParseIsoTimestamp(
                    receipt.value("received_at", std::string()), false, receivedEpoch,
                    normalized);
                arrival = parsed && nowEpoch - receivedEpoch > 3600
                    ? "late_delivered_link" : "delivered_link";
            }
        }
        else
        {
            const std::string lowerPath = Lower(effectivePath);
            if (lowerPath == "/robots.txt" || lowerPath == "/sitemap.xml")
                arrival = "host_probe";
            else
                arrival = "unlinked";
        }
    }

    const std::string source = decoyType == "endpoint" ? "endpoint" : "decoy_link";
    std::string contentType;
    std::string requestBody;
    std::string mitreJson;
    std::string signaturesJson = "[]";
    std::int64_t requestBodySize = 0;
    int hasAuthHeader = 0;
    int signatureScore = 0;
    int unifiedScore = 0;
    std::string threatCategory;
    if (decoyType == "endpoint")
    {
        contentType = CleanText(request.get_header_value("Content-Type"), 256);
        hasAuthHeader = request.get_header_value("Authorization").empty() ? 0 : 1;
        mitreJson = MitreForPath(request.path).dump();
        const bool bodyMethod = request.method == "POST" || request.method == "PUT" ||
                                request.method == "DELETE" || request.method == "PATCH";
        std::vector<std::string> signatures;
        if (row.value("capture_body", 0LL) != 0 && bodyMethod)
        {
            requestBodySize = static_cast<std::int64_t>(request.body.size());
            const std::string captured = request.body.substr(0, 1048576);
            signatures = ScanAttackSignatures(captured, contentType);
            requestBody = SanitizeBodyText(captured, 10240);
            signatureScore = AttackSignatureScore(signatures);
        }
        signaturesJson = Json(signatures).dump();
        unifiedScore = std::min(100, 20 + signatureScore);
        threatCategory = signatures.empty() ? "scanner" : "attacker";
    }
    std::optional<std::int64_t> propertyId;
    if (!IsNullField(row, "property_id"))
        propertyId = row["property_id"].get<std::int64_t>();
    const SqlValue propertyValue = propertyId ? SqlValue(*propertyId) : SqlValue(nullptr);
    db.Execute(
        "INSERT INTO decoy_detections(decoy_id, decoy_name, kind, arrival, delivery_id, "
        "ip_hash, user_agent, method, path, host, created_at, property_id, source, "
        "request_body, attack_signatures, request_body_size, content_type, has_auth_header, "
        "attack_signature_score, unified_score, threat_category, mitre) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        decoyId, row.value("name", std::string()), kind, arrival, deliveryId, ipHash,
        CleanText(request.get_header_value("User-Agent"), 512),
        CleanText(request.method, 16), CleanText(request.path, 512), CleanText(host, 253),
        NowIso(), propertyValue, source, requestBody, signaturesJson, requestBodySize,
        contentType, hasAuthHeader, signatureScore, unifiedScore, threatCategory, mitreJson);

    const std::string action = row.value("trigger_action", std::string("log"));
    if (action == "block")
    {
        response.status = 403;
        response.set_content(Json{{"error", "access forbidden"}}.dump(),
                             "application/json; charset=utf-8");
    }
    else if (action == "poison")
    {
        response.status = 200;
        const std::string poison = row.value("poison_content", std::string());
        std::string body = poison;
        if (body.empty())
        {
            if (decoyType == "endpoint")
                body = Json{{"status", "success"}, {"data", Json::array()},
                            {"message", "Request processed"},
                            {"timestamp", NowEpoch()}}.dump();
            else
                body = Json{{"status", "success"}, {"data", Json::array()}, {"total", 0},
                            {"page", 1}, {"page_size", 0}}.dump();
        }
        response.set_content(body, "application/json; charset=utf-8");
    }
    else if (action == "redirect")
    {
        const std::string redirect = row.value("redirect_url", std::string());
        if (redirect.empty())
        {
            response.status = 200;
            response.set_content(Json{{"status", "ok"}}.dump(),
                                 "application/json; charset=utf-8");
        }
        else
        {
            response.status = 302;
            response.set_header("Location", redirect);
        }
    }
    else
    {
        response.status = 200;
        response.set_content(Json{{"status", "ok"}}.dump(),
                             "application/json; charset=utf-8");
    }
    return true;
}

ApiResult List(Database& db, const httplib::Request& request, const Runtime& runtime)
{
    PageParams page;
    std::string error;
    if (!ParsePage(request, 100, page, error))
        return Fail(400, error);
    const std::string sort = request.has_param("sort")
        ? Lower(TrimCopy(request.get_param_value("sort"))) : "created";
    if (sort != "created" && sort != "accesses" && sort != "status")
        return Fail(400, "sort must be created, accesses, or status");
    const std::string status = request.has_param("status")
        ? Lower(TrimCopy(request.get_param_value("status"))) : "all";
    if (status != "all" && status != "active" && status != "inactive")
        return Fail(400, "status must be all, active, or inactive");
    const std::string typeFilter = request.has_param("type")
        ? Lower(TrimCopy(request.get_param_value("type"))) : "all";
    if (typeFilter != "all" && typeFilter != "link" && typeFilter != "endpoint")
        return Fail(400, "type must be all, link, or endpoint");
    const std::string search = request.has_param("search")
        ? Lower(TrimCopy(request.get_param_value("search"))) : std::string();
    if (search.size() > 64)
        return Fail(400, "search is too long");
    struct Entry
    {
        Json item;
        std::string createdAt;
        std::int64_t accesses = 0;
        int activeRank = 0;
        std::int64_t id = 0;
    };
    std::vector<Entry> entries;
    for (const Json& row : db.Rows("SELECT * FROM decoys ORDER BY id ASC"))
    {
        Json item = DecoyJson(db, row, runtime, true);
        const bool active = item.value("state", std::string()) == "live";
        if (status == "active" && !active)
            continue;
        if (status == "inactive" && active)
            continue;
        if (typeFilter != "all" &&
            item.value("decoy_type", std::string("link")) != typeFilter)
            continue;
        if (!search.empty())
        {
            const std::string code = Lower(item.value("short_code", std::string()));
            if (code.find(search) == std::string::npos)
                continue;
        }
        Entry entry;
        entry.createdAt = item.value("created_at", std::string());
        entry.activeRank = active ? 0 : 1;
        entry.id = item.value("id", 0LL);
        if (item["activity"]["recorded_trap_accesses"].is_number_integer())
            entry.accesses = item["activity"]["recorded_trap_accesses"].get<std::int64_t>();
        entry.item = std::move(item);
        entries.push_back(std::move(entry));
    }
    std::sort(entries.begin(), entries.end(), [&](const Entry& left, const Entry& right)
    {
        if (sort == "accesses" && left.accesses != right.accesses)
            return left.accesses > right.accesses;
        if (sort == "status" && left.activeRank != right.activeRank)
            return left.activeRank < right.activeRank;
        if (left.createdAt != right.createdAt)
            return left.createdAt > right.createdAt;
        return left.id > right.id;
    });
    const std::int64_t total = static_cast<std::int64_t>(entries.size());
    Json items = Json::array();
    const std::int64_t start = static_cast<std::int64_t>(page.page - 1) * page.pageSize;
    for (std::int64_t index = std::max<std::int64_t>(start, 0);
         index < total && index < start + page.pageSize; ++index)
        items.push_back(entries[static_cast<size_t>(index)].item);
    return Ok(Paged(std::move(items), total, page));
}

ApiResult Create(Database& db, const Json& body, const Runtime& runtime)
{
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    for (const char* readonly : {"activity", "clicks_count", "state", "resume_clears",
                                 "short_code", "url", "clearance", "created_at",
                                 "updated_at", "recorded_trap_accesses", "exposure_status",
                                 "trap_containing_responses"})
        if (body.contains(readonly))
            return Fail(400, std::string(readonly) + " is read-only");
    const std::int64_t nowEpoch = NowEpoch();
    const std::string now = NowIso();
    std::string error;
    std::string name;
    if (!body.contains("name") || !NormalizeName(body["name"], name, error))
        return Fail(400, error.empty() ? "name must be a non-empty string of at most 100 characters" : error);
    std::string path;
    if (!body.contains("path") || !NormalizePath(body["path"], path, error))
        return Fail(400, error.empty() ? "path must be an absolute URL path without a query or fragment" : error);
    std::string action = "log";
    if (body.contains("trigger_action") && !NormalizeAction(body["trigger_action"], action, error))
        return Fail(400, error);
    std::string decoyType = "link";
    if (body.contains("decoy_type") && !NormalizeDecoyType(body["decoy_type"], decoyType, error))
        return Fail(400, error);
    std::string allowedMethods = "[]";
    if (body.contains("allowed_methods") &&
        !NormalizeAllowedMethods(body["allowed_methods"], allowedMethods, error))
        return Fail(400, error);
    bool captureBody = decoyType == "endpoint";
    if (body.contains("capture_body") &&
        !NormalizeCaptureBody(body["capture_body"], captureBody, error))
        return Fail(400, error);
    std::string expectedContentType;
    if (body.contains("expected_content_type") &&
        !NormalizeExpectedContentType(body["expected_content_type"], expectedContentType, error))
        return Fail(400, error);
    std::string description;
    if (body.contains("description") && !NormalizeDescription(body["description"], description, error))
        return Fail(400, error);
    std::string redirect;
    if (body.contains("redirect_url") && !NormalizeRedirect(body["redirect_url"], redirect, error))
        return Fail(400, error);
    std::string poison;
    if (body.contains("poison_content") && !NormalizePoison(body["poison_content"], poison, error))
        return Fail(400, error);
    std::optional<std::int64_t> clickLimit;
    if (body.contains("click_limit") && !NormalizeClickLimit(body["click_limit"], clickLimit, error))
        return Fail(400, error);
    std::string expires;
    if (body.contains("expires_at") && !NormalizeExpiry(body["expires_at"], nowEpoch, expires, error))
        return Fail(400, error);
    std::optional<std::int64_t> propertyId;
    if (body.contains("property_id") && !NormalizePropertyId(db, body["property_id"], propertyId, error))
        return Fail(400, error);
    bool paused = false;
    if (body.contains("is_active"))
    {
        if (!body["is_active"].is_boolean())
            return Fail(400, "is_active must be a boolean");
        paused = !body["is_active"].get<bool>();
    }
    std::string hosting = "shared";
    std::int64_t customDomainId = 0;
    std::string customDomain;
    if (body.contains("custom_domain_id") && !body["custom_domain_id"].is_null())
    {
        std::int64_t domainId = 0;
        if (!PositiveInt(body["custom_domain_id"], domainId) || domainId <= 0)
            return Fail(400, "custom_domain_id must be an integer");
        if (!ResolveCustomDomain(db, domainId, customDomain, error))
            return Fail(400, error);
        if (CustomDomainConflict(db, customDomain, path, 0, error))
            return Fail(400, error);
        hosting = "custom";
        customDomainId = domainId;
    }
    const std::string shortCode = FindShortCode(db);
    const SqlValue customDomainValue = customDomainId > 0 ? SqlValue(customDomainId) : SqlValue(nullptr);
    const SqlValue clickLimitValue = clickLimit ? SqlValue(*clickLimit) : SqlValue(nullptr);
    const SqlValue propertyValue = propertyId ? SqlValue(*propertyId) : SqlValue(nullptr);
    db.Execute(
        "INSERT INTO decoys(name, short_code, decoy_type, hosting, custom_domain_id, "
        "custom_domain, page_path, trigger_action, redirect_url, poison_content, description, "
        "allowed_methods, capture_body, expected_content_type, click_limit, expires_at, paused, "
        "property_id, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        name, shortCode, decoyType, hosting, customDomainValue,
        customDomain, path, action, redirect, poison, description,
        allowedMethods, captureBody ? 1 : 0, expectedContentType,
        clickLimitValue, expires, paused ? 1 : 0, propertyValue, now, now);
    const std::int64_t id = db.LastInsertId();
    const Json row = db.One("SELECT * FROM decoys WHERE id = ?", id);
    return Ok(DecoyJson(db, row, runtime, false), 201);
}

ApiResult Get(Database& db, std::int64_t id, const Runtime& runtime)
{
    const Json row = db.One("SELECT * FROM decoys WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Decoy not found");
    return Ok(DecoyJson(db, row, runtime, true));
}

ApiResult Update(Database& db, std::int64_t id, const Json& body, const Runtime& runtime)
{
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    for (const char* readonly : {"activity", "clicks_count", "state", "resume_clears",
                                 "short_code", "url", "clearance", "created_at",
                                 "updated_at", "recorded_trap_accesses", "exposure_status",
                                 "trap_containing_responses"})
        if (body.contains(readonly))
            return Fail(400, std::string(readonly) + " is read-only");
    Json row = db.One("SELECT * FROM decoys WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Decoy not found");
    static const std::set<std::string> recognized{
        "name", "path", "trigger_action", "decoy_type", "description", "redirect_url",
        "poison_content", "click_limit", "expires_at", "is_active", "property_id",
        "custom_domain_id", "allowed_methods", "capture_body", "expected_content_type"};
    bool anyRecognized = false;
    for (const auto& item : body.items())
        if (recognized.contains(item.key()))
            anyRecognized = true;
    if (!anyRecognized)
        return Fail(400, "No fields to update");

    const std::int64_t nowEpoch = NowEpoch();
    const std::string now = NowIso();
    std::string error;
    std::string name = row.value("name", std::string());
    std::string path = row.value("page_path", std::string());
    std::string action = row.value("trigger_action", std::string());
    std::string description = row.value("description", std::string());
    std::string redirect = row.value("redirect_url", std::string());
    std::string poison = row.value("poison_content", std::string());
    std::string expires = row.value("expires_at", std::string());
    std::optional<std::int64_t> clickLimit;
    if (!IsNullField(row, "click_limit"))
        clickLimit = row["click_limit"].get<std::int64_t>();
    std::optional<std::int64_t> propertyId;
    if (!IsNullField(row, "property_id"))
        propertyId = row["property_id"].get<std::int64_t>();
    std::int64_t customDomainId = 0;
    if (!IsNullField(row, "custom_domain_id"))
        customDomainId = row["custom_domain_id"].get<std::int64_t>();
    std::string customDomain = row.value("custom_domain", std::string());
    std::string hosting = row.value("hosting", std::string("shared"));
    bool paused = row.value("paused", 0LL) != 0;
    std::string decoyType = row.value("decoy_type", std::string("link"));
    std::string allowedMethods = row.value("allowed_methods", std::string("[]"));
    bool captureBody = row.value("capture_body", 0LL) != 0;
    std::string expectedContentType = row.value("expected_content_type", std::string());

    if (body.contains("name") && !NormalizeName(body["name"], name, error))
        return Fail(400, error);
    if (body.contains("path") && !NormalizePath(body["path"], path, error))
        return Fail(400, error);
    if (body.contains("trigger_action") && !NormalizeAction(body["trigger_action"], action, error))
        return Fail(400, error);
    if (body.contains("decoy_type"))
    {
        std::string requestedType;
        if (!NormalizeDecoyType(body["decoy_type"], requestedType, error))
            return Fail(400, error);
        if (requestedType != decoyType)
            return Fail(400, "decoy_type cannot be changed");
    }
    if (body.contains("allowed_methods") &&
        !NormalizeAllowedMethods(body["allowed_methods"], allowedMethods, error))
        return Fail(400, error);
    if (body.contains("capture_body") &&
        !NormalizeCaptureBody(body["capture_body"], captureBody, error))
        return Fail(400, error);
    if (body.contains("expected_content_type") &&
        !NormalizeExpectedContentType(body["expected_content_type"], expectedContentType, error))
        return Fail(400, error);
    if (body.contains("description") && !NormalizeDescription(body["description"], description, error))
        return Fail(400, error);
    if (body.contains("redirect_url") && !NormalizeRedirect(body["redirect_url"], redirect, error))
        return Fail(400, error);
    if (body.contains("poison_content") && !NormalizePoison(body["poison_content"], poison, error))
        return Fail(400, error);
    if (body.contains("click_limit") && !NormalizeClickLimit(body["click_limit"], clickLimit, error))
        return Fail(400, error);
    if (body.contains("expires_at") && !NormalizeExpiry(body["expires_at"], nowEpoch, expires, error))
        return Fail(400, error);
    if (body.contains("property_id") && !NormalizePropertyId(db, body["property_id"], propertyId, error))
        return Fail(400, error);
    if (body.contains("is_active") && !body["is_active"].is_boolean())
        return Fail(400, "is_active must be a boolean");

    // Custom domain changes are validated against the final path value.
    if (body.contains("custom_domain_id"))
    {
        if (body["custom_domain_id"].is_null())
        {
            hosting = "shared";
            customDomainId = 0;
            customDomain.clear();
        }
        else
        {
            std::int64_t domainId = 0;
            if (!PositiveInt(body["custom_domain_id"], domainId) || domainId <= 0)
                return Fail(400, "custom_domain_id must be an integer");
            if (!ResolveCustomDomain(db, domainId, customDomain, error))
                return Fail(400, error);
            hosting = "custom";
            customDomainId = domainId;
        }
    }
    if (hosting == "custom" && CustomDomainConflict(db, customDomain, path, id, error))
        return Fail(400, error);

    if (body.contains("is_active"))
    {
        const std::int64_t count = NonTestCount(db, id);
        const DecoyState current = ComputeState(row, count, nowEpoch);
        if (body["is_active"].get<bool>())
        {
            for (const std::string& clear : current.resumeClears)
            {
                if (clear == "expires_at")
                    expires.clear();
                else if (clear == "click_limit")
                    clickLimit.reset();
            }
            paused = false;
        }
        else
        {
            paused = true;
        }
    }

    const SqlValue customDomainValue = customDomainId > 0 ? SqlValue(customDomainId) : SqlValue(nullptr);
    const SqlValue clickLimitValue = clickLimit ? SqlValue(*clickLimit) : SqlValue(nullptr);
    const SqlValue propertyValue = propertyId ? SqlValue(*propertyId) : SqlValue(nullptr);
    db.Execute(
        "UPDATE decoys SET name = ?, hosting = ?, custom_domain_id = ?, custom_domain = ?, "
        "page_path = ?, trigger_action = ?, redirect_url = ?, poison_content = ?, "
        "description = ?, allowed_methods = ?, capture_body = ?, expected_content_type = ?, "
        "click_limit = ?, expires_at = ?, paused = ?, property_id = ?, updated_at = ? WHERE id = ?",
        name, hosting, customDomainValue, customDomain,
        path, action, redirect, poison, description,
        allowedMethods, captureBody ? 1 : 0, expectedContentType,
        clickLimitValue, expires, paused ? 1 : 0, propertyValue, now, id);
    InvalidateClickCache(id);
    const Json updated = db.One("SELECT * FROM decoys WHERE id = ?", id);
    return Ok(DecoyJson(db, updated, runtime, false), 200);
}

ApiResult Delete(Database& db, std::int64_t id)
{
    const Json row = db.One("SELECT id FROM decoys WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Decoy not found");
    db.Execute("UPDATE decoy_detections SET decoy_id = NULL WHERE decoy_id = ?", id);
    db.Execute("DELETE FROM decoy_delivery_events WHERE decoy_id = ?", id);
    db.Execute("DELETE FROM decoy_delivery_buckets WHERE decoy_id = ?", id);
    db.Execute("DELETE FROM decoys WHERE id = ?", id);
    InvalidateClickCache(id);
    return Ok({{"deleted", true}});
}

ApiResult ListDetections(Database& db, const httplib::Request& request, bool scopedToDecoy,
                         std::int64_t decoyId)
{
    PageParams page;
    std::string error;
    if (!ParsePage(request, 200, page, error))
        return Fail(400, error);
    if (scopedToDecoy && db.One("SELECT id FROM decoys WHERE id = ?", decoyId).is_null())
        return Fail(404, "Decoy not found");
    std::optional<std::int64_t> filterDecoy;
    if (scopedToDecoy)
        filterDecoy = decoyId;
    else if (request.has_param("decoy_id") && !request.get_param_value("decoy_id").empty())
    {
        std::int64_t parsed = 0;
        if (!ParseId(request.get_param_value("decoy_id"), parsed))
            return Fail(400, "decoy_id must be a positive integer");
        filterDecoy = parsed;
    }
    std::string kindFilter;
    if (request.has_param("kind") && !request.get_param_value("kind").empty())
    {
        kindFilter = Lower(TrimCopy(request.get_param_value("kind")));
        if (kindFilter != "access" && kindFilter != "test" && kindFilter != "owner" &&
            kindFilter != "sensor")
            return Fail(400, "kind must be access, test, owner, or sensor");
    }
    std::string sourceFilter;
    if (request.has_param("source") && !request.get_param_value("source").empty())
    {
        sourceFilter = Lower(TrimCopy(request.get_param_value("source")));
        if (!ValidSourceToken(sourceFilter))
            return Fail(400, "Invalid source filter");
    }
    bool includeTests = true;
    if (request.has_param("include_tests"))
    {
        const std::string raw = Lower(TrimCopy(request.get_param_value("include_tests")));
        if (raw == "true" || raw == "1")
            includeTests = true;
        else if (raw == "false" || raw == "0")
            includeTests = false;
        else
            return Fail(400, "include_tests must be true or false");
    }
    std::optional<std::int64_t> minScore;
    if (request.has_param("min_score") && !request.get_param_value("min_score").empty())
    {
        const std::string raw = TrimCopy(request.get_param_value("min_score"));
        if (raw.empty() || raw.size() > 3 || !DigitsAt(raw, 0, raw.size()) ||
            std::atoi(raw.c_str()) > 100)
            return Fail(400, "min_score must be an integer between 0 and 100");
        minScore = std::atoi(raw.c_str());
    }
    std::string where = " WHERE 1 = 1";
    std::vector<SqlValue> values;
    if (filterDecoy)
    {
        where += " AND decoy_id = ?";
        values.push_back(*filterDecoy);
    }
    if (!kindFilter.empty())
    {
        where += " AND kind = ?";
        values.push_back(kindFilter);
    }
    if (!sourceFilter.empty())
    {
        where += " AND source = ?";
        values.push_back(sourceFilter);
    }
    if (!includeTests && kindFilter != "test")
        where += " AND kind != 'test'";
    if (minScore)
    {
        where += " AND unified_score >= ?";
        values.push_back(*minScore);
    }
    const Json totalRow = db.OneBound("SELECT COUNT(*) AS count FROM decoy_detections" + where, values);
    const std::int64_t total = totalRow.is_null() ? 0 : totalRow.value("count", 0LL);
    std::vector<SqlValue> queryValues = values;
    queryValues.push_back(page.pageSize);
    queryValues.push_back(static_cast<std::int64_t>(page.page - 1) * page.pageSize);
    Json items = Json::array();
    for (const Json& row : db.RowsBound(
             "SELECT * FROM decoy_detections" + where +
             " ORDER BY id DESC LIMIT ? OFFSET ?", queryValues))
        items.push_back(DetectionJson(row));
    return Ok(Paged(std::move(items), total, page));
}

ApiResult EndpointMetrics(Database& db, const httplib::Request& request)
{
    std::optional<std::int64_t> decoyId;
    if (request.has_param("decoy_id") && !TrimCopy(request.get_param_value("decoy_id")).empty())
    {
        std::int64_t parsed = 0;
        if (!ParseId(TrimCopy(request.get_param_value("decoy_id")), parsed))
            return Fail(400, "decoy_id must be a positive integer");
        if (db.One("SELECT id FROM decoys WHERE id = ?", parsed).is_null())
            return Fail(404, "Decoy not found");
        decoyId = parsed;
    }
    std::optional<std::int64_t> propertyId;
    if (request.has_param("property_id") &&
        !TrimCopy(request.get_param_value("property_id")).empty())
    {
        std::int64_t parsed = 0;
        if (!ParseId(TrimCopy(request.get_param_value("property_id")), parsed))
            return Fail(400, "property_id must be a positive integer");
        if (db.One("SELECT id FROM properties WHERE id = ?", parsed).is_null())
            return Fail(400, "Unknown property");
        propertyId = parsed;
    }
    int days = 30;
    if (request.has_param("days") && !TrimCopy(request.get_param_value("days")).empty())
    {
        const std::string raw = TrimCopy(request.get_param_value("days"));
        if (raw.size() > 3 || !DigitsAt(raw, 0, raw.size()))
            return Fail(400, "days must be an integer between 1 and 90");
        days = std::atoi(raw.c_str());
        if (days < 1 || days > 90)
            return Fail(400, "days must be an integer between 1 and 90");
    }
    const std::int64_t nowEpoch = NowEpoch();
    const std::string until = NowIso();
    const std::string since = IsoMs(nowEpoch - static_cast<std::int64_t>(days) * 86400);
    std::string where =
        " WHERE source = 'endpoint' AND kind = 'access' AND created_at >= ? AND created_at <= ?";
    std::vector<SqlValue> values;
    values.push_back(since);
    values.push_back(until);
    if (decoyId)
    {
        where += " AND decoy_id = ?";
        values.push_back(*decoyId);
    }
    if (propertyId)
    {
        where += " AND property_id = ?";
        values.push_back(*propertyId);
    }
    std::int64_t requestVolume = 0;
    std::int64_t attacksDetected = 0;
    std::set<std::string> uniqueIps;
    std::map<std::string, std::int64_t> attackCounts;
    std::map<std::string, std::int64_t> methodCounts;
    std::map<std::string, std::int64_t> dayCounts;
    for (const Json& row : db.RowsBound(
             "SELECT ip_hash, method, attack_signatures, created_at FROM decoy_detections" + where,
             values))
    {
        ++requestVolume;
        const std::string ipHash = row.value("ip_hash", std::string());
        if (!ipHash.empty())
            uniqueIps.insert(ipHash);
        const std::string method = row.value("method", std::string());
        ++methodCounts[method.empty() ? std::string("UNKNOWN") : method];
        const Json signatures = Json::parse(row.value("attack_signatures", std::string("[]")),
                                            nullptr, false);
        if (signatures.is_array() && !signatures.empty())
        {
            ++attacksDetected;
            for (const Json& signature : signatures)
                if (signature.is_string())
                    ++attackCounts[signature.get<std::string>()];
        }
        const std::string createdAt = row.value("created_at", std::string());
        if (createdAt.size() >= 10)
            ++dayCounts[createdAt.substr(0, 10)];
    }
    const auto sortedCounts = [](const std::map<std::string, std::int64_t>& counts,
                                 const char* key) {
        std::vector<std::pair<std::string, std::int64_t>> ordered(counts.begin(), counts.end());
        std::sort(ordered.begin(), ordered.end(), [](const auto& left, const auto& right) {
            if (left.second != right.second)
                return left.second > right.second;
            return left.first < right.first;
        });
        Json out = Json::array();
        for (const auto& [name, count] : ordered)
            out.push_back({{key, name}, {"count", count}});
        return out;
    };
    Json volumeByDay = Json::array();
    for (const auto& [day, count] : dayCounts)
        volumeByDay.push_back({{"day", day}, {"count", count}});
    return Ok({
        {"decoy_id", decoyId ? Json(*decoyId) : Json(nullptr)},
        {"property_id", propertyId ? Json(*propertyId) : Json(nullptr)},
        {"days", days},
        {"since", since},
        {"until", until},
        {"source", "endpoint"},
        {"request_volume", requestVolume},
        {"unique_ips", static_cast<std::int64_t>(uniqueIps.size())},
        {"attacks_detected", attacksDetected},
        {"attack_type_distribution", sortedCounts(attackCounts, "attack_type")},
        {"http_method_usage", sortedCounts(methodCounts, "method")},
        {"volume_by_day", volumeByDay},
    });
}

ApiResult DetectionContext(Database& db, std::int64_t detectionId)
{
    const Json detection = db.One("SELECT * FROM decoy_detections WHERE id = ?", detectionId);
    if (detection.is_null())
        return Fail(404, "Detection not found");
    const std::string ipHash = detection.value("ip_hash", std::string());
    Json actor = nullptr;
    if (!ipHash.empty())
    {
        const Json summary = db.One(
            "SELECT COUNT(*) AS count, MIN(created_at) AS first_seen_at, "
            "MAX(created_at) AS last_seen_at FROM decoy_detections "
            "WHERE ip_hash = ? AND kind != 'test'", ipHash);
        if (!summary.is_null() && summary.value("count", 0LL) > 0)
        {
            Json decoys = Json::array();
            for (const Json& row : db.Rows(
                     "SELECT decoy_id, decoy_name, COUNT(*) AS count FROM decoy_detections "
                     "WHERE ip_hash = ? AND kind != 'test' AND decoy_id IS NOT NULL "
                     "GROUP BY decoy_id, decoy_name ORDER BY count DESC, decoy_id DESC LIMIT 20",
                     ipHash))
                decoys.push_back({{"decoy_id", row.value("decoy_id", 0LL)},
                                  {"decoy_name", row.value("decoy_name", std::string())},
                                  {"count", row.value("count", 0LL)}});
            Json sources = Json::array();
            for (const Json& row : db.Rows(
                     "SELECT source, COUNT(*) AS count FROM decoy_detections "
                     "WHERE ip_hash = ? AND kind != 'test' GROUP BY source "
                     "ORDER BY count DESC, source", ipHash))
                sources.push_back({{"source", row.value("source", std::string())},
                                   {"count", row.value("count", 0LL)}});
            Json methods = Json::array();
            for (const Json& row : db.Rows(
                     "SELECT method, COUNT(*) AS count FROM decoy_detections "
                     "WHERE ip_hash = ? AND kind != 'test' GROUP BY method "
                     "ORDER BY count DESC, method", ipHash))
                methods.push_back({{"method", row.value("method", std::string())},
                                   {"count", row.value("count", 0LL)}});
            std::map<std::string, std::int64_t> attackCounts;
            Json recent = Json::array();
            for (const Json& row : db.Rows(
                     "SELECT * FROM decoy_detections WHERE ip_hash = ? AND kind != 'test' "
                     "ORDER BY id DESC", ipHash))
            {
                Json signatures = Json::parse(row.value("attack_signatures", std::string("[]")),
                                              nullptr, false);
                if (signatures.is_discarded() || !signatures.is_array())
                    signatures = Json::array();
                for (const Json& signature : signatures)
                    if (signature.is_string())
                        ++attackCounts[signature.get<std::string>()];
                if (recent.size() < 10)
                {
                    std::optional<std::int64_t> decoyId;
                    if (!IsNullField(row, "decoy_id"))
                        decoyId = row["decoy_id"].get<std::int64_t>();
                    recent.push_back({
                        {"id", row.value("id", 0LL)},
                        {"created_at", row.value("created_at", std::string())},
                        {"decoy_id", decoyId ? Json(*decoyId) : Json(nullptr)},
                        {"decoy_name", row.value("decoy_name", std::string())},
                        {"source", row.value("source", std::string("decoy_link"))},
                        {"kind", row.value("kind", std::string())},
                        {"method", row.value("method", std::string())},
                        {"path", row.value("path", std::string())},
                        {"unified_score", row.value("unified_score", 0LL)},
                        {"threat_category", row.value("threat_category", std::string())},
                        {"attack_signatures", signatures},
                    });
                }
            }
            std::vector<std::pair<std::string, std::int64_t>> ordered(attackCounts.begin(),
                                                                     attackCounts.end());
            std::sort(ordered.begin(), ordered.end(), [](const auto& left, const auto& right) {
                if (left.second != right.second)
                    return left.second > right.second;
                return left.first < right.first;
            });
            Json attackTypes = Json::array();
            for (const auto& [name, count] : ordered)
                attackTypes.push_back({{"attack_type", name}, {"count", count}});
            actor = {
                {"detections", summary.value("count", 0LL)},
                {"first_seen_at", summary.value("first_seen_at", std::string())},
                {"last_seen_at", summary.value("last_seen_at", std::string())},
                {"decoys", decoys},
                {"sources", sources},
                {"methods", methods},
                {"attack_type_distribution", attackTypes},
                {"recent", recent},
            };
        }
    }
    return Ok({{"detection_id", detectionId}, {"ip_hash", ipHash}, {"actor", actor}});
}

ApiResult ListDomains(Database& db, const httplib::Request& request, const Runtime& runtime)
{
    PageParams page;
    std::string error;
    if (!ParsePage(request, 100, page, error))
        return Fail(400, error);
    const Json totalRow = db.One("SELECT COUNT(*) AS count FROM decoy_domains");
    const std::int64_t total = totalRow.is_null() ? 0 : totalRow.value("count", 0LL);
    Json items = Json::array();
    for (const Json& row : db.Rows(
             "SELECT * FROM decoy_domains ORDER BY id DESC LIMIT ? OFFSET ?",
             page.pageSize, static_cast<std::int64_t>(page.page - 1) * page.pageSize))
        items.push_back(DomainJson(row, runtime));
    return Ok(Paged(std::move(items), total, page));
}

ApiResult CreateDomain(Database& db, const Json& body, const Runtime& runtime)
{
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    const std::string now = NowIso();
    std::string error;
    if (!body.contains("domain") || !body["domain"].is_string())
        return Fail(400, "domain is required");
    std::string domain;
    if (!NormalizeDomainName(body["domain"].get<std::string>(), domain, error))
        return Fail(400, error);
    if (!runtime.publicHost.empty() && domain == runtime.publicHost)
        return Fail(400, "domain must be a subdomain, not the site address");
    std::string recordType = "CNAME";
    if (body.contains("record_type") && !body["record_type"].is_null())
    {
        if (!body["record_type"].is_string())
            return Fail(400, "record_type must be A or CNAME");
        recordType = Lower(TrimCopy(body["record_type"].get<std::string>()));
        if (recordType == "a")
            recordType = "A";
        else if (recordType == "cname")
            recordType = "CNAME";
        else
            return Fail(400, "record_type must be A or CNAME");
    }
    if (!db.One("SELECT id FROM decoy_domains WHERE domain = ?", domain).is_null())
        return Fail(409, "Domain already exists");
    const std::string token = RandomHex(16);
    db.Execute(
        "INSERT INTO decoy_domains(domain, record_type, verification_token, verified, "
        "verified_at, created_at) VALUES(?, ?, ?, 0, '', ?)",
        domain, recordType, token, now);
    const Json row = db.One("SELECT * FROM decoy_domains WHERE id = ?", db.LastInsertId());
    return Ok(DomainJson(row, runtime), 201);
}

ApiResult VerifyDomain(Database& db, std::int64_t id, const Json& body, const Runtime& runtime)
{
    const Json row = db.One("SELECT * FROM decoy_domains WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "Domain not found");
    if (row.value("verified", 0LL) != 0)
        return Ok(DomainJson(row, runtime));
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    const std::string domain = row.value("domain", std::string());
    const std::string token = row.value("verification_token", std::string());
    const std::string message =
        "TXT record _klyro." + domain + " must contain " + token;
    const Json value = body.contains("dns_record") ? body["dns_record"] : Json(nullptr);
    if (!value.is_string() || TrimCopy(value.get<std::string>()) != token)
        return Fail(400, message);
    db.Execute("UPDATE decoy_domains SET verified = 1, verified_at = ? WHERE id = ?",
               NowIso(), id);
    const Json updated = db.One("SELECT * FROM decoy_domains WHERE id = ?", id);
    return Ok(DomainJson(updated, runtime));
}

ApiResult DeleteDomain(Database& db, std::int64_t id)
{
    if (db.One("SELECT id FROM decoy_domains WHERE id = ?", id).is_null())
        return Fail(404, "Domain not found");
    db.Execute("DELETE FROM decoy_domains WHERE id = ?", id);
    return Ok({{"deleted", true}});
}

ApiResult ListProperties(Database& db, const httplib::Request& request)
{
    PageParams page;
    std::string error;
    if (!ParsePage(request, 100, page, error))
        return Fail(400, error);
    const Json totalRow = db.One("SELECT COUNT(*) AS count FROM properties");
    const std::int64_t total = totalRow.is_null() ? 0 : totalRow.value("count", 0LL);
    Json items = Json::array();
    for (const Json& row : db.Rows(
             "SELECT id, name, created_at FROM properties ORDER BY id ASC LIMIT ? OFFSET ?",
             page.pageSize, static_cast<std::int64_t>(page.page - 1) * page.pageSize))
        items.push_back({{"id", row["id"]}, {"name", row["name"]},
                         {"created_at", row["created_at"]}});
    return Ok(Paged(std::move(items), total, page));
}

ApiResult CreateProperty(Database& db, const Json& body)
{
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    std::string name;
    std::string error;
    if (!body.contains("name") || !NormalizeName(body["name"], name, error))
        return Fail(400, "name must be a non-empty string of at most 100 characters");
    const std::string now = NowIso();
    db.Execute("INSERT INTO properties(name, created_at) VALUES(?, ?)", name, now);
    const std::int64_t id = db.LastInsertId();
    return Ok({{"id", id}, {"name", name}, {"created_at", now}}, 201);
}

ApiResult ListApiKeys(Database& db, const httplib::Request& request)
{
    PageParams page;
    std::string error;
    if (!ParsePage(request, 100, page, error))
        return Fail(400, error);
    const Json totalRow = db.One("SELECT COUNT(*) AS count FROM api_keys");
    const std::int64_t total = totalRow.is_null() ? 0 : totalRow.value("count", 0LL);
    Json items = Json::array();
    for (const Json& row : db.Rows(
             "SELECT * FROM api_keys ORDER BY id DESC LIMIT ? OFFSET ?",
             page.pageSize, static_cast<std::int64_t>(page.page - 1) * page.pageSize))
        items.push_back(ApiKeyJson(row));
    return Ok(Paged(std::move(items), total, page));
}

ApiResult CreateApiKey(Database& db, const Json& body)
{
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    std::string name;
    std::string error;
    if (!body.contains("name") || !NormalizeName(body["name"], name, error))
        return Fail(400, "name must be a non-empty string of at most 100 characters");
    const std::vector<std::string> allowed = AllowedScopes();
    Json requestedScopes = Json::array();
    if (body.contains("scopes") && !body["scopes"].is_null())
    {
        if (!body["scopes"].is_array() || body["scopes"].empty())
            return Fail(400, "scopes must be a non-empty array");
        for (const Json& item : body["scopes"])
        {
            if (!item.is_string())
                return Fail(400, "scopes must be strings");
            const std::string scope = item.get<std::string>();
            if (std::find(allowed.begin(), allowed.end(), scope) == allowed.end())
                return Fail(400, "Unsupported scope: " + scope);
            if (std::find(requestedScopes.begin(), requestedScopes.end(), scope) ==
                requestedScopes.end())
                requestedScopes.push_back(scope);
        }
    }
    else
    {
        requestedScopes = Json::array({"detections:read", "detections:write"});
    }
    bool needsProperty = false;
    for (const Json& scope : requestedScopes)
    {
        const std::string value = scope.get<std::string>();
        if (value == "decoy-delivery:write" || value == "automation:read")
            needsProperty = true;
    }
    std::optional<std::int64_t> propertyId;
    if (body.contains("property_id") && !body["property_id"].is_null() &&
        !NormalizePropertyId(db, body["property_id"], propertyId, error))
        return Fail(400, error);
    if (needsProperty && !propertyId)
        return Fail(400, "property_id is required for decoy-delivery:write and automation:read");
    std::string expiresAt;
    if (body.contains("expires_in") && !body["expires_in"].is_null())
    {
        std::int64_t days = 0;
        if (!PositiveInt(body["expires_in"], days) || days < 1 || days > 3650)
            return Fail(400, "expires_in must be an integer between 1 and 3650 days");
        expiresAt = IsoMs(NowEpoch() + days * 86400);
    }
    const std::string now = NowIso();
    const std::string token = "sk_live_" + RandomHex(16);
    const std::string prefix = token.substr(0, 16);
    const SqlValue propertyValue = propertyId ? SqlValue(*propertyId) : SqlValue(nullptr);
    db.Execute(
        "INSERT INTO api_keys(name, key_prefix, key_hash, scopes, property_id, expires_at, "
        "revoked_at, last_used_at, created_at) VALUES(?, ?, ?, ?, ?, ?, '', '', ?)",
        name, prefix, Sha256Hex(token), requestedScopes.dump(), propertyValue, expiresAt, now);
    const std::int64_t id = db.LastInsertId();
    Json result = {
        {"id", id},
        {"name", name},
        {"api_key", token},
        {"key_prefix", prefix},
        {"scopes", requestedScopes},
        {"property_id", propertyId ? Json(*propertyId) : Json(nullptr)},
        {"expires_at", expiresAt.empty() ? Json(nullptr) : Json(expiresAt)},
        {"last_used_at", nullptr},
        {"created_at", now},
    };
    return Ok(result, 201);
}

ApiResult RevokeApiKey(Database& db, std::int64_t id)
{
    const Json row = db.One("SELECT id, revoked_at FROM api_keys WHERE id = ?", id);
    if (row.is_null())
        return Fail(404, "API key not found");
    if (row.value("revoked_at", std::string()).empty())
        db.Execute("UPDATE api_keys SET revoked_at = ? WHERE id = ?", NowIso(), id);
    return Ok({{"revoked", true}});
}

ApiResult IngestDeliveries(Database& db, const httplib::Request& request)
{
    int status = 401;
    std::string message = "Invalid API key";
    const auto key =
        AuthenticateApiKey(db, request, "decoy-delivery:write", true, status, message);
    if (!key)
        return Fail(status, message);
    const std::int64_t keyPropertyId = *key->propertyId;
    if (request.body.size() > kDeliveryBatchBytes)
        return Fail(413, "batch too large");
    if (request.body.empty())
        return Fail(400, "Invalid JSON body");
    const Json body = Json::parse(request.body, nullptr, false);
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    const std::string nowIso = NowIso();
    const std::int64_t nowEpoch = NowEpoch();
    const std::string today = DayOf(nowEpoch);
    const std::string windowStartDay = AddDaysToDay(today, -kRetentionDays + 1);
    const std::string nextDay = AddDaysToDay(today, 1);
    const std::string dedupeCutoff = IsoMs(nowEpoch - kDedupeSeconds);

    std::string reporterId = "unnamed";
    if (body.contains("reporter_id"))
    {
        if (!body["reporter_id"].is_string() ||
            !ValidOpaqueToken(body["reporter_id"].get<std::string>(), 1, 64))
            return Fail(400, "Invalid reporter_id");
        reporterId = body["reporter_id"].get<std::string>();
    }
    std::vector<std::string> coverage{"origin_responses_only"};
    if (body.contains("coverage"))
    {
        if (!body["coverage"].is_array() || body["coverage"].empty() ||
            body["coverage"].size() > 2)
            return Fail(400, "Invalid coverage");
        coverage.clear();
        for (const Json& item : body["coverage"])
        {
            if (!item.is_string())
                return Fail(400, "Invalid coverage");
            const std::string value = item.get<std::string>();
            if (value != "origin_responses_only" && value != "cache_serving_point")
                return Fail(400, "Invalid coverage");
            if (std::find(coverage.begin(), coverage.end(), value) == coverage.end())
                coverage.push_back(value);
        }
    }
    const std::string coverageJson = Json(coverage).dump();

    struct Event
    {
        std::int64_t decoyId = 0;
        std::string eventId;
        std::string deliveryId;
        std::string occurredAt;
        std::string bucketDay;
        bool duplicate = false;
    };
    std::vector<Event> events;
    if (body.contains("events"))
    {
        if (!body["events"].is_array())
            return Fail(400, "events must be an array");
        for (const Json& item : body["events"])
        {
            if (!item.is_object())
                return Fail(400, "Invalid event");
            Event event;
            if (!item.contains("id") || !item["id"].is_string() ||
                !ValidOpaqueToken(item["id"].get<std::string>(), 8, 64))
                return Fail(400, "Invalid event id");
            event.eventId = item["id"].get<std::string>();
            if (!item.contains("decoy_id") || !PositiveInt(item["decoy_id"], event.decoyId) ||
                event.decoyId <= 0)
                return Fail(400, "Invalid decoy_id");
            event.deliveryId = event.eventId;
            if (item.contains("delivery_id") && !item["delivery_id"].is_null())
            {
                if (!item["delivery_id"].is_string() ||
                    !ValidOpaqueToken(item["delivery_id"].get<std::string>(), 8, 64))
                    return Fail(400, "Invalid delivery_id");
                event.deliveryId = item["delivery_id"].get<std::string>();
            }
            event.occurredAt = nowIso;
            event.bucketDay = today;
            if (item.contains("occurred_at") && !item["occurred_at"].is_null())
            {
                std::int64_t epoch = 0;
                std::string normalized;
                if (!item["occurred_at"].is_string() ||
                    !ParseIsoTimestamp(item["occurred_at"].get<std::string>(), false, epoch,
                                       normalized))
                    return Fail(400, "Invalid occurred_at");
                event.occurredAt = normalized;
                event.bucketDay = normalized.substr(0, 10);
            }
            if (event.bucketDay < windowStartDay || event.bucketDay > nextDay)
                return Fail(400, "stale receipt");
            events.push_back(std::move(event));
        }
    }
    struct Checkpoint
    {
        std::string checkpointId;
        std::int64_t offered = 0;
        std::int64_t droppedOverflow = 0;
        std::int64_t droppedStale = 0;
        std::int64_t failedFlushes = 0;
        bool duplicate = false;
    };
    std::vector<Checkpoint> checkpoints;
    if (body.contains("checkpoints"))
    {
        if (!body["checkpoints"].is_array())
            return Fail(400, "checkpoints must be an array");
        for (const Json& item : body["checkpoints"])
        {
            if (!item.is_object() || !item.contains("id") || !item["id"].is_string() ||
                !ValidOpaqueToken(item["id"].get<std::string>(), 8, 64))
                return Fail(400, "Invalid checkpoint id");
            Checkpoint checkpoint;
            checkpoint.checkpointId = item["id"].get<std::string>();
            auto readCount = [&](const char* field, std::int64_t& target) -> bool
            {
                if (!item.contains(field) || item[field].is_null())
                    return true;
                std::int64_t value = 0;
                if (!PositiveInt(item[field], value) || value < 0 || value > 1000000000000LL)
                    return false;
                target = value;
                return true;
            };
            if (!readCount("offered", checkpoint.offered) ||
                !readCount("dropped_overflow", checkpoint.droppedOverflow) ||
                !readCount("dropped_stale", checkpoint.droppedStale) ||
                !readCount("failed_flushes", checkpoint.failedFlushes))
                return Fail(400, "Invalid checkpoint counts");
            checkpoints.push_back(std::move(checkpoint));
        }
    }
    if (events.empty() && checkpoints.empty())
        return Fail(400, "no events or checkpoints");
    if (events.size() + checkpoints.size() > 100)
        return Fail(400, "batch exceeds 100 items");

    for (const Event& event : events)
    {
        const Json decoy = db.One("SELECT property_id FROM decoys WHERE id = ?", event.decoyId);
        if (decoy.is_null() || IsNullField(decoy, "property_id") ||
            decoy["property_id"].get<std::int64_t>() != keyPropertyId)
            return Fail(403, "decoy is not assigned to this property");
    }

    std::int64_t newEvents = 0, duplicateEvents = 0;
    std::set<std::string> seenEvents;
    for (Event& event : events)
    {
        const std::string batchKey = std::to_string(event.decoyId) + ":" + event.eventId;
        if (seenEvents.contains(batchKey))
        {
            event.duplicate = true;
            ++duplicateEvents;
            continue;
        }
        seenEvents.insert(batchKey);
        const Json existing = db.One(
            "SELECT id FROM decoy_delivery_events WHERE decoy_id = ? AND event_id = ? "
            "AND received_at >= ? LIMIT 1", event.decoyId, event.eventId, dedupeCutoff);
        if (!existing.is_null())
        {
            event.duplicate = true;
            ++duplicateEvents;
        }
        else
        {
            ++newEvents;
        }
    }
    std::int64_t newCheckpoints = 0, duplicateCheckpoints = 0;
    std::set<std::string> seenCheckpoints;
    for (Checkpoint& checkpoint : checkpoints)
    {
        if (seenCheckpoints.contains(checkpoint.checkpointId))
        {
            checkpoint.duplicate = true;
            ++duplicateCheckpoints;
            continue;
        }
        seenCheckpoints.insert(checkpoint.checkpointId);
        const Json existing = db.One(
            "SELECT id FROM decoy_producer_checkpoints WHERE property_id = ? "
            "AND checkpoint_id = ? AND received_at >= ? LIMIT 1",
            keyPropertyId, checkpoint.checkpointId, dedupeCutoff);
        if (!existing.is_null())
        {
            checkpoint.duplicate = true;
            ++duplicateCheckpoints;
        }
        else
        {
            ++newCheckpoints;
        }
    }

    const std::string minuteCutoff = IsoMs(nowEpoch - 60);
    const std::string todayStart = DayStartIso(today);
    const std::string tomorrowStart = DayStartIso(nextDay);
    if (newEvents > 0)
    {
        const Json minuteRow = db.One(
            "SELECT COUNT(*) AS count FROM decoy_delivery_events "
            "WHERE property_id = ? AND received_at >= ?", keyPropertyId, minuteCutoff);
        const Json dayRow = db.One(
            "SELECT COUNT(*) AS count FROM decoy_delivery_events "
            "WHERE property_id = ? AND received_at >= ? AND received_at < ?",
            keyPropertyId, todayStart, tomorrowStart);
        if (minuteRow.value("count", 0LL) + newEvents > kReceiptsPerMinute ||
            dayRow.value("count", 0LL) + newEvents > kReceiptsPerDay)
        {
            IncrementTally(db, keyPropertyId, today, "receipt");
            return Fail(429, "receipt rate limit exceeded");
        }
    }
    if (newCheckpoints > 0)
    {
        const Json minuteRow = db.One(
            "SELECT COUNT(*) AS count FROM decoy_producer_checkpoints "
            "WHERE property_id = ? AND received_at >= ?", keyPropertyId, minuteCutoff);
        const Json dayRow = db.One(
            "SELECT COUNT(*) AS count FROM decoy_producer_checkpoints "
            "WHERE property_id = ? AND received_at >= ? AND received_at < ?",
            keyPropertyId, todayStart, tomorrowStart);
        if (minuteRow.value("count", 0LL) + newCheckpoints > kCheckpointsPerMinute ||
            dayRow.value("count", 0LL) + newCheckpoints > kCheckpointsPerDay)
        {
            IncrementTally(db, keyPropertyId, today, "checkpoint");
            return Fail(429, "checkpoint rate limit exceeded");
        }
    }

    for (const Event& event : events)
    {
        if (event.duplicate)
            continue;
        db.Execute(
            "INSERT INTO decoy_delivery_events(decoy_id, property_id, event_id, delivery_id, "
            "reporter_id, coverage, occurred_at, bucket_day, received_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
            event.decoyId, keyPropertyId, event.eventId, event.deliveryId, reporterId,
            coverageJson, event.occurredAt, event.bucketDay, nowIso);
        db.Execute(
            "INSERT INTO decoy_delivery_buckets(decoy_id, property_id, bucket_day, receipts) "
            "VALUES(?, ?, ?, 1) ON CONFLICT(decoy_id, bucket_day) "
            "DO UPDATE SET receipts = receipts + 1",
            event.decoyId, keyPropertyId, event.bucketDay);
    }
    for (const Checkpoint& checkpoint : checkpoints)
    {
        if (checkpoint.duplicate)
            continue;
        db.Execute(
            "INSERT INTO decoy_producer_checkpoints(property_id, checkpoint_id, reporter_id, "
            "offered, dropped_overflow, dropped_stale, failed_flushes, received_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
            keyPropertyId, checkpoint.checkpointId, reporterId, checkpoint.offered,
            checkpoint.droppedOverflow, checkpoint.droppedStale, checkpoint.failedFlushes,
            nowIso);
    }

    const std::string retentionCutoff = IsoMs(nowEpoch - kRetentionDays * 86400);
    db.Execute(
        "DELETE FROM decoy_delivery_events WHERE id IN (SELECT id FROM decoy_delivery_events "
        "WHERE received_at < ? LIMIT 500)", retentionCutoff);
    db.Execute("DELETE FROM decoy_delivery_buckets WHERE bucket_day < ?", windowStartDay);
    db.Execute(
        "DELETE FROM decoy_producer_checkpoints WHERE id IN (SELECT id FROM "
        "decoy_producer_checkpoints WHERE received_at < ? LIMIT 500)", retentionCutoff);
    db.Execute("DELETE FROM decoy_rejection_tallies WHERE day < ?", windowStartDay);

    return Ok({
        {"events_accepted", newEvents},
        {"events_deduplicated", duplicateEvents},
        {"checkpoints_accepted", newCheckpoints},
        {"checkpoints_deduplicated", duplicateCheckpoints},
    });
}

static bool ParseDetectionTime(const std::string& raw, std::int64_t& epoch)
{
    const std::string text = TrimCopy(raw);
    if (text.empty())
        return false;
    std::string normalized;
    return ParseIsoTimestamp(text, false, epoch, normalized);
}

ApiResult KeyValidate(Database& db, const httplib::Request& request)
{
    int status = 401;
    std::string message = "Invalid API key";
    const auto key = AuthenticateApiKey(db, request, "", false, status, message);
    if (!key)
        return Fail(status, message);
    Json scopes = Json::array();
    for (const std::string& scope : key->scopes)
        scopes.push_back(scope);
    Json property = nullptr;
    if (key->propertyId)
    {
        const Json row = db.One("SELECT id, name FROM properties WHERE id = ?", *key->propertyId);
        if (!row.is_null())
            property = {{"id", row["id"]}, {"name", row["name"]}};
    }
    const Json row = db.One("SELECT created_at FROM api_keys WHERE id = ?", key->id);
    return Ok({
        {"valid", true},
        {"key_id", key->id},
        {"name", key->name},
        {"scopes", scopes},
        {"property_id", key->propertyId ? Json(*key->propertyId) : Json(nullptr)},
        {"property", property},
        {"expires_at", key->expiresAt.empty() ? Json(nullptr) : Json(key->expiresAt)},
        {"last_used_at", key->lastUsedAt},
        {"created_at", row.is_null() ? std::string() : row.value("created_at", std::string())},
    });
}

ApiResult KeySubmitDetection(Database& db, const httplib::Request& request)
{
    int status = 401;
    std::string message = "Invalid API key";
    const auto key = AuthenticateApiKey(db, request, "detections:write", false, status, message);
    if (!key)
        return Fail(status, message);
    const Json body = ReadJsonBody(request);
    if (!body.is_object())
        return Fail(400, "Invalid JSON body");
    if (!body.contains("source") || !body["source"].is_string())
        return Fail(400, "source is required");
    const std::string source = Lower(TrimCopy(body["source"].get<std::string>()));
    if (!ValidSourceToken(source) || source == "decoy_link" || source == "endpoint")
        return Fail(400, "source must be 1-32 letters, digits, '-', '_', or '.' and not a built-in source");
    std::string method = "GET";
    if (body.contains("request_method") && !body["request_method"].is_null())
    {
        if (!body["request_method"].is_string())
            return Fail(400, "request_method must be GET, POST, PUT, DELETE, PATCH, HEAD, or OPTIONS");
        const std::string rawMethod = Lower(TrimCopy(body["request_method"].get<std::string>()));
        if (rawMethod != "get" && rawMethod != "post" && rawMethod != "put" &&
            rawMethod != "delete" && rawMethod != "patch" && rawMethod != "head" &&
            rawMethod != "options")
            return Fail(400, "request_method must be GET, POST, PUT, DELETE, PATCH, HEAD, or OPTIONS");
        method = rawMethod;
        std::transform(method.begin(), method.end(), method.begin(),
                       [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
    }
    std::string error;
    std::string path = "/";
    if (body.contains("path") && !body["path"].is_null() &&
        !NormalizePath(body["path"], path, error))
        return Fail(400, error);
    std::string userAgent;
    if (body.contains("user_agent") && !body["user_agent"].is_null())
    {
        if (!body["user_agent"].is_string() ||
            !ValidText(body["user_agent"].get<std::string>(), 512, true, true))
            return Fail(400, "user_agent must be a single-line string of at most 512 characters");
        userAgent = CleanText(body["user_agent"].get<std::string>(), 512);
    }
    std::int64_t score = 0;
    if (body.contains("score") || body.contains("threat_score"))
    {
        const Json& value = body.contains("score") ? body["score"] : body["threat_score"];
        if (!PositiveInt(value, score) || score < 0 || score > 100)
            return Fail(400, "score must be an integer between 0 and 100");
    }
    std::string category;
    if (body.contains("threat_category") && !body["threat_category"].is_null())
    {
        if (!body["threat_category"].is_string())
            return Fail(400, "threat_category must be attacker, bot, scanner, crawler, scraper, legitimate, or empty");
        category = Lower(TrimCopy(body["threat_category"].get<std::string>()));
        if (!category.empty() && category != "attacker" && category != "bot" &&
            category != "scanner" && category != "crawler" && category != "scraper" &&
            category != "legitimate")
            return Fail(400, "threat_category must be attacker, bot, scanner, crawler, scraper, legitimate, or empty");
    }
    std::string metadata;
    if (body.contains("metadata") && !body["metadata"].is_null())
    {
        metadata = body["metadata"].dump();
        if (metadata.size() > 4096)
            return Fail(400, "metadata is too large");
    }
    const std::string now = NowIso();
    const SqlValue propertyValue = key->propertyId ? SqlValue(*key->propertyId) : SqlValue(nullptr);
    db.Execute(
        "INSERT INTO decoy_detections(decoy_id, decoy_name, kind, arrival, delivery_id, "
        "ip_hash, user_agent, method, path, host, created_at, property_id, source, metadata, "
        "unified_score, threat_category) VALUES(NULL, '', 'sensor', '', '', ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?)",
        Sha256Hex("klyro-api-detect:" + request.remote_addr), userAgent, method, path, now,
        propertyValue, source, metadata, score, category);
    const std::int64_t id = db.LastInsertId();
    return Ok({
        {"id", id},
        {"accepted", true},
        {"source", source},
        {"unified_score", score},
        {"threat_category", category},
        {"property_id", key->propertyId ? Json(*key->propertyId) : Json(nullptr)},
        {"created_at", now},
    }, 201);
}

ApiResult KeyListDetections(Database& db, const httplib::Request& request, bool automation,
                            const Runtime& runtime)
{
    int status = 401;
    std::string message = "Invalid API key";
    const auto key = AuthenticateApiKey(db, request,
                                        automation ? "automation:read" : "detections:read",
                                        automation, status, message);
    if (!key)
        return Fail(status, message);
    const std::int64_t nowEpoch = NowEpoch();
    std::int64_t untilEpoch = nowEpoch;
    std::int64_t sinceEpoch = nowEpoch - 86400;
    if (request.has_param("until") && !request.get_param_value("until").empty() &&
        !ParseDetectionTime(request.get_param_value("until"), untilEpoch))
        return Fail(400, "until must be an ISO 8601 timestamp");
    if (request.has_param("since") && !request.get_param_value("since").empty() &&
        !ParseDetectionTime(request.get_param_value("since"), sinceEpoch))
        return Fail(400, "since must be an ISO 8601 timestamp");
    if (sinceEpoch > untilEpoch)
        return Fail(400, "since must be earlier than until");
    if (untilEpoch - sinceEpoch > 31 * 86400)
        return Fail(400, "since and until cannot span more than 31 days");
    const int maxLimit = automation ? 50 : 100;
    int limit = automation ? 20 : 50;
    if (request.has_param("limit") && !request.get_param_value("limit").empty())
    {
        const std::string raw = TrimCopy(request.get_param_value("limit"));
        if (raw.empty() || raw.size() > 4 || !DigitsAt(raw, 0, raw.size()))
            return Fail(400, "limit must be an integer between 1 and " + std::to_string(maxLimit));
        limit = std::atoi(raw.c_str());
        if (limit < 1 || limit > maxLimit)
            return Fail(400, "limit must be an integer between 1 and " + std::to_string(maxLimit));
    }
    std::optional<std::int64_t> minScore;
    if (request.has_param("min_score") && !request.get_param_value("min_score").empty())
    {
        const std::string raw = TrimCopy(request.get_param_value("min_score"));
        if (raw.empty() || raw.size() > 3 || !DigitsAt(raw, 0, raw.size()) ||
            std::atoi(raw.c_str()) > 100)
            return Fail(400, "min_score must be an integer between 0 and 100");
        minScore = std::atoi(raw.c_str());
    }
    std::string sourceFilter;
    if (request.has_param("source") && !request.get_param_value("source").empty())
    {
        sourceFilter = Lower(TrimCopy(request.get_param_value("source")));
        if (!ValidSourceToken(sourceFilter))
            return Fail(400, "Invalid source");
    }
    bool includeTests = false;
    if (request.has_param("include_tests"))
    {
        const std::string raw = Lower(TrimCopy(request.get_param_value("include_tests")));
        if (raw == "true" || raw == "1")
            includeTests = true;
        else if (raw == "false" || raw == "0" || raw.empty())
            includeTests = false;
        else
            return Fail(400, "include_tests must be true or false");
    }
    std::optional<std::int64_t> cursor;
    if (request.has_param("cursor") && !request.get_param_value("cursor").empty())
    {
        std::int64_t parsed = 0;
        if (!ParseId(TrimCopy(request.get_param_value("cursor")), parsed))
            return Fail(400, "cursor is invalid");
        cursor = parsed;
    }
    std::string where = " WHERE created_at >= ? AND created_at < ?";
    std::vector<SqlValue> values{IsoMs(sinceEpoch), IsoMs(untilEpoch + 1)};
    if (!includeTests)
        where += " AND kind != 'test'";
    if (key->propertyId)
    {
        where += " AND property_id = ?";
        values.push_back(*key->propertyId);
    }
    if (sourceFilter == "sensor")
        where += " AND source NOT IN ('decoy_link', 'endpoint')";
    else if (!sourceFilter.empty())
    {
        where += " AND source = ?";
        values.push_back(sourceFilter);
    }
    if (minScore)
    {
        where += " AND unified_score >= ?";
        values.push_back(*minScore);
    }
    if (cursor)
    {
        where += " AND id < ?";
        values.push_back(*cursor);
    }
    std::vector<SqlValue> queryValues = values;
    queryValues.push_back(static_cast<std::int64_t>(limit + 1));
    Json detections = Json::array();
    bool hasMore = false;
    std::int64_t lastId = 0;
    for (const Json& row : db.RowsBound(
             "SELECT * FROM decoy_detections" + where + " ORDER BY id DESC LIMIT ?",
             queryValues))
    {
        if (static_cast<int>(detections.size()) >= limit)
        {
            hasMore = true;
            break;
        }
        detections.push_back(DetectionJson(row));
        lastId = row.value("id", 0LL);
    }
    Json result = {
        {"property_id", key->propertyId ? Json(*key->propertyId) : Json(nullptr)},
        {"since", IsoMs(sinceEpoch)},
        {"until", IsoMs(untilEpoch)},
        {"detections", detections},
        {"has_more", hasMore},
        {"next_cursor", hasMore && lastId > 0 ? Json(lastId) : Json(nullptr)},
    };
    if (automation)
        result["app_url"] = runtime.publicHost.empty()
            ? "/admin/detections"
            : "https://" + runtime.publicHost + "/admin/detections";
    return Ok(result);
}

ApiResult KeyConnection(Database& db, const httplib::Request& request, const Runtime& runtime)
{
    int status = 401;
    std::string message = "Invalid API key";
    const auto key = AuthenticateApiKey(db, request, "automation:read", true, status, message);
    if (!key)
        return Fail(status, message);
    const Json propertyRow =
        db.One("SELECT id, name FROM properties WHERE id = ?", *key->propertyId);
    return Ok({
        {"property_id", *key->propertyId},
        {"property_name", propertyRow.is_null()
             ? std::string() : propertyRow.value("name", std::string())},
        {"app_url", runtime.publicHost.empty()
             ? "/admin/detections"
             : "https://" + runtime.publicHost + "/admin/detections"},
        {"now", NowIso()},
        {"api_version", "v1"},
    });
}

ApiResult KeyListDomains(Database& db, const httplib::Request& request, const Runtime& runtime)
{
    int status = 401;
    std::string message = "Invalid API key";
    const auto key = AuthenticateApiKey(db, request, "domains:read", false, status, message);
    if (!key)
        return Fail(status, message);
    return ListDomains(db, request, runtime);
}

ApiResult KeyCreateDomain(Database& db, const httplib::Request& request, const Runtime& runtime)
{
    int status = 401;
    std::string message = "Invalid API key";
    const auto key = AuthenticateApiKey(db, request, "domains:write", false, status, message);
    if (!key)
        return Fail(status, message);
    return CreateDomain(db, ReadJsonBody(request), runtime);
}

ApiResult KeyVerifyDomain(Database& db, const httplib::Request& request, std::int64_t id,
                          const Runtime& runtime)
{
    int status = 401;
    std::string message = "Invalid API key";
    const auto key = AuthenticateApiKey(db, request, "domains:write", false, status, message);
    if (!key)
        return Fail(status, message);
    return VerifyDomain(db, id, ReadJsonBody(request), runtime);
}

ApiResult KeyDeleteDomain(Database& db, const httplib::Request& request, std::int64_t id)
{
    int status = 401;
    std::string message = "Invalid API key";
    const auto key = AuthenticateApiKey(db, request, "domains:write", false, status, message);
    if (!key)
        return Fail(status, message);
    return DeleteDomain(db, id);
}
}
