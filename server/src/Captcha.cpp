#include "Captcha.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <iomanip>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace Captcha
{
namespace
{
using Json = nlohmann::json;

constexpr const char* kTokenPrefix = "klyro_ct";
constexpr long long kTokenTtlSeconds = 300;
constexpr long long kChallengeTtlMs = 300000;
constexpr int kMaxChallenges = 20000;
constexpr long long kMaxSignalBytes = 65536;
constexpr size_t kMaxVerdicts = 2500;

struct Settings
{
    bool enabled = true;
    std::string mode = "checkbox";
    bool protectSignup = true;
    bool protectLogin = true;
    int difficulty = 4;
    int minAgeMs = 1200;
    double threshold = 0.5;
    std::string siteKey = "klyro-web";
    std::string signingSecret;
    std::string verifySecret;
    std::string updatedAt;
};

struct Flag
{
    std::string id;
    std::string category;
    double weight = 0.0;
    std::string text;
};

struct TokenCheck
{
    bool valid = false;
    std::string reason;
    Json payload = Json::object();
};

std::int64_t NowMillis()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::int64_t NowSeconds()
{
    return NowMillis() / 1000;
}

std::string IsoFromSeconds(std::int64_t seconds)
{
    const std::time_t value = static_cast<std::time_t>(seconds);
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &value);
#else
    gmtime_r(&value, &utc);
#endif
    std::ostringstream result;
    result << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S") << ".000Z";
    return result.str();
}

std::string NowIso()
{
    using namespace std::chrono;
    const auto now = system_clock::now();
    const auto seconds = system_clock::to_time_t(now);
    const auto millis = duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000;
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

std::string IsoAfterSeconds(long long seconds)
{
    return IsoFromSeconds(NowSeconds() + seconds);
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

std::string RandomHex(size_t bytes = 16)
{
    std::vector<unsigned char> data(bytes);
    if (RAND_bytes(data.data(), static_cast<int>(data.size())) != 1)
        throw std::runtime_error("Cryptographic random generation failed");
    return Hex(data.data(), data.size());
}

std::string Sha256(std::string_view value)
{
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(), digest.data());
    return Hex(digest.data(), digest.size());
}

std::string HmacRaw(std::string_view secret, std::string_view value)
{
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    if (!HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
              reinterpret_cast<const unsigned char*>(value.data()), value.size(),
              digest.data(), &length))
        throw std::runtime_error("HMAC generation failed");
    return std::string(reinterpret_cast<const char*>(digest.data()), length);
}

std::string HmacSha256(std::string_view secret, std::string_view value)
{
    const std::string raw = HmacRaw(secret, value);
    return Hex(reinterpret_cast<const unsigned char*>(raw.data()), raw.size());
}

bool ConstantTimeEquals(std::string_view left, std::string_view right)
{
    if (left.size() != right.size())
        return false;
    unsigned char difference = 0;
    for (size_t i = 0; i < left.size(); ++i)
        difference |= static_cast<unsigned char>(left[i] ^ right[i]);
    return difference == 0;
}

std::string Base64UrlEncode(std::string_view input)
{
    static constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((input.size() + 2) / 3 * 4);
    size_t index = 0;
    while (index + 3 <= input.size())
    {
        const unsigned int value =
            (static_cast<unsigned int>(static_cast<unsigned char>(input[index])) << 16) |
            (static_cast<unsigned int>(static_cast<unsigned char>(input[index + 1])) << 8) |
            static_cast<unsigned int>(static_cast<unsigned char>(input[index + 2]));
        out.push_back(table[(value >> 18) & 63]);
        out.push_back(table[(value >> 12) & 63]);
        out.push_back(table[(value >> 6) & 63]);
        out.push_back(table[value & 63]);
        index += 3;
    }
    const size_t remaining = input.size() - index;
    if (remaining == 1)
    {
        const unsigned int value =
            static_cast<unsigned int>(static_cast<unsigned char>(input[index])) << 16;
        out.push_back(table[(value >> 18) & 63]);
        out.push_back(table[(value >> 12) & 63]);
    }
    else if (remaining == 2)
    {
        const unsigned int value =
            (static_cast<unsigned int>(static_cast<unsigned char>(input[index])) << 16) |
            (static_cast<unsigned int>(static_cast<unsigned char>(input[index + 1])) << 8);
        out.push_back(table[(value >> 18) & 63]);
        out.push_back(table[(value >> 12) & 63]);
        out.push_back(table[(value >> 6) & 63]);
    }
    return out;
}

bool Base64UrlDecode(std::string_view input, std::string& output)
{
    auto decode = [](unsigned char ch) -> int
    {
        if (ch >= 'A' && ch <= 'Z') return ch - 'A';
        if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
        if (ch >= '0' && ch <= '9') return ch - '0' + 52;
        if (ch == '-') return 62;
        if (ch == '_') return 63;
        return -1;
    };
    output.clear();
    if (input.size() % 4 == 1)
        return false;
    unsigned int buffer = 0;
    int bits = 0;
    for (unsigned char ch : input)
    {
        const int value = decode(ch);
        if (value < 0)
            return false;
        buffer = (buffer << 6) | static_cast<unsigned int>(value);
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            output.push_back(static_cast<char>((buffer >> bits) & 0xff));
        }
    }
    return true;
}

std::string FormDecode(std::string_view value)
{
    std::string out;
    out.reserve(value.size());
    for (size_t i = 0; i < value.size(); ++i)
    {
        const char ch = value[i];
        if (ch == '+')
            out.push_back(' ');
        else if (ch == '%' && i + 2 < value.size())
        {
            auto digit = [](char c) -> int
            {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            const int high = digit(value[i + 1]);
            const int low = digit(value[i + 2]);
            if (high >= 0 && low >= 0)
            {
                out.push_back(static_cast<char>((high << 4) | low));
                i += 2;
            }
            else
                out.push_back(ch);
        }
        else
            out.push_back(ch);
    }
    return out;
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

const Json& Field(const Json& object, const char* key)
{
    static const Json nullValue;
    if (!object.is_object())
        return nullValue;
    const auto it = object.find(key);
    return it == object.end() ? nullValue : *it;
}

std::string StringField(const Json& object, const char* key, const std::string& fallback = "")
{
    const Json& value = Field(object, key);
    return value.is_string() ? value.get<std::string>() : fallback;
}

bool BoolField(const Json& object, const char* key, bool fallback = false)
{
    const Json& value = Field(object, key);
    return value.is_boolean() ? value.get<bool>() : fallback;
}

std::optional<double> NumberField(const Json& object, const char* key)
{
    const Json& value = Field(object, key);
    if (value.is_number())
        return value.get<double>();
    return std::nullopt;
}

std::optional<long long> IntField(const Json& object, const char* key)
{
    const Json& value = Field(object, key);
    if (value.is_number_integer())
        return static_cast<long long>(value.get<std::int64_t>());
    if (value.is_number_unsigned())
        return static_cast<long long>(value.get<std::uint64_t>());
    if (value.is_string())
    {
        const std::string text = value.get<std::string>();
        if (text.empty() || text.size() > 20)
            return std::nullopt;
        try
        {
            size_t consumed = 0;
            const long long parsed = std::stoll(text, &consumed);
            if (consumed == text.size())
                return parsed;
        }
        catch (...)
        {
            return std::nullopt;
        }
    }
    return std::nullopt;
}

double Round4(double value)
{
    return std::round(value * 10000.0) / 10000.0;
}

Settings LoadSettings(Database& db)
{
    Settings settings;
    const Json row = db.One(
        "SELECT enabled, mode, protect_signup, protect_login, difficulty, min_age_ms, "
        "threshold, site_key, signing_secret, verify_secret, updated_at "
        "FROM captcha_settings WHERE id = 1");
    if (row.is_null())
    {
        settings.signingSecret = Sha256("klyro-captcha-fallback-signing");
        settings.verifySecret = Sha256("klyro-captcha-fallback-verify");
        return settings;
    }
    settings.enabled = row.value("enabled", 1) != 0;
    settings.mode = row.value("mode", std::string("checkbox")) == "invisible" ? "invisible" : "checkbox";
    settings.protectSignup = row.value("protect_signup", 1) != 0;
    settings.protectLogin = row.value("protect_login", 1) != 0;
    settings.difficulty = std::clamp(static_cast<int>(row.value("difficulty", 4LL)), 2, 6);
    settings.minAgeMs = std::clamp(static_cast<int>(row.value("min_age_ms", 1200LL)), 0, 15000);
    settings.threshold = std::clamp(row.value("threshold", 0.5), 0.05, 0.95);
    settings.siteKey = row.value("site_key", std::string("klyro-web"));
    settings.signingSecret = row.value("signing_secret", std::string(""));
    settings.verifySecret = row.value("verify_secret", std::string(""));
    settings.updatedAt = row.value("updated_at", std::string(""));
    if (settings.signingSecret.empty())
        settings.signingSecret = Sha256("klyro-captcha-fallback-signing");
    if (settings.verifySecret.empty())
        settings.verifySecret = Sha256("klyro-captcha-fallback-verify");
    return settings;
}

bool AllowRate(Database& db, const std::string& key, int limit, int windowSeconds)
{
    const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    const auto start = now - (now % windowSeconds);
    const Json row = db.One("SELECT count, window_start FROM rate_limits WHERE key = ?", key);
    if (row.is_null() || row.value("window_start", 0LL) != start)
    {
        db.Execute("INSERT INTO rate_limits(key, window_start, count) VALUES(?, ?, 1) "
                   "ON CONFLICT(key) DO UPDATE SET window_start = excluded.window_start, count = 1",
                   key, start);
        return true;
    }
    if (row.value("count", 0LL) >= limit)
        return false;
    db.Execute("UPDATE rate_limits SET count = count + 1 WHERE key = ?", key);
    return true;
}

std::string IpHash(const std::string& signingSecret, const std::string& ip)
{
    return HmacSha256(signingSecret, "captcha-ip:" + ip);
}

std::string PowReasonText(const std::string& reason)
{
    if (reason == "signals_required") return "Signals are required for verification";
    if (reason == "signals_mismatch") return "Signals do not match the proof of work commitment";
    if (reason == "challenge_not_found") return "Unknown or expired challenge";
    if (reason == "challenge_expired") return "Challenge expired";
    if (reason == "challenge_already_used") return "Challenge was already submitted";
    if (reason == "challenge_nonce_mismatch") return "Challenge nonce mismatch";
    if (reason == "site_key_mismatch") return "Site key mismatch";
    if (reason == "challenge_network_mismatch") return "Challenge was issued to another address";
    if (reason == "challenge_too_new") return "Challenge was submitted before the required delay";
    if (reason == "pow_not_satisfied") return "Proof of work was not satisfied";
    return "Proof of work failed";
}

Json FlagsJson(const std::vector<Flag>& flags)
{
    Json result = Json::array();
    for (const Flag& flag : flags)
        result.push_back({{"id", flag.id}, {"category", flag.category},
                          {"weight", Round4(flag.weight)}, {"reason", flag.text}});
    return result;
}

void PruneVerdicts(Database& db)
{
    db.Execute("DELETE FROM captcha_verdicts WHERE id < "
               "(SELECT COALESCE(MAX(id), 0) - ? FROM captcha_verdicts)",
               static_cast<long long>(kMaxVerdicts));
}

void RecordVerdict(Database& db, const std::string& action, const std::string& mode,
                   double score, bool passed, const std::string& reason,
                   const Json& reasons, const std::string& ipHash)
{
    db.Execute("INSERT INTO captcha_verdicts(action, mode, score, passed, reason, reasons, ip_hash, created_at) "
               "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
               action, mode, Round4(score), passed ? 1 : 0, reason, reasons.dump(),
               ipHash, NowIso());
    PruneVerdicts(db);
}

int RecentFailureCount(Database& db, const std::string& ipHash)
{
    const Json row = db.One(
        "SELECT COUNT(*) AS count FROM captcha_verdicts "
        "WHERE ip_hash = ? AND passed = 0 AND created_at >= ?",
        ipHash, IsoAfterSeconds(-600));
    return static_cast<int>(row.value("count", 0LL));
}

struct IssuedToken
{
    std::string token;
    long long expiresAtMs = 0;
};

IssuedToken IssueToken(const Settings& settings, const std::string& siteKey,
                       const std::string& hostname, const std::string& action,
                       double score, const std::string& cdata, const std::string& ip)
{
    const std::int64_t now = NowSeconds();
    const Json payload = {
        {"jti", RandomHex(16)},
        {"site_key", siteKey},
        {"hostname", hostname},
        {"action", action},
        {"score", Round4(score)},
        {"cdata", cdata},
        {"ip", IpHash(settings.signingSecret, ip)},
        {"iat", now},
        {"exp", now + kTokenTtlSeconds},
    };
    const std::string encoded = Base64UrlEncode(payload.dump());
    const std::string signature = Base64UrlEncode(HmacRaw(settings.signingSecret, encoded));
    IssuedToken issued;
    issued.token = std::string(kTokenPrefix) + "." + encoded + "." + signature;
    issued.expiresAtMs = (now + kTokenTtlSeconds) * 1000;
    return issued;
}

TokenCheck InspectToken(Database& db, const Settings& settings, const std::string& token,
                        const std::string& requiredAction, const std::string& requiredHostname,
                        const std::string& ip, bool consume)
{
    TokenCheck result;
    if (token.empty() || token.size() > 4096)
    {
        result.reason = "invalid_token";
        return result;
    }
    const size_t first = token.find('.');
    const size_t last = token.rfind('.');
    if (first == std::string::npos || last == std::string::npos || first == last ||
        token.substr(0, first) != kTokenPrefix)
    {
        result.reason = "invalid_token";
        return result;
    }
    const std::string encoded = token.substr(first + 1, last - first - 1);
    const std::string signature = token.substr(last + 1);
    const std::string expectedSignature =
        Base64UrlEncode(HmacRaw(settings.signingSecret, encoded));
    if (!ConstantTimeEquals(signature, expectedSignature))
    {
        result.reason = "invalid_signature";
        return result;
    }
    std::string decoded;
    if (!Base64UrlDecode(encoded, decoded))
    {
        result.reason = "invalid_token";
        return result;
    }
    Json payload = Json::parse(decoded, nullptr, false);
    if (payload.is_discarded() || !payload.is_object())
    {
        result.reason = "invalid_token";
        return result;
    }
    const auto expires = IntField(payload, "exp");
    const auto issued = IntField(payload, "iat");
    if (!expires || !issued)
    {
        result.reason = "invalid_token";
        return result;
    }
    if (*expires <= NowSeconds())
    {
        result.reason = "expired";
        return result;
    }
    if (!ip.empty() && !ConstantTimeEquals(StringField(payload, "ip", ""),
                                           IpHash(settings.signingSecret, ip)))
    {
        result.reason = "ip_mismatch";
        return result;
    }
    if (!requiredAction.empty() && StringField(payload, "action", "") != requiredAction)
    {
        result.reason = "action_mismatch";
        return result;
    }
    if (!requiredHostname.empty() &&
        StringField(payload, "hostname", "") != requiredHostname)
    {
        result.reason = "hostname_mismatch";
        return result;
    }
    if (consume)
    {
        const std::string jti = StringField(payload, "jti", "");
        if (jti.empty())
        {
            result.reason = "invalid_token";
            return result;
        }
        const int inserted = db.Execute(
            "INSERT OR IGNORE INTO captcha_used_tokens(token_id, used_at) VALUES(?, ?)",
            jti, NowIso());
        if (inserted == 0)
        {
            result.reason = "token_already_used";
            return result;
        }
        db.Execute("DELETE FROM captcha_used_tokens WHERE used_at < ?", IsoAfterSeconds(-3600));
    }
    result.valid = true;
    result.payload = payload;
    return result;
}

void AddFlag(std::vector<Flag>& flags, const char* id, const char* category,
             double weight, const char* text)
{
    flags.push_back({id, category, weight, text});
}

void ScoreSignals(Database& db, const Json& signals, const std::string& headerUserAgent,
                  const std::string& ipHash, std::vector<Flag>& flags)
{
    const Json& meta = Field(signals, "meta");
    const Json& environment = Field(signals, "environment");
    const Json& behavioral = Field(signals, "behavioral");
    const Json& temporal = Field(signals, "temporal");

    const std::string userAgent = StringField(meta, "userAgent", headerUserAgent);
    const std::string ua = Lower(userAgent);
    static const std::array<const char*, 12> automatedAgents = {
        "headlesschrome", "phantomjs", "selenium", "webdriver", "puppeteer", "playwright",
        "python-requests", "python-urllib", "curl/", "wget/", "go-http-client", "okhttp",
    };
    for (const char* pattern : automatedAgents)
    {
        if (ua.find(pattern) != std::string::npos)
        {
            AddFlag(flags, "automated_user_agent", "automation", 0.5,
                    "Automated user agent detected");
            break;
        }
    }

    if (BoolField(environment, "webdriver", false))
        AddFlag(flags, "webdriver", "automation", 0.5,
                "Browser reports navigator.webdriver");
    const Json& globals = Field(environment, "automationGlobals");
    if (globals.is_array() && !globals.empty())
        AddFlag(flags, "automation_globals", "automation", 0.55,
                "Automation framework globals detected");
    const auto capabilities = Field(environment, "cdp");
    if (BoolField(environment, "cdp", false) || (capabilities.is_boolean() && capabilities.get<bool>()))
        AddFlag(flags, "cdp_attached", "automation", 0.4,
                "Browser debugging protocol detected");

    const std::string platform = Lower(StringField(environment, "platform", ""));
    if (!platform.empty())
    {
        bool mismatch = false;
        if (ua.find("windows") != std::string::npos &&
            platform != "win32" && platform != "win64" && platform != "windows")
            mismatch = true;
        if ((ua.find("macintosh") != std::string::npos || ua.find("mac os x") != std::string::npos) &&
            platform != "macintel" && platform != "macppc" && platform != "macarm64")
            mismatch = true;
        if (ua.find("linux") != std::string::npos && ua.find("android") == std::string::npos &&
            platform.rfind("linux", 0) != 0)
            mismatch = true;
        if (mismatch)
            AddFlag(flags, "platform_mismatch", "environment", 0.15,
                    "User agent and platform do not match");
    }

    const Json& languages = Field(meta, "languages");
    if ((languages.is_array() && languages.empty()) ||
        (Field(environment, "languageCount").is_number() &&
         NumberField(environment, "languageCount").value_or(1.0) == 0.0))
        AddFlag(flags, "no_languages", "environment", 0.2,
                "Browser reports no languages");
    if (Field(environment, "plugins").is_number() &&
        NumberField(environment, "plugins").value_or(1.0) == 0.0)
        AddFlag(flags, "no_plugins", "environment", 0.08,
                "Browser reports no plugins");
    if (BoolField(environment, "canvasStable", true) == false &&
        Field(environment, "canvasStable").is_boolean())
        AddFlag(flags, "unstable_canvas", "environment", 0.08,
                "Canvas rendering is not stable");

    const std::string screen = StringField(meta, "screen", "");
    const auto separator = screen.find('x');
    if (separator != std::string::npos && separator > 0 && separator + 1 < screen.size())
    {
        try
        {
            const int width = std::stoi(screen.substr(0, separator));
            const int height = std::stoi(screen.substr(separator + 1));
            if (width < 320 || height < 240)
                AddFlag(flags, "unusual_screen", "environment", 0.2,
                        "Screen size is not typical for a browser");
        }
        catch (...)
        {
        }
    }

    if (Field(behavioral, "clickTrusted").is_boolean() &&
        !BoolField(behavioral, "clickTrusted", true))
        AddFlag(flags, "synthetic_click", "behavior", 0.45,
                "Click event was not generated by the browser");

    const double moves = NumberField(behavioral, "pointerMoves").value_or(0.0);
    const double distance = NumberField(behavioral, "pointerDistance").value_or(0.0);
    const double straightness = NumberField(behavioral, "straightness").value_or(0.0);
    const double directionChanges = NumberField(behavioral, "directionChanges").value_or(0.0);
    const double maxSpeed = NumberField(behavioral, "maxSpeed").value_or(0.0);
    const double clickDuration = NumberField(behavioral, "clickDuration").value_or(0.0);
    const double clickCount = NumberField(behavioral, "clickCount").value_or(0.0);
    const double keydowns = NumberField(behavioral, "keydowns").value_or(0.0);
    const double minKeyInterval = NumberField(behavioral, "minKeyInterval").value_or(0.0);
    const double programmaticInputs = NumberField(behavioral, "programmaticInputs").value_or(0.0);
    const double touchEvents = NumberField(behavioral, "touchEvents").value_or(0.0);
    const double elapsedMs = NumberField(temporal, "elapsedMs").value_or(0.0);

    if (moves >= 8 && distance > 300 && straightness > 0.995)
        AddFlag(flags, "linear_pointer", "behavior", 0.2,
                "Pointer path is unusually straight");
    if (moves >= 12 && distance > 500 && directionChanges == 0)
        AddFlag(flags, "no_pointer_tremor", "behavior", 0.15,
                "Pointer movement has no natural tremor");
    if (maxSpeed > 15000)
        AddFlag(flags, "impossible_pointer_speed", "behavior", 0.15,
                "Pointer speed is not plausible for a human");
    if (clickCount > 0 && clickDuration > 0 && clickDuration < 10)
        AddFlag(flags, "instant_click", "behavior", 0.1,
                "Pointer press was released almost instantly");
    if (keydowns > 0 && minKeyInterval > 0 && minKeyInterval < 12)
        AddFlag(flags, "impossible_typing", "input", 0.25,
                "Typing cadence is faster than a human can type");
    if (programmaticInputs > 0)
        AddFlag(flags, "programmatic_input", "input", 0.4,
                "Form value was written by script instead of typed or pasted");
    if (moves == 0 && keydowns == 0 && touchEvents == 0 && clickCount == 0 && elapsedMs < 1500)
        AddFlag(flags, "no_interaction", "behavior", 0.15,
                "No human interaction was recorded before verification");

    const int failures = RecentFailureCount(db, ipHash);
    if (failures >= 5)
        AddFlag(flags, "suspicious_reputation", "reputation", 0.3,
                "Address had several failed verifications recently");
    else if (failures >= 3)
        AddFlag(flags, "suspicious_reputation", "reputation", 0.15,
                "Address had failed verifications recently");
}
}

Runtime MakeRuntime()
{
    return Runtime{};
}

std::string Hostname(const std::string& origin, const std::string& referer,
                     const std::string& host)
{
    std::string value = Trim(origin);
    if (value.empty())
        value = Trim(referer);
    if (value.empty())
        value = Trim(host);
    const auto scheme = value.find("://");
    if (scheme != std::string::npos)
        value = value.substr(scheme + 3);
    const auto slash = value.find_first_of("/?#");
    if (slash != std::string::npos)
        value = value.substr(0, slash);
    const auto at = value.rfind('@');
    if (at != std::string::npos)
        value = value.substr(at + 1);
    if (!value.empty() && value.front() == '[')
    {
        const auto end = value.find(']');
        if (end != std::string::npos)
            value = value.substr(0, end + 1);
    }
    else
    {
        const auto colon = value.rfind(':');
        if (colon != std::string::npos && value.find(':') == colon)
            value = value.substr(0, colon);
    }
    return Lower(value);
}

Json PublicConfig(Database& db)
{
    const Settings settings = LoadSettings(db);
    return {
        {"enabled", settings.enabled},
        {"mode", settings.mode},
        {"siteKey", settings.siteKey},
        {"loginEnabled", settings.enabled && settings.protectLogin},
        {"signupEnabled", settings.enabled && settings.protectSignup},
        {"scriptUrl", "/klyro-captcha.js"},
        {"widget", "KlyroCaptcha"},
        {"responseField", "klyro_captcha_token"},
        {"header", "X-Klyro-Captcha-Token"},
    };
}

ApiResult Challenge(Database& db, Runtime& runtime, const std::string& ip,
                    const std::string& siteKey, const std::string& hostname)
{
    (void)hostname;
    const Settings settings = LoadSettings(db);
    if (!siteKey.empty() && siteKey != settings.siteKey)
        return {400, {{"error", "invalid_site_key"}}};
    if (!AllowRate(db, "captcha-challenge:" + ip, 60, 60))
        return {429, {{"error", "Too many challenge requests"}}};

    const std::string key = siteKey.empty() ? settings.siteKey : siteKey;
    const std::string challengeId = RandomHex(16);
    const std::string nonce = RandomHex(16);
    const std::int64_t now = NowMillis();
    const std::int64_t expiresAt = now + kChallengeTtlMs;
    const std::int64_t minAgeMs = settings.minAgeMs;
    const std::string prefix = challengeId + ":" + std::to_string(now) + ":" +
                               std::to_string(settings.difficulty);
    const std::string signature = HmacSha256(
        settings.signingSecret,
        "challenge|" + challengeId + "|" + key + "|" + std::to_string(now) + "|" +
            std::to_string(expiresAt) + "|" + std::to_string(settings.difficulty) + "|" +
            std::to_string(minAgeMs) + "|" + nonce + "|" + prefix);

    Runtime::Challenge challenge;
    challenge.siteKey = key;
    challenge.prefix = prefix;
    challenge.nonce = nonce;
    challenge.ipHash = IpHash(settings.signingSecret, ip);
    challenge.difficulty = settings.difficulty;
    challenge.timestamp = now;
    challenge.expiresAt = expiresAt;
    challenge.minAgeMs = minAgeMs;
    {
        std::lock_guard<std::mutex> lock(runtime.mutex);
        for (auto it = runtime.challenges.begin(); it != runtime.challenges.end();)
        {
            if (it->second.expiresAt < now)
                it = runtime.challenges.erase(it);
            else
                ++it;
        }
        if (runtime.challenges.size() >= static_cast<size_t>(kMaxChallenges))
            return {429, {{"error", "challenge_quota_exceeded"}}};
        runtime.challenges[challengeId] = challenge;
    }
    return {200, {
        {"protocolVersion", 1},
        {"challengeId", challengeId},
        {"prefix", prefix},
        {"difficulty", settings.difficulty},
        {"expiresAt", expiresAt},
        {"nonce", nonce},
        {"minAgeMs", minAgeMs},
        {"sig", signature},
    }};
}

ApiResult Verify(Database& db, Runtime& runtime, const Json& body,
                 const std::string& ip, const std::string& headerUserAgent,
                 const std::string& hostname, bool scoreOnly)
{
    const Settings settings = LoadSettings(db);
    const std::string mode = scoreOnly ? "invisible" : "checkbox";
    if (!body.is_object())
        return {400, {{"success", false}, {"reason", "bad_request"},
                      {"error", "Request body must be a JSON object"}}};

    const std::string siteKey = StringField(body, "siteKey", settings.siteKey);
    if (!siteKey.empty() && siteKey != settings.siteKey)
        return {400, {{"success", false}, {"reason", "invalid_site_key"},
                      {"error", "Unknown site key"}}};

    std::string action = Trim(StringField(body, "action", ""));
    if (action.size() > 64)
        action.resize(64);
    for (unsigned char ch : action)
    {
        if (!std::isalnum(ch) && ch != '_' && ch != '-' && ch != '.' && ch != ':')
            return {400, {{"success", false}, {"reason", "invalid_action"},
                          {"error", "Invalid action"}}};
    }
    std::string cdata = StringField(body, "cdata", "");
    if (cdata.size() > 256)
        cdata.resize(256);

    const std::string signalsJsonValue =
        body.contains("signalsJson") && body["signalsJson"].is_string()
            ? body["signalsJson"].get<std::string>() : "";
    Json signals = Json::object();
    std::string signalsJson;
    bool signalsParsed = false;
    if (!signalsJsonValue.empty())
    {
        if (signalsJsonValue.size() > kMaxSignalBytes)
            return {400, {{"success", false}, {"reason", "bad_request"},
                          {"error", "Signals payload is too large"}}};
        signals = Json::parse(signalsJsonValue, nullptr, false);
        if (signals.is_discarded() || !signals.is_object())
            return {400, {{"success", false}, {"reason", "bad_request"},
                          {"error", "signalsJson must contain a JSON object"}}};
        signalsJson = signalsJsonValue;
        signalsParsed = true;
    }
    else if (body.contains("signals") && body["signals"].is_object())
    {
        signals = body["signals"];
        signalsJson = signals.dump();
        signalsParsed = true;
    }

    const std::string ipHash = IpHash(settings.signingSecret, ip);
    std::vector<Flag> flags;
    std::string powReason;
    const std::string computedSignalsHash = signalsParsed ? Sha256(signalsJson) : "";
    const Json solution =
        body.contains("powSolution") && body["powSolution"].is_object()
            ? body["powSolution"] : Json();

    if (!signalsParsed)
    {
        powReason = "signals_required";
    }
    else if (solution.is_null())
    {
        powReason = "pow_not_satisfied";
    }
    else
    {
        const std::string challengeId = StringField(solution, "challengeId", "");
        const std::string submittedHash = Lower(StringField(solution, "hash", ""));
        const std::string submittedSignalsHash =
            Lower(StringField(solution, "signalsHash", ""));
        const auto nonceValue = IntField(solution, "nonce");
        if (challengeId.empty() || submittedHash.empty() || !nonceValue || *nonceValue < 0)
        {
            powReason = "pow_not_satisfied";
        }
        else if (submittedSignalsHash.empty() ||
                 !ConstantTimeEquals(submittedSignalsHash, computedSignalsHash))
        {
            powReason = "signals_mismatch";
        }
        else
        {
            Runtime::Challenge challenge;
            bool found = false;
            {
                std::lock_guard<std::mutex> lock(runtime.mutex);
                const auto it = runtime.challenges.find(challengeId);
                if (it != runtime.challenges.end())
                {
                    challenge = it->second;
                    found = true;
                }
            }
            const std::int64_t nowMs = NowMillis();
            if (!found)
            {
                powReason = "challenge_not_found";
            }
            else if (challenge.used)
            {
                powReason = "challenge_already_used";
            }
            else if (nowMs > challenge.expiresAt)
            {
                powReason = "challenge_expired";
                std::lock_guard<std::mutex> lock(runtime.mutex);
                runtime.challenges.erase(challengeId);
            }
            else if (challenge.siteKey != siteKey)
            {
                powReason = "site_key_mismatch";
            }
            else if (!challenge.ipHash.empty() && challenge.ipHash != ipHash)
            {
                powReason = "challenge_network_mismatch";
            }
            else
            {
                const std::string nonceEcho =
                    StringField(Field(signals, "meta"), "challengeNonce", "");
                if (nonceEcho.empty() || !ConstantTimeEquals(nonceEcho, challenge.nonce))
                {
                    powReason = "challenge_nonce_mismatch";
                }
                else
                {
                    const std::string input = challenge.prefix + ":" + computedSignalsHash +
                                              ":" + std::to_string(*nonceValue);
                    const std::string expected = Sha256(input);
                    const std::string target(static_cast<size_t>(challenge.difficulty), '0');
                    if (!ConstantTimeEquals(submittedHash, expected) ||
                        submittedHash.rfind(target, 0) != 0)
                    {
                        powReason = "pow_not_satisfied";
                    }
                    else if (nowMs - challenge.timestamp < challenge.minAgeMs)
                    {
                        powReason = "challenge_too_new";
                    }
                    else
                    {
                        std::lock_guard<std::mutex> lock(runtime.mutex);
                        const auto it = runtime.challenges.find(challengeId);
                        if (it != runtime.challenges.end())
                            it->second.used = true;
                    }
                }
            }
        }
    }

    if (!powReason.empty())
        AddFlag(flags, powReason.c_str(), "proof_of_work", 0.9,
                PowReasonText(powReason).c_str());
    if (signalsParsed)
        ScoreSignals(db, signals, headerUserAgent, ipHash, flags);

    double score = 0.0;
    for (const Flag& flag : flags)
        score += flag.weight;
    score = std::clamp(score, 0.0, 1.0);
    if (!powReason.empty())
        score = std::max(score, 0.9);
    score = Round4(score);
    const bool passed = powReason.empty() && score < settings.threshold;
    const std::string reason = passed ? "ok" : (!powReason.empty() ? powReason : "score_too_high");
    const std::string recommendation =
        passed ? "allow" : (score >= 0.8 ? "deny" : "challenge");

    const Json reasons = FlagsJson(flags);
    RecordVerdict(db, action, mode, score, passed, reason, reasons, ipHash);

    Json result = {
        {"success", passed},
        {"score", score},
        {"action", action},
        {"hostname", hostname},
        {"mode", mode},
        {"reason", reason},
        {"recommendation", recommendation},
        {"reasons", reasons},
    };
    if (passed)
    {
        const IssuedToken token =
            IssueToken(settings, siteKey, hostname, action, score, cdata, ip);
        result["token"] = token.token;
        result["expiresAt"] = token.expiresAtMs;
    }
    return {200, result};
}

ApiResult TokenVerify(Database& db, Runtime& runtime, const Json& body)
{
    (void)runtime;
    if (!body.is_object())
        return {400, {{"valid", false}, {"reason", "bad_request"}}};
    const Settings settings = LoadSettings(db);
    const std::string secret = StringField(body, "secret", "");
    if (secret.empty() || !ConstantTimeEquals(secret, settings.verifySecret))
        return {401, {{"valid", false}, {"reason", "invalid_secret"}}};
    const std::string token = StringField(body, "token", "");
    const std::string remoteIp = StringField(body, "remoteip",
                                             StringField(body, "remoteIp", ""));
    const TokenCheck check = InspectToken(db, settings, token, "", "", remoteIp, true);
    if (!check.valid)
        return {200, {{"valid", false}, {"reason", check.reason}}};
    return {200, {
        {"valid", true},
        {"site_key", StringField(check.payload, "site_key", "")},
        {"score", check.payload.value("score", 0.0)},
        {"timestamp", check.payload.value("iat", 0LL)},
        {"hostname", StringField(check.payload, "hostname", "")},
        {"action", StringField(check.payload, "action", "")},
        {"cdata", StringField(check.payload, "cdata", "")},
    }};
}

ApiResult SiteVerify(Database& db, Runtime& runtime, const std::string& contentType,
                     const std::string& rawBody)
{
    std::map<std::string, std::string> params;
    const std::string trimmed = Trim(rawBody);
    const bool jsonBody =
        Lower(contentType).find("json") != std::string::npos ||
        (!trimmed.empty() && trimmed.front() == '{');
    if (jsonBody)
    {
        const Json parsed = Json::parse(rawBody, nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object())
            return {200, {{"success", false}, {"error-codes", Json::array({"bad-request"})}}};
        for (auto it = parsed.begin(); it != parsed.end(); ++it)
        {
            if (it.value().is_string())
                params[it.key()] = it.value().get<std::string>();
            else if (it.value().is_number())
                params[it.key()] = it.value().dump();
        }
    }
    else
    {
        size_t start = 0;
        while (start <= rawBody.size())
        {
            const size_t ampersand = rawBody.find('&', start);
            const std::string_view pair = std::string_view(rawBody).substr(
                start, ampersand == std::string::npos ? std::string::npos : ampersand - start);
            if (!pair.empty())
            {
                const size_t equals = pair.find('=');
                const std::string key = FormDecode(pair.substr(0, equals));
                const std::string value = equals == std::string_view::npos
                    ? std::string() : FormDecode(pair.substr(equals + 1));
                params[key] = value;
            }
            if (ampersand == std::string::npos)
                break;
            start = ampersand + 1;
        }
    }
    auto param = [&](const char* key) -> std::string
    {
        const auto it = params.find(key);
        return it == params.end() ? std::string() : it->second;
    };

    const Settings settings = LoadSettings(db);
    const std::string secret = param("secret");
    if (secret.empty())
        return {200, {{"success", false}, {"error-codes", Json::array({"missing-input-secret"})}}};
    if (!ConstantTimeEquals(secret, settings.verifySecret))
        return {200, {{"success", false}, {"error-codes", Json::array({"invalid-input-secret"})}}};
    const std::string response = param("response");
    if (response.empty())
        return {200, {{"success", false}, {"error-codes", Json::array({"missing-input-response"})}}};

    const std::string idempotencyKey = param("idempotency_key");
    const std::string cacheKey = idempotencyKey.empty()
        ? std::string() : Sha256(secret) + ":" + idempotencyKey;
    if (!cacheKey.empty())
    {
        std::lock_guard<std::mutex> lock(runtime.mutex);
        const auto it = runtime.idempotency.find(cacheKey);
        if (it != runtime.idempotency.end() && it->second.expiresAt > NowMillis())
            return {200, it->second.body};
    }

    const TokenCheck check =
        InspectToken(db, settings, response, "", "", param("remoteip"), true);
    Json result;
    if (!check.valid)
    {
        const std::string code =
            (check.reason == "expired" || check.reason == "token_already_used")
                ? "timeout-or-duplicate" : "invalid-input-response";
        result = {{"success", false}, {"error-codes", Json::array({code})}};
    }
    else
    {
        result = {
            {"success", true},
            {"challenge_ts", IsoFromSeconds(IntField(check.payload, "iat").value_or(0))},
            {"hostname", StringField(check.payload, "hostname", "")},
            {"action", StringField(check.payload, "action", "")},
            {"cdata", StringField(check.payload, "cdata", "")},
            {"error-codes", Json::array()},
            {"score", check.payload.value("score", 0.0)},
        };
    }
    if (!cacheKey.empty())
    {
        std::lock_guard<std::mutex> lock(runtime.mutex);
        const std::int64_t now = NowMillis();
        for (auto it = runtime.idempotency.begin(); it != runtime.idempotency.end();)
        {
            if (it->second.expiresAt <= now)
                it = runtime.idempotency.erase(it);
            else
                ++it;
        }
        if (runtime.idempotency.size() >= 1000)
            runtime.idempotency.erase(runtime.idempotency.begin());
        runtime.idempotency[cacheKey] = {now + 600000, result};
    }
    return {200, result};
}

ApiResult GetSettings(Database& db)
{
    const Settings settings = LoadSettings(db);
    const Json overall = db.One(
        "SELECT COUNT(*) AS total, COALESCE(SUM(passed), 0) AS passed, "
        "COALESCE(AVG(score), 0) AS avg_score FROM captcha_verdicts");
    const std::int64_t total = overall.value("total", 0LL);
    const std::int64_t passed = overall.value("passed", 0LL);
    const double averageScore = overall.value("avg_score", 0.0);
    const Json last24 = db.One(
        "SELECT COUNT(*) AS total, COALESCE(SUM(passed), 0) AS passed "
        "FROM captcha_verdicts WHERE created_at >= ?", IsoAfterSeconds(-86400));
    const std::int64_t redeemed =
        db.One("SELECT COUNT(*) AS count FROM captcha_used_tokens").value("count", 0LL);

    Json actions = Json::array();
    for (const Json& row : db.Rows(
             "SELECT action, COUNT(*) AS total, COALESCE(SUM(passed), 0) AS passed "
             "FROM captcha_verdicts GROUP BY action ORDER BY total DESC LIMIT 10"))
    {
        actions.push_back({{"action", row.value("action", "")}, {"total", row["total"]},
                           {"passed", row["passed"]}});
    }

    const Json stats = {
        {"total", total},
        {"passed", passed},
        {"failed", total - passed},
        {"passRate", total > 0 ? Round4(static_cast<double>(passed) / static_cast<double>(total)) : 0.0},
        {"avgScore", Round4(averageScore)},
        {"redeemed", redeemed},
        {"last24h", {{"total", last24.value("total", 0LL)}, {"passed", last24.value("passed", 0LL)}}},
        {"verdictPrunedAt", NowIso()},
    };
    const Json setup = {
        {"scriptUrl", "/klyro-captcha.js"},
        {"challengeUrl", "/api/v1/captcha/challenge"},
        {"verifyUrl", "/api/v1/captcha/verify"},
        {"scoreUrl", "/api/v1/captcha/score"},
        {"tokenVerifyUrl", "/api/v1/captcha/token/verify"},
        {"siteverifyUrl", "/api/v1/captcha/siteverify"},
        {"widget", "KlyroCaptcha"},
        {"responseField", "klyro_captcha_token"},
        {"header", "X-Klyro-Captcha-Token"},
        {"verifySecret", settings.verifySecret},
        {"tokenTtlSeconds", kTokenTtlSeconds},
        {"protectedRoutes", Json::array({
            {{"method", "POST"}, {"path", "/api/v1/auth/web/signup"}, {"action", "signup"},
             {"enabled", settings.enabled && settings.protectSignup}},
            {{"method", "POST"}, {"path", "/api/v1/auth/web/login"}, {"action", "login"},
             {"enabled", settings.enabled && settings.protectLogin}},
        })},
    };
    const Json verdicts = ListVerdicts(db, 25).body.value("items", Json::array());

    return {200, {
        {"enabled", settings.enabled},
        {"mode", settings.mode},
        {"protectSignup", settings.protectSignup},
        {"protectLogin", settings.protectLogin},
        {"difficulty", settings.difficulty},
        {"minAgeMs", settings.minAgeMs},
        {"threshold", settings.threshold},
        {"siteKey", settings.siteKey},
        {"updatedAt", settings.updatedAt},
        {"setup", setup},
        {"stats", stats},
        {"actions", actions},
        {"verdicts", verdicts},
    }};
}

ApiResult UpdateSettings(Database& db, const Json& body)
{
    if (!body.is_object())
        return {400, {{"error", "Request body must be a JSON object"}}};
    static const std::set<std::string> allowed = {
        "enabled", "mode", "protectSignup", "protectLogin",
        "difficulty", "minAgeMs", "threshold", "siteKey",
    };
    for (auto it = body.begin(); it != body.end(); ++it)
    {
        if (!allowed.count(it.key()))
            return {400, {{"error", "Unknown field: " + it.key()}}};
    }
    Settings settings = LoadSettings(db);
    if (body.contains("enabled"))
    {
        if (!body["enabled"].is_boolean())
            return {400, {{"error", "enabled must be a boolean"}}};
        settings.enabled = body["enabled"].get<bool>();
    }
    if (body.contains("protectSignup"))
    {
        if (!body["protectSignup"].is_boolean())
            return {400, {{"error", "protectSignup must be a boolean"}}};
        settings.protectSignup = body["protectSignup"].get<bool>();
    }
    if (body.contains("protectLogin"))
    {
        if (!body["protectLogin"].is_boolean())
            return {400, {{"error", "protectLogin must be a boolean"}}};
        settings.protectLogin = body["protectLogin"].get<bool>();
    }
    if (body.contains("mode"))
    {
        if (!body["mode"].is_string() ||
            (body["mode"].get<std::string>() != "checkbox" &&
             body["mode"].get<std::string>() != "invisible"))
            return {400, {{"error", "mode must be checkbox or invisible"}}};
        settings.mode = body["mode"].get<std::string>();
    }
    if (body.contains("difficulty"))
    {
        if (!body["difficulty"].is_number_integer())
            return {400, {{"error", "difficulty must be an integer"}}};
        const auto value = body["difficulty"].get<std::int64_t>();
        if (value < 2 || value > 6)
            return {400, {{"error", "difficulty must be between 2 and 6"}}};
        settings.difficulty = static_cast<int>(value);
    }
    if (body.contains("minAgeMs"))
    {
        if (!body["minAgeMs"].is_number_integer())
            return {400, {{"error", "minAgeMs must be an integer"}}};
        const auto value = body["minAgeMs"].get<std::int64_t>();
        if (value < 0 || value > 15000)
            return {400, {{"error", "minAgeMs must be between 0 and 15000"}}};
        settings.minAgeMs = static_cast<int>(value);
    }
    if (body.contains("threshold"))
    {
        if (!body["threshold"].is_number())
            return {400, {{"error", "threshold must be a number"}}};
        const double value = body["threshold"].get<double>();
        if (!std::isfinite(value) || value < 0.05 || value > 0.95)
            return {400, {{"error", "threshold must be between 0.05 and 0.95"}}};
        settings.threshold = value;
    }
    if (body.contains("siteKey"))
    {
        if (!body["siteKey"].is_string())
            return {400, {{"error", "siteKey must be a string"}}};
        const std::string key = Lower(Trim(body["siteKey"].get<std::string>()));
        if (key.size() < 3 || key.size() > 64)
            return {400, {{"error", "siteKey must be 3-64 characters"}}};
        for (unsigned char ch : key)
        {
            if (!(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.'))
                return {400, {{"error", "siteKey may only contain letters, numbers, -, _ and ."}}};
        }
        settings.siteKey = key;
    }
    db.Execute(
        "UPDATE captcha_settings SET enabled = ?, mode = ?, protect_signup = ?, protect_login = ?, "
        "difficulty = ?, min_age_ms = ?, threshold = ?, site_key = ?, updated_at = ? WHERE id = 1",
        settings.enabled, settings.mode, settings.protectSignup, settings.protectLogin,
        settings.difficulty, settings.minAgeMs, settings.threshold, settings.siteKey, NowIso());
    return GetSettings(db);
}

ApiResult RotateVerifySecret(Database& db)
{
    const std::string secret = RandomHex(24);
    db.Execute("UPDATE captcha_settings SET verify_secret = ?, updated_at = ? WHERE id = 1",
               secret, NowIso());
    return {200, {{"verifySecret", secret},
                  {"message", "Verification secret rotated. Existing tokens stay valid until they expire."}}};
}

ApiResult ListVerdicts(Database& db, int limit)
{
    limit = std::clamp(limit, 1, 200);
    Json items = Json::array();
    for (const Json& row : db.Rows(
             "SELECT id, action, mode, score, passed, reason, reasons, ip_hash, created_at "
             "FROM captcha_verdicts ORDER BY id DESC LIMIT ?", limit))
    {
        Json reasons = Json::parse(row.value("reasons", std::string("[]")), nullptr, false);
        if (reasons.is_discarded())
            reasons = Json::array();
        std::string ipHash = row.value("ip_hash", std::string(""));
        if (ipHash.size() > 16)
            ipHash = ipHash.substr(0, 16) + "...";
        items.push_back({
            {"id", row["id"]},
            {"action", row["action"]},
            {"mode", row["mode"]},
            {"score", row["score"]},
            {"passed", row.value("passed", 0LL) != 0},
            {"reason", row["reason"]},
            {"reasons", reasons},
            {"ipHash", ipHash},
            {"createdAt", row["created_at"]},
        });
    }
    return {200, {{"items", items}}};
}

WebAuthCheck CheckWebAuth(Database& db, Runtime& runtime, const std::string& action,
                          const std::string& token, const std::string& hostname,
                          const std::string& ip)
{
    (void)runtime;
    WebAuthCheck result;
    const Settings settings = LoadSettings(db);
    const bool required =
        settings.enabled &&
        ((action == "signup" && settings.protectSignup) ||
         (action == "login" && settings.protectLogin));
    if (!required)
        return result;
    if (token.empty())
    {
        result.ok = false;
        result.failure = {403, {{"error", "captcha_required"},
                                {"message", "Complete the security check and try again."}}};
        return result;
    }
    const TokenCheck check = InspectToken(db, settings, token, action, hostname, ip, true);
    if (!check.valid)
    {
        result.ok = false;
        result.failure = {403, {{"error", "captcha_failed"},
                                {"message", "Security check failed. Try again."},
                                {"reason", check.reason}}};
        return result;
    }
    return result;
}
}
