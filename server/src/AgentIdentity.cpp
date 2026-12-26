#include "AgentIdentity.h"

#include "Database.h"

#include <httplib.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <initializer_list>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#endif

namespace
{
using Json = nlohmann::json;

std::string Lower(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

std::string Upper(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
    return value;
}

std::string Trim(const std::string& value)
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

std::string IsoAfter(long long seconds)
{
    using namespace std::chrono;
    const auto point = system_clock::now() + seconds * 1s;
    const auto time = system_clock::to_time_t(point);
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &time);
#else
    gmtime_r(&time, &utc);
#endif
    std::ostringstream result;
    result << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S") << ".000Z";
    return result.str();
}

std::string IsoNow()
{
    return IsoAfter(0);
}

std::string HexOf(const unsigned char* data, size_t length)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result(length * 2, '0');
    for (size_t i = 0; i < length; ++i)
    {
        result[i * 2] = digits[data[i] >> 4];
        result[i * 2 + 1] = digits[data[i] & 0x0f];
    }
    return result;
}

std::array<unsigned char, SHA256_DIGEST_LENGTH> Sha256Raw(const std::string& text)
{
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    SHA256(reinterpret_cast<const unsigned char*>(text.data()), text.size(), digest.data());
    return digest;
}

std::string Sha256Hex(const std::string& text)
{
    const auto digest = Sha256Raw(text);
    return HexOf(digest.data(), digest.size());
}

int Base64Digit(unsigned char ch)
{
    if (ch >= 'A' && ch <= 'Z')
        return ch - 'A';
    if (ch >= 'a' && ch <= 'z')
        return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9')
        return ch - '0' + 52;
    if (ch == '+' || ch == '-')
        return 62;
    if (ch == '/' || ch == '_')
        return 63;
    return -1;
}

bool Base64Decode(const std::string& input, std::vector<unsigned char>& out)
{
    out.clear();
    int buffer = 0;
    int bits = 0;
    for (unsigned char ch : input)
    {
        if (ch == '=')
            continue;
        const int value = Base64Digit(ch);
        if (value < 0)
            return false;
        buffer = (buffer << 6) | value;
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            out.push_back(static_cast<unsigned char>((buffer >> bits) & 0xff));
        }
    }
    return true;
}

std::string Base64UrlEncode(const std::vector<unsigned char>& data)
{
    static constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((data.size() * 4 + 2) / 3);
    size_t index = 0;
    while (index + 3 <= data.size())
    {
        const unsigned int value = (static_cast<unsigned int>(data[index]) << 16) |
                                   (static_cast<unsigned int>(data[index + 1]) << 8) |
                                   static_cast<unsigned int>(data[index + 2]);
        out.push_back(table[(value >> 18) & 63]);
        out.push_back(table[(value >> 12) & 63]);
        out.push_back(table[(value >> 6) & 63]);
        out.push_back(table[value & 63]);
        index += 3;
    }
    const size_t remaining = data.size() - index;
    if (remaining == 1)
    {
        const unsigned int value = static_cast<unsigned int>(data[index]) << 16;
        out.push_back(table[(value >> 18) & 63]);
        out.push_back(table[(value >> 12) & 63]);
    }
    else if (remaining == 2)
    {
        const unsigned int value = (static_cast<unsigned int>(data[index]) << 16) |
                                   (static_cast<unsigned int>(data[index + 1]) << 8);
        out.push_back(table[(value >> 18) & 63]);
        out.push_back(table[(value >> 12) & 63]);
        out.push_back(table[(value >> 6) & 63]);
    }
    return out;
}

std::string Base64UrlEncode(const std::array<unsigned char, SHA256_DIGEST_LENGTH>& digest)
{
    return Base64UrlEncode(std::vector<unsigned char>(digest.begin(), digest.end()));
}

bool JsonIntField(const Json& object, const char* key, long long& out)
{
    if (!object.is_object())
        return false;
    const auto it = object.find(key);
    if (it == object.end() || (!it->is_number_integer() && !it->is_number_unsigned()))
        return false;
    out = it->get<long long>();
    return true;
}

std::string JsonStringField(const Json& object, const char* key)
{
    if (!object.is_object())
        return {};
    const auto it = object.find(key);
    if (it == object.end() || !it->is_string())
        return {};
    return it->get<std::string>();
}

// ---------------------------------------------------------------------------
// Agent registry
// ---------------------------------------------------------------------------

const std::string kClaudeRanges = "https://claude.com/crawling/bots.json";
const std::string kGoogleCommonRanges =
    "https://developers.google.com/static/crawling/ipranges/common-crawlers.json";
const std::string kGoogleSpecialRanges =
    "https://developers.google.com/static/crawling/ipranges/special-crawlers.json";
const std::string kGoogleAgentRanges =
    "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json";
const std::string kGoogleKeyDirectory = "https://agent.bot.goog";

const std::map<std::string, AgentIdentity::AgentInfo>& AgentTable()
{
    using A = AgentIdentity::AgentInfo;
    static const std::map<std::string, A> agents{
        {"googlebot",
         {"Googlebot", "search", false, {"googlebot.com", "google.com"},
          kGoogleKeyDirectory, {kGoogleCommonRanges}}},
        {"google-agent",
         {"Google-Agent", "assistant", false, {"google.com"},
          kGoogleKeyDirectory, {kGoogleAgentRanges}}},
        {"googleother",
         {"GoogleOther", "search", false, {"googlebot.com", "google.com"}, "",
          {kGoogleCommonRanges}}},
        {"google-inspectiontool",
         {"Google-InspectionTool", "search", false, {"googlebot.com", "google.com"}, "",
          {kGoogleCommonRanges}}},
        {"storebot-google",
         {"Storebot-Google", "search", false, {"googlebot.com", "google.com"}, "",
          {kGoogleSpecialRanges}}},
        {"bingbot", {"Bingbot", "search", false, {"search.msn.com"}, "",
                     {"https://www.bing.com/toolbox/bingbot.json"}}},
        {"duckduckbot", {"DuckDuckBot", "search", false, {"duckduckgo.com"}, "",
                         {"https://duckduckgo.com/duckduckbot.json"}}},
        {"duckassistbot", {"DuckAssistBot", "assistant", true, {"duckduckgo.com"}, "",
                           {"https://duckduckgo.com/duckassistbot.json"}}},
        {"baiduspider", {"Baiduspider", "search", false, {"baidu.com", "baidu.com.cn"}, "", {}}},
        {"yandexbot",
         {"YandexBot", "search", false, {"yandex.ru", "yandex.net", "yandex.com"}, "", {}}},
        {"applebot", {"Applebot", "search", false, {"applebot.apple.com", "apple.com"}, "",
                      {"https://search.developer.apple.com/applebot.json"}}},
        {"gptbot", {"GPTBot", "ai_training", true, {"openai.com"}, "",
                    {"https://openai.com/gptbot.json"}}},
        {"oai-searchbot", {"OAI-SearchBot", "search", true, {"openai.com"}, "",
                           {"https://openai.com/searchbot.json"}}},
        {"chatgpt-user", {"ChatGPT-User", "assistant", true, {"openai.com"}, "",
                          {"https://openai.com/chatgpt-user.json"}}},
        {"claudebot", {"ClaudeBot", "ai_training", true, {"anthropic.com"}, "",
                       {kClaudeRanges}}},
        {"claude-user", {"Claude-User", "assistant", true, {"anthropic.com"}, "",
                         {kClaudeRanges}}},
        {"claude-searchbot", {"Claude-SearchBot", "search", true, {"anthropic.com"}, "",
                              {kClaudeRanges}}},
        {"anthropic-ai", {"ClaudeBot", "ai_training", true, {"anthropic.com"}, "",
                          {kClaudeRanges}}},
        {"ccbot", {"CCBot", "ai_training", true, {"commoncrawl.org"}, "", {}}},
        {"perplexitybot", {"PerplexityBot", "search", true, {"perplexity.ai"}, "",
                           {"https://www.perplexity.ai/perplexitybot.json"}}},
        {"perplexity-user", {"Perplexity-User", "assistant", true, {"perplexity.ai"}, "",
                             {"https://www.perplexity.ai/perplexity-user.json"}}},
        {"bytespider", {"Bytespider", "ai_training", true, {"bytedance.com"}, "", {}}},
        {"amazonbot", {"Amazonbot", "other", true, {"amazon.com", "amazonbot.amazon"}, "", {}}},
        {"meta-externalagent",
         {"Meta-ExternalAgent", "ai_training", true, {"facebook.com", "meta.com"}, "", {}}},
        {"meta-externalfetcher",
         {"Meta-ExternalFetcher", "link_preview", true, {"facebook.com", "meta.com"}, "", {}}},
        {"facebookexternalhit",
         {"FacebookExternalHit", "link_preview", false, {"facebook.com", "meta.com"}, "", {}}},
        {"twitterbot", {"Twitterbot", "link_preview", false, {"twitter.com", "x.com"}, "", {}}},
        {"linkedinbot", {"LinkedInBot", "link_preview", false, {"linkedin.com"}, "", {}}},
        {"slackbot", {"Slackbot", "link_preview", false, {"slack.com"}, "", {}}},
        {"discordbot", {"Discordbot", "link_preview", false, {"discord.com"}, "", {}}},
        {"telegrambot", {"TelegramBot", "link_preview", false, {"telegram.org"}, "", {}}},
        {"ahrefsbot", {"AhrefsBot", "seo", false, {"ahrefs.com"}, "", {}}},
        {"semrushbot", {"SemrushBot", "seo", false, {"semrush.com"}, "", {}}},
        {"mj12bot", {"MJ12bot", "seo", false, {"majestic12.co.uk", "majestic12.com"}, "", {}}},
        {"dotbot", {"DotBot", "seo", false, {"moz.com"}, "", {}}},
        {"petalbot", {"PetalBot", "search", false, {"petalsearch.com", "petalbot.com"}, "", {}}},
        {"cohere-ai", {"cohere-ai", "ai_training", true, {"cohere.com"}, "", {}}},
        {"mistralai-user", {"MistralAI-User", "assistant", true, {"mistral.ai"}, "", {}}},
        {"youbot", {"YouBot", "assistant", true, {"you.com"}, "", {}}},
        {"feedlybot", {"FeedlyBot", "feed_reader", false, {"feedly.com"}, "", {}}},
        {"uptimerobot", {"UptimeRobot", "uptime", false, {"uptimerobot.com"}, "", {}}},
        {"pingdombot", {"PingdomBot", "uptime", false, {"pingdom.com"}, "", {}}},
        {"censysinspect", {"CensysInspect", "security", false, {"censys.io"}, "", {}}},
        {"metamuse", {"MetaMuse", "assistant", true, {"meta.com"}, "", {}}},
    };
    return agents;
}

std::string AgentForDirectory(const std::string& origin)
{
    for (const auto& entry : AgentTable())
    {
        if (!entry.second.keyDirectory.empty() &&
            Lower(entry.second.keyDirectory) == origin)
            return entry.second.name;
    }
    return {};
}

// ---------------------------------------------------------------------------
// Structured field and RFC 9421 helpers
// ---------------------------------------------------------------------------

bool ReadQuoted(const std::string& text, size_t& index, std::string& out)
{
    if (index >= text.size() || text[index] != '"')
        return false;
    ++index;
    out.clear();
    while (index < text.size())
    {
        const char ch = text[index++];
        if (ch == '\\')
        {
            if (index >= text.size())
                return false;
            out.push_back(text[index++]);
        }
        else if (ch == '"')
        {
            return true;
        }
        else
        {
            out.push_back(ch);
        }
    }
    return false;
}

std::vector<std::string> SplitTopLevel(const std::string& text, char delimiter)
{
    std::vector<std::string> parts;
    size_t start = 0;
    int depth = 0;
    bool quoted = false;
    for (size_t i = 0; i < text.size(); ++i)
    {
        const char ch = text[i];
        if (quoted)
        {
            if (ch == '\\' && i + 1 < text.size())
                ++i;
            else if (ch == '"')
                quoted = false;
            continue;
        }
        if (ch == '"')
            quoted = true;
        else if (ch == '(')
            ++depth;
        else if (ch == ')' && depth > 0)
            --depth;
        else if (ch == delimiter && depth == 0)
        {
            parts.push_back(text.substr(start, i - start));
            start = i + 1;
        }
    }
    parts.push_back(text.substr(start));
    return parts;
}

std::string UnquoteSfValue(const std::string& raw)
{
    if (raw.size() >= 2 && raw.front() == '"')
    {
        size_t index = 0;
        std::string out;
        if (ReadQuoted(raw, index, out) && index == raw.size())
            return out;
        return {};
    }
    return raw;
}

std::string ParamRaw(const std::map<std::string, std::string>& params,
                     const std::string& name)
{
    const auto it = params.find(name);
    return it == params.end() ? std::string() : it->second;
}

bool ParamInt(const std::map<std::string, std::string>& params, const std::string& name,
              long long& out)
{
    const std::string raw = ParamRaw(params, name);
    if (raw.empty())
        return false;
    size_t consumed = 0;
    long long value = 0;
    try
    {
        value = std::stoll(raw, &consumed);
    }
    catch (...)
    {
        return false;
    }
    if (consumed != raw.size())
        return false;
    out = value;
    return true;
}

struct ParsedComponent
{
    std::string name;
    std::string lookup;
    bool hasKey = false;
    std::string key;
    std::string identifier;
};

struct ParsedSignatureInput
{
    std::string label;
    std::vector<ParsedComponent> components;
    std::map<std::string, std::string> params;
    std::string raw;
};

bool ParseComponentList(const std::string& inner, std::vector<ParsedComponent>& out)
{
    size_t index = 0;
    while (index < inner.size())
    {
        while (index < inner.size() && std::isspace(static_cast<unsigned char>(inner[index])))
            ++index;
        if (index >= inner.size())
            break;
        if (inner[index] != '"')
            return false;
        std::string name;
        if (!ReadQuoted(inner, index, name) || name.empty())
            return false;
        ParsedComponent component;
        component.name = name;
        component.lookup = Lower(name);
        while (index < inner.size() && inner[index] == ';')
        {
            ++index;
            const size_t start = index;
            while (index < inner.size() &&
                   (std::isalnum(static_cast<unsigned char>(inner[index])) ||
                    inner[index] == '-' || inner[index] == '_'))
                ++index;
            const std::string param = inner.substr(start, index - start);
            if (index >= inner.size() || inner[index] != '=')
                return false;
            ++index;
            if (index >= inner.size() || inner[index] != '"')
                return false;
            std::string value;
            if (!ReadQuoted(inner, index, value))
                return false;
            if (param == "key" && !component.hasKey)
            {
                component.hasKey = true;
                component.key = value;
            }
            else
            {
                return false;
            }
        }
        component.identifier = "\"" + name + "\"";
        if (component.hasKey)
            component.identifier += ";key=\"" + component.key + "\"";
        out.push_back(component);
    }
    return !out.empty();
}

std::vector<ParsedSignatureInput> ParseSignatureInput(const std::string& header)
{
    std::vector<ParsedSignatureInput> result;
    for (const std::string& memberText : SplitTopLevel(header, ','))
    {
        const std::string member = Trim(memberText);
        const size_t equals = member.find('=');
        if (equals == std::string::npos || equals == 0)
            continue;
        const std::string label = Trim(member.substr(0, equals));
        const std::string value = Trim(member.substr(equals + 1));
        if (label.empty() || value.empty() || value[0] != '(')
            continue;
        const size_t close = value.find(')');
        if (close == std::string::npos)
            continue;
        ParsedSignatureInput input;
        input.label = label;
        if (!ParseComponentList(value.substr(1, close - 1), input.components))
            continue;
        input.raw = value;
        std::string rest = Trim(value.substr(close + 1));
        bool ok = true;
        while (!rest.empty())
        {
            if (rest[0] != ';')
            {
                ok = false;
                break;
            }
            rest = Trim(rest.substr(1));
            const size_t paramEquals = rest.find('=');
            if (paramEquals == std::string::npos)
            {
                ok = false;
                break;
            }
            const std::string name = Trim(rest.substr(0, paramEquals));
            rest = Trim(rest.substr(paramEquals + 1));
            if (name.empty() || rest.empty())
            {
                ok = false;
                break;
            }
            size_t end = 0;
            if (rest[0] == '"')
            {
                size_t index = 0;
                std::string ignored;
                if (!ReadQuoted(rest, index, ignored))
                {
                    ok = false;
                    break;
                }
                end = index;
            }
            else
            {
                end = rest.find_first_of("; \t");
                if (end == std::string::npos)
                    end = rest.size();
            }
            input.params[name] = rest.substr(0, end);
            rest = Trim(rest.substr(end));
        }
        if (!ok)
            continue;
        result.push_back(input);
    }
    return result;
}

std::map<std::string, std::vector<unsigned char>> ParseSignatureHeader(
    const std::string& header)
{
    std::map<std::string, std::vector<unsigned char>> result;
    for (const std::string& memberText : SplitTopLevel(header, ','))
    {
        const std::string member = Trim(memberText);
        const size_t equals = member.find('=');
        if (equals == std::string::npos || equals == 0)
            continue;
        const std::string label = Trim(member.substr(0, equals));
        const std::string value = Trim(member.substr(equals + 1));
        if (value.size() < 2 || value.front() != ':' || value.back() != ':')
            continue;
        std::vector<unsigned char> signature;
        if (Base64Decode(value.substr(1, value.size() - 2), signature))
            result[label] = signature;
    }
    return result;
}

struct SignatureAgentValue
{
    bool bare = false;
    std::string bareUri;
    std::map<std::string, std::string> members;
    std::map<std::string, std::string> rawValues;
    std::string rawHeader;
};

SignatureAgentValue ParseSignatureAgent(const std::string& header)
{
    SignatureAgentValue result;
    result.rawHeader = Trim(header);
    const std::string& text = result.rawHeader;
    if (text.empty())
        return result;
    if (text[0] == '"')
    {
        size_t index = 0;
        std::string uri;
        if (!ReadQuoted(text, index, uri))
            return result;
        if (!Trim(text.substr(index)).empty())
            return result;
        if (uri.rfind("https://", 0) != 0)
            return result;
        result.bare = true;
        result.bareUri = uri;
        return result;
    }
    for (const std::string& memberText : SplitTopLevel(text, ','))
    {
        const std::string member = Trim(memberText);
        const size_t equals = member.find('=');
        if (equals == std::string::npos || equals == 0)
            continue;
        const std::string key = Trim(member.substr(0, equals));
        const std::string rest = Trim(member.substr(equals + 1));
        if (key.empty() || rest.empty() || rest[0] != '"')
            continue;
        size_t index = 0;
        std::string uri;
        if (!ReadQuoted(rest, index, uri))
            continue;
        if (!Trim(rest.substr(index)).empty())
            continue; // Members that carry parameters are ignored.
        if (uri.rfind("https://", 0) != 0)
            continue;
        result.members[key] = uri;
        result.rawValues[key] = rest.substr(0, index);
    }
    return result;
}

bool NormalizeHttpsOrigin(const std::string& uri, std::string& origin, std::string& error)
{
    if (uri.size() < 9 || Lower(uri.substr(0, 8)) != "https://")
    {
        error = "URI must use https";
        return false;
    }
    const std::string rest = uri.substr(8);
    const size_t end = rest.find_first_of("/?#");
    const std::string authority = rest.substr(0, end);
    if (authority.empty() || authority.find('@') != std::string::npos)
    {
        error = "Invalid URI authority";
        return false;
    }
    for (unsigned char ch : authority)
    {
        if (ch <= 0x20 || ch >= 0x7f)
        {
            error = "Invalid URI authority";
            return false;
        }
    }
    origin = "https://" + Lower(authority);
    return true;
}

std::string RequestAuthority(const httplib::Request& request, const std::string& publicBaseUrl)
{
    std::string host = Trim(request.get_header_value("Host"));
    if (host.empty())
        host = Trim(request.get_header_value("X-Forwarded-Host"));
    const size_t comma = host.find(',');
    if (comma != std::string::npos)
        host = Trim(host.substr(0, comma));
    if (host.empty())
    {
        const std::string base = Trim(publicBaseUrl);
        const size_t scheme = base.find("://");
        if (scheme != std::string::npos)
        {
            const size_t slash = base.find('/', scheme + 3);
            host = base.substr(scheme + 3,
                               slash == std::string::npos ? std::string::npos : slash - (scheme + 3));
        }
    }
    return Lower(host);
}

std::string RequestScheme(const httplib::Request& request, const std::string& publicBaseUrl)
{
    std::string proto = Lower(Trim(request.get_header_value("X-Forwarded-Proto")));
    const size_t comma = proto.find(',');
    if (comma != std::string::npos)
        proto = Trim(proto.substr(0, comma));
    if (proto == "https" || proto == "http")
        return proto;
    return Lower(Trim(publicBaseUrl)).rfind("https://", 0) == 0 ? "https" : "http";
}

std::string RequestRawQuery(const httplib::Request& request)
{
    const size_t question = request.target.find('?');
    if (question == std::string::npos)
        return {};
    std::string query = request.target.substr(question + 1);
    const size_t hash = query.find('#');
    if (hash != std::string::npos)
        query.erase(hash);
    return query;
}

bool CoversRequiredComponents(const ParsedSignatureInput& input)
{
    bool authority = false;
    bool signatureAgent = false;
    for (const ParsedComponent& component : input.components)
    {
        if (component.lookup == "@authority")
            authority = true;
        if (component.lookup == "signature-agent")
        {
            if (component.hasKey && component.key != input.label)
                continue;
            signatureAgent = true;
        }
    }
    return authority && signatureAgent;
}

bool BuildSignatureBase(const httplib::Request& request, const std::string& publicBaseUrl,
                        const ParsedSignatureInput& input,
                        const SignatureAgentValue& agentValue, std::string& base)
{
    const std::string scheme = RequestScheme(request, publicBaseUrl);
    const std::string authority = RequestAuthority(request, publicBaseUrl);
    const std::string path = request.path.empty() ? "/" : request.path;
    const std::string query = RequestRawQuery(request);
    base.clear();
    for (const ParsedComponent& component : input.components)
    {
        std::string value;
        const std::string& lower = component.lookup;
        if (lower == "@method")
            value = request.method;
        else if (lower == "@authority")
            value = authority;
        else if (lower == "@scheme")
            value = scheme;
        else if (lower == "@path")
            value = path;
        else if (lower == "@query")
            value = "?" + query;
        else if (lower == "@request-target")
            value = path + (query.empty() ? std::string() : "?" + query);
        else if (lower == "@target-uri")
            value = scheme + "://" + authority + path +
                    (query.empty() ? std::string() : "?" + query);
        else if (lower == "signature-agent")
        {
            if (component.hasKey)
            {
                const auto raw = agentValue.rawValues.find(component.key);
                if (raw == agentValue.rawValues.end())
                    return false;
                value = raw->second;
            }
            else
            {
                value = agentValue.rawHeader;
            }
        }
        else if (component.hasKey || lower.empty() || lower[0] == '@')
            return false;
        else
        {
            value = Trim(request.get_header_value(lower));
            if (value.empty())
                return false;
        }
        base += component.identifier + ": " + value + "\n";
    }
    base += "\"@signature-params\": " + input.raw;
    return true;
}

bool VerifyEd25519(const std::vector<unsigned char>& publicKey, const std::string& message,
                   const std::vector<unsigned char>& signature)
{
    if (publicKey.size() != 32 || signature.size() != 64)
        return false;
    EVP_PKEY* key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                               publicKey.data(), publicKey.size());
    if (!key)
        return false;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    const bool ok = context &&
                    EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key) == 1 &&
                    EVP_DigestVerify(context, signature.data(), signature.size(),
                                     reinterpret_cast<const unsigned char*>(message.data()),
                                     message.size()) == 1;
    if (context)
        EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    return ok;
}

// ---------------------------------------------------------------------------
// Poppy delegated session verification
// ---------------------------------------------------------------------------

struct JwtParts
{
    std::string headerPart;
    std::string payloadPart;
    std::string signingInput;
    Json header;
    Json payload;
    std::vector<unsigned char> signature;
};

bool ParseJwt(const std::string& token, JwtParts& out)
{
    if (token.empty() || token.size() > 8192)
        return false;
    const size_t first = token.find('.');
    if (first == std::string::npos)
        return false;
    const size_t second = token.find('.', first + 1);
    if (second == std::string::npos || token.find('.', second + 1) != std::string::npos)
        return false;
    out.headerPart = token.substr(0, first);
    out.payloadPart = token.substr(first + 1, second - first - 1);
    const std::string signaturePart = token.substr(second + 1);
    if (out.headerPart.empty() || out.payloadPart.empty() || signaturePart.empty())
        return false;
    out.signingInput = out.headerPart + "." + out.payloadPart;
    std::vector<unsigned char> headerBytes;
    std::vector<unsigned char> payloadBytes;
    if (!Base64Decode(out.headerPart, headerBytes) ||
        !Base64Decode(out.payloadPart, payloadBytes) ||
        !Base64Decode(signaturePart, out.signature))
        return false;
    out.header = Json::parse(std::string(headerBytes.begin(), headerBytes.end()), nullptr, false);
    out.payload = Json::parse(std::string(payloadBytes.begin(), payloadBytes.end()), nullptr, false);
    return out.header.is_object() && out.payload.is_object();
}

bool HasPrivateJwkMembers(const Json& jwk)
{
    for (const char* name : {"d", "p", "q", "dp", "dq", "qi", "k", "oth"})
        if (jwk.contains(name))
            return true;
    return false;
}

struct EcJwk
{
    std::vector<unsigned char> x;
    std::vector<unsigned char> y;
};

bool ParseP256Jwk(const Json& jwk, EcJwk& out, std::string& canonical)
{
    if (!jwk.is_object() || JsonStringField(jwk, "kty") != "EC" ||
        JsonStringField(jwk, "crv") != "P-256" || HasPrivateJwkMembers(jwk))
        return false;
    if (!Base64Decode(JsonStringField(jwk, "x"), out.x) ||
        !Base64Decode(JsonStringField(jwk, "y"), out.y) || out.x.size() != 32 ||
        out.y.size() != 32)
        return false;
    canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + Base64UrlEncode(out.x) +
                "\",\"y\":\"" + Base64UrlEncode(out.y) + "\"}";
    return true;
}

bool ParseRsaJwk(const Json& jwk, std::vector<unsigned char>& modulus,
                 std::vector<unsigned char>& exponent, std::string& canonical)
{
    if (!jwk.is_object() || JsonStringField(jwk, "kty") != "RSA" ||
        HasPrivateJwkMembers(jwk))
        return false;
    if (!Base64Decode(JsonStringField(jwk, "n"), modulus) ||
        !Base64Decode(JsonStringField(jwk, "e"), exponent))
        return false;
    if (modulus.size() < 256 || modulus.size() > 1024 || exponent.empty() ||
        exponent.size() > 8)
        return false;
    canonical = "{\"e\":\"" + Base64UrlEncode(exponent) + "\",\"kty\":\"RSA\",\"n\":\"" +
                Base64UrlEncode(modulus) + "\"}";
    return true;
}

std::string DerTlv(unsigned char tag, const std::string& content)
{
    std::string out;
    out.push_back(static_cast<char>(tag));
    if (content.size() < 128)
    {
        out.push_back(static_cast<char>(content.size()));
    }
    else
    {
        std::string length;
        size_t remaining = content.size();
        while (remaining > 0)
        {
            length.insert(length.begin(), static_cast<char>(remaining & 0xff));
            remaining >>= 8;
        }
        out.push_back(static_cast<char>(0x80 | length.size()));
        out += length;
    }
    out += content;
    return out;
}

std::string DerInteger(const std::vector<unsigned char>& bytes)
{
    size_t start = 0;
    while (start + 1 < bytes.size() && bytes[start] == 0)
        ++start;
    std::string content(bytes.begin() + static_cast<std::ptrdiff_t>(start), bytes.end());
    if (content.empty())
        content.push_back('\0');
    if (static_cast<unsigned char>(content[0]) & 0x80)
        content.insert(content.begin(), '\0');
    return DerTlv(0x02, content);
}

std::string DerSequence(const std::vector<std::string>& items)
{
    std::string content;
    for (const std::string& item : items)
        content += item;
    return DerTlv(0x30, content);
}

std::string DerBitString(const std::string& bytes)
{
    return DerTlv(0x03, std::string(1, '\0') + bytes);
}

EVP_PKEY* LoadPublicKeyDer(const std::string& der)
{
    const unsigned char* pointer = reinterpret_cast<const unsigned char*>(der.data());
    return d2i_PUBKEY(nullptr, &pointer, static_cast<long>(der.size()));
}

std::string P256Spki(const EcJwk& key)
{
    static const unsigned char prefix[] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};
    std::string out(reinterpret_cast<const char*>(prefix), sizeof(prefix));
    out.append(key.x.begin(), key.x.end());
    out.append(key.y.begin(), key.y.end());
    return out;
}

std::string RsaSpki(const std::vector<unsigned char>& modulus,
                    const std::vector<unsigned char>& exponent)
{
    const std::string rsaPublic = DerSequence({DerInteger(modulus), DerInteger(exponent)});
    static const unsigned char algorithm[] = {
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
        0x00};
    return DerSequence({std::string(reinterpret_cast<const char*>(algorithm), sizeof(algorithm)),
                        DerBitString(rsaPublic)});
}

std::string EcdsaRawToDer(const std::vector<unsigned char>& raw)
{
    if (raw.size() != 64)
        return {};
    const std::vector<unsigned char> r(raw.begin(), raw.begin() + 32);
    const std::vector<unsigned char> s(raw.begin() + 32, raw.end());
    return DerSequence({DerInteger(r), DerInteger(s)});
}

bool VerifyEs256(const Json& jwk, const std::string& message,
                 const std::vector<unsigned char>& signature)
{
    EcJwk key;
    std::string canonical;
    if (!ParseP256Jwk(jwk, key, canonical) || signature.size() != 64)
        return false;
    EVP_PKEY* publicKey = LoadPublicKeyDer(P256Spki(key));
    if (!publicKey)
        return false;
    const std::string der = EcdsaRawToDer(signature);
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    const bool ok = context && !der.empty() &&
                    EVP_DigestVerifyInit(context, nullptr, EVP_sha256(), nullptr, publicKey) == 1 &&
                    EVP_DigestVerify(context, reinterpret_cast<const unsigned char*>(der.data()),
                                     der.size(),
                                     reinterpret_cast<const unsigned char*>(message.data()),
                                     message.size()) == 1;
    if (context)
        EVP_MD_CTX_free(context);
    EVP_PKEY_free(publicKey);
    return ok;
}

bool VerifyPs384(const Json& jwk, const std::string& message,
                 const std::vector<unsigned char>& signature)
{
    std::vector<unsigned char> modulus;
    std::vector<unsigned char> exponent;
    std::string canonical;
    if (!ParseRsaJwk(jwk, modulus, exponent, canonical))
        return false;
    EVP_PKEY* publicKey = LoadPublicKeyDer(RsaSpki(modulus, exponent));
    if (!publicKey)
        return false;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    EVP_PKEY_CTX* keyContext = nullptr;
    const bool ok = context &&
                    EVP_DigestVerifyInit(context, &keyContext, EVP_sha384(), nullptr, publicKey) == 1 &&
                    keyContext &&
                    EVP_PKEY_CTX_set_rsa_padding(keyContext, RSA_PKCS1_PSS_PADDING) == 1 &&
                    EVP_PKEY_CTX_set_rsa_pss_saltlen(keyContext, RSA_PSS_SALTLEN_DIGEST) == 1 &&
                    EVP_PKEY_CTX_set_rsa_mgf1_md(keyContext, EVP_sha384()) == 1 &&
                    EVP_DigestVerify(context, signature.data(), signature.size(),
                                     reinterpret_cast<const unsigned char*>(message.data()),
                                     message.size()) == 1;
    if (context)
        EVP_MD_CTX_free(context);
    EVP_PKEY_free(publicKey);
    return ok;
}

std::string JwkThumbprint(const Json& jwk)
{
    EcJwk ecKey;
    std::string canonical;
    if (ParseP256Jwk(jwk, ecKey, canonical))
        return Base64UrlEncode(Sha256Raw(canonical));
    std::vector<unsigned char> modulus;
    std::vector<unsigned char> exponent;
    if (ParseRsaJwk(jwk, modulus, exponent, canonical))
        return Base64UrlEncode(Sha256Raw(canonical));
    return {};
}

std::string CompanyOrigin(const std::string& publicBaseUrl)
{
    const std::string base = Trim(publicBaseUrl);
    const size_t scheme = base.find("://");
    if (scheme == std::string::npos)
        return {};
    const size_t slash = base.find('/', scheme + 3);
    std::string origin = slash == std::string::npos ? base : base.substr(0, slash);
    if (Lower(origin).rfind("https://", 0) != 0 && Lower(origin).rfind("http://", 0) != 0)
        return {};
    return origin;
}

struct SignatureCheck
{
    bool attempted = false;
    bool valid = false;
    std::string agent;
    std::string mappedAgent;
};

SignatureCheck CheckSignature(Database& db, const httplib::Request& request,
                              const std::string& publicBaseUrl,
                              const std::string& preferredAgent)
{
    SignatureCheck result;
    const std::string inputHeader = request.get_header_value("Signature-Input");
    const std::string signatureHeader = request.get_header_value("Signature");
    const std::string agentHeader = request.get_header_value("Signature-Agent");
    if (inputHeader.empty() && signatureHeader.empty() && agentHeader.empty())
        return result;
    result.attempted = true;
    const SignatureAgentValue agentValue = ParseSignatureAgent(agentHeader);
    {
        std::vector<std::string> uris;
        if (agentValue.bare)
            uris.push_back(agentValue.bareUri);
        for (const auto& [key, uri] : agentValue.members)
            uris.push_back(uri);
        for (const std::string& uri : uris)
        {
            std::string origin;
            std::string originError;
            if (NormalizeHttpsOrigin(uri, origin, originError))
            {
                const std::string mapped = AgentForDirectory(origin);
                if (!mapped.empty())
                {
                    result.mappedAgent = mapped;
                    break;
                }
            }
        }
    }
    if (inputHeader.empty() || signatureHeader.empty() || agentHeader.empty())
        return result;
    const auto inputs = ParseSignatureInput(inputHeader);
    const auto signatures = ParseSignatureHeader(signatureHeader);
    const long long now = static_cast<long long>(std::time(nullptr));
    for (const ParsedSignatureInput& input : inputs)
    {
        if (UnquoteSfValue(ParamRaw(input.params, "tag")) != "web-bot-auth")
            continue;
        if (!CoversRequiredComponents(input))
            continue;
        const auto signature = signatures.find(input.label);
        if (signature == signatures.end())
            continue;
        const std::string keyId = UnquoteSfValue(ParamRaw(input.params, "keyid"));
        if (keyId.empty() || keyId.size() > 128)
            continue;
        const std::string algorithm = UnquoteSfValue(ParamRaw(input.params, "alg"));
        if (!algorithm.empty() && Lower(algorithm) != "ed25519")
            continue;
        long long created = 0;
        long long expires = 0;
        if (!ParamInt(input.params, "created", created) ||
            !ParamInt(input.params, "expires", expires))
            continue;
        if (created > now + 60 || expires <= now || expires < created ||
            expires - created > 86400)
            continue;
        std::string uri;
        if (agentValue.bare)
        {
            uri = agentValue.bareUri;
        }
        else
        {
            const auto member = agentValue.members.find(input.label);
            if (member == agentValue.members.end())
                continue;
            uri = member->second;
        }
        std::string origin;
        std::string originError;
        if (!NormalizeHttpsOrigin(uri, origin, originError))
            continue;
        std::string base;
        if (!BuildSignatureBase(request, publicBaseUrl, input, agentValue, base))
            continue;
        const Json rows = db.Rows(
            "SELECT agent, public_key, directory_url, expires_at FROM agent_keys "
            "WHERE key_id = ?", keyId);
        std::vector<const Json*> ordered;
        for (const Json& row : rows)
            if (row.value("agent", std::string()) == preferredAgent)
                ordered.push_back(&row);
        for (const Json& row : rows)
            if (row.value("agent", std::string()) != preferredAgent)
                ordered.push_back(&row);
        for (const Json* rowPointer : ordered)
        {
            const Json& row = *rowPointer;
            const std::string rowAgent = row.value("agent", std::string());
            const std::string directory = row.value("directory_url", std::string());
            if (!directory.empty() && Lower(Trim(directory)) != origin)
                continue;
            if (row.contains("expires_at") && row["expires_at"].is_number_integer() &&
                row["expires_at"].get<long long>() <= now)
                continue;
            std::vector<unsigned char> publicKey;
            if (!Base64Decode(row.value("public_key", std::string()), publicKey) ||
                publicKey.size() != 32)
                continue;
            if (VerifyEd25519(publicKey, base, signature->second))
            {
                result.valid = true;
                result.agent = rowAgent;
                return result;
            }
        }
    }
    return result;
}

struct PoppyCheck
{
    bool attempted = false;
    bool valid = false;
    std::string agent;
};

PoppyCheck CheckPoppy(Database& db, const httplib::Request& request,
                      const std::string& publicBaseUrl)
{
    PoppyCheck result;
    const std::string token = Trim(request.get_header_value("Poppy-Session"));
    if (token.empty())
        return result;
    result.attempted = true;
    const std::string version = Trim(request.get_header_value("Poppy-Version"));
    if (version != "1.0" && version.rfind("1.", 0) != 0)
        return result;
    JwtParts session;
    if (!ParseJwt(token, session))
        return result;
    if (JsonStringField(session.header, "typ") != "poppy-session+jwt" ||
        JsonStringField(session.header, "alg") != "ES256")
        return result;
    const std::string sessionKid = JsonStringField(session.header, "kid");
    const std::string delegationToken = JsonStringField(session.header, "poppy_dlg");
    if (sessionKid.empty() || delegationToken.empty())
        return result;
    const Json& claims = session.payload;
    const std::string issuer = JsonStringField(claims, "iss");
    const std::string audience = JsonStringField(claims, "aud");
    const std::string sessionId = JsonStringField(claims, "sid");
    const std::string subject = JsonStringField(claims, "sub");
    const std::string method = JsonStringField(claims, "htm");
    const std::string uri = JsonStringField(claims, "htu");
    const std::string jwtId = JsonStringField(claims, "jti");
    long long issuedAt = 0;
    if (issuer.size() < 9 || issuer.size() > 512 || issuer.rfind("https://", 0) != 0 ||
        audience.empty() || sessionId.empty() || sessionId.size() > 128 || subject.empty() ||
        subject.size() > 128 || method.empty() || uri.empty() || uri.size() > 512 ||
        jwtId.empty() || jwtId.size() > 128 || !JsonIntField(claims, "iat", issuedAt))
        return result;
    const std::string company = CompanyOrigin(publicBaseUrl);
    if (company.empty() || audience != company)
        return result;
    if (method != request.method)
        return result;
    const std::string expectedUri =
        RequestScheme(request, publicBaseUrl) + "://" +
        RequestAuthority(request, publicBaseUrl) + (request.path.empty() ? "/" : request.path);
    if (uri != expectedUri)
        return result;
    const long long now = static_cast<long long>(std::time(nullptr));
    if (issuedAt > now + 5 || issuedAt < now - 60)
        return result;
    const std::string authorization = request.get_header_value("Authorization");
    if (authorization.empty())
    {
        if (claims.contains("ath"))
            return result;
    }
    else
    {
        if (authorization.rfind("Bearer ", 0) != 0)
            return result;
        const std::string expectedAth =
            Base64UrlEncode(Sha256Raw(authorization.substr(7)));
        const std::string ath = JsonStringField(claims, "ath");
        if (ath.empty() || ath != expectedAth)
            return result;
    }
    JwtParts delegation;
    if (!ParseJwt(delegationToken, delegation))
        return result;
    const std::string delegationAlg = JsonStringField(delegation.header, "alg");
    const std::string delegationTyp = JsonStringField(delegation.header, "typ");
    const std::string delegationKid = JsonStringField(delegation.header, "kid");
    if ((delegationAlg != "ES256" && delegationAlg != "PS384") ||
        delegationTyp != "poppy-delegation+jwt" || delegationKid.empty())
        return result;
    const Json& delegationClaims = delegation.payload;
    if (JsonStringField(delegationClaims, "iss") != issuer)
        return result;
    long long delegationIssuedAt = 0;
    long long delegationExpires = 0;
    if (!JsonIntField(delegationClaims, "iat", delegationIssuedAt) ||
        !JsonIntField(delegationClaims, "exp", delegationExpires))
        return result;
    if (delegationExpires <= now || delegationIssuedAt > now + 60 ||
        delegationExpires <= delegationIssuedAt || delegationExpires - delegationIssuedAt > 86400)
        return result;
    if (JsonStringField(delegationClaims, "jti").empty())
        return result;
    if (!delegationClaims.contains("cnf") || !delegationClaims["cnf"].is_object() ||
        !delegationClaims["cnf"].contains("jwk") ||
        !delegationClaims["cnf"]["jwk"].is_object())
        return result;
    const Json delegatedJwk = delegationClaims["cnf"]["jwk"];
    const Json rootRow = db.One(
        "SELECT agent, algorithm, jwk FROM agent_poppy_keys WHERE client_id = ? AND key_id = ?",
        issuer, delegationKid);
    if (rootRow.is_null() || rootRow.value("algorithm", std::string()) != delegationAlg)
        return result;
    const Json rootJwk = Json::parse(rootRow.value("jwk", std::string("{}")), nullptr, false);
    if (rootJwk.is_discarded() || !rootJwk.is_object())
        return result;
    const bool rootOk = delegationAlg == "ES256"
                            ? VerifyEs256(rootJwk, delegation.signingInput, delegation.signature)
                            : VerifyPs384(rootJwk, delegation.signingInput, delegation.signature);
    if (!rootOk)
        return result;
    EcJwk delegatedKey;
    std::string canonical;
    if (!ParseP256Jwk(delegatedJwk, delegatedKey, canonical))
        return result;
    if (JwkThumbprint(delegatedJwk) != sessionKid)
        return result;
    if (!VerifyEs256(delegatedJwk, session.signingInput, session.signature))
        return result;
    result.valid = true;
    result.agent = rootRow.value("agent", std::string());
    return result;
}

// ---------------------------------------------------------------------------
// IP ranges
// ---------------------------------------------------------------------------

struct ParsedCidr
{
    int family = 0;
    std::array<unsigned char, 16> bytes{};
    int bits = 0;
};

bool ParseCidr(const std::string& text, ParsedCidr& out)
{
    const size_t slash = text.find('/');
    if (slash == std::string::npos)
        return false;
    const std::string address = text.substr(0, slash);
    const std::string prefix = text.substr(slash + 1);
    if (prefix.empty() || prefix.size() > 3)
        return false;
    int bits = 0;
    for (char ch : prefix)
    {
        if (!std::isdigit(static_cast<unsigned char>(ch)))
            return false;
        bits = bits * 10 + (ch - '0');
    }
    out.bytes.fill(0);
#ifdef _WIN32
    (void)address;
    return false;
#else
    if (inet_pton(AF_INET, address.c_str(), out.bytes.data()) == 1)
    {
        if (bits < 0 || bits > 32)
            return false;
        out.family = AF_INET;
    }
    else if (inet_pton(AF_INET6, address.c_str(), out.bytes.data()) == 1)
    {
        if (bits < 0 || bits > 128)
            return false;
        out.family = AF_INET6;
    }
    else
    {
        return false;
    }
    out.bits = bits;
    return true;
#endif
}

bool PrefixMatches(const unsigned char* left, const unsigned char* right, int bits)
{
    const int full = bits / 8;
    for (int i = 0; i < full; ++i)
        if (left[i] != right[i])
            return false;
    const int remainder = bits % 8;
    if (remainder == 0)
        return true;
    const unsigned char mask = static_cast<unsigned char>(0xff << (8 - remainder));
    return (left[full] & mask) == (right[full] & mask);
}

// ---------------------------------------------------------------------------
// Trust source fetching
// ---------------------------------------------------------------------------

struct FetchSource
{
    std::string kind;
    std::string agent;
    std::string url;
    std::string directoryUrl;
};

std::vector<FetchSource> BuildSources()
{
    std::vector<FetchSource> sources;
    std::set<std::string> seen;
    const auto add = [&](const std::string& kind, const std::string& agent,
                         const std::string& url, const std::string& directoryUrl)
    {
        const std::string key = kind + "|" + agent + "|" + url;
        if (!seen.insert(key).second)
            return;
        sources.push_back({kind, agent, url, directoryUrl});
    };
    for (const auto& entry : AgentTable())
    {
        const AgentIdentity::AgentInfo& info = entry.second;
        if (!info.keyDirectory.empty())
            add("keys", info.name,
                info.keyDirectory + "/.well-known/http-message-signatures-directory",
                info.keyDirectory);
        for (const std::string& url : info.rangeSources)
            add("ranges", info.name, url, "");
    }
    return sources;
}

struct HttpResult
{
    bool ok = false;
    std::string body;
    std::string error;
};

HttpResult FetchUrl(const std::string& url)
{
    HttpResult result;
    const std::string prefix = "https://";
    if (url.rfind(prefix, 0) != 0)
    {
        result.error = "URL must use https";
        return result;
    }
    const std::string rest = url.substr(prefix.size());
    const size_t slash = rest.find('/');
    const std::string origin = rest.substr(0, slash);
    const std::string path = slash == std::string::npos ? "/" : rest.substr(slash);
    if (origin.empty() || origin.find('@') != std::string::npos ||
        origin.find(' ') != std::string::npos)
    {
        result.error = "Invalid URL";
        return result;
    }
    try
    {
        httplib::Client client("https://" + origin);
        client.set_connection_timeout(3, 0);
        client.set_read_timeout(5, 0);
        client.set_follow_location(false);
        client.enable_server_certificate_verification(true);
        auto response = client.Get(path, {{"User-Agent", "KlyroAgentVerifier/1.0"},
                                          {"Accept", "application/json"}});
        if (!response)
        {
            result.error = "Request failed";
            return result;
        }
        if (response->status != 200)
        {
            result.error = "HTTP " + std::to_string(response->status);
            return result;
        }
        if (response->body.size() > 512 * 1024)
        {
            result.error = "Response is too large";
            return result;
        }
        result.ok = true;
        result.body = response->body;
        return result;
    }
    catch (const std::exception& exception)
    {
        result.error = exception.what();
        return result;
    }
}

struct DirectoryKey
{
    std::string keyId;
    std::string publicKey;
    bool hasExpires = false;
    long long expiresAt = 0;
};

bool ParseKeyDirectory(const std::string& body, std::vector<DirectoryKey>& keys,
                       std::string& error)
{
    const Json document = Json::parse(body, nullptr, false);
    if (document.is_discarded() || !document.is_object() ||
        !document.contains("keys") || !document["keys"].is_array())
    {
        error = "Key directory is not a JWKS document";
        return false;
    }
    for (const Json& item : document["keys"])
    {
        if (!item.is_object() || JsonStringField(item, "kty") != "OKP" ||
            JsonStringField(item, "crv") != "Ed25519")
            continue;
        const std::string use = JsonStringField(item, "use");
        if (!use.empty() && use != "sig")
            continue;
        const std::string keyId = JsonStringField(item, "kid");
        if (keyId.empty() || keyId.size() > 128)
            continue;
        std::vector<unsigned char> raw;
        if (!Base64Decode(JsonStringField(item, "x"), raw) || raw.size() != 32)
            continue;
        DirectoryKey key;
        key.keyId = keyId;
        key.publicKey = Base64UrlEncode(raw);
        long long expires = 0;
        if (JsonIntField(item, "exp", expires))
        {
            key.hasExpires = true;
            key.expiresAt = expires;
        }
        keys.push_back(key);
    }
    return true;
}

bool ParseRangeDocument(const std::string& body, std::vector<std::string>& cidrs,
                        std::string& error)
{
    const Json document = Json::parse(body, nullptr, false);
    if (document.is_discarded() || !document.is_object() ||
        !document.contains("prefixes") || !document["prefixes"].is_array())
    {
        error = "IP range file has no prefixes";
        return false;
    }
    for (const Json& item : document["prefixes"])
    {
        std::string prefix;
        if (item.is_string())
            prefix = item.get<std::string>();
        else if (item.is_object())
        {
            const std::string v4 = JsonStringField(item, "ipv4Prefix");
            const std::string v6 = JsonStringField(item, "ipv6Prefix");
            prefix = !v4.empty() ? v4 : v6;
        }
        if (prefix.empty())
            continue;
        ParsedCidr parsed;
        if (!ParseCidr(prefix, parsed))
            continue;
        if (std::find(cidrs.begin(), cidrs.end(), prefix) == cidrs.end())
            cidrs.push_back(prefix);
    }
    if (cidrs.empty())
    {
        error = "IP range file has no valid prefixes";
        return false;
    }
    return true;
}

void ApplyDirectoryKeys(Database& db, const FetchSource& source,
                        const std::vector<DirectoryKey>& keys)
{
    const std::string now = IsoNow();
    const long long currentTime = static_cast<long long>(std::time(nullptr));
    db.Execute(
        "DELETE FROM agent_keys WHERE agent = ? AND source = 'directory' AND directory_url = ?",
        source.agent, source.directoryUrl);
    for (const DirectoryKey& key : keys)
    {
        if (key.hasExpires && key.expiresAt <= currentTime)
            continue;
        if (key.hasExpires)
            db.Execute(
                "INSERT INTO agent_keys(agent, key_id, public_key, source, directory_url, "
                "expires_at, created_at, updated_at) VALUES(?, ?, ?, 'directory', ?, ?, ?, ?) "
                "ON CONFLICT(agent, key_id) DO UPDATE SET public_key = excluded.public_key, "
                "source = 'directory', directory_url = excluded.directory_url, "
                "expires_at = excluded.expires_at, updated_at = excluded.updated_at",
                source.agent, key.keyId, key.publicKey, source.directoryUrl, key.expiresAt,
                now, now);
        else
            db.Execute(
                "INSERT INTO agent_keys(agent, key_id, public_key, source, directory_url, "
                "expires_at, created_at, updated_at) VALUES(?, ?, ?, 'directory', ?, NULL, ?, ?) "
                "ON CONFLICT(agent, key_id) DO UPDATE SET public_key = excluded.public_key, "
                "source = 'directory', directory_url = excluded.directory_url, "
                "expires_at = NULL, updated_at = excluded.updated_at",
                source.agent, key.keyId, key.publicKey, source.directoryUrl, now, now);
    }
}

void ApplyRanges(Database& db, const FetchSource& source,
                 const std::vector<std::string>& cidrs)
{
    const std::string now = IsoNow();
    db.Execute("DELETE FROM agent_ranges WHERE agent = ? AND source_url = ?", source.agent,
               source.url);
    for (const std::string& cidr : cidrs)
        db.Execute(
            "INSERT OR IGNORE INTO agent_ranges(agent, cidr, source_url, updated_at) "
            "VALUES(?, ?, ?, ?)", source.agent, cidr, source.url, now);
}

void RefreshTrustSources(Database& db, std::mutex& dbMutex, std::atomic<bool>& stop)
{
    for (const FetchSource& source : BuildSources())
    {
        if (stop.load())
            return;
        const HttpResult fetched = FetchUrl(source.url);
        bool ok = false;
        std::string error = fetched.error;
        std::vector<DirectoryKey> keys;
        std::vector<std::string> ranges;
        if (fetched.ok)
        {
            if (source.kind == "keys")
                ok = ParseKeyDirectory(fetched.body, keys, error);
            else
                ok = ParseRangeDocument(fetched.body, ranges, error);
        }
        std::lock_guard<std::mutex> lock(dbMutex);
        try
        {
            const std::string now = IsoNow();
            const std::string status = ok ? "ok" : "error";
            db.Execute(
                "INSERT INTO trust_sources(kind, agent, url, directory_url, last_attempt_at, "
                "last_success_at, status, error) VALUES(?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(kind, agent, url) DO UPDATE SET "
                "last_attempt_at = excluded.last_attempt_at, "
                "last_success_at = CASE WHEN excluded.status = 'ok' THEN excluded.last_success_at "
                "ELSE trust_sources.last_success_at END, status = excluded.status, "
                "error = excluded.error",
                source.kind, source.agent, source.url, source.directoryUrl, now, now, status,
                ok ? std::string() : CleanText(error, 200));
            if (ok)
            {
                if (source.kind == "keys")
                    ApplyDirectoryKeys(db, source, keys);
                else
                    ApplyRanges(db, source, ranges);
            }
        }
        catch (const std::exception& exception)
        {
            std::cerr << "Agent identity refresh: " << exception.what() << '\n';
        }
    }
}

// ---------------------------------------------------------------------------
// Handshake classification
// ---------------------------------------------------------------------------

const std::map<std::string, std::string>& CipherNames()
{
    static const std::map<std::string, std::string> names = [] {
        std::map<std::string, std::string> map;
        const auto add = [&map](const std::string& canonical,
                                std::initializer_list<const char*> aliases)
        {
            map[canonical] = canonical;
            for (const char* alias : aliases)
                map[alias] = canonical;
        };
        add("TLS_AES_128_GCM_SHA256", {});
        add("TLS_AES_256_GCM_SHA384", {});
        add("TLS_CHACHA20_POLY1305_SHA256", {"TLS_CHACHA20_POLY1305_SHA256"});
        add("TLS_AES_128_CCM_SHA256", {});
        add("TLS_AES_128_CCM_8_SHA256", {});
        add("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            {"ECDHE-ECDSA-AES128-GCM-SHA256"});
        add("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", {"ECDHE-RSA-AES128-GCM-SHA256"});
        add("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            {"ECDHE-ECDSA-AES256-GCM-SHA384"});
        add("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", {"ECDHE-RSA-AES256-GCM-SHA384"});
        add("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            {"ECDHE-ECDSA-CHACHA20-POLY1305", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305"});
        add("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            {"ECDHE-RSA-CHACHA20-POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305"});
        add("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", {"ECDHE-ECDSA-AES128-SHA"});
        add("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", {"ECDHE-RSA-AES128-SHA"});
        add("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", {"ECDHE-ECDSA-AES256-SHA"});
        add("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", {"ECDHE-RSA-AES256-SHA"});
        add("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", {"ECDHE-ECDSA-AES128-SHA256"});
        add("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", {"ECDHE-RSA-AES128-SHA256"});
        add("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", {"ECDHE-ECDSA-AES256-SHA384"});
        add("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", {"ECDHE-RSA-AES256-SHA384"});
        add("TLS_ECDHE_ECDSA_WITH_AES_128_CCM", {});
        add("TLS_ECDHE_ECDSA_WITH_AES_256_CCM", {});
        add("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", {});
        add("TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", {});
        add("TLS_EMPTY_RENEGOTIATION_INFO_SCSV", {});
        add("TLS_FALLBACK_SCSV", {});
        add("TLS_RSA_WITH_AES_128_GCM_SHA256", {"AES128-GCM-SHA256"});
        add("TLS_RSA_WITH_AES_256_GCM_SHA384", {"AES256-GCM-SHA384"});
        add("TLS_RSA_WITH_AES_128_CBC_SHA", {"AES128-SHA"});
        add("TLS_RSA_WITH_AES_256_CBC_SHA", {"AES256-SHA"});
        add("TLS_RSA_WITH_AES_128_CBC_SHA256", {"AES128-SHA256"});
        add("TLS_RSA_WITH_AES_256_CBC_SHA256", {"AES256-SHA256"});
        add("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", {"DHE-RSA-AES128-GCM-SHA256"});
        add("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", {"DHE-RSA-AES256-GCM-SHA384"});
        add("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", {"DHE-RSA-AES128-SHA"});
        add("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", {"DHE-RSA-AES256-SHA"});
        add("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", {"DHE-RSA-AES128-SHA256"});
        add("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", {"DHE-RSA-AES256-SHA256"});
        add("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            {"DHE-RSA-CHACHA20-POLY1305", "TLS_DHE_RSA_WITH_CHACHA20_POLY1305"});
        add("TLS_RSA_WITH_3DES_EDE_CBC_SHA", {"DES-CBC3-SHA"});
        add("TLS_RSA_WITH_RC4_128_SHA", {"RC4-SHA"});
        return map;
    }();
    return names;
}

bool IsTls13Suite(const std::string& name)
{
    return name.rfind("TLS_AES_", 0) == 0 || name == "TLS_CHACHA20_POLY1305_SHA256";
}

bool IsBrowserSuite(const std::string& name)
{
    if (IsTls13Suite(name))
        return true;
    if (name.rfind("TLS_ECDHE_", 0) == 0)
        return true;
    return name == "TLS_EMPTY_RENEGOTIATION_INFO_SCSV" || name == "TLS_FALLBACK_SCSV";
}

bool ConstantTimeEquals(const std::string& left, const std::string& right)
{
    if (left.size() != right.size())
        return false;
    unsigned char difference = 0;
    for (size_t i = 0; i < left.size(); ++i)
        difference |= static_cast<unsigned char>(left[i] ^ right[i]);
    return difference == 0;
}

std::string PeriodCutoff(const std::string& period)
{
    long long seconds = 86400;
    if (period == "7d")
        seconds = 604800;
    else if (period == "30d")
        seconds = 2592000;
    return IsoAfter(-seconds);
}

std::string TrustRangeStatus(Database& db)
{
    const Json rows = db.Rows(
        "SELECT status, COUNT(*) AS count FROM trust_sources WHERE kind = 'ranges' "
        "GROUP BY status");
    long long ok = 0;
    long long error = 0;
    for (const Json& row : rows)
    {
        const std::string status = row.value("status", std::string());
        const long long count = row.value("count", 0LL);
        if (status == "ok")
            ok += count;
        else if (status == "error")
            error += count;
    }
    if (ok > 0 && error == 0)
        return "ok";
    if (ok > 0)
        return "degraded";
    return "unavailable";
}

bool ValidKeyId(const std::string& value)
{
    if (value.empty() || value.size() > 128)
        return false;
    for (unsigned char ch : value)
    {
        if (!(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.' || ch == '+' ||
              ch == '/' || ch == '=' || ch == ':'))
            return false;
    }
    return true;
}

bool ValidClientId(const std::string& value)
{
    if (value.empty() || value.size() > 512)
        return false;
    for (unsigned char ch : value)
        if (ch <= 0x20 || ch >= 0x7f)
            return false;
    std::string origin;
    std::string error;
    return NormalizeHttpsOrigin(value, origin, error);
}
}

namespace AgentIdentity
{
const AgentInfo* MatchAgent(const std::string& lowerUserAgent)
{
    for (const auto& entry : AgentTable())
        if (lowerUserAgent.find(entry.first) != std::string::npos)
            return &entry.second;
    return nullptr;
}

const AgentInfo* FindAgent(const std::string& name)
{
    for (const auto& entry : AgentTable())
        if (entry.second.name == name)
            return &entry.second;
    return nullptr;
}

std::vector<std::string> AgentCategories()
{
    return {"search", "assistant", "ai_training", "link_preview", "feed_reader",
            "uptime", "seo", "security", "other"};
}

std::string CategoryForAgent(const std::string& agent)
{
    const AgentInfo* info = FindAgent(agent);
    return info ? info->category : std::string("other");
}

bool IsKnownAgent(const std::string& agent)
{
    return FindAgent(agent) != nullptr;
}

ProofAssessment AssessRequest(Database& db, const httplib::Request& request,
                              const std::string& publicBaseUrl,
                              const std::string& claimedAgent)
{
    ProofAssessment result;
    const bool hasSignature = !request.get_header_value("Signature").empty() ||
                              !request.get_header_value("Signature-Input").empty() ||
                              !request.get_header_value("Signature-Agent").empty();
    const bool hasPoppy = !request.get_header_value("Poppy-Session").empty();
    if (!hasSignature && !hasPoppy)
    {
        if (!claimedAgent.empty())
        {
            result.verdict = "pending";
            result.agent = claimedAgent;
        }
        return result;
    }
    SignatureCheck signature;
    PoppyCheck poppy;
    if (hasSignature)
        signature = CheckSignature(db, request, publicBaseUrl, claimedAgent);
    if (hasPoppy)
        poppy = CheckPoppy(db, request, publicBaseUrl);
    if (signature.valid || poppy.valid)
    {
        const std::string proofAgent = signature.valid ? signature.agent : poppy.agent;
        if (!claimedAgent.empty() && !proofAgent.empty() && claimedAgent != proofAgent)
        {
            result.verdict = "agent_impersonation";
            result.agent = claimedAgent;
            result.proofFailed = true;
            return result;
        }
        result.verdict = "verified_crawler";
        result.agent = !proofAgent.empty() ? proofAgent : claimedAgent;
        result.proofMethod = signature.valid ? "signature" : "delegated";
        result.delegated = poppy.valid;
        return result;
    }
    result.verdict = "agent_impersonation";
    result.proofFailed = true;
    result.agent = claimedAgent;
    if (result.agent.empty())
        result.agent = signature.mappedAgent;
    return result;
}

std::vector<std::string> RangesForAgent(Database& db, const std::string& agent)
{
    std::vector<std::string> ranges;
    for (const Json& row : db.Rows("SELECT cidr FROM agent_ranges WHERE agent = ?", agent))
        ranges.push_back(row.value("cidr", std::string()));
    return ranges;
}

bool IpInRanges(const std::string& ip, const std::vector<std::string>& cidrs)
{
    ParsedCidr address;
    address.bytes.fill(0);
#ifdef _WIN32
    (void)ip;
    (void)cidrs;
    return false;
#else
    if (inet_pton(AF_INET, ip.c_str(), address.bytes.data()) == 1)
        address.family = AF_INET;
    else if (inet_pton(AF_INET6, ip.c_str(), address.bytes.data()) == 1)
        address.family = AF_INET6;
    else
        return false;
    for (const std::string& cidr : cidrs)
    {
        ParsedCidr range;
        if (!ParseCidr(cidr, range) || range.family != address.family)
            continue;
        if (PrefixMatches(address.bytes.data(), range.bytes.data(), range.bits))
            return true;
    }
    return false;
#endif
}

HandshakeInfo InspectHandshake(const httplib::Request& request,
                               const std::string& telemetrySecret, bool browserClaimed)
{
    HandshakeInfo info;
    if (telemetrySecret.empty() || !browserClaimed)
        return info;
    const std::string token = request.get_header_value("X-Klyro-Edge-Token");
    if (!ConstantTimeEquals(token, telemetrySecret))
        return info;
    const std::string header = Trim(request.get_header_value("X-Klyro-TLS-Ciphers"));
    if (header.empty() || header.size() > 1024)
        return info;
    std::vector<std::string> tokens;
    std::string current;
    for (char ch : header)
    {
        if (ch == ':' || ch == ',' || std::isspace(static_cast<unsigned char>(ch)))
        {
            if (!current.empty())
            {
                tokens.push_back(current);
                current.clear();
            }
        }
        else
        {
            current.push_back(ch);
        }
    }
    if (!current.empty())
        tokens.push_back(current);
    if (tokens.empty() || tokens.size() > 64)
        return info;
    std::vector<std::string> canonicalList;
    for (const std::string& tokenText : tokens)
    {
        if (tokenText.size() > 64)
            return info;
        for (unsigned char ch : tokenText)
            if (!(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.'))
                return info;
        const auto found = CipherNames().find(Upper(tokenText));
        if (found == CipherNames().end())
            return info; // Unknown suite names stay unclassified.
        if (std::find(canonicalList.begin(), canonicalList.end(), found->second) ==
            canonicalList.end())
            canonicalList.push_back(found->second);
    }
    bool allBrowser = true;
    bool hasTls13 = false;
    bool hasEcdhe = false;
    for (const std::string& name : canonicalList)
    {
        allBrowser = allBrowser && IsBrowserSuite(name);
        hasTls13 = hasTls13 || IsTls13Suite(name);
        hasEcdhe = hasEcdhe || name.rfind("TLS_ECDHE_", 0) == 0;
    }
    const bool browser = allBrowser && hasTls13 && hasEcdhe &&
                         canonicalList.size() >= 3 && canonicalList.size() <= 24;
    std::string joined;
    for (const std::string& name : canonicalList)
    {
        if (!joined.empty())
            joined.push_back(':');
        joined += name;
    }
    info.handshake = joined.size() > 300 ? joined.substr(0, 300) : joined;
    info.fingerprint = Sha256Hex(info.handshake).substr(0, 16);
    info.handshakeClass = browser ? "browser" : "non_browser";
    return info;
}

bool ValidPeriod(const std::string& period, std::string& error)
{
    if (period == "24h" || period == "7d" || period == "30d")
        return true;
    error = "period must be 24h, 7d or 30d";
    return false;
}

Json OverviewReport(Database& db, const std::string& period, std::string& error)
{
    if (!ValidPeriod(period, error))
        return Json();
    const std::string since = PeriodCutoff(period);
    const Json rows = db.Rows(
        "SELECT agent, COUNT(*) AS claimed, "
        "SUM(CASE WHEN verdict = 'verified_crawler' THEN 1 ELSE 0 END) AS proven, "
        "SUM(CASE WHEN verdict = 'agent_impersonation' THEN 1 ELSE 0 END) AS forged, "
        "SUM(CASE WHEN verdict NOT IN ('verified_crawler', 'agent_impersonation') "
        "THEN 1 ELSE 0 END) AS unproven "
        "FROM edge_requests WHERE agent != '' AND created_at >= ? "
        "GROUP BY agent ORDER BY claimed DESC, agent ASC", since);
    long long claimed = 0;
    long long proven = 0;
    long long unproven = 0;
    long long forged = 0;
    Json ranking = Json::array();
    for (const Json& row : rows)
    {
        const std::string agent = row.value("agent", std::string());
        const long long rowClaimed = row.value("claimed", 0LL);
        const long long rowProven = row.value("proven", 0LL);
        const long long rowUnproven = row.value("unproven", 0LL);
        const long long rowForged = row.value("forged", 0LL);
        claimed += rowClaimed;
        proven += rowProven;
        unproven += rowUnproven;
        forged += rowForged;
        ranking.push_back({{"agent", agent},
                           {"category", CategoryForAgent(agent)},
                           {"claimed", rowClaimed},
                           {"proven", rowProven},
                           {"unproven", rowUnproven},
                           {"forged", rowForged}});
    }
    const std::string rangeStatus = TrustRangeStatus(db);
    std::string warning;
    if (claimed > 0 && proven == 0 && forged == 0)
        warning = rangeStatus == "ok" ? "no_verifiable_agent_traffic"
                                      : "range_sources_unavailable";
    return {
        {"period", period},
        {"since", since},
        {"claimed", claimed},
        {"proven", proven},
        {"unproven", unproven},
        {"forged", forged},
        {"impersonationAttempts", forged},
        {"rangeStatus", rangeStatus},
        {"warning", warning},
        {"detectionsPath", forged > 0
             ? "/api/v1/admin/verified-agents/detections?period=" + period +
                   "&verdict=agent_impersonation"
             : ""},
        {"ranking", ranking},
    };
}

Json AgentsReport(Database& db, const std::string& period, std::string& error)
{
    if (!ValidPeriod(period, error))
        return Json();
    const std::string since = PeriodCutoff(period);
    const Json rows = db.Rows(
        "SELECT agent, COUNT(*) AS claimed, "
        "SUM(CASE WHEN verdict = 'verified_crawler' THEN 1 ELSE 0 END) AS proven, "
        "SUM(CASE WHEN verdict = 'agent_impersonation' THEN 1 ELSE 0 END) AS forged, "
        "SUM(CASE WHEN verdict NOT IN ('verified_crawler', 'agent_impersonation') "
        "THEN 1 ELSE 0 END) AS unproven, "
        "MAX(CASE WHEN verdict = 'verified_crawler' AND proof_method IN ('signature', 'delegated') "
        "THEN 3 WHEN verdict = 'verified_crawler' AND proof_method = 'ip_range' THEN 2 "
        "WHEN verdict = 'verified_crawler' THEN 1 ELSE 0 END) AS proof_rank, "
        "SUM(CASE WHEN verdict = 'verified_crawler' AND delegated = 1 THEN 1 ELSE 0 END) "
        "AS delegated_count "
        "FROM edge_requests WHERE agent != '' AND created_at >= ? "
        "GROUP BY agent ORDER BY claimed DESC, agent ASC", since);
    Json agents = Json::array();
    long long claimed = 0;
    long long proven = 0;
    long long forged = 0;
    for (const Json& row : rows)
    {
        const std::string agent = row.value("agent", std::string());
        const long long rowClaimed = row.value("claimed", 0LL);
        const long long rowProven = row.value("proven", 0LL);
        const long long rowUnproven = row.value("unproven", 0LL);
        const long long rowForged = row.value("forged", 0LL);
        claimed += rowClaimed;
        proven += rowProven;
        forged += rowForged;
        const long long proofRank = row.value("proof_rank", 0LL);
        std::string strongestProof = "none";
        if (proofRank >= 3)
            strongestProof = "signature";
        else if (proofRank == 2)
            strongestProof = "ip_range";
        else if (proofRank == 1)
            strongestProof = "reverse_dns";
        agents.push_back({
            {"agent", agent},
            {"category", CategoryForAgent(agent)},
            {"claimed", rowClaimed},
            {"proven", rowProven},
            {"unproven", rowUnproven},
            {"forged", rowForged},
            {"strongestProof", strongestProof},
            {"delegated", row.value("delegated_count", 0LL) > 0},
            {"detectionsPath", rowForged > 0
                 ? "/api/v1/admin/verified-agents/detections?period=" + period + "&agent=" +
                       agent + "&verdict=agent_impersonation"
                 : ""},
        });
    }
    const std::string rangeStatus = TrustRangeStatus(db);
    std::string warning;
    if (claimed > 0 && proven == 0 && forged == 0)
        warning = rangeStatus == "ok" ? "no_verifiable_agent_traffic"
                                      : "range_sources_unavailable";
    return {
        {"period", period},
        {"since", since},
        {"rangeStatus", rangeStatus},
        {"warning", warning},
        {"agents", agents},
    };
}

Json HandshakesReport(Database& db, const std::string& period, bool telemetryEnabled,
                      std::string& error)
{
    if (!ValidPeriod(period, error))
        return Json();
    const std::string since = PeriodCutoff(period);
    const Json totalRow = db.One(
        "SELECT COUNT(*) AS count FROM edge_requests "
        "WHERE handshake_class = 'non_browser' AND created_at >= ?", since);
    const long long total = totalRow.is_object() ? totalRow.value("count", 0LL) : 0LL;
    const Json rows = db.Rows(
        "SELECT handshake, COUNT(*) AS requests, COUNT(DISTINCT ip_hash) AS addresses, "
        "MAX(created_at) AS last_seen FROM edge_requests "
        "WHERE handshake_class = 'non_browser' AND created_at >= ? "
        "GROUP BY handshake ORDER BY requests DESC, handshake ASC LIMIT 50", since);
    Json handshakes = Json::array();
    for (const Json& row : rows)
    {
        const std::string handshake = row.value("handshake", std::string());
        handshakes.push_back({
            {"fingerprint", Sha256Hex(handshake).substr(0, 16)},
            {"handshake", handshake},
            {"requests", row.value("requests", 0LL)},
            {"distinctAddresses", row.value("addresses", 0LL)},
            {"lastSeenAt", row.value("last_seen", std::string())},
        });
    }
    return {
        {"period", period},
        {"since", since},
        {"telemetryEnabled", telemetryEnabled},
        {"browserClaimedNonBrowser", total},
        {"handshakes", handshakes},
    };
}

Json DetectionsReport(Database& db, const std::string& period, const std::string& agent,
                      const std::string& verdict, int limit, std::string& error)
{
    if (!ValidPeriod(period, error))
        return Json();
    if (agent.size() > 64)
    {
        error = "Invalid agent filter";
        return Json();
    }
    for (unsigned char ch : agent)
    {
        if (!(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.'))
        {
            error = "Invalid agent filter";
            return Json();
        }
    }
    if (!verdict.empty() && verdict != "pending" && verdict != "verified_crawler" &&
        verdict != "unverified_crawler" && verdict != "agent_impersonation")
    {
        error = "verdict must be pending, verified_crawler, unverified_crawler, or "
                "agent_impersonation";
        return Json();
    }
    std::string sql =
        "SELECT id, ip_hash, method, page_path, user_agent, agent, flags, score, verdict, "
        "proof_method, delegated, rdns_host, action, mode, handshake_class, created_at, "
        "updated_at FROM edge_requests WHERE agent != '' AND created_at >= ?";
    std::vector<SqlValue> values{PeriodCutoff(period)};
    if (!agent.empty())
    {
        sql += " AND agent = ?";
        values.push_back(agent);
    }
    if (!verdict.empty())
    {
        sql += " AND verdict = ?";
        values.push_back(verdict);
    }
    sql += " ORDER BY id DESC LIMIT ?";
    values.push_back(static_cast<long long>(std::clamp(limit, 1, 200)));
    Json detections = Json::array();
    for (const Json& row : db.RowsBound(sql, values))
    {
        Json flags = Json::parse(row.value("flags", std::string("[]")), nullptr, false);
        const std::string rowAgent = row.value("agent", std::string());
        detections.push_back({
            {"id", row["id"]},
            {"ipHash", row["ip_hash"]},
            {"agent", rowAgent},
            {"category", CategoryForAgent(rowAgent)},
            {"method", row["method"]},
            {"path", row["page_path"]},
            {"userAgent", row["user_agent"]},
            {"flags", flags.is_array() ? flags : Json::array()},
            {"score", row["score"]},
            {"verdict", row["verdict"]},
            {"proofMethod", row["proof_method"]},
            {"delegated", row.value("delegated", 0LL) != 0},
            {"rdnsHost", row["rdns_host"]},
            {"action", row["action"]},
            {"mode", row["mode"]},
            {"handshakeClass", row["handshake_class"]},
            {"createdAt", row["created_at"]},
            {"updatedAt", row["updated_at"]},
        });
    }
    return {{"period", period}, {"detections", detections}};
}

bool ImportKey(Database& db, const Json& body, Json& result, std::string& error)
{
    error.clear();
    if (!body.is_object())
    {
        error = "Invalid trusted key";
        return false;
    }
    static const std::set<std::string> allowedFields{"provider", "agent", "keyId",
                                                     "publicKey", "clientId"};
    for (auto it = body.begin(); it != body.end(); ++it)
    {
        if (!allowedFields.contains(it.key()))
        {
            error = "Unknown trusted key field: " + it.key();
            return false;
        }
    }
    std::string provider = "webbotauth";
    if (body.contains("provider"))
    {
        if (!body["provider"].is_string() ||
            (body["provider"].get<std::string>() != "webbotauth" &&
             body["provider"].get<std::string>() != "poppy"))
        {
            error = "provider must be webbotauth or poppy";
            return false;
        }
        provider = body["provider"].get<std::string>();
    }
    const std::string agent = body.contains("agent") && body["agent"].is_string()
                                  ? body["agent"].get<std::string>() : std::string();
    if (!IsKnownAgent(agent))
    {
        error = "agent must be a known agent name";
        return false;
    }
    const std::string keyId = body.contains("keyId") && body["keyId"].is_string()
                                  ? body["keyId"].get<std::string>() : std::string();
    if (!ValidKeyId(keyId))
    {
        error = "keyId must be 1-128 characters of letters, digits, or -_.+/=:";
        return false;
    }
    const std::string now = IsoNow();
    if (provider == "webbotauth")
    {
        if (body.contains("clientId"))
        {
            error = "clientId is only used for poppy keys";
            return false;
        }
        std::vector<unsigned char> publicKey;
        if (!body.contains("publicKey") || !body["publicKey"].is_string() ||
            !Base64Decode(body["publicKey"].get<std::string>(), publicKey) ||
            publicKey.size() != 32)
        {
            error = "publicKey must be a base64url Ed25519 key of 32 bytes";
            return false;
        }
        const std::string encoded = Base64UrlEncode(publicKey);
        db.Execute(
            "INSERT INTO agent_keys(agent, key_id, public_key, source, directory_url, "
            "expires_at, created_at, updated_at) VALUES(?, ?, ?, 'manual', '', NULL, ?, ?) "
            "ON CONFLICT(agent, key_id) DO UPDATE SET public_key = excluded.public_key, "
            "source = 'manual', directory_url = '', expires_at = NULL, "
            "updated_at = excluded.updated_at",
            agent, keyId, encoded, now, now);
        result = {{"provider", "webbotauth"}, {"agent", agent}, {"keyId", keyId},
                  {"algorithm", "ed25519"}, {"source", "manual"}};
        return true;
    }
    const std::string clientId = body.contains("clientId") && body["clientId"].is_string()
                                     ? body["clientId"].get<std::string>() : std::string();
    if (!ValidClientId(clientId))
    {
        error = "clientId must be an https URL of at most 512 characters";
        return false;
    }
    if (!body.contains("publicKey") || !body["publicKey"].is_object())
    {
        error = "publicKey must be a JWK object for poppy keys";
        return false;
    }
    const Json publicKey = body["publicKey"];
    std::string algorithm;
    std::string canonical;
    EcJwk ecKey;
    std::vector<unsigned char> modulus;
    std::vector<unsigned char> exponent;
    if (ParseP256Jwk(publicKey, ecKey, canonical))
        algorithm = "ES256";
    else if (ParseRsaJwk(publicKey, modulus, exponent, canonical))
        algorithm = "PS384";
    else
    {
        error = "publicKey must be a P-256 EC JWK or an RSA JWK with 2048-8192 bits";
        return false;
    }
    db.Execute(
        "INSERT INTO agent_poppy_keys(agent, client_id, key_id, algorithm, jwk, source, "
        "created_at, updated_at) VALUES(?, ?, ?, ?, ?, 'manual', ?, ?) "
        "ON CONFLICT(client_id, key_id) DO UPDATE SET agent = excluded.agent, "
        "algorithm = excluded.algorithm, jwk = excluded.jwk, source = 'manual', "
        "updated_at = excluded.updated_at",
        agent, clientId, keyId, algorithm, canonical, now, now);
    result = {{"provider", "poppy"}, {"agent", agent}, {"clientId", clientId},
              {"keyId", keyId}, {"algorithm", algorithm}, {"source", "manual"}};
    return true;
}

Json ListKeys(Database& db)
{
    Json keys = Json::array();
    for (const Json& row : db.Rows(
             "SELECT agent, key_id, source, created_at FROM agent_keys "
             "ORDER BY agent ASC, key_id ASC"))
    {
        keys.push_back({{"provider", "webbotauth"},
                        {"agent", row.value("agent", std::string())},
                        {"keyId", row.value("key_id", std::string())},
                        {"algorithm", "ed25519"},
                        {"source", row.value("source", std::string())},
                        {"createdAt", row.value("created_at", std::string())}});
    }
    for (const Json& row : db.Rows(
             "SELECT agent, client_id, key_id, algorithm, source, created_at "
             "FROM agent_poppy_keys ORDER BY client_id ASC, key_id ASC"))
    {
        keys.push_back({{"provider", "poppy"},
                        {"agent", row.value("agent", std::string())},
                        {"clientId", row.value("client_id", std::string())},
                        {"keyId", row.value("key_id", std::string())},
                        {"algorithm", row.value("algorithm", std::string())},
                        {"source", row.value("source", std::string())},
                        {"createdAt", row.value("created_at", std::string())}});
    }
    return {{"keys", keys}};
}

void RunTrustWorker(Database& db, std::mutex& dbMutex, std::atomic<bool>& stop)
{
    bool fetchEnabled = true;
    if (const char* toggle = std::getenv("KLYRO_TRUST_FETCH"))
    {
        const std::string value = Lower(Trim(toggle));
        if (value == "0" || value == "false" || value == "off" || value == "no")
            fetchEnabled = false;
    }
    while (!stop.load())
    {
        if (fetchEnabled)
            RefreshTrustSources(db, dbMutex, stop);
        for (int tick = 0; tick < 432000 && !stop.load(); ++tick)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}
}
