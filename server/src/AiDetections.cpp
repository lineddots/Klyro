#include "AiDetections.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <ctime>
#include <iomanip>
#include <optional>
#include <set>
#include <sstream>

namespace
{
using Json = nlohmann::json;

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

std::string TrimLower(std::string value)
{
    return Lower(Trim(std::move(value)));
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

std::string Str(const Json& row, const char* key)
{
    if (!row.is_object() || !row.contains(key))
        return {};
    const Json& value = row.at(key);
    return value.is_string() ? value.get<std::string>() : std::string();
}

long long Int(const Json& row, const char* key)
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

double Num(const Json& row, const char* key)
{
    if (!row.is_object() || !row.contains(key))
        return 0.0;
    const Json& value = row.at(key);
    if (value.is_number())
        return value.get<double>();
    return 0.0;
}

bool HasFlag(const std::vector<std::string>& flags, const std::string& wanted)
{
    return std::find(flags.begin(), flags.end(), wanted) != flags.end();
}

bool HasAnyFlag(const std::vector<std::string>& flags,
                const std::set<std::string>& wanted)
{
    for (const std::string& flag : flags)
        if (wanted.contains(flag))
            return true;
    return false;
}

std::vector<std::string> ParseFlags(const Json& parsed)
{
    std::vector<std::string> out;
    if (!parsed.is_array())
        return out;
    for (const Json& item : parsed)
        if (item.is_string())
            out.push_back(item.get<std::string>());
    return out;
}

std::string HostFromUrl(const std::string& url)
{
    std::string text = TrimLower(url);
    const size_t scheme = text.find("://");
    if (scheme != std::string::npos)
        text = text.substr(scheme + 3);
    const size_t slash = text.find('/');
    if (slash != std::string::npos)
        text = text.substr(0, slash);
    const size_t query = text.find_first_of("?#");
    if (query != std::string::npos)
        text = text.substr(0, query);
    const size_t at = text.rfind('@');
    if (at != std::string::npos)
        text = text.substr(at + 1);
    if (!text.empty() && text.front() == '[')
    {
        const size_t close = text.find(']');
        if (close != std::string::npos)
            text = text.substr(0, close + 1);
    }
    else
    {
        const size_t colon = text.find(':');
        if (colon != std::string::npos)
            text = text.substr(0, colon);
    }
    while (!text.empty() && text.back() == '.')
        text.pop_back();
    return text;
}

bool HostMatchesDomain(const std::string& host, const std::string& domain)
{
    if (host == domain)
        return true;
    return host.size() > domain.size() &&
           host.compare(host.size() - domain.size(), domain.size(), domain) == 0 &&
           host[host.size() - domain.size() - 1] == '.';
}

std::string PercentDecode(const std::string& value)
{
    std::string out;
    out.reserve(value.size());
    for (size_t i = 0; i < value.size(); ++i)
    {
        const char ch = value[i];
        if (ch == '%' && i + 2 < value.size() &&
            std::isxdigit(static_cast<unsigned char>(value[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(value[i + 2])))
        {
            const std::string hex = value.substr(i + 1, 2);
            out.push_back(static_cast<char>(std::stoi(hex, nullptr, 16)));
            i += 2;
        }
        else if (ch == '+')
            out.push_back(' ');
        else
            out.push_back(ch);
    }
    return out;
}

std::vector<std::pair<std::string, std::string>> QueryPairs(const std::string& path)
{
    std::vector<std::pair<std::string, std::string>> pairs;
    const size_t start = path.find('?');
    if (start == std::string::npos)
        return pairs;
    std::string query = path.substr(start + 1);
    const size_t hash = query.find('#');
    if (hash != std::string::npos)
        query = query.substr(0, hash);
    std::stringstream stream(query);
    std::string part;
    while (std::getline(stream, part, '&'))
    {
        if (part.empty())
            continue;
        const size_t equals = part.find('=');
        std::string key = equals == std::string::npos ? part : part.substr(0, equals);
        std::string value = equals == std::string::npos ? std::string() : part.substr(equals + 1);
        pairs.emplace_back(TrimLower(PercentDecode(key)), TrimLower(PercentDecode(value)));
    }
    return pairs;
}

std::string MatchPlatformNeedle(const std::string& value)
{
    if (value.empty())
        return {};
    for (const auto& item : AiDetections::Platforms())
        for (const std::string& needle : item.needles)
            if (value.find(needle) != std::string::npos)
                return item.platform;
    return {};
}

const std::set<std::string>& PluginFlagSet()
{
    static const std::set<std::string> flags{
        "claude_extension", "chatgpt_extension", "copilot_extension",
        "gemini_extension", "perplexity_extension", "monica_extension",
        "jasper_extension", "writesonic_extension", "merlin_extension",
        "sider_extension", "maxai_extension", "generic_ai_extension",
        "ai_context_menu", "modified_mutation_observer", "wrapped_fetch",
        "wrapped_xhr", "ai_extension_assistant", "ai_writing_extension",
        "ai_other_signal", "mutation_observer_modified"};
    return flags;
}

const std::set<std::string>& VisionFlagSet()
{
    static const std::set<std::string> flags{
        "ghost_clicks", "click_ghost", "instant_clicks", "click_instant",
        "clicks_no_pre_movement", "click_no_pre_move"};
    return flags;
}

const std::set<std::string>& SuspiciousFlagSet()
{
    static const std::set<std::string> flags{
        "wrapped_fetch", "wrapped_xhr", "modified_mutation_observer",
        "mutation_observer_modified", "ai_context_menu"};
    return flags;
}

const std::set<std::string>& StrongAutomationFlags()
{
    static const std::set<std::string> flags{
        "webdriver", "automation_framework", "headless", "cdp_artifact",
        "ai_crawler", "synthetic_mouse_move", "synthetic_click",
        "extension_click", "ghost_clicks", "click_ghost", "instant_clicks",
        "click_instant", "clicks_no_pre_movement", "click_no_pre_move",
        "honeypot"};
    return flags;
}

double RatioNumber(long long crawls, long long referrals)
{
    if (crawls <= 0 || referrals <= 0)
        return 0.0;
    return static_cast<double>(crawls) / static_cast<double>(referrals);
}

std::string RatioLabel(long long crawls, long long referrals)
{
    if (crawls <= 0 || referrals <= 0)
        return "—";
    const double ratio = static_cast<double>(crawls) / static_cast<double>(referrals);
    std::ostringstream out;
    if (ratio >= 1.0)
    {
        if (ratio >= 10.0)
            out << std::llround(ratio);
        else
        {
            out << std::fixed << std::setprecision(1) << ratio;
            std::string text = out.str();
            if (text.size() > 2 && text.substr(text.size() - 2) == ".0")
                text = text.substr(0, text.size() - 2);
            return text + ":1";
        }
        return out.str() + ":1";
    }
    out << "1:" << std::llround(1.0 / ratio);
    return out.str();
}

Json DetectionsJsonFromBotRow(const Json& row)
{
    const std::string flagsText = Str(row, "flags");
    const std::string signalsText = Str(row, "signals");
    Json flags = Json::parse(flagsText, nullptr, false);
    Json signals = Json::parse(signalsText, nullptr, false);
    if (!flags.is_array())
        flags = Json::array();
    if (!signals.is_object())
        signals = Json::object();
    return AiDetections::ClientDetectionJson(row, flags, signals);
}

Json EdgesJsonFromRow(const Json& row)
{
    const Json flags = Json::parse(Str(row, "flags"), nullptr, false);
    const Json safeFlags = flags.is_array() ? flags : Json::array();
    const std::vector<std::string> flagList = ParseFlags(safeFlags);
    const long long id = Int(row, "id");
    const long long score = Int(row, "score");
    const std::string verdict = Str(row, "verdict");
    const std::string agent = Str(row, "agent");
    const std::string scraperName = Str(row, "ai_scraper_name");
    const std::string scraperOperator = Str(row, "ai_scraper_operator");
    const std::string scraperCategory = Str(row, "ai_scraper_category");
    const int scraperScore = static_cast<int>(Int(row, "ai_scraper_score"));
    const double confidence = Num(row, "ai_scraper_confidence");
    const std::string llmPlatform = Str(row, "llm_platform");
    const std::string llmCategory = Str(row, "llm_category");
    const std::string llmSignal = Str(row, "llm_referral_signal");
    const std::string referrerOrigin = Str(row, "referrer_origin");
    const std::string landingPath = Str(row, "landing_path");
    const AiDetections::AutomationResult automation =
        AiDetections::ClassifyEdgeAutomation(flagList, verdict, agent, scraperName,
                                             static_cast<int>(score));
    const std::string threatCategory = !scraperCategory.empty()
        ? AiDetections::ThreatCategoryForScraper(scraperCategory) : std::string("crawler");
    Json scoreComponents = {
        {"ai_scraper_score", scraperScore},
        {"ai_scraper_confidence", confidence},
        {"ai_scraper_category", scraperCategory},
        {"ai_scraper_name", scraperName},
        {"bot_flags_score", 0},
        {"form_analysis_score", 0},
        {"honeypot_score", 0},
        {"attack_signature_score", 0},
    };
    Json metadata = {
        {"triggers", safeFlags},
        {"ai_scraper", {
            {"name", scraperName},
            {"operator", scraperOperator},
            {"category", scraperCategory},
            {"score", scraperScore},
            {"confidence", confidence},
        }},
        {"automation", {
            {"value", automation.value},
            {"reason", automation.reason},
            {"agent", automation.agent},
        }},
    };
    if (!llmPlatform.empty())
    {
        metadata["is_llm_referral"] = "true";
        metadata["llm_platform"] = llmPlatform;
        metadata["llm_category"] = llmCategory;
        metadata["llm_referral_signal"] = llmSignal;
    }
    return {
        {"id", id},
        {"uid", "edge:" + std::to_string(id)},
        {"source", "edge_worker"},
        {"path", Str(row, "page_path")},
        {"requested_path", Str(row, "page_path")},
        {"method", Str(row, "method")},
        {"userAgent", Str(row, "user_agent")},
        {"ipHash", Str(row, "ip_hash")},
        {"agent", agent},
        {"verdict", verdict},
        {"proofMethod", Str(row, "proof_method")},
        {"delegated", Int(row, "delegated") != 0},
        {"action", Str(row, "action")},
        {"mode", Str(row, "mode")},
        {"agent_impersonation", verdict == "agent_impersonation"},
        {"flags", safeFlags},
        {"triggers", safeFlags},
        {"score", score},
        {"unified_score", score},
        {"threat_level", AiDetections::ThreatLevel(static_cast<int>(score))},
        {"threat_category", threatCategory},
        {"score_components", scoreComponents},
        {"automation", {
            {"value", automation.value},
            {"reason", automation.reason},
            {"agent", automation.agent},
        }},
        {"automation_value", automation.value},
        {"automation_reason", automation.reason},
        {"agent_name", automation.agent},
        {"ai_scraper_name", scraperName},
        {"ai_scraper_operator", scraperOperator},
        {"ai_scraper_category", scraperCategory},
        {"ai_scraper_score", scraperScore},
        {"ai_scraper_confidence", confidence},
        {"is_llm_referral", !llmPlatform.empty()},
        {"llm_platform", llmPlatform},
        {"llm_category", llmCategory},
        {"llm_referral_signal", llmSignal},
        {"referrerOrigin", referrerOrigin},
        {"landingPath", landingPath},
        {"metadata", metadata},
        {"createdAt", Str(row, "created_at")},
        {"updatedAt", Str(row, "updated_at")},
    };
}

Json CompactBotRow(const Json& row, const Json& flags, const Json& signals)
{
    const Json behavior = signals.is_object() && signals.contains("behavior") &&
            signals["behavior"].is_object() ? signals["behavior"] : Json::object();
    return {
        {"id", Int(row, "id")},
        {"sessionId", Str(row, "session_id")},
        {"page", Str(row, "page_path")},
        {"score", Int(row, "score")},
        {"formScore", Int(row, "form_score")},
        {"agent", Str(row, "agent")},
        {"flags", flags},
        {"formAnalysis", behavior.contains("formAnalysis") ? behavior["formAnalysis"] : Json()},
        {"clickAnalysis", behavior.contains("clickAnalysis") ? behavior["clickAnalysis"] : Json()},
        {"updatedAt", Str(row, "updated_at")},
    };
}
}

namespace AiDetections
{
const std::vector<ScraperInfo>& Registry()
{
    static const std::vector<ScraperInfo> entries{
        {"GPTBot", "OpenAI", "training_crawler", 85, 0.95, "GPTBot", "AI training"},
        {"ChatGPT-User", "OpenAI", "ai_assistant", 85, 0.90, "ChatGPT-User", "User-triggered fetch for ChatGPT"},
        {"OAI-SearchBot", "OpenAI", "ai_search_crawler", 80, 0.90, "OAI-SearchBot", "AI search index"},
        {"ClaudeBot", "Anthropic", "training_crawler", 85, 0.95, "ClaudeBot", "AI training"},
        {"Claude-User", "Anthropic", "ai_assistant", 85, 0.90, "Claude-User", "User-triggered fetch for Claude"},
        {"Claude-SearchBot", "Anthropic", "ai_search_crawler", 80, 0.90, "Claude-SearchBot", "AI search index"},
        {"Anthropic", "Anthropic", "training_crawler", 85, 0.95, "anthropic-ai", "AI training"},
        {"CCBot", "Common Crawl", "training_crawler", 80, 0.95, "CCBot", "AI training"},
        {"Google-Extended", "Google", "training_crawler", 80, 0.95, "Google-Extended", "AI training"},
        {"Cohere", "Cohere", "training_crawler", 80, 0.95, "cohere-ai", "AI training"},
        {"Bytespider", "ByteDance", "training_crawler", 75, 0.95, "Bytespider", "AI training"},
        {"Meta-ExternalAgent", "Meta", "training_crawler", 75, 0.95, "Meta-ExternalAgent", "AI training"},
        {"Applebot-Extended", "Apple", "training_crawler", 75, 0.95, "Applebot-Extended", "AI training"},
        {"YouBot", "You.com", "training_crawler", 75, 0.95, "YouBot", "AI training"},
        {"Amazonbot", "Amazon", "training_crawler", 70, 0.95, "Amazonbot", "AI training"},
        {"FacebookBot", "Meta", "training_crawler", 70, 0.95, "FacebookBot", "AI training"},
        {"PerplexityBot", "Perplexity", "ai_search_crawler", 80, 0.90, "PerplexityBot", "AI search index"},
        {"Perplexity-User", "Perplexity", "ai_assistant", 85, 0.90, "Perplexity-User", "User-triggered fetch for Perplexity"},
        {"Gemini-User", "Google", "ai_assistant", 85, 0.90, "Gemini-User", "User-triggered fetch for Gemini"},
        {"Meta-ExternalFetcher", "Meta", "ai_assistant", 80, 0.90, "Meta-ExternalFetcher", "User-triggered fetch for Meta AI"},
        {"Diffbot", "Diffbot", "commercial_scraper", 70, 0.90, "Diffbot", "Commercial data extraction"},
        {"Googlebot", "Google", "search_crawler", 30, 0.90, "Googlebot", "Search index"},
        {"Bingbot", "Microsoft", "search_crawler", 30, 0.90, "bingbot", "Search index"},
        {"DuckDuckBot", "DuckDuckGo", "search_crawler", 30, 0.90, "DuckDuckBot", "Search index"},
        {"Applebot", "Apple", "search_crawler", 30, 0.90, "Applebot", "Search index"},
        {"YandexBot", "Yandex", "search_crawler", 35, 0.90, "YandexBot", "Search index"},
        {"Baiduspider", "Baidu", "search_crawler", 40, 0.90, "Baiduspider", "Search index"},
        {"SemrushBot", "Semrush", "seo_crawler", 50, 0.88, "SemrushBot", "SEO analysis"},
        {"AhrefsBot", "Ahrefs", "seo_crawler", 50, 0.88, "AhrefsBot", "SEO analysis"},
        {"MJ12bot", "Majestic", "seo_crawler", 50, 0.88, "MJ12bot", "SEO analysis"},
        {"DotBot", "Moz", "seo_crawler", 50, 0.88, "DotBot", "SEO analysis"},
        {"Scrapy", "Scrapy", "generic_scraper", 65, 0.85, "Scrapy", "Generic scraping framework"},
        {"Python Requests", "Python", "generic_scraper", 55, 0.85, "python-requests", "HTTP client library"},
        {"Go HTTP Client", "Go", "generic_scraper", 55, 0.85, "Go-http-client", "HTTP client library"},
        {"Java HTTP Client", "Apache", "generic_scraper", 55, 0.85, "Apache-HttpClient", "HTTP client library"},
        {"cURL", "cURL", "fetcher", 45, 0.80, "curl/", "Command-line fetcher"},
        {"Wget", "GNU", "fetcher", 45, 0.80, "Wget/", "Command-line fetcher"},
    };
    return entries;
}

const std::vector<PlatformInfo>& Platforms()
{
    static const std::vector<PlatformInfo> entries{
        {"ChatGPT", "OpenAI", "ai_assistant",
         {"chat.openai.com", "chatgpt.com", "www.chatgpt.com"},
         {"chat.openai.com", "chatgpt.com", "chatgpt", "openai"}},
        {"Perplexity", "Perplexity", "ai_search",
         {"perplexity.ai", "www.perplexity.ai"},
         {"perplexity.ai", "perplexity"}},
        {"Gemini", "Google", "ai_assistant",
         {"gemini.google.com"},
         {"gemini.google.com", "gemini"}},
        {"Claude", "Anthropic", "ai_assistant",
         {"claude.ai", "www.claude.ai"},
         {"claude.ai", "claude"}},
        {"DeepSeek", "DeepSeek", "ai_assistant",
         {"deepseek.com", "www.deepseek.com", "chat.deepseek.com"},
         {"deepseek"}},
        {"Copilot", "Microsoft", "ai_assistant",
         {"copilot.microsoft.com"},
         {"copilot.microsoft.com", "copilot"}},
        {"You.com", "You.com", "ai_search",
         {"you.com", "www.you.com"},
         {"you.com"}},
        {"Phind", "Phind", "ai_search",
         {"phind.com", "www.phind.com"},
         {"phind"}},
        {"Kagi", "Kagi", "ai_search",
         {"kagi.com", "www.kagi.com"},
         {"kagi"}},
        {"Meta AI", "Meta", "ai_assistant",
         {"meta.ai", "www.meta.ai"},
         {"meta.ai"}},
        {"Grok", "xAI", "ai_assistant",
         {"grok.com", "www.grok.com", "x.ai"},
         {"grok.com", "x.ai", "grok"}},
    };
    return entries;
}

ScraperClassification ClassifyScraper(const std::string& userAgent, bool hasReferer)
{
    ScraperClassification result;
    const std::string lower = Lower(userAgent);
    if (lower.empty())
        return result;
    for (const ScraperInfo& info : Registry())
    {
        if (lower.find(Lower(info.pattern)) == std::string::npos)
            continue;
        result.matched = true;
        result.name = info.name;
        result.operatorName = info.operatorName;
        result.category = info.category;
        result.baseScore = info.baseScore;
        result.confidence = info.confidence;
        result.missingReferer = !hasReferer;
        result.score = std::min(100, info.baseScore + (hasReferer ? 0 : 5));
        return result;
    }
    return result;
}

std::string ThreatLevel(int score)
{
    if (score <= 20) return "MINIMAL";
    if (score <= 40) return "LOW";
    if (score <= 60) return "MEDIUM";
    if (score <= 80) return "HIGH";
    return "CRITICAL";
}

std::string ThreatCategoryForScraper(const std::string& category)
{
    if (category == "commercial_scraper" || category == "generic_scraper" ||
        category == "fetcher")
        return "scraper";
    return "crawler";
}

std::string CategoryForPlatform(const std::string& platform)
{
    for (const PlatformInfo& info : Platforms())
        if (info.platform == platform)
            return info.category;
    return {};
}

std::string CanonicalPath(std::string path)
{
    if (path.empty())
        return "/";
    static const char* hex = "0123456789abcdef";
    std::string encoded;
    encoded.reserve(path.size());
    for (unsigned char ch : path)
    {
        if (std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.' || ch == '~' || ch == '/')
            encoded.push_back(static_cast<char>(ch));
        else
        {
            encoded.push_back('%');
            encoded.push_back(hex[ch >> 4]);
            encoded.push_back(hex[ch & 0x0f]);
        }
    }
    return encoded;
}

std::string LandingPageFromPath(const std::string& landingPath,
                                const std::string& fallback)
{
    std::string path = landingPath;
    if (path.rfind("/", 0) != 0)
        path = fallback;
    const size_t query = path.find_first_of("?#");
    if (query != std::string::npos)
        path = path.substr(0, query);
    if (path.empty())
        path = "/";
    while (path.size() > 1 && path.back() == '/')
        path.pop_back();
    return CanonicalPath(path);
}

std::string OriginFromUrl(const std::string& url)
{
    const std::string text = Trim(url);
    const size_t scheme = text.find("://");
    if (scheme == std::string::npos)
        return {};
    const std::string protocol = Lower(text.substr(0, scheme));
    if (protocol != "http" && protocol != "https")
        return {};
    std::string rest = text.substr(scheme + 3);
    const size_t slash = rest.find('/');
    if (slash != std::string::npos)
        rest = rest.substr(0, slash);
    const size_t query = rest.find_first_of("?#");
    if (query != std::string::npos)
        rest = rest.substr(0, query);
    if (rest.empty() || rest.find(' ') != std::string::npos)
        return {};
    return protocol + "://" + Lower(rest);
}

ReferralInfo ClassifyReferral(const std::string& referrerOrigin,
                              const std::string& landingPath)
{
    ReferralInfo result;
    const std::string host = HostFromUrl(referrerOrigin);
    if (!host.empty())
    {
        for (const PlatformInfo& info : Platforms())
        {
            for (const std::string& domain : info.domains)
            {
                if (!HostMatchesDomain(host, domain))
                    continue;
                result.platform = info.platform;
                result.category = info.category;
                result.signal = "referer";
                return result;
            }
        }
        // A referrer from another site wins over campaign tags.
        return result;
    }
    const auto pairs = QueryPairs(landingPath);
    for (const char* key : {"utm_source", "ref", "utm_medium"})
    {
        for (const auto& [pairKey, pairValue] : pairs)
        {
            if (pairKey != key)
                continue;
            const std::string platform = MatchPlatformNeedle(pairValue);
            if (platform.empty())
                continue;
            result.platform = platform;
            result.category = CategoryForPlatform(platform);
            result.signal = key;
            return result;
        }
    }
    return result;
}

std::string PlatformForUserFetcher(const std::string& scraperName)
{
    if (scraperName == "ChatGPT-User") return "ChatGPT";
    if (scraperName == "Perplexity-User") return "Perplexity";
    if (scraperName == "Claude-User") return "Claude";
    if (scraperName == "Gemini-User") return "Gemini";
    if (scraperName == "Meta-ExternalFetcher") return "Meta AI";
    return {};
}

std::string OperatorForPlatform(const std::string& platform)
{
    for (const PlatformInfo& info : Platforms())
        if (info.platform == platform)
            return info.operatorName;
    return {};
}

std::string LikelyPlatformForFetch(Database& db, const std::string& landingPage,
                                   const std::string& sessionId,
                                   const std::string& now)
{
    if (!db.One("SELECT 1 AS found FROM bot_detections WHERE session_id = ? LIMIT 1",
                sessionId).is_null())
        return {};
    const std::string since = IsoAfter(-900);
    const Json found = landingPage == "/"
        ? db.Rows("SELECT DISTINCT ai_scraper_name FROM edge_requests "
                  "WHERE ai_scraper_category = 'ai_assistant' "
                  "AND verdict != 'agent_impersonation' AND created_at >= ? "
                  "AND created_at <= ? AND (page_path = '/' OR page_path = '')",
                  since, now)
        : db.Rows("SELECT DISTINCT ai_scraper_name FROM edge_requests "
                  "WHERE ai_scraper_category = 'ai_assistant' "
                  "AND verdict != 'agent_impersonation' AND created_at >= ? "
                  "AND created_at <= ? AND RTRIM(page_path, '/') = ?",
                  since, now, landingPage);
    std::set<std::string> platforms;
    if (found.is_array())
    {
        for (const Json& row : found)
        {
            const std::string platform = PlatformForUserFetcher(Str(row, "ai_scraper_name"));
            if (!platform.empty())
                platforms.insert(platform);
        }
    }
    return platforms.size() == 1 ? *platforms.begin() : std::string();
}

int FormAnalysisScore(const nlohmann::json& signals)
{
    if (!signals.is_object())
        return 0;
    const auto behaviorIt = signals.find("behavior");
    if (behaviorIt == signals.end() || !behaviorIt->is_object())
        return 0;
    const auto formIt = behaviorIt->find("formAnalysis");
    if (formIt == behaviorIt->end() || !formIt->is_object())
        return 0;
    const Json& form = *formIt;
    int score = 0;
    const auto fieldsIt = form.find("suspiciousFields");
    if (fieldsIt != form.end() && fieldsIt->is_array())
    {
        size_t examined = 0;
        for (const Json& field : *fieldsIt)
        {
            if (++examined > 64)
                break;
            if (!field.is_object())
                continue;
            const std::string reason = Str(field, "reason");
            if (reason == "content_without_keyboard")
                score += 40;
            else if (reason == "high_dom_manipulation_ratio")
                score += 25;
            else if (reason == "abnormal_keydown_keyup_ratio")
                score += 15;
        }
    }
    const auto manipIt = form.find("totalDomManipulations");
    if (manipIt != form.end() && manipIt->is_number() &&
        manipIt->get<double>() >= 3)
        score += 20;
    return std::min(100, score);
}

std::string DetectAgent(const nlohmann::json& signals)
{
    if (!signals.is_object())
        return {};
    const auto it = signals.find("automationAgent");
    if (it == signals.end() || !it->is_string())
        return {};
    const std::string agent = Trim(it->get<std::string>());
    if (agent.empty() || agent.size() > 64)
        return {};
    for (unsigned char ch : agent)
        if (ch < 0x20 || ch == 0x7f)
            return {};
    return agent;
}

AutomationResult ClassifyClientAutomation(const std::vector<std::string>& flags,
                                          const nlohmann::json& signals,
                                          int flagsScore, int formScore)
{
    const std::string agent = DetectAgent(signals);
    if (!agent.empty())
        return {"automated", "agent_marker", agent};
    if (HasAnyFlag(flags, StrongAutomationFlags()))
        return {"automated", "automation_flag", {}};
    if (formScore >= 25)
        return {"automated", "form_behavior", {}};
    if (flagsScore >= 20 || formScore > 0)
        return {"likely_automated", "behavior_score", {}};
    return {"unknown", "insufficient_evidence", {}};
}

AutomationResult ClassifyEdgeAutomation(const std::vector<std::string>& flags,
                                        const std::string& verdict,
                                        const std::string& agent,
                                        const std::string& aiScraperName, int score)
{
    if (!agent.empty() || !aiScraperName.empty() || !verdict.empty())
        return {"automated", "declared_agent", agent};
    if (HasFlag(flags, "ai_crawler_ua") || HasFlag(flags, "known_crawler_ua") ||
        HasFlag(flags, "headless_ua") || HasFlag(flags, "scripted_http_client"))
        return {"automated", "automation_flag", {}};
    if (score >= 20 || !flags.empty())
        return {"likely_automated", "behavior_score", {}};
    return {"unknown", "insufficient_evidence", {}};
}

nlohmann::json ClientDetectionJson(const nlohmann::json& row,
                                   const nlohmann::json& flagsJson,
                                   const nlohmann::json& signalsJson)
{
    const std::vector<std::string> flags = ParseFlags(flagsJson);
    const Json signals = signalsJson.is_object() ? signalsJson : Json::object();
    const long long id = Int(row, "id");
    const long long score = Int(row, "score");
    long long formScore = Int(row, "form_score");
    long long flagsScore = Int(row, "flags_score");
    if (flagsScore == 0 && score > 0)
        flagsScore = std::max(0LL, score - formScore);
    if (flagsScore == 0 && score > 0 && formScore == 0)
        flagsScore = score;
    std::string agent = Str(row, "agent");
    if (agent.empty())
        agent = DetectAgent(signals);
    std::string automation = Str(row, "automation");
    std::string automationReason = Str(row, "automation_reason");
    if (automation.empty())
    {
        const AutomationResult derived = ClassifyClientAutomation(
            flags, signals, static_cast<int>(flagsScore), static_cast<int>(formScore));
        automation = derived.value;
        automationReason = derived.reason;
        if (agent.empty())
            agent = derived.agent;
    }
    if (automation.empty())
        automation = "unknown";
    std::string scraperName = Str(row, "ai_scraper_name");
    std::string scraperOperator = Str(row, "ai_scraper_operator");
    std::string scraperCategory = Str(row, "ai_scraper_category");
    int scraperScore = static_cast<int>(Int(row, "ai_scraper_score"));
    double scraperConfidence = Num(row, "ai_scraper_confidence");
    if (scraperName.empty() && signals.contains("userAgent") &&
        signals["userAgent"].is_string())
    {
        const std::string referrer = Str(row, "referrer_origin");
        const ScraperClassification classification = ClassifyScraper(
            signals["userAgent"].get<std::string>(), !referrer.empty());
        if (classification.matched)
        {
            scraperName = classification.name;
            scraperOperator = classification.operatorName;
            scraperCategory = classification.category;
            scraperScore = classification.score;
            scraperConfidence = classification.confidence;
        }
    }
    std::string llmPlatform = Str(row, "llm_platform");
    std::string llmCategory = Str(row, "llm_category");
    std::string llmSignal = Str(row, "llm_referral_signal");
    if (llmPlatform.empty())
    {
        const ReferralInfo referral = ClassifyReferral(Str(row, "referrer_origin"),
                                                       Str(row, "landing_path"));
        if (referral.matched())
        {
            llmPlatform = referral.platform;
            llmCategory = referral.category;
            llmSignal = referral.signal;
        }
    }
    const bool isReferral = Int(row, "is_llm_referral") != 0 || !llmPlatform.empty();
    std::string threatLevel = Str(row, "threat_level");
    if (threatLevel.empty())
        threatLevel = ThreatLevel(static_cast<int>(score));
    const Json behavior = signals.contains("behavior") && signals["behavior"].is_object()
        ? signals["behavior"] : Json::object();
    const Json plugins = signals.contains("aiBrowserPlugins") &&
            signals["aiBrowserPlugins"].is_object()
        ? signals["aiBrowserPlugins"] : Json::object();
    Json metadata = {
        {"triggers", flagsJson},
        {"behavior", behavior},
        {"aiBrowserPlugins", plugins},
        {"automation", {
            {"value", automation},
            {"reason", automationReason},
            {"agent", agent},
        }},
    };
    if (isReferral)
    {
        metadata["is_llm_referral"] = "true";
        metadata["llm_platform"] = llmPlatform;
        metadata["llm_category"] = llmCategory;
        metadata["llm_referral_signal"] = llmSignal;
    }
    Json scoreComponents = {
        {"ai_scraper_score", scraperScore},
        {"ai_scraper_confidence", scraperConfidence},
        {"ai_scraper_category", scraperCategory},
        {"ai_scraper_name", scraperName},
        {"bot_flags_score", flagsScore},
        {"form_analysis_score", formScore},
        {"honeypot_score", 0},
        {"attack_signature_score", 0},
    };
    std::string source = Str(row, "source");
    if (source.empty())
        source = "bot_scanner";
    return {
        {"id", id},
        {"uid", "bot:" + std::to_string(id)},
        {"source", source},
        {"sessionId", Str(row, "session_id")},
        {"page", Str(row, "page_path")},
        {"path", Str(row, "page_path")},
        {"phase", Str(row, "phase")},
        {"score", score},
        {"unified_score", score},
        {"threat_level", threatLevel},
        {"threat_category", "bot"},
        {"flags", flagsJson},
        {"triggers", flagsJson},
        {"signals", signals},
        {"agent", agent},
        {"automation", {
            {"value", automation},
            {"reason", automationReason},
            {"agent", agent},
        }},
        {"automation_value", automation},
        {"automation_reason", automationReason},
        {"automation_agent", agent},
        {"score_components", scoreComponents},
        {"ai_scraper_name", scraperName},
        {"ai_scraper_operator", scraperOperator},
        {"ai_scraper_category", scraperCategory},
        {"ai_scraper_score", scraperScore},
        {"ai_scraper_confidence", scraperConfidence},
        {"is_llm_referral", isReferral},
        {"llm_platform", llmPlatform},
        {"llm_category", llmCategory},
        {"llm_referral_signal", llmSignal},
        {"metadata", metadata},
        {"createdAt", Str(row, "created_at")},
        {"updatedAt", Str(row, "updated_at")},
    };
}

ApiResult Summary(Database& db, const std::string& period)
{
    long long seconds = 0;
    std::string error;
    const std::string chosenPeriod = period.empty() ? "30d" : period;
    if (!ParsePeriod(chosenPeriod, seconds, error))
        return {400, {{"error", error}}};
    const std::string since = IsoAfter(-seconds);
    const std::string until = NowIso();

    long long scraperHits = 0;
    long long aiCrawls = 0;
    const auto count = [&](const std::string& sql, const std::vector<SqlValue>& values)
    {
        const Json row = db.OneBound(sql, values);
        return row.is_object() ? Int(row, "count") : 0LL;
    };
    scraperHits = count(
        "SELECT COUNT(*) AS count FROM edge_requests WHERE created_at >= ? "
        "AND created_at <= ? AND ai_scraper_name != ''", {since, until});
    aiCrawls = count(
        "SELECT COUNT(*) AS count FROM edge_requests WHERE created_at >= ? "
        "AND created_at <= ? AND ai_scraper_category IN "
        "('training_crawler', 'ai_search_crawler', 'commercial_scraper')",
        {since, until});
    long long aiReferrals = 0;
    long long likelyReferrals = 0;
    aiReferrals = count(
        "SELECT COUNT(*) AS count FROM bot_heartbeats WHERE created_at >= ? "
        "AND created_at <= ? AND ai_platform != ''", {since, until});
    likelyReferrals = count(
        "SELECT COUNT(*) AS count FROM bot_heartbeats h WHERE h.created_at >= ? "
        "AND h.created_at <= ? AND h.likely_platform != '' AND h.ai_platform = '' "
        "AND NOT EXISTS (SELECT 1 FROM bot_detections b "
        "WHERE b.session_id = h.session_id)", {since, until});

    const Json botRows = db.Rows(
        "SELECT id, session_id, page_path, score, flags, signals, agent, automation, "
        "automation_reason, flags_score, form_score, ai_scraper_name, updated_at "
        "FROM bot_detections WHERE updated_at >= ? AND updated_at <= ? "
        "ORDER BY updated_at DESC, id DESC", since, until);
    std::map<std::string, long long> pluginCounts;
    std::map<std::string, long long> reasonCounts;
    std::map<std::string, long long> agentCounts;
    Json recentVision = Json::array();
    Json recentAgents = Json::array();
    long long browserPluginDetections = 0;
    long long agentDetections = 0;
    long long visionDetections = 0;
    long long aiToolDetections = 0;
    long long suspiciousDetections = 0;
    long long formAnalysisDetections = 0;
    for (const Json& row : botRows)
    {
        Json flagsJson = Json::parse(Str(row, "flags"), nullptr, false);
        if (!flagsJson.is_array())
            flagsJson = Json::array();
        Json signals = Json::parse(Str(row, "signals"), nullptr, false);
        if (!signals.is_object())
            signals = Json::object();
        const std::vector<std::string> flags = ParseFlags(flagsJson);
        for (const std::string& flag : flags)
            if (PluginFlagSet().contains(flag))
                pluginCounts[flag]++;
        if (HasAnyFlag(flags, PluginFlagSet()))
            browserPluginDetections++;
        if (HasAnyFlag(flags, SuspiciousFlagSet()))
            suspiciousDetections++;
        const bool vision = HasAnyFlag(flags, VisionFlagSet());
        if (vision)
        {
            visionDetections++;
            if (recentVision.is_array() && recentVision.size() < 25)
                recentVision.push_back(CompactBotRow(row, flagsJson, signals));
        }
        const long long formScore = Int(row, "form_score");
        const Json behavior = signals.contains("behavior") && signals["behavior"].is_object()
            ? signals["behavior"] : Json::object();
        const Json form = behavior.contains("formAnalysis") &&
                behavior["formAnalysis"].is_object()
            ? behavior["formAnalysis"] : Json::object();
        bool hasFormFields = false;
        if (form.contains("suspiciousFields") && form["suspiciousFields"].is_array() &&
            !form["suspiciousFields"].empty())
        {
            hasFormFields = true;
            for (const Json& field : form["suspiciousFields"])
                if (field.is_object())
                    reasonCounts[Str(field, "reason")]++;
        }
        if (formScore > 0 || hasFormFields)
        {
            aiToolDetections++;
            if (formScore > 0 || hasFormFields)
                formAnalysisDetections++;
            if (!vision && recentVision.is_array() && recentVision.size() < 25)
                recentVision.push_back(CompactBotRow(row, flagsJson, signals));
        }
        std::string agent = Str(row, "agent");
        if (agent.empty())
            agent = DetectAgent(signals);
        if (!agent.empty())
        {
            agentDetections++;
            agentCounts[agent]++;
            if (recentAgents.is_array() && recentAgents.size() < 25)
                recentAgents.push_back(CompactBotRow(row, flagsJson, signals));
        }
    }

    const auto pluginJson = [&](const char* flag, const char* label, const char* group,
                                int points)
    {
        return Json{{"flag", flag}, {"label", label}, {"group", group},
                    {"points", points}, {"detections", pluginCounts[flag]}};
    };
    Json pluginList = Json::array({
        pluginJson("claude_extension", "Claude", "assistant", 15),
        pluginJson("chatgpt_extension", "ChatGPT", "assistant", 15),
        pluginJson("copilot_extension", "Copilot", "assistant", 15),
        pluginJson("gemini_extension", "Gemini", "assistant", 15),
        pluginJson("perplexity_extension", "Perplexity", "assistant", 15),
        pluginJson("monica_extension", "Monica", "other", 10),
        pluginJson("jasper_extension", "Jasper", "writing", 10),
        pluginJson("writesonic_extension", "Writesonic", "writing", 10),
        pluginJson("merlin_extension", "Merlin", "other", 10),
        pluginJson("sider_extension", "Sider", "other", 10),
        pluginJson("maxai_extension", "MaxAI", "other", 10),
        pluginJson("generic_ai_extension", "Generic AI extension", "generic", 8),
        pluginJson("ai_context_menu", "AI context menu", "suspicious", 8),
        pluginJson("modified_mutation_observer", "Modified MutationObserver", "suspicious", 5),
        pluginJson("wrapped_fetch", "Wrapped fetch", "suspicious", 0),
        pluginJson("wrapped_xhr", "Wrapped XHR", "suspicious", 0),
    });
    Json legacyPlugins = Json::array({
        pluginJson("ai_extension_assistant", "Legacy AI assistant extension", "legacy", 15),
        pluginJson("ai_writing_extension", "Legacy AI writing extension", "legacy", 10),
        pluginJson("ai_other_signal", "Legacy other AI signal", "legacy", 8),
        pluginJson("mutation_observer_modified", "Legacy modified MutationObserver", "legacy", 5),
    });
    Json observations = Json::array({
        Json{{"flag", "wrapped_fetch"}, {"label", "Wrapped fetch"},
             {"detections", pluginCounts["wrapped_fetch"]}},
        Json{{"flag", "wrapped_xhr"}, {"label", "Wrapped XHR"},
             {"detections", pluginCounts["wrapped_xhr"]}},
    });
    Json agentCountsJson = Json::array();
    for (const auto& [agent, detections] : agentCounts)
        agentCountsJson.push_back({{"agent", agent}, {"detections", detections}});
    std::sort(agentCountsJson.begin(), agentCountsJson.end(),
              [](const Json& left, const Json& right)
              {
                  if (left["detections"] != right["detections"])
                      return left["detections"].get<long long>() >
                             right["detections"].get<long long>();
                  return left["agent"].get<std::string>() <
                         right["agent"].get<std::string>();
              });
    Json supportedAgents = Json::array({
        Json{{"name", "browser-use"}, {"note", "Page marks and globals"}},
        Json{{"name", "ChatGPT Codex"}, {"note", "Page marks and globals"}},
        Json{{"name", "Kimi"}, {"note", "Page marks and globals"}},
        Json{{"name", "Manus"}, {"note", "Page marks and globals"}},
        Json{{"name", "Nanobrowser"}, {"note", "Page marks and globals"}},
        Json{{"name", "Perplexity Comet's agent"}, {"note", "Agent mode marks. The Comet browser itself is not automation."}},
        Json{{"name", "Skyvern"}, {"note", "Page marks and globals"}},
        Json{{"name", "Stagehand"}, {"note", "Page marks and globals"}},
        Json{{"name", "Thunderbit"}, {"note", "Agent marks when run as an agent"}},
        Json{{"name", "older Claude in Chrome"}, {"note", "Older page marks"}},
    });
    Json noPointTools = Json::array({
        Json{{"name", "Google Antigravity"}, {"note", "No agent-name marks"}},
        Json{{"name", "Cursor built-in browser"}, {"note", "No agent-name marks"}},
        Json{{"name", "Thunderbit installed extension"}, {"note", "Detected as an AI browser plugin"}},
    });
    const long long pluginTotal = browserPluginDetections;
    const Json categories = Json::array({
        Json{{"key", "ai_scrapers"}, {"label", "AI Scrapers"},
             {"method", "User-Agent analysis on the server. Requires the edge sensor."},
             {"needsServerSensor", true}, {"count", scraperHits},
             {"examples", "GPTBot, ClaudeBot, PerplexityBot, Bytespider, HTTP client libraries"}},
        Json{{"key", "ai_browser_plugins"}, {"label", "AI Browser Plugins"},
             {"method", "DOM inspection and JavaScript global checks in the browser."},
             {"needsServerSensor", false}, {"count", pluginTotal},
             {"examples", "Claude, ChatGPT, Copilot, Gemini, Perplexity, Monica, Sider, MaxAI"}},
        Json{{"key", "ai_agents"}, {"label", "AI Agents by Name"},
             {"method", "Page marks left by named agent tools."},
             {"needsServerSensor", false}, {"count", agentDetections},
             {"examples", "browser-use, Stagehand, Skyvern, Manus, Nanobrowser, browser-use"}},
        Json{{"key", "vision_ai"}, {"label", "Vision AI Bots"},
             {"method", "Form behavior and click analysis."},
             {"needsServerSensor", false}, {"count", visionDetections},
             {"examples", "Ghost clicks, instant clicks, clicks with no pre-movement"}},
        Json{{"key", "llm_referrals"}, {"label", "LLM Referrals"},
             {"method", "Referrer and campaign tag analysis. The visit is not a detection."},
             {"needsServerSensor", false}, {"count", aiReferrals},
             {"examples", "ChatGPT, Perplexity, Gemini, Claude, Copilot, Grok"}},
        Json{{"key", "ai_tools"}, {"label", "AI Tools"},
             {"method", "Behavioral signals from automated form filling and content extraction."},
             {"needsServerSensor", false}, {"count", aiToolDetections},
             {"examples", "Content without keyboard, abnormal key event ratio"}},
        Json{{"key", "suspicious_signals"}, {"label", "Suspicious Signals"},
             {"method", "API monitoring for wrapped fetch, wrapped XHR, and modified observers."},
             {"needsServerSensor", false}, {"count", suspiciousDetections},
             {"examples", "wrapped_fetch, wrapped_xhr, modified_mutation_observer"}},
    });
    return {200, {
        {"period", chosenPeriod},
        {"since", since},
        {"until", until},
        {"categories", categories},
        {"totals", {
            {"aiScrapers", scraperHits},
            {"aiCrawls", aiCrawls},
            {"aiReferrals", aiReferrals},
            {"likelyReferrals", likelyReferrals},
            {"crawlToReferral", aiReferrals > 0 && aiCrawls > 0
                ? Json(std::round(RatioNumber(aiCrawls, aiReferrals) * 100.0) / 100.0)
                : Json(nullptr)},
            {"crawlToReferralLabel", RatioLabel(aiCrawls, aiReferrals)},
            {"botDetections", static_cast<long long>(botRows.size())},
        }},
        {"browserPlugins", {
            {"count", pluginTotal},
            {"plugins", pluginList},
            {"legacy", legacyPlugins},
            {"observations", observations},
            {"modifiedObserverDetections", pluginCounts["modified_mutation_observer"] +
                pluginCounts["mutation_observer_modified"]},
            {"contextMenuDetections", pluginCounts["ai_context_menu"]},
        }},
        {"agents", {
            {"count", agentDetections},
            {"counts", agentCountsJson},
            {"supported", supportedAgents},
            {"noPointTools", noPointTools},
            {"recent", recentAgents},
        }},
        {"vision", {
            {"count", visionDetections},
            {"ghostClicks", count(
                "SELECT COUNT(*) AS count FROM bot_detections WHERE updated_at >= ? "
                "AND updated_at <= ? AND (flags LIKE '%\"ghost_clicks\"%' OR "
                "flags LIKE '%\"click_ghost\"%')", {since, until})},
            {"instantClicks", count(
                "SELECT COUNT(*) AS count FROM bot_detections WHERE updated_at >= ? "
                "AND updated_at <= ? AND (flags LIKE '%\"instant_clicks\"%' OR "
                "flags LIKE '%\"click_instant\"%')", {since, until})},
            {"noPreMovement", count(
                "SELECT COUNT(*) AS count FROM bot_detections WHERE updated_at >= ? "
                "AND updated_at <= ? AND (flags LIKE '%\"clicks_no_pre_movement\"%' "
                "OR flags LIKE '%\"click_no_pre_move\"%')", {since, until})},
            {"formAnalysisDetections", formAnalysisDetections},
            {"reasonCounts", reasonCounts},
            {"recent", recentVision},
        }},
    }};
}

ApiResult Scrapers(Database& db, const std::string& period)
{
    long long seconds = 0;
    std::string error;
    const std::string chosenPeriod = period.empty() ? "30d" : period;
    if (!ParsePeriod(chosenPeriod, seconds, error))
        return {400, {{"error", error}}};
    const std::string since = IsoAfter(-seconds);
    const std::string until = NowIso();
    const Json observedRows = db.Rows(
        "SELECT ai_scraper_name AS name, ai_scraper_category AS category, "
        "ai_scraper_operator AS operator_name, COUNT(*) AS requests, "
        "COUNT(DISTINCT page_path) AS pages, "
        "SUM(CASE WHEN verdict = 'verified_crawler' THEN 1 ELSE 0 END) AS proven, "
        "SUM(CASE WHEN verdict = 'agent_impersonation' THEN 1 ELSE 0 END) AS forged, "
        "SUM(CASE WHEN verdict NOT IN ('verified_crawler', 'agent_impersonation') "
        "THEN 1 ELSE 0 END) AS unproven "
        "FROM edge_requests WHERE created_at >= ? AND created_at <= ? "
        "AND ai_scraper_name != '' GROUP BY ai_scraper_name, ai_scraper_category, "
        "ai_scraper_operator ORDER BY requests DESC, ai_scraper_name",
        since, until);
    struct Observed
    {
        long long requests = 0;
        long long pages = 0;
        long long proven = 0;
        long long unproven = 0;
        long long forged = 0;
    };
    std::map<std::string, Observed> byName;
    Json observedList = Json::array();
    long long totalRequests = 0;
    long long totalForged = 0;
    for (const Json& row : observedRows)
    {
        Observed observed;
        observed.requests = Int(row, "requests");
        observed.pages = Int(row, "pages");
        observed.proven = Int(row, "proven");
        observed.unproven = Int(row, "unproven");
        observed.forged = Int(row, "forged");
        byName[Lower(Str(row, "name"))] = observed;
        totalRequests += observed.requests;
        totalForged += observed.forged;
        observedList.push_back({
            {"name", Str(row, "name")},
            {"category", Str(row, "category")},
            {"operator", Str(row, "operator_name")},
            {"requests", observed.requests},
            {"pages", observed.pages},
            {"proven", observed.proven},
            {"unproven", observed.unproven},
            {"forged", observed.forged},
        });
    }
    Json registry = Json::array();
    std::map<std::string, long long> categoryCounts;
    for (const ScraperInfo& info : Registry())
    {
        const auto found = byName.find(Lower(info.name));
        const Observed observed = found == byName.end() ? Observed{} : found->second;
        categoryCounts[info.category] += observed.requests;
        registry.push_back({
            {"name", info.name},
            {"operator", info.operatorName},
            {"category", info.category},
            {"baseScore", info.baseScore},
            {"confidence", info.confidence},
            {"userAgentPattern", info.pattern},
            {"purpose", info.purpose},
            {"observedRequests", observed.requests},
            {"pages", observed.pages},
            {"proven", observed.proven},
            {"unproven", observed.unproven},
            {"forged", observed.forged},
        });
    }
    Json categories = Json::array();
    for (const auto& [category, requests] : categoryCounts)
        categories.push_back({{"category", category}, {"requests", requests}});
    const Json pageRows = db.Rows(
        "SELECT page_path, ai_scraper_name, COUNT(*) AS requests FROM edge_requests "
        "WHERE created_at >= ? AND created_at <= ? AND ai_scraper_name != '' "
        "GROUP BY page_path, ai_scraper_name ORDER BY requests DESC LIMIT 500",
        since, until);
    struct PageInfo
    {
        long long crawls = 0;
        std::set<std::string> crawlers;
    };
    std::map<std::string, PageInfo> pageMap;
    for (const Json& row : pageRows)
    {
        const std::string path = Str(row, "page_path");
        pageMap[path].crawls += Int(row, "requests");
        pageMap[path].crawlers.insert(Str(row, "ai_scraper_name"));
    }
    std::vector<std::pair<std::string, PageInfo>> pages(pageMap.begin(), pageMap.end());
    std::sort(pages.begin(), pages.end(),
              [](const auto& left, const auto& right)
              {
                  if (left.second.crawls != right.second.crawls)
                      return left.second.crawls > right.second.crawls;
                  return left.first < right.first;
              });
    Json crawledPages = Json::array();
    for (size_t i = 0; i < pages.size() && i < 20; ++i)
    {
        Json crawlers = Json::array();
        for (const std::string& name : pages[i].second.crawlers)
            crawlers.push_back(name);
        crawledPages.push_back({
            {"path", pages[i].first},
            {"crawls", pages[i].second.crawls},
            {"crawlers", crawlers},
        });
    }
    return {200, {
        {"period", chosenPeriod},
        {"since", since},
        {"until", until},
        {"totalRequests", totalRequests},
        {"totalForged", totalForged},
        {"registry", registry},
        {"observed", observedList},
        {"byCategory", categories},
        {"crawledPages", crawledPages},
    }};
}

ApiResult Referrals(Database& db, const std::string& period)
{
    long long seconds = 0;
    std::string error;
    const std::string chosenPeriod = period.empty() ? "30d" : period;
    if (!ParsePeriod(chosenPeriod, seconds, error))
        return {400, {{"error", error}}};
    const std::string since = IsoAfter(-seconds);
    const std::string until = NowIso();
    const Json countedRows = db.Rows(
        "SELECT ai_platform AS platform, COUNT(*) AS referrals FROM bot_heartbeats "
        "WHERE created_at >= ? AND created_at <= ? AND ai_platform != '' "
        "GROUP BY ai_platform ORDER BY referrals DESC, ai_platform", since, until);
    const Json likelyRows = db.Rows(
        "SELECT h.likely_platform AS platform, COUNT(*) AS referrals "
        "FROM bot_heartbeats h WHERE h.created_at >= ? AND h.created_at <= ? "
        "AND h.likely_platform != '' AND h.ai_platform = '' AND NOT EXISTS "
        "(SELECT 1 FROM bot_detections b WHERE b.session_id = h.session_id) "
        "GROUP BY h.likely_platform", since, until);
    struct Counts { long long referrals = 0; long long likely = 0; };
    std::map<std::string, Counts> byPlatform;
    long long totalReferrals = 0;
    long long likelyTotal = 0;
    for (const Json& row : countedRows)
    {
        const long long value = Int(row, "referrals");
        byPlatform[Str(row, "platform")].referrals = value;
        totalReferrals += value;
    }
    for (const Json& row : likelyRows)
    {
        const long long value = Int(row, "referrals");
        byPlatform[Str(row, "platform")].likely = value;
        likelyTotal += value;
    }
    std::vector<std::pair<std::string, Counts>> ordered(byPlatform.begin(), byPlatform.end());
    std::sort(ordered.begin(), ordered.end(),
              [](const auto& left, const auto& right)
              {
                  if (left.second.referrals != right.second.referrals)
                      return left.second.referrals > right.second.referrals;
                  if (left.second.likely != right.second.likely)
                      return left.second.likely > right.second.likely;
                  return left.first < right.first;
              });
    Json platforms = Json::array();
    for (const auto& [platform, counts] : ordered)
    {
        if (counts.referrals == 0 && counts.likely == 0)
            continue;
        platforms.push_back({
            {"platform", platform},
            {"operator", OperatorForPlatform(platform)},
            {"category", CategoryForPlatform(platform)},
            {"referrals", counts.referrals},
            {"likely", counts.likely},
        });
    }
    const Json dailyCounted = db.Rows(
        "SELECT SUBSTR(created_at, 1, 10) AS day, COUNT(*) AS referrals "
        "FROM bot_heartbeats WHERE created_at >= ? AND created_at <= ? "
        "AND ai_platform != '' GROUP BY day ORDER BY day", since, until);
    const Json dailyLikely = db.Rows(
        "SELECT SUBSTR(h.created_at, 1, 10) AS day, COUNT(*) AS referrals "
        "FROM bot_heartbeats h WHERE h.created_at >= ? AND h.created_at <= ? "
        "AND h.likely_platform != '' AND h.ai_platform = '' AND NOT EXISTS "
        "(SELECT 1 FROM bot_detections b WHERE b.session_id = h.session_id) "
        "GROUP BY day ORDER BY day", since, until);
    std::map<std::string, Counts> dailyMap;
    for (const Json& row : dailyCounted)
        dailyMap[Str(row, "day")].referrals = Int(row, "referrals");
    for (const Json& row : dailyLikely)
        dailyMap[Str(row, "day")].likely = Int(row, "referrals");
    Json daily = Json::array();
    for (const auto& [day, counts] : dailyMap)
        daily.push_back({{"day", day}, {"referrals", counts.referrals},
                         {"likely", counts.likely}});

    const Json landingRows = db.Rows(
        "SELECT COALESCE(NULLIF(landing_page, ''), page_path) AS path, "
        "COUNT(*) AS referrals FROM bot_heartbeats WHERE created_at >= ? "
        "AND created_at <= ? AND ai_platform != '' GROUP BY path",
        since, until);
    const Json landingLikelyRows = db.Rows(
        "SELECT COALESCE(NULLIF(h.landing_page, ''), h.page_path) AS path, "
        "COUNT(*) AS referrals FROM bot_heartbeats h WHERE h.created_at >= ? "
        "AND h.created_at <= ? AND h.likely_platform != '' AND h.ai_platform = '' "
        "AND NOT EXISTS (SELECT 1 FROM bot_detections b "
        "WHERE b.session_id = h.session_id) GROUP BY path", since, until);
    std::map<std::string, Counts> landingMap;
    for (const Json& row : landingRows)
        landingMap[Str(row, "path")].referrals = Int(row, "referrals");
    for (const Json& row : landingLikelyRows)
        landingMap[Str(row, "path")].likely = Int(row, "referrals");
    std::vector<std::pair<std::string, Counts>> landingOrdered(landingMap.begin(),
                                                               landingMap.end());
    std::sort(landingOrdered.begin(), landingOrdered.end(),
              [](const auto& left, const auto& right)
              {
                  if (left.second.referrals != right.second.referrals)
                      return left.second.referrals > right.second.referrals;
                  if (left.second.likely != right.second.likely)
                      return left.second.likely > right.second.likely;
                  return left.first < right.first;
              });
    Json topLandingPages = Json::array();
    for (size_t i = 0; i < landingOrdered.size() && i < 20; ++i)
    {
        topLandingPages.push_back({
            {"path", landingOrdered[i].first},
            {"referrals", landingOrdered[i].second.referrals},
            {"likely", landingOrdered[i].second.likely},
        });
    }
    Json supported = Json::array();
    for (const PlatformInfo& info : Platforms())
    {
        Json domains = Json::array();
        for (const std::string& domain : info.domains)
            domains.push_back(domain);
        supported.push_back({
            {"platform", info.platform},
            {"operator", info.operatorName},
            {"category", info.category},
            {"domains", domains},
        });
    }
    return {200, {
        {"period", chosenPeriod},
        {"since", since},
        {"until", until},
        {"totalReferrals", totalReferrals},
        {"likelyTotal", likelyTotal},
        {"platforms", platforms},
        {"daily", daily},
        {"topLandingPages", topLandingPages},
        {"supportedPlatforms", supported},
        {"note", "Likely referrals are estimates. They are not added to totals or ratios."},
    }};
}

ApiResult Traffic(Database& db, const std::string& period)
{
    long long seconds = 0;
    std::string error;
    const std::string chosenPeriod = period.empty() ? "30d" : period;
    if (!ParsePeriod(chosenPeriod, seconds, error))
        return {400, {{"error", error}}};
    const std::string since = IsoAfter(-seconds);
    const std::string until = NowIso();
    const Json crawlRows = db.Rows(
        "SELECT ai_scraper_category AS category, ai_scraper_operator AS operator_name, "
        "COUNT(*) AS requests FROM edge_requests WHERE created_at >= ? "
        "AND created_at <= ? AND ai_scraper_category IN "
        "('training_crawler', 'ai_search_crawler', 'commercial_scraper') "
        "GROUP BY ai_scraper_category, ai_scraper_operator", since, until);
    struct OperatorCounts { long long crawls = 0; long long referrals = 0; long long likely = 0; };
    std::map<std::string, OperatorCounts> operators;
    long long aiCrawls = 0;
    for (const Json& row : crawlRows)
    {
        const long long requests = Int(row, "requests");
        aiCrawls += requests;
        std::string op = Str(row, "operator_name");
        if (op.empty())
            op = "Unknown";
        operators[op].crawls += requests;
    }
    const Json referralRows = db.Rows(
        "SELECT ai_platform AS platform, COUNT(*) AS referrals FROM bot_heartbeats "
        "WHERE created_at >= ? AND created_at <= ? AND ai_platform != '' "
        "GROUP BY ai_platform", since, until);
    const Json likelyRows = db.Rows(
        "SELECT h.likely_platform AS platform, COUNT(*) AS referrals "
        "FROM bot_heartbeats h WHERE h.created_at >= ? AND h.created_at <= ? "
        "AND h.likely_platform != '' AND h.ai_platform = '' AND NOT EXISTS "
        "(SELECT 1 FROM bot_detections b WHERE b.session_id = h.session_id) "
        "GROUP BY h.likely_platform", since, until);
    long long aiReferrals = 0;
    long long likelyReferrals = 0;
    for (const Json& row : referralRows)
    {
        const long long value = Int(row, "referrals");
        aiReferrals += value;
        const std::string op = OperatorForPlatform(Str(row, "platform"));
        if (!op.empty())
            operators[op].referrals += value;
    }
    for (const Json& row : likelyRows)
    {
        const long long value = Int(row, "referrals");
        likelyReferrals += value;
        const std::string op = OperatorForPlatform(Str(row, "platform"));
        if (!op.empty())
            operators[op].likely += value;
    }
    std::vector<std::pair<std::string, OperatorCounts>> ordered(operators.begin(),
                                                                operators.end());
    std::sort(ordered.begin(), ordered.end(),
              [](const auto& left, const auto& right)
              {
                  if (left.second.crawls != right.second.crawls)
                      return left.second.crawls > right.second.crawls;
                  if (left.second.referrals != right.second.referrals)
                      return left.second.referrals > right.second.referrals;
                  return left.first < right.first;
              });
    Json operatorList = Json::array();
    for (const auto& [name, counts] : ordered)
    {
        if (counts.crawls == 0 && counts.referrals == 0 && counts.likely == 0)
            continue;
        operatorList.push_back({
            {"operator", name},
            {"crawls", counts.crawls},
            {"referrals", counts.referrals},
            {"likely", counts.likely},
            {"crawlToReferral", counts.referrals > 0 && counts.crawls > 0
                ? Json(std::round(RatioNumber(counts.crawls, counts.referrals) * 100.0) / 100.0)
                : Json(nullptr)},
            {"crawlToReferralLabel", RatioLabel(counts.crawls, counts.referrals)},
        });
    }
    return {200, {
        {"period", chosenPeriod},
        {"since", since},
        {"until", until},
        {"aiCrawls", aiCrawls},
        {"aiReferrals", aiReferrals},
        {"likelyReferrals", likelyReferrals},
        {"crawlToReferral", aiReferrals > 0 && aiCrawls > 0
            ? Json(std::round(RatioNumber(aiCrawls, aiReferrals) * 100.0) / 100.0)
            : Json(nullptr)},
        {"crawlToReferralLabel", RatioLabel(aiCrawls, aiReferrals)},
        {"operators", operatorList},
        {"note", "AI crawls include training, AI search, and commercial crawlers. Search, SEO, generic, and fetcher agents are excluded."},
    }};
}

ApiResult Detections(Database& db, const std::string& source,
                     const std::string& automation,
                     const std::string& aiScraperName,
                     const std::string& agentImpersonation,
                     const std::string& agent, int limit)
{
    std::string sourceFilter = TrimLower(source);
    if (sourceFilter.empty() || sourceFilter == "all")
        sourceFilter = "all";
    else if (sourceFilter != "bot_scanner" && sourceFilter != "edge_worker")
        return {400, {{"error", "Invalid source filter"}}};

    std::set<std::string> automationFilters;
    const std::string automationText = TrimLower(automation);
    if (!automationText.empty())
    {
        std::stringstream stream(automationText);
        std::string part;
        while (std::getline(stream, part, ','))
        {
            const std::string token = Trim(part);
            if (token.empty())
                continue;
            if (token != "automated" && token != "likely_automated" &&
                token != "unknown")
                return {400, {{"error", "Invalid automation filter"}}};
            automationFilters.insert(token);
        }
    }
    const std::string impersonationText = TrimLower(agentImpersonation);
    bool requireImpersonation = false;
    if (!impersonationText.empty())
    {
        if (impersonationText == "true" || impersonationText == "1")
            requireImpersonation = true;
        else if (impersonationText != "false" && impersonationText != "0")
            return {400, {{"error", "Invalid agent_impersonation filter"}}};
    }
    const std::string scraperFilter = TrimLower(aiScraperName);
    const std::string agentFilter = TrimLower(agent);
    const int safeLimit = std::clamp(limit, 1, 200);
    Json rows = Json::array();

    if (sourceFilter != "edge_worker")
    {
        const Json botRows = db.Rows(
            "SELECT id, session_id, page_path, phase, score, flags, signals, source, "
            "agent, automation, automation_reason, flags_score, form_score, "
            "ai_scraper_name, ai_scraper_operator, ai_scraper_category, "
            "ai_scraper_score, ai_scraper_confidence, is_llm_referral, llm_platform, "
            "llm_category, llm_referral_signal, referrer_origin, landing_path, "
            "threat_level, created_at, updated_at FROM bot_detections "
            "ORDER BY updated_at DESC, id DESC LIMIT 500");
        for (const Json& row : botRows)
        {
            Json detection = DetectionsJsonFromBotRow(row);
            if (requireImpersonation)
                continue;
            if (!scraperFilter.empty() &&
                Lower(Str(detection, "ai_scraper_name")) != scraperFilter)
                continue;
            if (!agentFilter.empty() && Lower(Str(detection, "agent")) != agentFilter)
                continue;
            const std::string value = Str(detection, "automation_value");
            if (!automationFilters.empty() && !automationFilters.contains(value))
                continue;
            rows.push_back(detection);
        }
    }
    if (sourceFilter != "bot_scanner" && !requireImpersonation)
    {
        const Json edgeRows = db.Rows(
            "SELECT id, ip_hash, method, page_path, user_agent, agent, flags, score, "
            "verdict, proof_method, delegated, rdns_host, action, mode, created_at, "
            "updated_at, ai_scraper_name, ai_scraper_operator, ai_scraper_category, "
            "ai_scraper_score, ai_scraper_confidence, referrer_origin, landing_path, "
            "llm_platform, llm_category, llm_referral_signal FROM edge_requests "
            "WHERE ai_scraper_name != '' OR llm_platform != '' OR "
            "flags LIKE '%\"ai_crawler_ua\"%' ORDER BY id DESC LIMIT 500");
        for (const Json& row : edgeRows)
        {
            Json detection = EdgesJsonFromRow(row);
            if (!scraperFilter.empty() &&
                Lower(Str(detection, "ai_scraper_name")) != scraperFilter)
                continue;
            if (!agentFilter.empty())
            {
                const std::string agentValue = Str(detection, "agent_name");
                if (Lower(agentValue) != agentFilter &&
                    Lower(Str(detection, "agent")) != agentFilter)
                    continue;
            }
            const std::string value = Str(detection, "automation_value");
            if (!automationFilters.empty() && !automationFilters.contains(value))
                continue;
            rows.push_back(detection);
        }
    }
    if (requireImpersonation && sourceFilter != "bot_scanner")
    {
        const Json edgeRows = db.Rows(
            "SELECT id, ip_hash, method, page_path, user_agent, agent, flags, score, "
            "verdict, proof_method, delegated, rdns_host, action, mode, created_at, "
            "updated_at, ai_scraper_name, ai_scraper_operator, ai_scraper_category, "
            "ai_scraper_score, ai_scraper_confidence, referrer_origin, landing_path, "
            "llm_platform, llm_category, llm_referral_signal FROM edge_requests "
            "WHERE verdict = 'agent_impersonation' OR ai_scraper_name != '' "
            "ORDER BY id DESC LIMIT 500");
        for (const Json& row : edgeRows)
        {
            if (Str(row, "verdict") != "agent_impersonation")
                continue;
            Json detection = EdgesJsonFromRow(row);
            if (!scraperFilter.empty() &&
                Lower(Str(detection, "ai_scraper_name")) != scraperFilter)
                continue;
            if (!agentFilter.empty())
            {
                const std::string agentValue = Str(detection, "agent_name");
                if (Lower(agentValue) != agentFilter &&
                    Lower(Str(detection, "agent")) != agentFilter)
                    continue;
            }
            const std::string value = Str(detection, "automation_value");
            if (!automationFilters.empty() && !automationFilters.contains(value))
                continue;
            rows.push_back(detection);
        }
    }
    std::sort(rows.begin(), rows.end(), [](const Json& left, const Json& right)
    {
        const std::string leftTime = Str(left, "updatedAt");
        const std::string rightTime = Str(right, "updatedAt");
        if (leftTime != rightTime)
            return leftTime > rightTime;
        return Int(left, "id") > Int(right, "id");
    });
    Json limited = Json::array();
    for (size_t i = 0; i < rows.size() && static_cast<int>(i) < safeLimit; ++i)
        limited.push_back(rows[i]);
    return {200, {
        {"detections", limited},
        {"count", limited.size()},
        {"filters", {
            {"source", sourceFilter},
            {"automation", automationText},
            {"ai_scraper_name", aiScraperName},
            {"agent_impersonation", requireImpersonation},
            {"agent", agent},
        }},
    }};
}
}
