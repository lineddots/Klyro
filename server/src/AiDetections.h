#pragma once

#include "Database.h"

#include <nlohmann/json.hpp>

#include <map>
#include <string>
#include <vector>

namespace AiDetections
{
struct ScraperInfo
{
    std::string name;
    std::string operatorName;
    std::string category;
    int baseScore = 0;
    double confidence = 0.0;
    std::string pattern;
    std::string purpose;
};

struct ScraperClassification
{
    bool matched = false;
    std::string name;
    std::string operatorName;
    std::string category;
    int baseScore = 0;
    double confidence = 0.0;
    int score = 0;
    bool missingReferer = false;
};

struct PlatformInfo
{
    std::string platform;
    std::string operatorName;
    std::string category;
    std::vector<std::string> domains;
    std::vector<std::string> needles;
};

struct ReferralInfo
{
    std::string platform;
    std::string category;
    std::string signal;

    bool matched() const { return !platform.empty(); }
};

struct AutomationResult
{
    std::string value;
    std::string reason;
    std::string agent;
};

struct ApiResult
{
    int status = 200;
    nlohmann::json body;
};

const std::vector<ScraperInfo>& Registry();
const std::vector<PlatformInfo>& Platforms();

ScraperClassification ClassifyScraper(const std::string& userAgent, bool hasReferer);
std::string ThreatLevel(int score);
std::string ThreatCategoryForScraper(const std::string& category);
std::string CategoryForPlatform(const std::string& platform);

ReferralInfo ClassifyReferral(const std::string& referrerOrigin,
                              const std::string& landingPath);
std::string LandingPageFromPath(const std::string& landingPath,
                                const std::string& fallback);
std::string CanonicalPath(std::string path);
std::string OriginFromUrl(const std::string& url);
std::string PlatformForUserFetcher(const std::string& scraperName);
std::string OperatorForPlatform(const std::string& platform);
std::string LikelyPlatformForFetch(Database& db, const std::string& landingPage,
                                   const std::string& sessionId,
                                   const std::string& now);

int FormAnalysisScore(const nlohmann::json& signals);
std::string DetectAgent(const nlohmann::json& signals);
AutomationResult ClassifyClientAutomation(const std::vector<std::string>& flags,
                                          const nlohmann::json& signals,
                                          int flagsScore, int formScore);
AutomationResult ClassifyEdgeAutomation(const std::vector<std::string>& flags,
                                        const std::string& verdict,
                                        const std::string& agent,
                                        const std::string& aiScraperName, int score);

nlohmann::json ClientDetectionJson(const nlohmann::json& row,
                                   const nlohmann::json& flags,
                                   const nlohmann::json& signals);

ApiResult Summary(Database& db, const std::string& period);
ApiResult Scrapers(Database& db, const std::string& period);
ApiResult Referrals(Database& db, const std::string& period);
ApiResult Traffic(Database& db, const std::string& period);
ApiResult Detections(Database& db, const std::string& source,
                     const std::string& automation,
                     const std::string& aiScraperName,
                     const std::string& agentImpersonation,
                     const std::string& agent, int limit);
}
