#pragma once

#include <nlohmann/json.hpp>

#include <atomic>
#include <mutex>
#include <string>
#include <vector>

class Database;

namespace httplib
{
struct Request;
struct Response;
}

namespace EdgeSensor
{
inline constexpr const char* ClearanceCookieName = "klyro_edge_clearance";

struct Config
{
    bool enabled = true;
    std::string mode = "monitor";
    int sampleRate = 100;
    std::vector<std::string> protectedPaths;
    std::vector<std::string> excludedPrefixes;
    std::vector<std::string> disabledFlags;
    std::vector<std::string> agentExceptions;
    std::string updatedAt;
};

nlohmann::json ConfigJson(const Config& config);
Config LoadConfig(Database& db);
bool ApplyConfigUpdate(Database& db, const nlohmann::json& body, Config& updated,
                       std::string& error);
// Returns true only when the sensor wrote a blocking response for this request.
bool Observe(Database& db, const httplib::Request& request, httplib::Response& response,
             const std::string& ipHash, const std::string& publicBaseUrl,
             const std::string& telemetrySecret);
bool BrowserLikeUserAgent(const std::string& userAgent);
void RunVerificationWorker(Database& db, std::mutex& dbMutex, std::atomic<bool>& stop);
}
