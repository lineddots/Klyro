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
}

namespace AgentIdentity
{
struct AgentInfo
{
    std::string name;
    std::string category;
    bool ai = false;
    std::vector<std::string> domains;
    std::string keyDirectory;
    std::vector<std::string> rangeSources;
};

struct ProofAssessment
{
    // "", pending, verified_crawler, or agent_impersonation.
    std::string verdict;
    // Claimed agent name on failure, proven agent name on success.
    std::string agent;
    // signature, delegated, or empty for claims that need IP/DNS checks.
    std::string proofMethod;
    bool delegated = false;
    bool proofFailed = false;
};

struct HandshakeInfo
{
    // browser, non_browser, or empty when the handshake is unclassified.
    std::string handshakeClass;
    std::string fingerprint;
    std::string handshake;
};

const AgentInfo* MatchAgent(const std::string& lowerUserAgent);
const AgentInfo* FindAgent(const std::string& name);
std::vector<std::string> AgentCategories();
std::string CategoryForAgent(const std::string& agent);
bool IsKnownAgent(const std::string& agent);

ProofAssessment AssessRequest(Database& db, const httplib::Request& request,
                              const std::string& publicBaseUrl,
                              const std::string& claimedAgent);
std::vector<std::string> RangesForAgent(Database& db, const std::string& agent);
bool IpInRanges(const std::string& ip, const std::vector<std::string>& cidrs);
HandshakeInfo InspectHandshake(const httplib::Request& request,
                               const std::string& telemetrySecret,
                               bool browserClaimed);

bool ValidPeriod(const std::string& period, std::string& error);
nlohmann::json OverviewReport(Database& db, const std::string& period,
                              std::string& error);
nlohmann::json AgentsReport(Database& db, const std::string& period,
                            std::string& error);
nlohmann::json HandshakesReport(Database& db, const std::string& period,
                                bool telemetryEnabled, std::string& error);
nlohmann::json DetectionsReport(Database& db, const std::string& period,
                                const std::string& agent, const std::string& verdict,
                                int limit, std::string& error);

bool ImportKey(Database& db, const nlohmann::json& body, nlohmann::json& result,
               std::string& error);
nlohmann::json ListKeys(Database& db);

void RunTrustWorker(Database& db, std::mutex& dbMutex, std::atomic<bool>& stop);
}
