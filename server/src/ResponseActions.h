#pragma once

#include "Database.h"

#include <nlohmann/json.hpp>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

namespace ResponseActions
{
struct ApiResult
{
    int status = 200;
    nlohmann::json body;
};

std::string TriggerLabel(const std::string& trigger);
bool IsTestUserAgent(const std::string& userAgent);

ApiResult Overview(Database& db);
ApiResult GetMode(Database& db);
ApiResult SetMode(Database& db, const nlohmann::json& body, std::int64_t adminId);
ApiResult ListRuns(Database& db, const std::string& outcome, const std::string& trigger,
                   int limit);

ApiResult ListActions(Database& db);
ApiResult GetAction(Database& db, std::int64_t id);
ApiResult CreateAction(Database& db, const nlohmann::json& body, std::int64_t adminId);
ApiResult UpdateAction(Database& db, std::int64_t id, const nlohmann::json& body,
                       std::int64_t adminId);
ApiResult DeleteAction(Database& db, std::int64_t id, std::int64_t adminId);

ApiResult Setup(Database& db);
ApiResult SetPlan(Database& db, const nlohmann::json& body, std::int64_t adminId);
ApiResult ListIntegrations(Database& db);
ApiResult CreateIntegration(Database& db, const nlohmann::json& body, std::int64_t adminId);
ApiResult UpdateIntegration(Database& db, std::int64_t id, const nlohmann::json& body,
                             std::int64_t adminId);
ApiResult DeleteIntegration(Database& db, std::int64_t id, std::int64_t adminId);
ApiResult TestIntegration(Database& db, std::int64_t id, std::int64_t adminId);
ApiResult ZoneCheck(Database& db, std::int64_t id, std::int64_t adminId);
ApiResult ListBlocks(Database& db, std::int64_t integrationId);
ApiResult BlockAddress(Database& db, std::int64_t integrationId,
                       const nlohmann::json& body, std::int64_t adminId);
ApiResult DeleteBlock(Database& db, std::int64_t blockId, std::int64_t adminId);

ApiResult Policy(Database& db);
ApiResult CreateRoute(Database& db, const nlohmann::json& body, std::int64_t adminId);
ApiResult UpdateRoute(Database& db, std::int64_t id, const nlohmann::json& body,
                      std::int64_t adminId);
ApiResult DeleteRoute(Database& db, std::int64_t id, std::int64_t adminId);
ApiResult SetAllowlist(Database& db, const nlohmann::json& body, std::int64_t adminId);
ApiResult CreateMachineToken(Database& db, const nlohmann::json& body, std::int64_t adminId);
ApiResult RevokeMachineToken(Database& db, std::int64_t id, std::int64_t adminId);

ApiResult History(Database& db, const std::string& kind, const std::string& period,
                  int limit);
ApiResult Restore(Database& db, std::int64_t auditId, std::int64_t adminId);

ApiResult ListActors(Database& db, const std::string& slice, int limit);
ApiResult GetActor(Database& db, const std::string& actorId);

std::string RequiredTrustForPath(Database& db, const std::string& path);
bool ValidateMachineToken(Database& db, const std::string& token);

void RunWorker(Database& db, std::mutex& dbMutex, std::atomic<bool>& stop);
}
