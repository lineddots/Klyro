#pragma once

#include "Database.h"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <map>
#include <mutex>
#include <string>

namespace Captcha
{
struct ApiResult
{
    int status = 200;
    nlohmann::json body;
};

struct Runtime
{
    struct Challenge
    {
        std::string siteKey;
        std::string prefix;
        std::string nonce;
        std::string ipHash;
        int difficulty = 4;
        std::int64_t timestamp = 0;
        std::int64_t expiresAt = 0;
        std::int64_t minAgeMs = 1200;
        bool used = false;
    };

    struct CachedResponse
    {
        std::int64_t expiresAt = 0;
        nlohmann::json body;
    };

    std::mutex mutex;
    std::map<std::string, Challenge> challenges;
    std::map<std::string, CachedResponse> idempotency;
};

Runtime MakeRuntime();

std::string Hostname(const std::string& origin, const std::string& referer,
                     const std::string& host);

nlohmann::json PublicConfig(Database& db);
ApiResult Challenge(Database& db, Runtime& runtime, const std::string& ip,
                    const std::string& siteKey, const std::string& hostname);
ApiResult Verify(Database& db, Runtime& runtime, const nlohmann::json& body,
                 const std::string& ip, const std::string& headerUserAgent,
                 const std::string& hostname, bool scoreOnly);
ApiResult TokenVerify(Database& db, Runtime& runtime, const nlohmann::json& body);
ApiResult SiteVerify(Database& db, Runtime& runtime, const std::string& contentType,
                     const std::string& rawBody);

ApiResult GetSettings(Database& db);
ApiResult UpdateSettings(Database& db, const nlohmann::json& body);
ApiResult RotateVerifySecret(Database& db);
ApiResult ListVerdicts(Database& db, int limit);

struct WebAuthCheck
{
    bool ok = true;
    ApiResult failure;
};

WebAuthCheck CheckWebAuth(Database& db, Runtime& runtime, const std::string& action,
                          const std::string& token, const std::string& hostname,
                          const std::string& ip);
}
