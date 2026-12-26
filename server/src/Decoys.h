#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>

class Database;

namespace httplib
{
struct Request;
struct Response;
}

namespace Decoys
{
struct Runtime
{
    std::string publicHost;
    std::string sharedBase;
    std::string customTarget;
};

struct ApiResult
{
    int status = 200;
    nlohmann::json body;
};

Runtime MakeRuntime(const std::string& publicBaseUrl);
nlohmann::json SharedInfo(const Runtime& runtime);

// Serves public trap requests. Returns true when the request reached a decoy
// record, including a stopped decoy that answers 404.
bool Serve(Database& db, const httplib::Request& request, httplib::Response& response,
           const std::string& ipHash, const Runtime& runtime);

bool ParseId(const std::string& text, std::int64_t& id);

ApiResult List(Database& db, const httplib::Request& request, const Runtime& runtime);
ApiResult Create(Database& db, const nlohmann::json& body, const Runtime& runtime);
ApiResult Get(Database& db, std::int64_t id, const Runtime& runtime);
ApiResult Update(Database& db, std::int64_t id, const nlohmann::json& body,
                  const Runtime& runtime);
ApiResult Delete(Database& db, std::int64_t id);

ApiResult ListDetections(Database& db, const httplib::Request& request, bool scopedToDecoy,
                         std::int64_t decoyId);
ApiResult EndpointMetrics(Database& db, const httplib::Request& request);
ApiResult DetectionContext(Database& db, std::int64_t detectionId);

ApiResult ListDomains(Database& db, const httplib::Request& request, const Runtime& runtime);
ApiResult CreateDomain(Database& db, const nlohmann::json& body, const Runtime& runtime);
ApiResult VerifyDomain(Database& db, std::int64_t id, const nlohmann::json& body,
                       const Runtime& runtime);
ApiResult DeleteDomain(Database& db, std::int64_t id);

ApiResult ListProperties(Database& db, const httplib::Request& request);
ApiResult CreateProperty(Database& db, const nlohmann::json& body);

ApiResult ListApiKeys(Database& db, const httplib::Request& request);
ApiResult CreateApiKey(Database& db, const nlohmann::json& body);
ApiResult RevokeApiKey(Database& db, std::int64_t id);

ApiResult IngestDeliveries(Database& db, const httplib::Request& request);

// API-key authenticated endpoints. Each function checks the key, its scope and
// its property binding before it reads or writes data.
ApiResult KeyValidate(Database& db, const httplib::Request& request);
ApiResult KeySubmitDetection(Database& db, const httplib::Request& request);
ApiResult KeyListDetections(Database& db, const httplib::Request& request, bool automation,
                            const Runtime& runtime);
ApiResult KeyConnection(Database& db, const httplib::Request& request, const Runtime& runtime);
ApiResult KeyListDomains(Database& db, const httplib::Request& request, const Runtime& runtime);
ApiResult KeyCreateDomain(Database& db, const httplib::Request& request, const Runtime& runtime);
ApiResult KeyVerifyDomain(Database& db, const httplib::Request& request, std::int64_t id,
                          const Runtime& runtime);
ApiResult KeyDeleteDomain(Database& db, const httplib::Request& request, std::int64_t id);
}
