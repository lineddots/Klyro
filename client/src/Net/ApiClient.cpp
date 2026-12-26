#include "ApiClient.h"

#define CPPHTTPLIB_OPENSSL_SUPPORT
#include <httplib.h>

#include <iomanip>
#include <memory>
#include <sstream>
#include <cctype>

namespace {

std::string EncodeQueryParameter(const std::string& value)
{
    std::ostringstream encoded;
    encoded << std::uppercase << std::hex;
    for (unsigned char character : value)
    {
        if ((character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '-' || character == '_' || character == '.' || character == '~')
        {
            encoded << static_cast<char>(character);
        }
        else
        {
            encoded << '%' << std::setw(2) << std::setfill('0')
                    << static_cast<int>(character);
        }
    }
    return encoded.str();
}

}

ApiClient::ApiClient(std::string host, int port, std::string configurationError)
    : m_Host(std::move(host)), m_ConfigurationError(std::move(configurationError)), m_Port(port)
{
    if (m_Host.rfind("https://", 0) == 0) {
        m_SSL = true;
        m_Host = m_Host.substr(8);
    } else if (m_Host.rfind("http://", 0) == 0) {
        m_Host = m_Host.substr(7);
    }
    const auto slash = m_Host.find('/');
    if (slash != std::string::npos)
        m_Host.erase(slash);
    const auto portSeparator = m_Host.rfind(':');
    if (portSeparator != std::string::npos) {
        m_Port = std::stoi(m_Host.substr(portSeparator + 1));
        m_Host.erase(portSeparator);
    }
}

bool ApiClient::FetchServerUrlFromGitHub(std::string& serverUrl, std::string& error)
{
    httplib::SSLClient http("raw.githubusercontent.com", 443);
    http.enable_server_certificate_verification(true);
    http.set_connection_timeout(5, 0);
    http.set_read_timeout(5, 0);
    const auto response = http.Get(
        "/klyrox101010/klyro/main/server-url.txt");
    if (!response || response->status != 200)
    {
        error = "Could not fetch the API URL from the Klyro GitHub repository";
        if (response)
            error += " (HTTP " + std::to_string(response->status) + ")";
        return false;
    }

    std::string value = response->body;
    const auto first = value.find_first_not_of(" \t\r\n");
    const auto last = value.find_last_not_of(" \t\r\n");
    if (first == std::string::npos)
    {
        error = "The Klyro GitHub API URL file is empty";
        return false;
    }
    value = value.substr(first, last - first + 1);
    const size_t schemeEnd = value.find("://");
    if (value.size() > 2048 || schemeEnd == std::string::npos ||
        (value.compare(0, schemeEnd, "https") != 0 &&
         value.compare(0, schemeEnd, "http") != 0))
    {
        error = "The Klyro GitHub API URL file contains an invalid URL";
        return false;
    }
    const size_t authorityStart = schemeEnd + 3;
    const size_t authorityEnd = value.find_first_of("/?#", authorityStart);
    const std::string authority = value.substr(
        authorityStart, authorityEnd == std::string::npos
            ? std::string::npos : authorityEnd - authorityStart);
    if (authority.empty() || authority.find('@') != std::string::npos ||
        (authorityEnd != std::string::npos &&
         value.substr(authorityEnd) != "/"))
    {
        error = "The Klyro GitHub API URL file must contain only an API origin";
        return false;
    }
    if (value.compare(0, schemeEnd, "http") == 0 &&
        authority != "127.0.0.1:8080" && authority != "localhost:8080" &&
        authority != "[::1]:8080")
    {
        error = "The Klyro API URL must use HTTPS outside local development";
        return false;
    }
    for (unsigned char ch : value)
    {
        if (std::isspace(ch) || ch < 0x20)
        {
            error = "The Klyro GitHub API URL file contains invalid characters";
            return false;
        }
    }
    serverUrl = std::move(value);
    error.clear();
    return true;
}

ApiResult ApiClient::Request(const char* method, const std::string& path,
                             const nlohmann::json& body, bool authenticated,
                             int connectionTimeoutMs, int readTimeoutMs)
{
    if (!m_ConfigurationError.empty())
        return {false, 0, m_ConfigurationError, nlohmann::json::object()};
    if (m_Host.empty())
        return {false, 0, "The configured API URL is empty", nlohmann::json::object()};

    httplib::Headers headers;
    headers.emplace("Content-Type", "application/json");
    if (authenticated && !m_Token.empty())
        headers.emplace("Authorization", "Bearer " + m_Token);

    std::string payload = body.dump();
    httplib::Result result;
    if (m_SSL) {
        httplib::SSLClient http(m_Host, m_Port);
        http.enable_server_certificate_verification(true);
        http.set_connection_timeout(connectionTimeoutMs / 1000,
                                    (connectionTimeoutMs % 1000) * 1000);
        http.set_read_timeout(readTimeoutMs / 1000,
                              (readTimeoutMs % 1000) * 1000);
        if (std::string(method) == "GET")
            result = http.Get(path, headers);
        else if (std::string(method) == "POST")
            result = http.Post(path, headers, payload, "application/json");
        else if (std::string(method) == "PATCH")
            result = http.Patch(path, headers, payload, "application/json");
        else if (std::string(method) == "PUT")
            result = http.Put(path, headers, payload, "application/json");
        else if (std::string(method) == "DELETE")
            result = http.Delete(path, headers);
        else
            return {false, 0, "Unsupported request", nlohmann::json::object()};
    } else {
        httplib::Client http(m_Host, m_Port);
        http.set_connection_timeout(connectionTimeoutMs / 1000,
                                    (connectionTimeoutMs % 1000) * 1000);
        http.set_read_timeout(readTimeoutMs / 1000,
                              (readTimeoutMs % 1000) * 1000);
        if (std::string(method) == "GET")
            result = http.Get(path, headers);
        else if (std::string(method) == "POST")
            result = http.Post(path, headers, payload, "application/json");
        else if (std::string(method) == "PATCH")
            result = http.Patch(path, headers, payload, "application/json");
        else if (std::string(method) == "PUT")
            result = http.Put(path, headers, payload, "application/json");
        else if (std::string(method) == "DELETE")
            result = http.Delete(path, headers);
        else
            return {false, 0, "Unsupported request", nlohmann::json::object()};
    }

    if (!result)
        return {false, 0, "Cannot connect to the configured API", nlohmann::json::object()};

    ApiResult response;
    response.status = result->status;
    response.ok = result->status >= 200 && result->status < 300;

    nlohmann::json parsed = nlohmann::json::parse(result->body, nullptr, false);
    if (!parsed.is_discarded())
        response.data = parsed;

    if (response.data.is_object() && response.data.contains("error"))
        response.message = response.data["error"].get<std::string>();
    else if (response.data.is_object() && response.data.contains("message"))
        response.message = response.data["message"].get<std::string>();
    else if (!response.ok)
        response.message = "Request failed (HTTP " + std::to_string(response.status) + ")";
    else
        response.message = "Success";

    return response;
}

void ApiClient::ParseUser(const nlohmann::json& data)
{
    m_CurrentUser.id = data.value("id", 0LL);
    m_CurrentUser.username = data.value("username", "");
    m_CurrentUser.displayName = data.value("displayName", "");
    m_CurrentUser.bio = data.value("bio", "");
    m_CurrentUser.role = data.value("role", "");
    m_CurrentUser.avatarColor = data.value("avatarColor", "blue");
    m_CurrentUser.balance = data.value("balance", 0LL);
}

ApiResult ApiClient::Login(const std::string& username, const std::string& password)
{
    ApiResult result = Request("POST", "/api/v1/auth/login",
                               {{"username", username}, {"password", password}});
    if (result.ok)
    {
        if (result.data.contains("token"))
            m_Token = result.data["token"].get<std::string>();
        ParseUser(result.data);
    }
    return result;
}

ApiResult ApiClient::Signup(const std::string& username, const std::string& password,
                            const std::string& displayName)
{
    return Request("POST", "/api/v1/auth/signup",
                   {{"username", username}, {"password", password},
                    {"displayName", displayName}});
}

ApiResult ApiClient::Logout()
{
    ApiResult result = Request("POST", "/api/v1/auth/logout", {}, true);
    if (result.ok)
    {
        m_Token.clear();
        m_CurrentUser = KlyroUser{};
    }
    return result;
}

ApiResult ApiClient::FetchMe()
{
    ApiResult result = Request("GET", "/api/v1/users/me", {}, true);
    if (result.ok)
        ParseUser(result.data);
    return result;
}

ApiResult ApiClient::FetchGames()
{
    ApiResult result = Request("GET", "/api/v1/games?limit=100", {}, true);
    m_Games.clear();
    if (result.ok && result.data.contains("games"))
    {
        for (const auto& game : result.data["games"])
        {
            KlyroGame item;
            item.id = game.value("id", 0LL);
            item.ownerId = game.value("ownerId", 0LL);
            item.name = game.value("name", "Untitled");
            item.description = game.value("description", "");
            item.genre = game.value("genre", "All");
            item.visits = game.value("visits", 0LL);
            item.playing = game.value("playing", 0LL);
            item.averageRating = game.value("averageRating", 0.0);
            item.ratingCount = game.value("ratingCount", 0LL);
            item.isFavorite = game.value("isFavorite", false);
            item.creatorName = game.value("creatorName", "");
            item.isFeatured = game.value("isFeatured", false);
            item.weeklyVisits = game.value("weeklyVisits", 0LL);
            item.createdAt = game.value("createdAt", "");
            m_Games.push_back(item);
        }
    }
    return result;
}

ApiResult ApiClient::RateGame(long long gameId, int rating)
{
    if (gameId <= 0 || rating < 1 || rating > 5)
        return {false, 0, "Invalid game rating", nlohmann::json::object()};
    return Request("POST", "/api/v1/games/" + std::to_string(gameId) + "/rating",
                   {{"rating", rating}}, true);
}

ApiResult ApiClient::ToggleGameFavorite(long long gameId)
{
    if (gameId <= 0)
        return {false, 0, "Invalid game ID", nlohmann::json::object()};
    return Request("POST", "/api/v1/games/" + std::to_string(gameId) + "/favorite",
                   {}, true);
}

ApiResult ApiClient::SubmitReport(const std::string& targetType, long long targetId,
                                  const std::string& reason)
{
    if ((targetType != "user" && targetType != "game" &&
         targetType != "asset" && targetType != "message") || targetId <= 0)
        return {false, 0, "Invalid report target", nlohmann::json::object()};
    return Request("POST", "/api/v1/reports",
                   {{"targetType", targetType}, {"targetId", targetId},
                    {"reason", reason}}, true);
}

ApiResult ApiClient::FetchDiscovery()
{
    return Request("GET", "/api/v1/discovery?limit=10");
}

ApiResult ApiClient::DeleteGame(long long gameId)
{
    return Request("DELETE", "/api/v1/games/" + std::to_string(gameId), {}, true);
}

ApiResult ApiClient::UpdateGame(long long gameId, const std::string& name,
                                const std::string& description)
{
    if (gameId <= 0)
        return {false, 0, "Invalid game ID", nlohmann::json::object()};
    return Request("PATCH", "/api/v1/games/" + std::to_string(gameId),
                   {{"name", name}, {"description", description}}, true);
}

ApiResult ApiClient::FetchGameProject(long long gameId)
{
    if (gameId <= 0)
        return {false, 0, "Invalid game ID", nlohmann::json::object()};
    return Request("GET", "/api/v1/games/" + std::to_string(gameId) + "/project",
                   {}, true);
}

ApiResult ApiClient::SaveGameProject(long long gameId, const nlohmann::json& project)
{
    if (gameId <= 0)
        return {false, 0, "Invalid game ID", nlohmann::json::object()};
    return Request("PUT", "/api/v1/games/" + std::to_string(gameId) + "/project",
                   {{"project", project}}, true);
}

ApiResult ApiClient::VisitGame(long long gameId)
{
    return Request("POST", "/api/v1/games/" + std::to_string(gameId) + "/visit", {}, true);
}

ApiResult ApiClient::JoinGame(long long gameId)
{
    return Request("POST", "/api/v1/games/" + std::to_string(gameId) + "/join",
                   {}, true, 1500, 2000);
}

ApiResult ApiClient::SyncGame(long long gameId, float x, float y, float z, float yaw)
{
    return Request("POST", "/api/v1/games/" + std::to_string(gameId) + "/sync",
                   {{"x", x}, {"y", y}, {"z", z}, {"yaw", yaw}}, true, 1000, 1000);
}

ApiResult ApiClient::LeaveGame(long long gameId)
{
    return Request("POST", "/api/v1/games/" + std::to_string(gameId) + "/leave",
                   {}, true, 1000, 1000);
}

ApiResult ApiClient::FetchInventory()
{
    return Request("GET", "/api/v1/inventory", {}, true);
}

ApiResult ApiClient::FetchAssets()
{
    return Request("GET", "/api/v1/assets");
}

ApiResult ApiClient::PurchaseAsset(long long assetId)
{
    ApiResult result = Request("POST", "/api/v1/assets/" +
                               std::to_string(assetId) + "/purchase", {}, true);
    if (result.ok && result.data.is_object() && result.data.contains("balance") &&
        result.data["balance"].is_number_integer())
        m_CurrentUser.balance = result.data["balance"].get<long long>();
    return result;
}

ApiResult ApiClient::FetchGamePasses(long long gameId)
{
    if (gameId <= 0)
        return {false, 0, "Invalid game ID", nlohmann::json::object()};
    return Request("GET", "/api/v1/games/" + std::to_string(gameId) + "/passes",
                   {}, true);
}

ApiResult ApiClient::PurchaseGamePass(long long passId)
{
    if (passId <= 0)
        return {false, 0, "Invalid game pass ID", nlohmann::json::object()};
    ApiResult result = Request("POST", "/api/v1/game-passes/" +
                               std::to_string(passId) + "/purchase", {}, true);
    if (result.ok && result.data.is_object() && result.data.contains("balance") &&
        result.data["balance"].is_number_integer())
        m_CurrentUser.balance = result.data["balance"].get<long long>();
    return result;
}

ApiResult ApiClient::UploadCrashReport(const std::string& source,
                                       const std::string& clientVersion,
                                       const std::string& log)
{
    if (log.empty())
        return {false, 0, "Crash log is empty", nlohmann::json::object()};
    return Request("POST", "/api/v1/crash-reports",
                   {{"source", source}, {"clientVersion", clientVersion}, {"log", log}},
                   true);
}

ApiResult ApiClient::FetchFriends()
{
    return Request("GET", "/api/v1/friends", {}, true);
}

ApiResult ApiClient::SearchUsers(const std::string& search)
{
    return Request("GET", "/api/v1/users?search=" + EncodeQueryParameter(search), {}, true);
}

ApiResult ApiClient::FetchFriendRequests()
{
    return Request("GET", "/api/v1/friends/requests", {}, true);
}

ApiResult ApiClient::SendFriendRequest(long long userId)
{
    return Request("POST", "/api/v1/friends/" + std::to_string(userId), {}, true);
}

ApiResult ApiClient::AcceptFriendRequest(long long userId)
{
    return Request("POST", "/api/v1/friends/" + std::to_string(userId) + "/accept",
                   {}, true);
}

ApiResult ApiClient::FetchGroups()
{
    return Request("GET", "/api/v1/groups", {}, true);
}

ApiResult ApiClient::CreateGroup(const std::string& name, const std::string& description)
{
    return Request("POST", "/api/v1/groups",
                   {{"name", name}, {"description", description}}, true);
}

ApiResult ApiClient::JoinGroup(long long groupId)
{
    return Request("POST", "/api/v1/groups/" + std::to_string(groupId) + "/join",
                   {}, true);
}

ApiResult ApiClient::FetchMessages(const std::string& channel)
{
    return Request("GET", "/api/v1/messages?channel=" + EncodeQueryParameter(channel),
                   {}, true);
}

ApiResult ApiClient::SendChatMessage(const std::string& body, const std::string& channel,
                                     long long recipientId)
{
    nlohmann::json payload = {{"body", body}, {"channel", channel}};
    if (recipientId > 0)
        payload["recipientId"] = recipientId;
    return Request("POST", "/api/v1/messages", payload, true);
}

ApiResult ApiClient::ReportAntiCheatEvent(const std::string& eventType, const std::string& details,
                                          long long gameId)
{
    nlohmann::json payload = {{"eventType", eventType}, {"details", details}};
    if (gameId > 0)
        payload["gameId"] = gameId;
    return Request("POST", "/api/v1/anticheat/events", payload, true, 1500, 2000);
}

ApiResult ApiClient::ReportAntiCheatDevice(const std::string& hardwareId)
{
    if (!m_SSL)
    {
        return {false, 0, "Device identifier reporting requires HTTPS",
                nlohmann::json::object()};
    }
    return Request("POST", "/api/v1/anticheat/device-id",
                   {{"hardwareId", hardwareId}}, true, 1500, 2000);
}

ApiResult ApiClient::FetchModerationActions()
{
    return Request("GET", "/api/v1/moderation/me", {}, true);
}

ApiResult ApiClient::FetchEconomy()
{
    return Request("GET", "/api/v1/economy", {}, true);
}

ApiResult ApiClient::ClaimPlayReward()
{
    ApiResult result = Request("POST", "/api/v1/economy/earn", {}, true, 1500, 3000);
    if (result.ok && result.data.is_object() && result.data.contains("balance") &&
        result.data["balance"].is_number_integer())
        m_CurrentUser.balance = result.data["balance"].get<long long>();
    return result;
}

ApiResult ApiClient::UpdateProfile(const std::string& displayName, const std::string& bio)
{
    if (m_CurrentUser.id == 0)
        return {false, 0, "Not logged in", nlohmann::json::object()};
    ApiResult result = Request("PATCH", "/api/v1/users/" + std::to_string(m_CurrentUser.id),
                               {{"displayName", displayName}, {"bio", bio}}, true);
    if (result.ok)
        ParseUser(result.data);
    return result;
}

ApiResult ApiClient::UpdateAvatarColor(const std::string& color)
{
    if (m_CurrentUser.id == 0)
        return {false, 0, "Not logged in", nlohmann::json::object()};
    ApiResult result = Request("PATCH", "/api/v1/users/" + std::to_string(m_CurrentUser.id),
                               {{"avatarColor", color}}, true);
    if (result.ok)
        ParseUser(result.data);
    return result;
}

ApiResult ApiClient::CreateGame(const std::string& name, const std::string& description,
                                const std::string& genre)
{
    return Request("POST", "/api/v1/games",
                   {{"name", name}, {"description", description},
                    {"genre", genre}, {"maxPlayers", 50}, {"isPrivate", false}},
                   true);
}
