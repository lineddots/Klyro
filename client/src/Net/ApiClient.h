#pragma once

#include <nlohmann/json.hpp>
#include <string>
#include <utility>
#include <vector>

struct KlyroUser
{
    long long id = 0;
    std::string username;
    std::string displayName;
    std::string bio;
    std::string role;
    std::string avatarColor = "blue";
    long long balance = 0;
};

struct KlyroGame
{
    long long id = 0;
    long long ownerId = 0;
    std::string name;
    std::string description;
    std::string genre;
    long long visits = 0;
    long long playing = 0;
    double averageRating = 0.0;
    long long ratingCount = 0;
    bool isFavorite = false;
    std::string creatorName;
    bool isFeatured = false;
    long long weeklyVisits = 0;
    std::string createdAt;
};

struct ApiResult
{
    bool ok = false;
    int status = 0;
    std::string message;
    nlohmann::json data = nlohmann::json::object();
};

class ApiClient
{
public:
    ApiClient(std::string host, int port, std::string configurationError = {});
    static bool FetchServerUrlFromGitHub(std::string& serverUrl, std::string& error);

    ApiResult Login(const std::string& username, const std::string& password);
    ApiResult Signup(const std::string& username, const std::string& password,
                     const std::string& displayName);
    ApiResult Logout();
    ApiResult FetchMe();
    ApiResult FetchGames();
    ApiResult RateGame(long long gameId, int rating);
    ApiResult ToggleGameFavorite(long long gameId);
    ApiResult SubmitReport(const std::string& targetType, long long targetId,
                           const std::string& reason);
    ApiResult FetchDiscovery();
    ApiResult DeleteGame(long long gameId);
    ApiResult UpdateGame(long long gameId, const std::string& name,
                         const std::string& description);
    ApiResult FetchGameProject(long long gameId);
    ApiResult SaveGameProject(long long gameId, const nlohmann::json& project);
    ApiResult VisitGame(long long gameId);
    ApiResult JoinGame(long long gameId);
    ApiResult SyncGame(long long gameId, float x, float y, float z, float yaw);
    ApiResult LeaveGame(long long gameId);
    ApiResult FetchInventory();
    ApiResult FetchAssets();
    ApiResult PurchaseAsset(long long assetId);
    ApiResult FetchGamePasses(long long gameId);
    ApiResult PurchaseGamePass(long long passId);
    ApiResult UploadCrashReport(const std::string& source,
                                const std::string& clientVersion,
                                const std::string& log);
    ApiResult FetchFriends();
    ApiResult SearchUsers(const std::string& search);
    ApiResult FetchFriendRequests();
    ApiResult SendFriendRequest(long long userId);
    ApiResult AcceptFriendRequest(long long userId);
    ApiResult FetchGroups();
    ApiResult CreateGroup(const std::string& name, const std::string& description);
    ApiResult JoinGroup(long long groupId);
    ApiResult FetchMessages(const std::string& channel = "global");
    ApiResult SendChatMessage(const std::string& body, const std::string& channel = "global",
                              long long recipientId = 0);
    ApiResult ReportAntiCheatEvent(const std::string& eventType, const std::string& details,
                                   long long gameId = 0);
    ApiResult ReportAntiCheatDevice(const std::string& hardwareId);
    ApiResult FetchModerationActions();
    ApiResult FetchEconomy();
    ApiResult ClaimPlayReward();
    ApiResult UpdateProfile(const std::string& displayName, const std::string& bio);
    ApiResult UpdateAvatarColor(const std::string& color);
    ApiResult CreateGame(const std::string& name, const std::string& description,
                         const std::string& genre = "Custom");

    bool IsLoggedIn() const { return !m_Token.empty(); }
    const std::string& Token() const { return m_Token; }
    void SetSessionToken(std::string token) { m_Token = std::move(token); }
    void ClearSession()
    {
        m_Token.clear();
        m_CurrentUser = KlyroUser{};
    }
    const KlyroUser& CurrentUser() const { return m_CurrentUser; }
    void SetBalance(long long value) { m_CurrentUser.balance = value; }
    const std::vector<KlyroGame>& Games() const { return m_Games; }

private:
    ApiResult Request(const char* method, const std::string& path,
                      const nlohmann::json& body = nlohmann::json::object(),
                      bool authenticated = false,
                      int connectionTimeoutMs = 3000,
                      int readTimeoutMs = 5000);
    void ParseUser(const nlohmann::json& data);

    std::string m_Host;
    std::string m_ConfigurationError;
    int m_Port;
    bool m_SSL = false;
    std::string m_Token;
    KlyroUser m_CurrentUser;
    std::vector<KlyroGame> m_Games;
};
