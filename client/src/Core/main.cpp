#include <glad/glad.h>
#include <GLFW/glfw3.h>
#include <glm/glm.hpp>
#include <glm/gtc/matrix_transform.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <exception>
#include <map>
#include <mutex>
#include <future>
#include <set>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "Window/Window.h"
#include "Rendering/Shader.h"
#include "Rendering/Mesh.h"
#include "Rendering/Material.h"
#include "Rendering/Model.h"
#include "Rendering/ShadowMap.h"
#include "Rendering/Sky.h"
#include "Rendering/Hud.h"
#include "UI/UiKit.h"
#include "Scene/Player.h"
#include "Scene/Character.h"
#include "Scene/Raycast.h"
#include "Scene/CombatState.h"
#include "Net/ApiClient.h"
#include "Core/AuthSessionStore.h"
#include "Core/ClientSettings.h"
#include "Core/UpdateChecker.h"
#include "Core/DebugGuard.h"
#include "Core/DebugServer.h"
#include "Core/CrashLog.h"
#include "Core/UltimateAntiCheatRuntime.h"
#ifdef KLYRO_HAS_ULTIMATE_ANTICHEAT
#include "../../ThirdParty/UltimateAntiCheat/Process/Process.hpp"
#endif
#include "Studio/StudioProject.h"
#include "Studio/KlyroScript.h"
#include "Studio/StudioEditor.h"

#ifndef KLYRO_CLIENT_VERSION
#define KLYRO_CLIENT_VERSION "0.0.0"
#endif

static std::string PageNameForDebug(int activePage, bool marketplaceSelected)
{
    switch (activePage)
    {
    case 0: return "Home";
    case 1: return "Profile";
    case 2: return "Messages";
    case 3: return "Friends";
    case 4: return "Avatar";
    case 5: return marketplaceSelected ? "Marketplace" : "Inventory";
    case 6: return "Groups";
    case 8: return "Marketplace";
    case 9: return "Create";
    case 10: return "Studio";
    default: return "Page";
    }
}

struct WorldBlock
{
    glm::vec3 position;
    glm::vec3 size;
    glm::vec3 color;
    glm::vec3 rotation{0.0f};
    int hazardDamage = 0;
    std::string name;
};

static glm::mat4 BlockMatrix(const WorldBlock& block)
{
    glm::mat4 matrix = glm::translate(
        glm::mat4(1.0f), block.position + glm::vec3(0.0f, block.size.y * 0.5f, 0.0f));
    matrix = glm::rotate(matrix, glm::radians(block.rotation.x), glm::vec3(1.0f, 0.0f, 0.0f));
    matrix = glm::rotate(matrix, glm::radians(block.rotation.y), glm::vec3(0.0f, 1.0f, 0.0f));
    matrix = glm::rotate(matrix, glm::radians(block.rotation.z), glm::vec3(0.0f, 0.0f, 1.0f));
    return glm::scale(matrix, block.size);
}

static int BlockTerrainHeight(int x, int z)
{
    return 1 + static_cast<int>(
        (std::sin(static_cast<float>(x) * 0.55f) +
         std::cos(static_cast<float>(z) * 0.45f) + 2.0f) * 0.5f);
}

struct RemoteAvatar
{
    Character character;
    glm::vec3 position{0.0f};
    glm::vec3 targetPosition{0.0f};
    glm::vec3 velocity{0.0f};
    float yaw = 0.0f;
    std::chrono::steady_clock::time_point lastUpdate{};
};

static glm::vec3 AvatarColor(const std::string& color)
{
    if (color == "purple")
        return {0.58f, 0.30f, 0.82f};
    if (color == "green")
        return {0.24f, 0.68f, 0.36f};
    if (color == "red")
        return {0.82f, 0.25f, 0.24f};
    return {0.12f, 0.38f, 0.88f};
}

static std::string ResolveAssetDir()
{
    std::filesystem::path executableDir;
#ifdef _WIN32
    char executablePath[MAX_PATH]{};
    DWORD length = GetModuleFileNameA(nullptr, executablePath, MAX_PATH);
    if (length > 0)
    {
        executableDir = std::filesystem::path(std::string(executablePath, length)).parent_path();
    }
#else
    executableDir = std::filesystem::current_path();
#endif

    const std::filesystem::path candidates[] = {
        executableDir / "assets",
        executableDir / "client" / "assets",
        std::filesystem::current_path() / "assets",
        std::filesystem::current_path() / "client" / "assets",
    };

    for (const auto& candidate : candidates)
    {
        if (std::filesystem::exists(candidate / "Shaders" / "basic.vert") &&
            std::filesystem::exists(candidate / "Shaders" / "basic.frag"))
        {
            return candidate.string();
        }
    }

    return {};
}

#ifdef _WIN32
static void DrawWindowChrome(Hud& hud, const glm::vec2& mousePosition,
                             int screenWidth, int screenHeight)
{
    const float chromeScale = static_cast<float>(screenHeight) / 720.0f;
    const float chromeHeight = 38.0f * chromeScale;
    const float chromeButtonWidth = 46.0f * chromeScale;
    const float chromeWidth = static_cast<float>(screenWidth);
    const glm::vec3 chromeText = ui::textSoft;
    hud.Rect(0.0f, 0.0f, chromeWidth, chromeHeight, ui::topbar);
    hud.Rect(0.0f, chromeHeight - 1.0f, chromeWidth, 1.0f, ui::borderSoft);

    // Brand tile
    hud.Rect(14.0f * chromeScale, 9.0f * chromeScale,
             20.0f * chromeScale, 20.0f * chromeScale, ui::accent, 1.0f, 6.0f * chromeScale);
    hud.DrawTextCentered("K", 24.0f * chromeScale, 12.0f * chromeScale,
                         12.0f * chromeScale, glm::vec3(1.0f));
    hud.DrawText("Klyro", 42.0f * chromeScale, 11.0f * chromeScale,
                 15.0f * chromeScale, ui::text);

    const float minimizeX = chromeWidth - chromeButtonWidth * 3.0f;
    const float maximizeX = chromeWidth - chromeButtonWidth * 2.0f;
    const float closeX = chromeWidth - chromeButtonWidth;
    const bool minimizeHovered = mousePosition.x >= minimizeX &&
                                 mousePosition.x < maximizeX &&
                                 mousePosition.y < chromeHeight;
    const bool maximizeHovered = mousePosition.x >= maximizeX &&
                                 mousePosition.x < closeX &&
                                 mousePosition.y < chromeHeight;
    const bool closeHovered = mousePosition.x >= closeX &&
                              mousePosition.x < chromeWidth &&
                              mousePosition.y < chromeHeight;
    const float inset = 4.0f * chromeScale;
    if (minimizeHovered)
        hud.Rect(minimizeX + inset, inset, chromeButtonWidth - inset * 2.0f,
                 chromeHeight - inset * 2.0f, ui::surfaceRaised, 1.0f, 6.0f * chromeScale);
    if (maximizeHovered)
        hud.Rect(maximizeX + inset, inset, chromeButtonWidth - inset * 2.0f,
                 chromeHeight - inset * 2.0f, ui::surfaceRaised, 1.0f, 6.0f * chromeScale);
    if (closeHovered)
        hud.Rect(closeX + inset, inset, chromeButtonWidth - inset * 2.0f,
                 chromeHeight - inset * 2.0f, glm::vec3(0.72f, 0.19f, 0.22f), 1.0f,
                 6.0f * chromeScale);

    const float controlCenterY = chromeHeight * 0.5f;
    const float controlCenterX = minimizeX + chromeButtonWidth * 0.5f;
    const float thickness = std::max(1.0f, 1.5f * chromeScale);
    hud.DrawLine(glm::vec2(controlCenterX - 6.0f * chromeScale, controlCenterY),
                 glm::vec2(controlCenterX + 6.0f * chromeScale, controlCenterY),
                 thickness, chromeText);
    const float maximizeCenterX = maximizeX + chromeButtonWidth * 0.5f;
    hud.Rect(maximizeCenterX - 6.0f * chromeScale, controlCenterY - 6.0f * chromeScale,
             12.0f * chromeScale, 12.0f * chromeScale, chromeText, 1.0f, 2.0f * chromeScale);
    hud.Rect(maximizeCenterX - 4.0f * chromeScale, controlCenterY - 4.0f * chromeScale,
             8.0f * chromeScale, 8.0f * chromeScale, ui::topbar, 1.0f,
             1.0f * chromeScale);
    const float closeCenterX = closeX + chromeButtonWidth * 0.5f;
    hud.DrawLine(glm::vec2(closeCenterX - 5.0f * chromeScale,
                           controlCenterY - 5.0f * chromeScale),
                 glm::vec2(closeCenterX + 5.0f * chromeScale,
                           controlCenterY + 5.0f * chromeScale),
                 thickness, chromeText);
    hud.DrawLine(glm::vec2(closeCenterX + 5.0f * chromeScale,
                           controlCenterY - 5.0f * chromeScale),
                 glm::vec2(closeCenterX - 5.0f * chromeScale,
                           controlCenterY + 5.0f * chromeScale),
                 thickness, chromeText);
}
#endif

static int RunApp()
{
    // The window must be created first (and so destroyed last)
    Window window(1280, 720, "Klyro");
    if (!window.IsValid())
    {
        return -1;
    }

    const std::string assetDir = ResolveAssetDir();
    if (assetDir.empty())
    {
        std::cerr << "Could not find the Klyro assets directory\n";
        return -1;
    }

    Shader shader(assetDir + "/Shaders/basic.vert", assetDir + "/Shaders/basic.frag");
    if (!shader.IsValid())
    {
        return -1;
    }

    Shader shadowShader(assetDir + "/Shaders/shadow.vert", assetDir + "/Shaders/shadow.frag");
    if (!shadowShader.IsValid())
    {
        return -1;
    }

    Sky sky(assetDir);
    if (!sky.IsValid())
    {
        return -1;
    }

    Hud hud(assetDir);
    if (!hud.IsValid())
    {
        return -1;
    }

    // 4096 x 4096 depth texture covering 100 x 100 units around the player.
    // On a weaker graphics card, try 2048.
    ShadowMap sunShadow(4096, 50.0f, 100.0f);
    if (!sunShadow.IsValid())
    {
        return -1;
    }

    // --- Ground: our own big plane, with the asset's textures tiled over it ---
    const float groundHalfSize = 300.0f;
    const float groundTileSize = 6.0f;   // world units covered by one repeat of the texture
    auto ground = Mesh::CreatePlane(groundHalfSize, groundHalfSize * 2.0f / groundTileSize);
    auto cube = Mesh::CreateCube();

    Material groundMaterial;
    std::cout << "Loading ground textures (this can take a few seconds)...\n";
    {
        auto groundAsset = Model::Load(assetDir + "/Models/ground.glb", true);
        if (groundAsset && groundAsset->GetPart(0))
        {
            groundMaterial = groundAsset->GetPart(0)->material;
        }
        else
        {
            groundMaterial.color = glm::vec3(0.40f, 0.55f, 0.30f);
            groundMaterial.specStrength = 0.02f;
            groundMaterial.shininess = 8.0f;
            groundMaterial.checker = 1.0f;
        }
    }

    std::vector<Box> colliders;
    std::vector<WorldBlock> gameBlocks;
    bool blockSandboxMode = false;
    std::string activeGameGenre;
    auto addGameBlock = [&](const glm::vec3& position, const glm::vec3& size,
                            const glm::vec3& color)
    {
        gameBlocks.push_back({position, size, color});
        const glm::vec3 half = size * 0.5f;
        colliders.push_back({
            {position.x - half.x, position.y, position.z - half.z},
            {position.x + half.x, position.y + size.y, position.z + half.z}});
    };
    auto buildGameWorld = [&](const std::string& genre)
    {
        gameBlocks.clear();
        colliders.clear();
        blockSandboxMode = genre == "Block Sandbox";
        if (genre == "Platformer")
        {
            addGameBlock({0.0f, 0.35f, 5.0f}, {6.0f, 0.7f, 4.0f},
                         {0.25f, 0.72f, 0.38f});
            addGameBlock({-3.0f, 1.0f, 0.0f}, {4.0f, 0.6f, 4.0f},
                         {0.25f, 0.52f, 0.88f});
            addGameBlock({2.0f, 1.65f, -5.0f}, {4.0f, 0.6f, 4.0f},
                         {0.78f, 0.38f, 0.82f});
            addGameBlock({5.0f, 2.3f, -10.0f}, {4.0f, 0.6f, 4.0f},
                         {0.92f, 0.63f, 0.22f});
            addGameBlock({0.0f, 2.95f, -15.0f}, {7.0f, 0.6f, 5.0f},
                         {0.88f, 0.30f, 0.24f});
            return glm::vec3(0.0f, 0.0f, 9.0f);
        }
        if (blockSandboxMode)
        {
            for (int x = -5; x <= 5; ++x)
            {
                for (int z = 4; z <= 14; ++z)
                {
                    const int height = BlockTerrainHeight(x, z);
                    for (int y = -2; y < height; ++y)
                    {
                        const glm::vec3 color = y == height - 1
                            ? glm::vec3(0.30f, 0.62f, 0.28f)
                            : y >= 0 ? glm::vec3(0.48f, 0.32f, 0.19f)
                                     : glm::vec3(0.38f, 0.40f, 0.44f);
                        addGameBlock(
                            {static_cast<float>(x), static_cast<float>(y),
                             static_cast<float>(z)},
                            glm::vec3(1.0f), color);
                    }
                }
            }
            return glm::vec3(0.0f, static_cast<float>(BlockTerrainHeight(0, 9)), 9.0f);
        }
        return glm::vec3(0.0f, 0.0f, 9.0f);
    };
    auto buildStudioWorld = [&](const StudioProject& project)
    {
        gameBlocks.clear();
        colliders.clear();
        blockSandboxMode = false;
        glm::vec3 spawn(0.0f, 0.0f, 9.0f);
        bool hasSpawn = false;
        for (const StudioPart& part : project.parts)
        {
            const glm::vec3 blockPosition =
                part.position - glm::vec3(0.0f, part.size.y * 0.5f, 0.0f);
            addGameBlock(blockPosition, part.size, part.color);
            gameBlocks.back().rotation = part.rotation;
            gameBlocks.back().hazardDamage =
                part.kind == "Hazard" ? part.damage : 0;
            gameBlocks.back().name = part.name;

            const glm::vec3 half = part.size * 0.5f;
            colliders.back() = {
                {blockPosition.x - half.x, blockPosition.y, blockPosition.z - half.z},
                {blockPosition.x + half.x, blockPosition.y + part.size.y,
                 blockPosition.z + half.z},
            };
            if (!hasSpawn && (part.kind == "Spawn" ||
                              part.name == "SpawnPlatform" || part.name == "Spawn"))
            {
                spawn = part.position + glm::vec3(0.0f, part.size.y * 0.5f, 0.0f);
                hasSpawn = true;
            }
        }
        return spawn;
    };

    Player player;
    Character character;
    const float baseWalkSpeed = player.walkSpeed;
    const float baseSprintSpeed = player.sprintSpeed;
    const float baseJumpSpeed = player.jumpSpeed;
    nlohmann::json gamePasses = nlohmann::json::array();
    std::string gamePassesError;
    bool gamePassSpeed = false;
    bool gamePassJump = false;
    auto clearGamePasses = [&]()
    {
        gamePasses = nlohmann::json::array();
        gamePassesError.clear();
        gamePassSpeed = false;
        gamePassJump = false;
        player.walkSpeed = baseWalkSpeed;
        player.sprintSpeed = baseSprintSpeed;
        player.jumpSpeed = baseJumpSpeed;
    };
    auto applyGamePassPerks = [&]()
    {
        gamePassSpeed = false;
        gamePassJump = false;
        if (gamePasses.is_array())
        {
            for (const auto& pass : gamePasses)
            {
                if (!pass.is_object() || !pass.value("owned", false))
                    continue;
                const std::string perk = pass.value("perk", std::string(""));
                if (perk == "speed" || perk == "all")
                    gamePassSpeed = true;
                if (perk == "jump" || perk == "all")
                    gamePassJump = true;
            }
        }
        player.walkSpeed = baseWalkSpeed * (gamePassSpeed ? 1.30f : 1.0f);
        player.sprintSpeed = baseSprintSpeed * (gamePassSpeed ? 1.30f : 1.0f);
        player.jumpSpeed = baseJumpSpeed * (gamePassJump ? 1.35f : 1.0f);
    };
    player.position = glm::vec3(0.0f, 0.0f, 9.0f);
    player.camera.pitch = 0.0f;   // start looking straight ahead so the sun is in view
    window.SetCursorCaptured(false);
    glEnable(GL_DEPTH_TEST);

    CombatState combatState;
    glm::vec3 combatSpawnPosition{0.0f, 0.0f, 9.0f};
    float hazardDamageCooldown = 0.0f;
    const char* configuredApiUrl = std::getenv("KLYRO_API_URL");
    std::string apiUrl;
    std::string apiConfigurationError;
    if (configuredApiUrl && *configuredApiUrl)
    {
        apiUrl = configuredApiUrl;
    }
    else
    {
        ApiClient::FetchServerUrlFromGitHub(apiUrl, apiConfigurationError);
    }
    ApiClient api(apiUrl, apiUrl.rfind("https://", 0) == 0 ? 443 : 8080,
                  apiConfigurationError);
    klyro::UltimateAntiCheatRuntime antiCheat(api);
    klyro::DebugServer debugServer;
    debugServer.Start();
    ApiResult startupResult = apiConfigurationError.empty()
        ? api.FetchGames()
        : ApiResult{false, 0, apiConfigurationError, nlohmann::json::object()};
    std::string gameCatalogError = startupResult.ok ? "" : startupResult.message;
    std::string loginUsername;
    std::string loginPassword;
    std::string signupDisplayName;
    bool authScreen = true;
    bool signupMode = false;
    int activeTextField = 0;
    bool backspaceWasDown = false;
    std::string authStatus = startupResult.ok ? "" : startupResult.message;
    bool authStatusIsError = !startupResult.ok;
#ifdef _WIN32
    std::string savedToken;
    std::string sessionStoreError;
    if (apiConfigurationError.empty())
    {
        const AuthSessionLoadStatus sessionLoad =
            LoadAuthSessionToken(apiUrl, savedToken, sessionStoreError);
        if (sessionLoad == AuthSessionLoadStatus::Loaded)
        {
            api.SetSessionToken(std::move(savedToken));
            const ApiResult sessionResult = api.FetchMe();
            if (sessionResult.ok)
            {
                authScreen = false;
                authStatus.clear();
                authStatusIsError = false;
            }
            else if (sessionResult.status == 401)
            {
                api.ClearSession();
                std::string deleteError;
                if (!DeleteAuthSessionToken(deleteError))
                    std::cerr << deleteError << "\n";
                authStatus = "Your saved sign-in expired; please sign in again";
                authStatusIsError = false;
            }
            else
            {
                authStatus = sessionResult.message;
                authStatusIsError = true;
            }
        }
        else if (sessionLoad == AuthSessionLoadStatus::EndpointMismatch)
        {
            authStatus = "Your saved sign-in belongs to a different API";
            authStatusIsError = false;
        }
        else if (sessionLoad == AuthSessionLoadStatus::Error)
        {
            authStatus = "Could not load your saved sign-in";
            authStatusIsError = true;
            std::cerr << sessionStoreError << "\n";
        }
    }
#endif
    {
        std::string pendingCrashLog;
        std::string pendingCrashSource;
        if (klyro::CrashLog::ReadPending(pendingCrashLog, pendingCrashSource))
        {
            const ApiResult uploadResult = api.UploadCrashReport(
                pendingCrashSource, KLYRO_CLIENT_VERSION, pendingCrashLog);
            if (uploadResult.ok)
                klyro::CrashLog::ClearPending();
        }
    }
    auto saveAuthSession = [&]()
    {
        std::string error;
        if (SaveAuthSessionToken(apiUrl, api.Token(), error))
            return true;

        authStatus = "Sign-in will not be remembered on this device";
        authStatusIsError = true;
        std::cerr << error << "\n";
#ifdef _WIN32
        const std::string notice =
            "Sign-in succeeded, but Klyro could not remember it.\n" + error;
        MessageBoxA(nullptr, notice.c_str(), "Klyro", MB_OK | MB_ICONWARNING);
#endif
        return false;
    };
    bool keyEWasDown = false;
    bool keyQWasDown = false;
    bool homeScreen = true;
    bool escapeWasDown = false;
    bool shiftWasDown = false;
    bool mouseWasDown = false;
    int activePage = 0;
    nlohmann::json pageMessages = nlohmann::json::array();
    nlohmann::json pageFriends = nlohmann::json::array();
    nlohmann::json pageFriendRequests = nlohmann::json::array();
    nlohmann::json pageUsers = nlohmann::json::array();
    nlohmann::json pageInventory = nlohmann::json::array();
    nlohmann::json pageAssets = nlohmann::json::array();
    nlohmann::json pageGroups = nlohmann::json::array();
    nlohmann::json pageModerationActions = nlohmann::json::array();
    std::string messageInput;
    std::string friendSearch;
    std::string discoverSearch;
    std::string discoverGenre = "All";
    int discoverSort = 0;
    std::string groupNameInput;
    std::string groupDescriptionInput;
    std::string gameNameInput;
    std::string gameDescriptionInput;
    int pageTextField = -1;
    StudioProject studioProject = CreateDefaultStudioProject();
    StudioProject activeStudioProject;
    KlyroScriptRuntime activeStudioScriptRuntime;
    bool activeStudioScript = false;
    int studioSelectedPart = 0;
    int studioExplorerScroll = 0;
    int studioScriptScroll = 0;
    bool studioDraggingPart = false;
    StudioEditor studioEditor;
    std::string studioScriptOutput;
    long long selectedMessageFriend = 0;
    bool marketplaceSelected = false;
    std::string pageStatus;
    bool pageStatusIsError = false;
    bool reportOpen = false;
    std::string reportTargetType;
    long long reportTargetId = 0;
    std::string reportTargetLabel;
    std::string reportReason;
    std::string reportFeedback;
    bool reportFeedbackIsError = false;
    std::map<long long, int> myGameRatings;
    ClientSettings clientSettings;
    std::string settingsError;
    if (!LoadClientSettings(clientSettings, settingsError))
    {
        pageStatus = "Settings could not be loaded: " + settingsError;
        pageStatusIsError = true;
    }
    auto saveClientSettings = [&]()
    {
        std::string error;
        if (!SaveClientSettings(clientSettings, error))
        {
            pageStatus = "Settings could not be saved: " + error;
            pageStatusIsError = true;
            return;
        }
        pageStatus = "Settings saved";
        pageStatusIsError = false;
    };

    // --- In-game menu + chat (Roblox style) ---
    bool menuOpen = false;
    int menuTab = 1;
    int menuPlayerScroll = 0;
    bool shiftMouseLocked = true;
    int rebindingAction = -1;
    std::array<bool, GLFW_KEY_LAST + 1> previousBindingKeys{};
    bool chatOpen = false;           // chat box open and taking keyboard input
    bool cursorCaptured = false;     // mirrors window.SetCursorCaptured so we only call it on changes
    bool slashWasDown = false;
    bool enterWasDown = false;
    std::string chatInput;
    std::vector<std::string> chatLog;   // already wrapped, one entry per line
    float chatShowTimer = 0.0f;         // recent messages stay visible for a few seconds after chatting
    const size_t chatMaxInput = 80;
    const size_t chatLineChars = 40;    // characters per chat line before wrapping
    const int chatVisibleLines = 8;
#ifdef KLYRO_HAS_ULTIMATE_ANTICHEAT
    bool showDeviceConsent = false;
    bool deviceConsentDecided = false;
    bool reportDeviceIdentifier = false;
    long long pendingGameId = 0;
#endif
    std::thread gameLaunchThread;
    std::mutex gameLaunchMutex;
    bool gameLaunchPending = false;
    bool gameLaunchComplete = false;
    bool gameLaunchSucceeded = false;
    std::string gameLaunchStage;
    std::chrono::steady_clock::time_point gameLaunchStageStartedAt{};
    std::string gameLaunchName;
    std::string gameLaunchError;
    std::string gameLaunchGenre;
    nlohmann::json gameLaunchResponse = nlohmann::json::object();
    nlohmann::json gameLaunchProject = nlohmann::json::object();
    long long gameLaunchGameId = 0;
    std::thread multiplayerThread;
    std::atomic<bool> multiplayerStop{true};
    std::mutex multiplayerMutex;
    glm::vec3 multiplayerPosition{0.0f};
    float multiplayerYaw = 0.0f;
    nlohmann::json multiplayerSnapshot = nlohmann::json::array();
    nlohmann::json proximityMessages = nlohmann::json::array();
    std::set<long long> proximityMessageIds;
    float proximityChatPollTimer = 0.0f;
    std::string multiplayerError;
    long long activeGameId = 0;
    std::map<long long, RemoteAvatar> remoteAvatars;
    bool showMyGames = false;
    bool customGameEditor = false;
    long long pendingDeleteGameId = 0;

    auto stopMultiplayer = [&]()
    {
        const long long gameId = activeGameId;
        if (multiplayerThread.joinable())
        {
            multiplayerStop.store(true);
            multiplayerThread.join();
        }
        else if (gameId > 0)
        {
            const ApiResult leaveResult = api.LeaveGame(gameId);
            if (!leaveResult.ok)
            {
                std::lock_guard<std::mutex> lock(multiplayerMutex);
                if (multiplayerError.empty())
                    multiplayerError = leaveResult.message;
            }
        }
        activeGameId = 0;
        gameBlocks.clear();
        colliders.clear();
        blockSandboxMode = false;
        activeGameGenre.clear();
        clearGamePasses();
        remoteAvatars.clear();
        proximityMessageIds.clear();
        proximityMessages = nlohmann::json::array();
        activeStudioScript = false;
        activeStudioScriptRuntime = KlyroScriptRuntime{};
        activeStudioProject = StudioProject{};
        std::string error;
        {
            std::lock_guard<std::mutex> lock(multiplayerMutex);
            multiplayerSnapshot = nlohmann::json::array();
            error = std::move(multiplayerError);
            multiplayerError.clear();
        }
        if (!error.empty())
        {
            pageStatus = "Multiplayer: " + error;
            pageStatusIsError = true;
        }
    };

    auto startMultiplayer = [&](long long gameId)
    {
        multiplayerStop.store(false);
        try
        {
            multiplayerThread = std::thread([&, gameId]()
            {
                bool connectionErrorReported = false;
                while (!multiplayerStop.load())
                {
                    glm::vec3 position;
                    float yaw = 0.0f;
                    {
                        std::lock_guard<std::mutex> lock(multiplayerMutex);
                        position = multiplayerPosition;
                        yaw = multiplayerYaw;
                    }
                    const ApiResult result = api.SyncGame(
                        gameId, position.x, position.y, position.z, yaw);
                    if (!result.ok || !result.data.is_object() ||
                        !result.data.contains("players") ||
                        !result.data["players"].is_array())
                    {
                        {
                            std::lock_guard<std::mutex> lock(multiplayerMutex);
                            if (!connectionErrorReported)
                                multiplayerError = result.ok
                                    ? "The server returned invalid player data"
                                    : result.message;
                            multiplayerSnapshot = nlohmann::json::array();
                        }
                        connectionErrorReported = true;
                        for (int i = 0; i < 10 && !multiplayerStop.load(); ++i)
                            std::this_thread::sleep_for(std::chrono::milliseconds(100));
                        continue;
                    }
                    connectionErrorReported = false;
                    {
                        std::lock_guard<std::mutex> lock(multiplayerMutex);
                        multiplayerSnapshot = result.data["players"];
                    }
                    proximityChatPollTimer -= 0.5f;
                    if (proximityChatPollTimer <= 0.0f)
                    {
                       proximityChatPollTimer = 2.0f;
                       const ApiResult chatResult = api.FetchMessages(
                           "proximity:" + std::to_string(gameId));
                       if (chatResult.ok &&
                           chatResult.data.is_object() &&
                           chatResult.data.contains("messages") &&
                           chatResult.data["messages"].is_array())
                       {
                           std::lock_guard<std::mutex> lock(multiplayerMutex);
                           proximityMessages = chatResult.data["messages"];
                       }
                    }
                    for (int i = 0; i < 5 && !multiplayerStop.load(); ++i)
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }

                const ApiResult leaveResult = api.LeaveGame(gameId);
                if (!leaveResult.ok)
                {
                    std::lock_guard<std::mutex> lock(multiplayerMutex);
                    if (multiplayerError.empty())
                        multiplayerError = leaveResult.message;
                }
            });
        }
        catch (const std::system_error& failure)
        {
            multiplayerStop.store(true);
            const ApiResult leaveResult = api.LeaveGame(gameId);
            pageStatus = std::string("Could not start multiplayer sync: ") + failure.what();
            if (!leaveResult.ok)
                pageStatus += "; could not leave game server: " + leaveResult.message;
            pageStatusIsError = true;
            activeGameId = 0;
            return false;
        }
        return true;
    };

    auto enterGame = [&](const glm::vec3& spawnPosition)
    {
        player.position = spawnPosition;
        player.velocity = glm::vec3(0.0f);
        player.camera.pitch = 0.0f;
        combatSpawnPosition = spawnPosition;
        combatState.Reset();
        hazardDamageCooldown = 0.0f;
        pageStatus.clear();
        homeScreen = false;
        menuOpen = false;
        chatOpen = false;
        clearGamePasses();
    };

    auto runStudioCallback = [&](const std::string& functionName)
    {
        const KlyroScriptResult result = RunKlyroScriptFunction(
            activeStudioProject, activeStudioScriptRuntime, functionName);
        if (!result.ok)
        {
            pageStatus = "KlyroScript event error: " + result.error;
            pageStatusIsError = true;
            return false;
        }
        if (!result.output.empty())
        {
            chatLog.push_back(result.output.substr(0, 400));
            if (chatLog.size() > 100)
                chatLog.erase(chatLog.begin());
            chatShowTimer = 4.0f;
        }
        combatSpawnPosition = buildStudioWorld(activeStudioProject);
        return true;
    };

    auto setGameLaunchStage = [&](std::string stage)
    {
        std::lock_guard<std::mutex> lock(gameLaunchMutex);
        gameLaunchStage = std::move(stage);
        gameLaunchStageStartedAt = std::chrono::steady_clock::now();
    };

    auto launchGame = [&](long long gameId, bool includeDeviceIdentifier)
    {
        if (gameLaunchPending)
            return false;
        if (gameId <= 0)
        {
            pageStatus = "Select a game hosted on the server";
            pageStatusIsError = true;
            return false;
        }

        gameLaunchPending = true;
        std::string genre = "Custom";
        std::string gameName = "Game";
        for (const KlyroGame& game : api.Games())
        {
            if (game.id == gameId)
            {
                gameName = game.name;
                genre = game.genre;
                break;
            }
        }
        {
            std::lock_guard<std::mutex> lock(gameLaunchMutex);
            gameLaunchName = std::move(gameName);
        }
        pageStatus = "Starting game...";
        pageStatusIsError = false;
        setGameLaunchStage(genre == "Studio"
            ? "Loading Studio project and validating script..."
            : "Joining game server...");
        try
        {
            gameLaunchThread = std::thread([&, gameId, genre, includeDeviceIdentifier]()
            {
                bool succeeded = false;
                std::string error;
                nlohmann::json joinResponse = nlohmann::json::object();
                nlohmann::json projectResponse = nlohmann::json::object();
                bool joined = false;
                try
                {
                    if (genre == "Studio")
                    {
                        setGameLaunchStage("Loading Studio project and validating script...");
                        const ApiResult projectResult = api.FetchGameProject(gameId);
                        if (!projectResult.ok)
                        {
                            error = projectResult.message;
                        }
                        else if (!projectResult.data.is_object() ||
                                 !projectResult.data.contains("project"))
                        {
                            error = "The server returned invalid Studio project data";
                        }
                        else
                        {
                            StudioProject project;
                            if (!StudioProject::FromJson(
                                    projectResult.data["project"], project, error))
                            {
                                error = "The server returned an invalid Studio project: " + error;
                            }
                            else
                            {
                                project.publishedGameId = gameId;
                                const KlyroScriptResult scriptResult =
                                    RunKlyroScript(project);
                                if (!scriptResult.ok)
                                    error = "KlyroScript error: " + scriptResult.error;
                                else
                                    projectResponse = project.ToJson();
                            }
                        }
                    }

                    if (error.empty())
                    {
                        setGameLaunchStage("Joining game server...");
                        const ApiResult joinResult = api.JoinGame(gameId);
                        joined = joinResult.ok;
                        if (!joinResult.ok)
                        {
                            error = joinResult.message;
                        }
                        else if (!joinResult.data.is_object() ||
                                 !joinResult.data.contains("players") ||
                                 !joinResult.data["players"].is_array())
                        {
                            error = "The server returned invalid game room data";
                        }
                        else
                        {
                            joinResponse = joinResult.data;
                        }
                    }
                    if (error.empty())
                    {
                        setGameLaunchStage("Starting anti-cheat protection...");
                        if (!antiCheat.Start(gameId, includeDeviceIdentifier, error))
                            error = "Anti-cheat could not start: " + error;
                    }
                    succeeded = error.empty();
                }
                catch (const std::exception& failure)
                {
                    error = std::string("Could not start the game: ") + failure.what();
                }
                if (!error.empty() && joined)
                {
                    const ApiResult leaveResult = api.LeaveGame(gameId);
                    if (!leaveResult.ok)
                        error += "; could not leave game server: " + leaveResult.message;
                }

                std::lock_guard<std::mutex> lock(gameLaunchMutex);
                gameLaunchSucceeded = succeeded;
                gameLaunchError = std::move(error);
                gameLaunchResponse = std::move(joinResponse);
                gameLaunchProject = std::move(projectResponse);
                gameLaunchGameId = gameId;
                gameLaunchGenre = genre;
                gameLaunchStage.clear();
                gameLaunchComplete = true;
            });
        }
        catch (const std::system_error& failure)
        {
            gameLaunchPending = false;
            pageStatus = std::string("Could not start the game: ") + failure.what();
            pageStatusIsError = true;
            return false;
        }
        return true;
    };

    auto publishGame = [&](const std::string& name, const std::string& description,
                           const std::string& genre)
    {
        const ApiResult createResult = api.CreateGame(name, description, genre);
        if (!createResult.ok)
        {
            pageStatus = createResult.message;
            pageStatusIsError = true;
            return false;
        }

        showMyGames = true;
        customGameEditor = false;
        pageTextField = -1;
        const ApiResult gamesResult = api.FetchGames();
        gameCatalogError = gamesResult.ok ? "" : gamesResult.message;
        if (!gamesResult.ok)
        {
            pageStatus = "Game published, but the catalog could not be refreshed: " +
                gamesResult.message;
            pageStatusIsError = true;
            return true;
        }
        pageStatus = "Game published to the server";
        pageStatusIsError = false;
        return true;
    };

    auto publishStudioProject = [&]()
    {
        bool createdGame = false;
        long long gameId = studioProject.publishedGameId;
        if (gameId <= 0)
        {
            const ApiResult createResult = api.CreateGame(
                studioProject.name, studioProject.description, "Studio");
            if (!createResult.ok)
            {
                pageStatus = createResult.message;
                pageStatusIsError = true;
                return false;
            }
            if (!createResult.data.is_object() ||
                !createResult.data.contains("id") ||
                !createResult.data["id"].is_number_integer() ||
                createResult.data["id"].get<long long>() <= 0)
            {
                pageStatus = "The server created a game but returned an invalid game ID";
                pageStatusIsError = true;
                return false;
            }
            gameId = createResult.data["id"].get<long long>();
            studioProject.publishedGameId = gameId;
            createdGame = true;
        }

        const ApiResult saveResult = api.SaveGameProject(gameId, studioProject.ToJson());
        if (!saveResult.ok)
        {
            pageStatus = "Could not save the game project: " + saveResult.message;
            if (createdGame)
            {
                const ApiResult deleteResult = api.DeleteGame(gameId);
                if (deleteResult.ok)
                    studioProject.publishedGameId = 0;
                else
                    pageStatus += "; the empty game could not be removed: " +
                        deleteResult.message;
            }
            pageStatusIsError = true;
            return false;
        }

        const ApiResult updateResult = api.UpdateGame(
            gameId, studioProject.name, studioProject.description);
        if (!updateResult.ok)
        {
            pageStatus = "Project saved, but the game listing could not be updated: " +
                updateResult.message;
            pageStatusIsError = true;
            return false;
        }

        const ApiResult gamesResult = api.FetchGames();
        gameCatalogError = gamesResult.ok ? "" : gamesResult.message;
        pageStatus = gamesResult.ok
            ? "Studio game published and saved to the server"
            : "Studio game saved, but the catalog could not be refreshed: " +
                  gamesResult.message;
        pageStatusIsError = !gamesResult.ok;
        return true;
    };

    auto readPageList = [&](const ApiResult& result, nlohmann::json& target,
                            const char* key)
    {
        if (!result.ok)
        {
            pageStatus = result.message;
            pageStatusIsError = true;
            return false;
        }
        if (!result.data.is_object() || !result.data.contains(key) ||
            !result.data[key].is_array())
        {
            pageStatus = "The server returned an invalid response";
            pageStatusIsError = true;
            return false;
        }
        target = result.data[key];
        return true;
    };

    struct PageRefreshRequest
    {
        int page = 0;
        long long selectedMessageFriend = 0;
        bool marketplaceSelected = false;
        unsigned long long generation = 0;
    };
    struct PageRefreshResult
    {
        PageRefreshRequest request;
        std::string status;
        bool statusIsError = false;
        nlohmann::json messages = nlohmann::json::array();
        nlohmann::json friends = nlohmann::json::array();
        nlohmann::json friendRequests = nlohmann::json::array();
        nlohmann::json inventory = nlohmann::json::array();
        nlohmann::json assets = nlohmann::json::array();
        nlohmann::json groups = nlohmann::json::array();
        nlohmann::json moderationActions = nlohmann::json::array();
        bool messagesUpdated = false;
        bool friendsUpdated = false;
        bool friendRequestsUpdated = false;
        bool inventoryUpdated = false;
        bool assetsUpdated = false;
        bool groupsUpdated = false;
        bool moderationActionsUpdated = false;
    };
    unsigned long long pageRefreshGeneration = 0;
    std::future<PageRefreshResult> pageRefreshFuture;
    PageRefreshRequest queuedPageRefresh;
    bool hasQueuedPageRefresh = false;
    std::future<ApiResult> playRewardFuture;
    float playRewardTimer = 0.0f;
    float playRewardDelay = 15.0f;
    float coinRewardFlashTimer = 0.0f;
    long long coinRewardFlashAmount = 0;

    auto refreshPage = [&]()
    {
        ++pageRefreshGeneration;
        hasQueuedPageRefresh = false;
        pageStatus.clear();
        pageStatusIsError = false;
        if (activePage == 1)
        {
            ApiResult userResult = api.FetchMe();
            if (!userResult.ok)
            {
                pageStatus = userResult.message;
                pageStatusIsError = true;
                return;
            }
            readPageList(api.FetchModerationActions(), pageModerationActions, "actions");
        }
        else if (activePage == 2)
        {
            readPageList(api.FetchFriends(), pageFriends, "friends");
            readPageList(api.FetchMessages(selectedMessageFriend == 0 ? "global" : "direct"),
                         pageMessages, "messages");
        }
        else if (activePage == 3)
        {
            readPageList(api.FetchFriends(), pageFriends, "friends");
            readPageList(api.FetchFriendRequests(), pageFriendRequests, "requests");
        }
        else if (activePage == 4)
        {
            ApiResult result = api.FetchMe();
            pageStatus = result.ok ? "" : result.message;
            pageStatusIsError = !result.ok;
        }
        else if (activePage == 5)
        {
            readPageList(api.FetchInventory(), pageInventory, "assets");
            if (marketplaceSelected)
                readPageList(api.FetchAssets(), pageAssets, "assets");
        }
        else if (activePage == 6)
        {
            readPageList(api.FetchGroups(), pageGroups, "groups");
        }
    };

    auto startPageRefresh = [&](const PageRefreshRequest& request)
    {
        try
        {
            pageRefreshFuture = std::async(
                std::launch::async,
                [pageApi = api, request]() mutable
                {
                    PageRefreshResult result;
                    result.request = request;
                    auto readList = [&](const ApiResult& response,
                                        nlohmann::json& target, bool& updated,
                                        const char* key)
                    {
                        if (!response.ok)
                        {
                            result.status = response.message;
                            result.statusIsError = true;
                            return false;
                        }
                        if (!response.data.is_object() ||
                            !response.data.contains(key) ||
                            !response.data[key].is_array())
                        {
                            result.status = "The server returned an invalid response";
                            result.statusIsError = true;
                            return false;
                        }
                        target = response.data[key];
                        updated = true;
                        return true;
                    };

                    if (request.page == 1)
                    {
                        const ApiResult userResult = pageApi.FetchMe();
                        if (!userResult.ok)
                        {
                            result.status = userResult.message;
                            result.statusIsError = true;
                            return result;
                        }
                        readList(pageApi.FetchModerationActions(),
                                 result.moderationActions,
                                 result.moderationActionsUpdated, "actions");
                    }
                    else if (request.page == 2)
                    {
                        readList(pageApi.FetchFriends(), result.friends,
                                 result.friendsUpdated, "friends");
                        readList(pageApi.FetchMessages(
                                     request.selectedMessageFriend == 0
                                         ? "global" : "direct"),
                                 result.messages, result.messagesUpdated, "messages");
                    }
                    else if (request.page == 3)
                    {
                        readList(pageApi.FetchFriends(), result.friends,
                                 result.friendsUpdated, "friends");
                        readList(pageApi.FetchFriendRequests(),
                                 result.friendRequests,
                                 result.friendRequestsUpdated, "requests");
                    }
                    else if (request.page == 4)
                    {
                        const ApiResult response = pageApi.FetchMe();
                        if (!response.ok)
                        {
                            result.status = response.message;
                            result.statusIsError = true;
                        }
                    }
                    else if (request.page == 5)
                    {
                        readList(pageApi.FetchInventory(), result.inventory,
                                 result.inventoryUpdated, "assets");
                        if (request.marketplaceSelected)
                            readList(pageApi.FetchAssets(), result.assets,
                                     result.assetsUpdated, "assets");
                    }
                    else if (request.page == 6)
                    {
                        readList(pageApi.FetchGroups(), result.groups,
                                 result.groupsUpdated, "groups");
                    }
                    return result;
                });
        }
        catch (const std::system_error& failure)
        {
            if (request.generation == pageRefreshGeneration)
            {
                pageStatus = std::string("Could not refresh page: ") + failure.what();
                pageStatusIsError = true;
            }
        }
    };
    auto requestPageRefresh = [&]()
    {
        ++pageRefreshGeneration;
        pageStatus = activePage >= 1 && activePage <= 6 ? "Loading..." : "";
        pageStatusIsError = false;
        PageRefreshRequest request{
            activePage, selectedMessageFriend, marketplaceSelected,
            pageRefreshGeneration};
        if (activePage == 0 || activePage == 9 || activePage == 10)
        {
            hasQueuedPageRefresh = false;
            return;
        }
        if (pageRefreshFuture.valid())
        {
            queuedPageRefresh = request;
            hasQueuedPageRefresh = true;
            return;
        }
        startPageRefresh(request);
    };
    auto applyPageRefresh = [&](PageRefreshResult result)
    {
        const PageRefreshRequest& request = result.request;
        if (request.generation != pageRefreshGeneration ||
            request.page != activePage ||
            request.selectedMessageFriend != selectedMessageFriend ||
            request.marketplaceSelected != marketplaceSelected)
            return;

        if (result.messagesUpdated)
            pageMessages = std::move(result.messages);
        if (result.friendsUpdated)
            pageFriends = std::move(result.friends);
        if (result.friendRequestsUpdated)
            pageFriendRequests = std::move(result.friendRequests);
        if (result.inventoryUpdated)
            pageInventory = std::move(result.inventory);
        if (result.assetsUpdated)
            pageAssets = std::move(result.assets);
        if (result.groupsUpdated)
            pageGroups = std::move(result.groups);
        if (result.moderationActionsUpdated)
            pageModerationActions = std::move(result.moderationActions);
        pageStatus = std::move(result.status);
        pageStatusIsError = result.statusIsError;
    };
    auto pollPageRefresh = [&]()
    {
        if (!pageRefreshFuture.valid() ||
            pageRefreshFuture.wait_for(std::chrono::milliseconds(0)) !=
                std::future_status::ready)
            return;

        applyPageRefresh(pageRefreshFuture.get());
        if (hasQueuedPageRefresh)
        {
            const PageRefreshRequest request = queuedPageRefresh;
            hasQueuedPageRefresh = false;
            startPageRefresh(request);
        }
    };

    auto submitReport = [&]()
    {
        reportFeedback.clear();
        reportFeedbackIsError = false;
        if (reportTargetId <= 0 ||
            (reportTargetType != "game" && reportTargetType != "user"))
        {
            reportFeedback = reportOpen
                ? "Choose a game or player to report"
                : "Select a player to report";
            reportFeedbackIsError = true;
            return;
        }
        const auto firstNonSpace = reportReason.find_first_not_of(" \t\r\n");
        if (firstNonSpace == std::string::npos)
        {
            reportFeedback = "Describe the problem before you submit";
            reportFeedbackIsError = true;
            return;
        }
        const auto lastNonSpace = reportReason.find_last_not_of(" \t\r\n");
        const std::string reason =
            reportReason.substr(firstNonSpace, lastNonSpace - firstNonSpace + 1);
        const ApiResult result = api.SubmitReport(reportTargetType, reportTargetId, reason);
        if (!result.ok)
        {
            reportFeedback = result.message.empty()
                ? "The report could not be submitted"
                : result.message;
            reportFeedbackIsError = true;
            return;
        }
        reportFeedback = "Report submitted for moderator review";
        reportFeedbackIsError = false;
        reportReason.clear();
        reportTargetId = 0;
        reportTargetType.clear();
        reportTargetLabel.clear();
        if (reportOpen)
        {
            reportOpen = false;
            pageStatus = "Report submitted for moderator review";
            pageStatusIsError = false;
        }
        pageTextField = -1;
    };

    // Sky / lighting settings
    const glm::vec3 ambientSky(0.45f, 0.45f, 0.70f);     // colour of the light coming from above
    const glm::vec3 groundBounce(0.25f, 0.30f, 0.22f);   // colour of light bounced up from the ground
    const float fogDensity = 0.009f;

    // Direction TOWARDS the sun: in front of you and to the left, fairly low.
    const glm::vec3 sunDirection = glm::normalize(glm::vec3(-0.45f, 0.36f, -0.82f));

    double lastTime = glfwGetTime();
#ifdef _WIN32
    std::chrono::steady_clock::time_point lastDebuggerCheck = std::chrono::steady_clock::now();
#endif

    while (!window.ShouldClose())
    {
#ifdef _WIN32
        if (std::chrono::steady_clock::now() - lastDebuggerCheck >= std::chrono::milliseconds(700))
        {
            lastDebuggerCheck = std::chrono::steady_clock::now();
            const std::wstring debuggerReason = klyro::DebugGuard::CheckNow();
            if (!debuggerReason.empty())
            {
                klyro::CrashLog::WriteError(L"Debug lock", debuggerReason);
                std::wstring message =
                    L"Klyro stopped because another debugger was found.\n\n"
                    + debuggerReason + L"\n\nOnly the Klyro Debugger app can debug Klyro.";
                const std::wstring logPath = klyro::CrashLog::FilePath();
                if (!logPath.empty())
                {
                    message += L"\n\nA report was saved to:\n" + logPath;
                }
                MessageBoxW(nullptr, message.c_str(), L"Klyro", MB_OK | MB_ICONERROR);
                window.Close();
                break;
            }
        }
#endif
        bool launchComplete = false;
        bool launchSucceeded = false;
        std::string launchError;
        std::string launchGenre;
        nlohmann::json launchResponse = nlohmann::json::object();
        nlohmann::json launchProject = nlohmann::json::object();
        long long launchGameId = 0;
        if (gameLaunchPending)
        {
            std::string stage;
            std::chrono::steady_clock::time_point stageStartedAt;
            {
                std::lock_guard<std::mutex> lock(gameLaunchMutex);
                stage = gameLaunchStage;
                stageStartedAt = gameLaunchStageStartedAt;
            }
            if (!stage.empty())
            {
                pageStatus = stage;
                if (std::chrono::steady_clock::now() - stageStartedAt >=
                    std::chrono::seconds(30))
                {
                    pageStatus += " Still waiting; launch is blocked until this finishes.";
                    pageStatusIsError = true;
                }
                else
                {
                    pageStatusIsError = false;
                }
            }
        }
        {
            std::lock_guard<std::mutex> lock(gameLaunchMutex);
            if (gameLaunchComplete)
            {
                launchComplete = true;
                launchSucceeded = gameLaunchSucceeded;
                launchError = std::move(gameLaunchError);
                launchGenre = std::move(gameLaunchGenre);
                launchResponse = std::move(gameLaunchResponse);
                launchProject = std::move(gameLaunchProject);
                launchGameId = gameLaunchGameId;
                gameLaunchComplete = false;
            }
        }
        if (launchComplete)
        {
            if (gameLaunchThread.joinable())
                gameLaunchThread.join();
            gameLaunchPending = false;
            if (launchSucceeded)
            {
                bool sceneReady = true;
                std::string sceneError;
                glm::vec3 spawn;
                if (launchGenre == "Studio")
                {
                    StudioProject launchedProject;
                    if (!StudioProject::FromJson(launchProject, launchedProject, sceneError))
                    {
                        sceneReady = false;
                    }
                    else
                    {
                        launchedProject.publishedGameId = launchGameId;
                        studioProject = std::move(launchedProject);
                        spawn = buildStudioWorld(studioProject);
                    }
                }
                else
                {
                    spawn = buildGameWorld(launchGenre);
                }

                if (!sceneReady)
                {
                    const ApiResult leaveResult = api.LeaveGame(launchGameId);
                    pageStatus = "Could not load the game scene: " + sceneError;
                    if (!leaveResult.ok)
                        pageStatus += "; could not leave game server: " + leaveResult.message;
                    pageStatusIsError = true;
                }
                else
                {
                    pageStatus.clear();
                    pageStatusIsError = false;
                    activeGameId = launchGameId;
                    activeGameGenre = launchGenre;
                    enterGame(spawn);
                    character.SetShirtColor(AvatarColor(api.CurrentUser().avatarColor));
                    {
                        const ApiResult passesResult =
                            api.FetchGamePasses(activeGameId);
                        if (passesResult.ok && passesResult.data.is_object() &&
                            passesResult.data.contains("passes") &&
                            passesResult.data["passes"].is_array())
                            gamePasses = passesResult.data["passes"];
                        else
                            gamePassesError = passesResult.message;
                        applyGamePassPerks();
                    }
                    {
                        std::lock_guard<std::mutex> lock(multiplayerMutex);
                        multiplayerPosition = player.position;
                        multiplayerYaw = 0.0f;
                        multiplayerSnapshot = launchResponse["players"];
                        multiplayerError.clear();
                    }
                    if (!startMultiplayer(activeGameId))
                        homeScreen = true;
                }
            }
            else
            {
                pageStatus = launchError;
                pageStatusIsError = true;
            }
        }

#ifdef KLYRO_HAS_ULTIMATE_ANTICHEAT
        if (homeScreen && !gameLaunchPending && antiCheat.IsRunning())
            antiCheat.SetGameId(0);

        const std::string antiCheatError = antiCheat.TakeError();
        if (!antiCheatError.empty())
        {
            const std::string message = "Anti-cheat report failed: " + antiCheatError;
            if (homeScreen)
            {
                pageStatus = message;
                pageStatusIsError = true;
            }
            else
            {
                chatLog.push_back(message);
                if (chatLog.size() > 100)
                    chatLog.erase(chatLog.begin());
                chatShowTimer = 8.0f;
            }
        }
#endif
        double now = glfwGetTime();
        float deltaTime = static_cast<float>(now - lastTime);
        lastTime = now;

        if (!homeScreen && !gameLaunchPending)
        {
            playRewardTimer += deltaTime;
            if (playRewardTimer >= playRewardDelay && !playRewardFuture.valid())
            {
                playRewardTimer = 0.0f;
                playRewardDelay = 60.0f;
                try
                {
                    playRewardFuture = std::async(std::launch::async,
                        [rewardApi = api]() mutable
                        {
                            return rewardApi.ClaimPlayReward();
                        });
                }
                catch (...)
                {
                }
            }
        }
        else
        {
            playRewardTimer = 0.0f;
            playRewardDelay = 15.0f;
        }
        if (playRewardFuture.valid() &&
            playRewardFuture.wait_for(std::chrono::seconds(0)) ==
                std::future_status::ready)
        {
            const ApiResult rewardResult = playRewardFuture.get();
            if (rewardResult.ok)
            {
                if (rewardResult.data.is_object() &&
                    rewardResult.data.contains("balance") &&
                    rewardResult.data["balance"].is_number_integer())
                    api.SetBalance(rewardResult.data["balance"].get<long long>());
                const long long earned = rewardResult.data.value("earned", 0LL);
                if (earned > 0)
                {
                    coinRewardFlashAmount = earned;
                    coinRewardFlashTimer = 3.0f;
                }
            }
        }
        if (coinRewardFlashTimer > 0.0f)
            coinRewardFlashTimer = std::max(0.0f, coinRewardFlashTimer - deltaTime);

        window.PollEvents();
        pollPageRefresh();
        const float scrollDelta = window.ConsumeScrollDelta();

        const int screenWidth = window.GetWidth();
        const int screenHeight = window.GetHeight();
        const float ui = static_cast<float>(screenHeight) / 720.0f;
#ifdef _WIN32
        const float chromeHeight = 38.0f * ui;
#else
        const float chromeHeight = 0.0f;
#endif

        glm::vec2 mousePosition = window.GetMousePosition();
        const glm::vec2 chromeMousePosition = mousePosition;
        glm::vec2 mouseDelta = window.GetMouseDelta();
        bool mouseDown = window.IsMouseButtonDown(GLFW_MOUSE_BUTTON_LEFT);
        bool mousePressed = mouseDown && !mouseWasDown;
        mouseWasDown = mouseDown;
        if (window.HandleChromeInput(chromeMousePosition.x, chromeMousePosition.y, mousePressed,
                                     mouseDown, screenWidth, screenHeight))
        {
            mousePressed = false;
            mouseDown = false;
        }
        if (homeScreen)
            mousePosition.y -= chromeHeight;
        if (gameLaunchPending)
            mousePressed = false;
        // --- Full-screen Studio: replaces the old Studio page ---
        if (homeScreen && activePage == 10 && !gameLaunchPending)
        {
            auto drawScene = [&](const Camera& cam)
            {
                const glm::mat4 view = cam.GetView();
                const glm::mat4 projection = cam.GetProjection(window.GetAspect());
                glViewport(0, 0, screenWidth, screenHeight);
                glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
                sky.Draw(view, projection, sunDirection, static_cast<float>(now));
                shader.Bind();
                shader.SetMat4("view", view);
                shader.SetMat4("projection", projection);
                shader.SetVec3("viewPos", cam.position);
                shader.SetVec3("lightDir", sunDirection);
                shader.SetVec3("sunColor", sky.sunColor);
                shader.SetVec3("skyColor", ambientSky);
                shader.SetVec3("groundColor", groundBounce);
                shader.SetVec3("fogColor", sky.horizonColor);
                shader.SetFloat("fogDensity", fogDensity);
                shader.SetFloat("fill", 0.0f);
                glm::mat4 noShadow(0.0f);
                noShadow[3] = glm::vec4(0.0f, 0.0f, 2.0f, 1.0f);
                shader.SetMat4("lightSpaceMatrix", noShadow);
                shader.SetInt("shadowMap", 3);
                sunShadow.BindTexture(3);
                groundMaterial.Apply(shader);
                shader.SetMat4("model", glm::mat4(1.0f));
                ground->Draw();
                for (const StudioPart& part : studioProject.parts)
                {
                    Material material;
                    material.color = part.color;
                    material.specStrength = 0.03f;
                    material.Apply(shader);
                    shader.SetMat4("model", BlockMatrix(
                        {part.position - glm::vec3(0.0f, part.size.y * 0.5f, 0.0f),
                         part.size, part.color, part.rotation}));
                    cube->Draw();
                }
            };
            using Action = StudioEditor::Action;
            const Action action = studioEditor.Frame(window, hud, studioProject, pageStatus,
                deltaTime, scrollDelta, mouseDelta, mousePressed, drawScene);
            std::string error;
            if (action == Action::Save || action == Action::SaveAndExit)
            {
                const bool ok = SaveStudioProjectLocally(studioProject, error);
                pageStatus = ok ? "Project saved in Documents/KlyroStudio" : error;
                pageStatusIsError = !ok;
                if (ok) studioEditor.MarkSaved(studioProject);
                if (ok && action == Action::SaveAndExit) { studioEditor.active = false; activePage = 0; }
            }
            else if (action == Action::Exit) { studioEditor.active = false; activePage = 0; }
            else if (action == Action::Load)
            {
                StudioProject loaded;
                if (LoadStudioProjectLocally(studioProject.name, loaded, error))
                {
                    loaded.publishedGameId = studioProject.publishedGameId;
                    studioProject = std::move(loaded);
                    studioEditor.selected = -1;
                    studioEditor.MarkLoaded(studioProject);
                    pageStatus = "Project loaded";
                }
                else pageStatus = error;
            }
            else if (action == Action::Publish) publishStudioProject();
            else if (action == Action::PlayTest)
            {
                StudioProject testProject = studioProject;
                KlyroScriptRuntime scriptRuntime;
                const KlyroScriptResult result =
                    RunKlyroScript(testProject, &scriptRuntime);
                if (result.ok)
                {
                    activeGameId = 0;
                    activeGameGenre = "Studio";
                    activeStudioProject = std::move(testProject);
                    activeStudioScriptRuntime = std::move(scriptRuntime);
                    activeStudioScript = true;
                    enterGame(buildStudioWorld(activeStudioProject));
                    character.SetShirtColor(AvatarColor(api.CurrentUser().avatarColor));
                }
                else
                {
                    pageStatus = "KlyroScript error: " + result.error;
                    pageStatusIsError = true;
                }
            }
#ifdef _WIN32
            hud.Begin(screenWidth, screenHeight);
            hud.SetVerticalOffset(0.0f);
            DrawWindowChrome(hud, chromeMousePosition, screenWidth, screenHeight);
            hud.End();
#endif
            window.SwapBuffers();
            continue;
        }

        // --- In-game UI layout (everything scales with the window height) ---
        const float btnSize = 42.0f * ui;
        const float btnGap = 8.0f * ui;
        const float btnY = chromeHeight + 12.0f * ui;
        const float menuBtnX = 12.0f * ui;
        const float chatBtnX = menuBtnX + btnSize + btnGap;

        const float menuContentNavHeight = 54.0f * ui;
        const float menuNavHeight = chromeHeight + menuContentNavHeight;
        const float menuMargin = 18.0f * ui;
        const float menuInviteY = menuNavHeight + 16.0f * ui;
        const float menuInviteHeight = 42.0f * ui;
        const float menuPeopleRowsY = menuInviteY + menuInviteHeight + 10.0f * ui;
        const float menuPlayerRowHeight = 54.0f * ui;
        const size_t menuVisiblePlayers = static_cast<size_t>(std::max(
            1.0f, std::floor((screenHeight - menuPeopleRowsY - menuMargin) /
                             menuPlayerRowHeight)));
        const float menuHomeButtonWidth =
            std::min(360.0f * ui, screenWidth - 2.0f * menuMargin);
        const float menuHomeButtonHeight = 48.0f * ui;
        const float menuHomeButtonX = (screenWidth - menuHomeButtonWidth) * 0.5f;
        const float menuResumeY = screenHeight * 0.42f;
        const float menuLeaveY = menuResumeY + menuHomeButtonHeight + 16.0f * ui;
        const float menuSettingsRowY = menuNavHeight + 34.0f * ui;
        const float menuSettingsToggleX = screenWidth - menuMargin - 120.0f * ui;
        const float menuSettingsToggleY = menuSettingsRowY + 12.0f * ui;
        const float menuReportTitleY = menuNavHeight + 16.0f * ui;
        const float menuReportSubtitleY = menuNavHeight + 42.0f * ui;
        const float menuReportRowsY = menuNavHeight + 72.0f * ui;
        const float menuReportRowHeight = 44.0f * ui;
        const float menuReportInputX = menuMargin;
        const float menuReportInputW = screenWidth - 2.0f * menuMargin;
        const float menuReportInputH = 76.0f * ui;
        const float menuReportSubmitH = 42.0f * ui;
        const float menuReportSubmitW = 190.0f * ui;
        const float menuReportSubmitX = screenWidth - menuMargin - menuReportSubmitW;
        const float menuReportSubmitY = screenHeight - menuMargin - menuReportSubmitH;
        const float menuReportInputY =
            menuReportSubmitY - 12.0f * ui - menuReportInputH;
        const float menuPassTitleY = menuNavHeight + 16.0f * ui;
        const float menuPassSubtitleY = menuNavHeight + 42.0f * ui;
        const float menuPassRowsY = menuNavHeight + 84.0f * ui;
        const float menuPassRowHeight = 66.0f * ui;
        const float menuPassRowGap = 8.0f * ui;
        const float menuPassButtonW = 176.0f * ui;
        const float menuPassButtonH = 38.0f * ui;
        const size_t menuPassVisible = 6;

        const float chatX = 12.0f * ui;
        const float chatY = btnY + btnSize + 10.0f * ui;
        const float chatW = 400.0f * ui;
        const float chatLineH = 20.0f * ui;
        const float chatBoxH = chatVisibleLines * chatLineH + 12.0f * ui;
        const float chatInputH = 30.0f * ui;

        auto inside = [&](float x, float y, float w, float h)
        {
            return mousePosition.x >= x && mousePosition.x <= x + w &&
                   mousePosition.y >= y && mousePosition.y <= y + h;
        };

        nlohmann::json menuPlayerList = nlohmann::json::array();
        if (activeGameId > 0)
        {
            const KlyroUser& currentUser = api.CurrentUser();
            menuPlayerList.push_back({
                {"userId", currentUser.id},
                {"displayName", currentUser.displayName.empty()
                     ? currentUser.username : currentUser.displayName},
                {"avatarColor", currentUser.avatarColor},
                {"isSelf", true},
            });

            nlohmann::json players;
            {
                std::lock_guard<std::mutex> lock(multiplayerMutex);
                players = multiplayerSnapshot;
            }
            if (players.is_array())
            {
                for (const auto& entry : players)
                {
                    if (!entry.is_object() || !entry.contains("userId") ||
                        !entry["userId"].is_number_integer() ||
                        entry["userId"].get<long long>() == currentUser.id)
                        continue;
                    menuPlayerList.push_back(entry);
                }
            }
        }
        std::vector<const nlohmann::json*> menuReportPlayers;
        for (const auto& entry : menuPlayerList)
        {
            if (!entry.is_object() || entry.value("isSelf", false) ||
                entry.value("userId", 0LL) <= 0)
                continue;
            menuReportPlayers.push_back(&entry);
        }
        const int maxMenuPlayerScroll = std::max(
            0, static_cast<int>(menuPlayerList.size()) -
                   static_cast<int>(menuVisiblePlayers));
        menuPlayerScroll = std::clamp(menuPlayerScroll, 0, maxMenuPlayerScroll);
        if (menuOpen && menuTab == 1 && scrollDelta != 0.0f)
        {
            menuPlayerScroll = std::clamp(
                menuPlayerScroll + (scrollDelta > 0.0f ? -1 : 1),
                0, maxMenuPlayerScroll);
        }

        // --- Escape: close chat, otherwise open/close the menu ---
        bool escapeDown = window.IsKeyDown(GLFW_KEY_ESCAPE);
        if (escapeDown && !escapeWasDown && homeScreen && reportOpen)
        {
            reportOpen = false;
            reportReason.clear();
            reportFeedback.clear();
            reportFeedbackIsError = false;
            pageTextField = -1;
        }
        if (escapeDown && !escapeWasDown && !homeScreen)
        {
            if (rebindingAction >= 0)
            {
                rebindingAction = -1;
                pageStatus = "Key binding cancelled";
                pageStatusIsError = false;
            }
            else if (chatOpen)
            {
                chatOpen = false;
            }
            else
            {
                menuOpen = !menuOpen;
                pageTextField = -1;
                if (menuOpen)
                {
                    menuTab = 1;
                    menuPlayerScroll = 0;
                }
            }
        }
        escapeWasDown = escapeDown;

        // --- "/" or Enter opens chat; Enter while typing sends the message ---
        bool slashDown = window.IsKeyDown(GLFW_KEY_SLASH);
        bool enterDown = window.IsKeyDown(GLFW_KEY_ENTER);
        const bool enterPressed = enterDown && !enterWasDown;
        bool openedChatThisFrame = false;
        if (!homeScreen && !menuOpen && clientSettings.chatEnabled)
        {
            if (!chatOpen && ((slashDown && !slashWasDown) || (enterDown && !enterWasDown)))
            {
                chatOpen = true;
                chatInput.clear();
                openedChatThisFrame = true;
            }
            else if (chatOpen && enterDown && !enterWasDown)
            {
                if (!chatInput.empty())
                {
                    const KlyroUser& me = api.CurrentUser();
                    if (activeGameId > 0)
                    {
                        const ApiResult result = api.SendChatMessage(
                            chatInput,
                            "proximity:" + std::to_string(activeGameId));
                        if (!result.ok)
                        {
                            chatLog.push_back("Proximity chat: " + result.message);
                            chatShowTimer = 8.0f;
                        }
                    }
                    else
                    {
                        chatLog.push_back("Proximity chat is only available in a game");
                    }
                    chatShowTimer = 8.0f;
                }
                chatInput.clear();
                chatOpen = false;
            }
        }
        if (homeScreen && activePage == 10 && pageTextField == 7 &&
            enterPressed && studioProject.script.size() < 16384)
        {
            studioProject.script.push_back('\n');
            const int lineCount = 1 + static_cast<int>(std::count(
                studioProject.script.begin(), studioProject.script.end(), '\n'));
            studioScriptScroll = std::max(0, lineCount - 4);
        }
        if (pageTextField == 8 && enterPressed &&
            (reportOpen || (menuOpen && menuTab == 3)))
            submitReport();
        slashWasDown = slashDown;
        enterWasDown = enterDown;

        // --- Clicks on the in-game buttons and pause menu ---
        if (!homeScreen && mousePressed && !cursorCaptured)
        {
            if (menuOpen)
            {
                const float menuTabWidth =
                    static_cast<float>(screenWidth) / 7.0f;
                if (mousePosition.y >= chromeHeight &&
                    mousePosition.y <= menuNavHeight)
                {
                    const int nextTab = std::clamp(
                        static_cast<int>(mousePosition.x / menuTabWidth), 0, 6);
                    if (nextTab != menuTab)
                    {
                        pageTextField = -1;
                        reportFeedback.clear();
                        reportFeedbackIsError = false;
                    }
                    menuTab = nextTab;
                }
                else if (menuTab == 0 &&
                         inside(menuHomeButtonX, menuResumeY, menuHomeButtonWidth,
                                menuHomeButtonHeight))
                {
                    menuOpen = false;
                }
                else if (menuTab == 0 &&
                         inside(menuHomeButtonX, menuLeaveY, menuHomeButtonWidth,
                                menuHomeButtonHeight))
                {
                    stopMultiplayer();
                    menuOpen = false;
                    chatOpen = false;
                    homeScreen = true;
                    pageTextField = -1;
                }
                else if (menuTab == 1)
                {
                    const float addFriendX =
                        screenWidth - menuMargin - 132.0f * ui;
                    const size_t visibleCount = std::min(
                        menuVisiblePlayers,
                        menuPlayerList.size() -
                            std::min(static_cast<size_t>(menuPlayerScroll),
                                     menuPlayerList.size()));
                    for (size_t row = 0; row < visibleCount; ++row)
                    {
                        const size_t playerIndex =
                            static_cast<size_t>(menuPlayerScroll) + row;
                        const float rowY = menuPeopleRowsY +
                            static_cast<float>(row) * menuPlayerRowHeight;
                        const auto& playerEntry = menuPlayerList[playerIndex];
                        if (!playerEntry.value("isSelf", false) &&
                            inside(addFriendX, rowY, 120.0f * ui,
                                   menuPlayerRowHeight - 8.0f * ui))
                        {
                            const ApiResult result = api.SendFriendRequest(
                                playerEntry.value("userId", 0LL));
                            pageStatus = result.ok
                                ? "Friend request sent"
                                : result.message;
                            pageStatusIsError = !result.ok;
                            break;
                        }
                    }
                }
                else if (menuTab == 2 &&
                         inside(menuSettingsToggleX, menuSettingsToggleY,
                                120.0f * ui, 32.0f * ui))
                {
                    clientSettings.shiftLockEnabled =
                        !clientSettings.shiftLockEnabled;
                    if (clientSettings.shiftLockEnabled)
                        shiftMouseLocked = true;
                    saveClientSettings();
                }
                else if (menuTab == 2)
                {
                    const float sensitivityRowY = menuSettingsRowY + 92.0f * ui;
                    const float fovRowY = menuSettingsRowY + 132.0f * ui;
                    const float controlW = 42.0f * ui;
                    const float controlH = 28.0f * ui;
                    const float minusX = screenWidth - menuMargin - 92.0f * ui;
                    const float plusX = screenWidth - menuMargin - 44.0f * ui;
                    if (inside(minusX, sensitivityRowY, controlW, controlH))
                    {
                        clientSettings.mouseSensitivity = std::clamp(
                            clientSettings.mouseSensitivity - 0.01f, 0.02f, 0.30f);
                        saveClientSettings();
                    }
                    else if (inside(plusX, sensitivityRowY, controlW, controlH))
                    {
                        clientSettings.mouseSensitivity = std::clamp(
                            clientSettings.mouseSensitivity + 0.01f, 0.02f, 0.30f);
                        saveClientSettings();
                    }
                    else if (inside(minusX, fovRowY, controlW, controlH))
                    {
                        clientSettings.fieldOfView = std::clamp(
                            clientSettings.fieldOfView - 5.0f, 50.0f, 100.0f);
                        saveClientSettings();
                    }
                    else if (inside(plusX, fovRowY, controlW, controlH))
                    {
                        clientSettings.fieldOfView = std::clamp(
                            clientSettings.fieldOfView + 5.0f, 50.0f, 100.0f);
                        saveClientSettings();
                    }
                    else
                    {
                        const float qualityRowY = menuSettingsRowY + 172.0f * ui;
                        const float effectsRowY = menuSettingsRowY + 212.0f * ui;
                        const float chatRowY = menuSettingsRowY + 252.0f * ui;
                        const float masterRowY = menuSettingsRowY + 292.0f * ui;
                        const float effectsVolumeRowY = menuSettingsRowY + 332.0f * ui;
                        const float musicRowY = menuSettingsRowY + 372.0f * ui;
                        if (inside(minusX, qualityRowY, controlW, controlH))
                        {
                            clientSettings.graphicsQuality =
                                std::clamp(clientSettings.graphicsQuality - 1, 0, 2);
                            saveClientSettings();
                        }
                        else if (inside(plusX, qualityRowY, controlW, controlH))
                        {
                            clientSettings.graphicsQuality =
                                std::clamp(clientSettings.graphicsQuality + 1, 0, 2);
                            saveClientSettings();
                        }
                        else if (inside(screenWidth - menuMargin - 120.0f * ui,
                                        effectsRowY, 120.0f * ui, controlH))
                        {
                            clientSettings.effectsEnabled = !clientSettings.effectsEnabled;
                            saveClientSettings();
                        }
                        else if (inside(screenWidth - menuMargin - 120.0f * ui,
                                        chatRowY, 120.0f * ui, controlH))
                        {
                            clientSettings.chatEnabled = !clientSettings.chatEnabled;
                            saveClientSettings();
                        }
                        else
                        {
                            const float volumeRows[] = {
                                masterRowY, effectsVolumeRowY, musicRowY
                            };
                            float* volumes[] = {
                                &clientSettings.masterVolume,
                                &clientSettings.effectsVolume,
                                &clientSettings.musicVolume,
                            };
                            bool handled = false;
                            for (int i = 0; i < 3; ++i)
                            {
                                if (inside(minusX, volumeRows[i], controlW, controlH))
                                {
                                    *volumes[i] = std::clamp(*volumes[i] - 0.10f, 0.0f, 1.0f);
                                    handled = true;
                                }
                                else if (inside(plusX, volumeRows[i], controlW, controlH))
                                {
                                    *volumes[i] = std::clamp(*volumes[i] + 0.10f, 0.0f, 1.0f);
                                    handled = true;
                                }
                                if (handled)
                                {
                                    saveClientSettings();
                                    break;
                                }
                            }
                            if (!handled)
                            {
                                const float bindingStartY = menuSettingsRowY + 412.0f * ui;
                                const float bindingX = screenWidth - menuMargin - 130.0f * ui;
                                for (int action = 0; action < 6; ++action)
                                {
                                    const float bindingY =
                                        bindingStartY + static_cast<float>(action) * 30.0f * ui;
                                    if (!inside(bindingX, bindingY, 130.0f * ui, 26.0f * ui))
                                        continue;
                                    rebindingAction = action;
                                    for (int key = GLFW_KEY_SPACE; key <= GLFW_KEY_LAST; ++key)
                                        previousBindingKeys[static_cast<size_t>(key)] =
                                            window.IsKeyDown(key);
                                    pageStatus = "Press a key to bind; Escape cancels";
                                    pageStatusIsError = false;
                                    break;
                                }
                            }
                        }
                    }
                }
                else if (menuTab == 3)
                {
                    if (inside(menuReportInputX, menuReportInputY,
                               menuReportInputW, menuReportInputH))
                    {
                        pageTextField = 8;
                    }
                    else
                    {
                        const size_t rowCapacity = static_cast<size_t>(std::max(
                            1.0f, std::floor((menuReportInputY - 28.0f * ui -
                                              menuReportRowsY) /
                                             menuReportRowHeight)));
                        const size_t rowCount =
                            std::min(rowCapacity, menuReportPlayers.size());
                        for (size_t row = 0; row < rowCount; ++row)
                        {
                            const float rowY = menuReportRowsY +
                                static_cast<float>(row) * menuReportRowHeight;
                            if (!inside(menuMargin, rowY,
                                        screenWidth - 2.0f * menuMargin,
                                        menuReportRowHeight - 4.0f * ui))
                                continue;
                            const auto& entry = *menuReportPlayers[row];
                            reportTargetType = "user";
                            reportTargetId = entry.value("userId", 0LL);
                            reportTargetLabel = entry.value("displayName",
                                entry.value("username", std::string("Player")));
                            reportFeedback.clear();
                            reportFeedbackIsError = false;
                            pageTextField = 8;
                            break;
                        }
                        if (inside(menuReportSubmitX, menuReportSubmitY,
                                   menuReportSubmitW, menuReportSubmitH))
                            submitReport();
                    }
                }
                else if (menuTab == 6)
                {
                    const float passButtonX =
                        screenWidth - menuMargin - menuPassButtonW - 14.0f * ui;
                    size_t shownPasses = 0;
                    for (size_t i = 0; i < gamePasses.size() &&
                                        shownPasses < menuPassVisible; ++i)
                    {
                        if (!gamePasses[i].is_object())
                            continue;
                        const float rowY = menuPassRowsY +
                            static_cast<float>(shownPasses) *
                                (menuPassRowHeight + menuPassRowGap);
                        ++shownPasses;
                        const float passButtonY =
                            rowY + (menuPassRowHeight - menuPassButtonH) * 0.5f;
                        if (!inside(passButtonX, passButtonY,
                                    menuPassButtonW, menuPassButtonH))
                            continue;
                        if (gamePasses[i].value("owned", false))
                        {
                            pageStatus = "You already own this pass";
                            pageStatusIsError = false;
                            break;
                        }
                        const long long passId = gamePasses[i].value("id", 0LL);
                        const long long price =
                            std::max(0LL, gamePasses[i].value("price", 0LL));
                        const std::string passName =
                            gamePasses[i].value("name", std::string("Game pass"));
                        const long long balance =
                            std::max(0LL, api.CurrentUser().balance);
                        if (balance < price)
                        {
                            pageStatus = "Not enough coins. This pass costs " +
                                std::to_string(price) + " coins and you have " +
                                std::to_string(balance) + ".";
                            pageStatusIsError = true;
                            break;
                        }
                        const ApiResult result = api.PurchaseGamePass(passId);
                        if (result.ok)
                        {
                            const ApiResult passesResult =
                                api.FetchGamePasses(activeGameId);
                            if (passesResult.ok && passesResult.data.is_object() &&
                                passesResult.data.contains("passes") &&
                                passesResult.data["passes"].is_array())
                            {
                                gamePasses = passesResult.data["passes"];
                                gamePassesError.clear();
                            }
                            if (result.data.is_object() &&
                                result.data.contains("balance") &&
                                result.data["balance"].is_number_integer())
                                api.SetBalance(
                                    result.data["balance"].get<long long>());
                            applyGamePassPerks();
                            pageStatus = "Pass unlocked: " + passName;
                            pageStatusIsError = false;
                        }
                        else
                        {
                            pageStatus = result.message;
                            pageStatusIsError = true;
                        }
                        break;
                    }
                }
                mousePressed = false;
            }
            else if (inside(menuBtnX, btnY, btnSize, btnSize))
            {
                menuOpen = true;
                menuTab = 1;
                menuPlayerScroll = 0;
                chatOpen = false;
                pageTextField = -1;
                mousePressed = false;
            }
            else if (inside(chatBtnX, btnY, btnSize, btnSize))
            {
                chatOpen = !chatOpen;
                if (chatOpen)
                {
                    menuOpen = false;
                    chatInput.clear();
                }
                mousePressed = false;
            }
        }

        if (rebindingAction >= 0)
        {
            if (!menuOpen || menuTab != 2)
            {
                rebindingAction = -1;
            }
            else
            {
                int pressedKey = -1;
                for (int key = GLFW_KEY_SPACE; key <= GLFW_KEY_LAST; ++key)
                {
                    const size_t index = static_cast<size_t>(key);
                    const bool down = window.IsKeyDown(key);
                    if (down && !previousBindingKeys[index] && pressedKey < 0)
                        pressedKey = key;
                    previousBindingKeys[index] = down;
                }

                if (pressedKey >= 0)
                {
                    ClientSettings candidate = clientSettings;
                    switch (rebindingAction)
                    {
                    case 0: candidate.moveForwardKey = pressedKey; break;
                    case 1: candidate.moveBackwardKey = pressedKey; break;
                    case 2: candidate.moveLeftKey = pressedKey; break;
                    case 3: candidate.moveRightKey = pressedKey; break;
                    case 4: candidate.jumpKey = pressedKey; break;
                    case 5: candidate.sprintKey = pressedKey; break;
                    default: break;
                    }

                    ClientSettings validated;
                    std::string error;
                    if (ClientSettings::FromJson(candidate.ToJson(), validated, error))
                    {
                        clientSettings = validated;
                        saveClientSettings();
                    }
                    else
                    {
                        pageStatus = error;
                        pageStatusIsError = true;
                    }
                    rebindingAction = -1;
                }
            }
        }

        std::string typedText = window.ConsumeTypedText();
        if (!typedText.empty())
        {
            if (authScreen)
            {
                if (activeTextField == 0)
                    loginUsername += typedText;
                else if (activeTextField == 1)
                    loginPassword += typedText;
                else if (activeTextField == 2)
                    signupDisplayName += typedText;
                if (loginUsername.size() > 32) loginUsername.resize(32);
                if (loginPassword.size() > 128) loginPassword.resize(128);
                if (signupDisplayName.size() > 32) signupDisplayName.resize(32);
            }
            else if (chatOpen && !openedChatThisFrame)
            {
                for (char ch : typedText)
                {
                    if (ch != '\n' && ch != '\r')
                        chatInput += ch;
                }
                if (chatInput.size() > chatMaxInput) chatInput.resize(chatMaxInput);
            }
            else if (pageTextField >= 0 && (homeScreen || menuOpen))
            {
                std::string* field = nullptr;
                switch (pageTextField)
                {
                case 0: field = &messageInput; break;
                case 1: field = &friendSearch; break;
                case 9: field = &discoverSearch; break;
                case 2: field = &groupNameInput; break;
                case 3: field = &groupDescriptionInput; break;
                case 4: field = &gameNameInput; break;
                case 5: field = &gameDescriptionInput; break;
                case 6: field = &studioProject.name; break;
                case 7: field = &studioProject.script; break;
                case 8: field = &reportReason; break;
                default: break;
                }
                if (field)
                {
                    for (char ch : typedText)
                    {
                        if (ch != '\n' && ch != '\r')
                            field->push_back(ch);
                    }
                    const size_t maxLength = pageTextField == 0 ? 4000 :
                                             pageTextField == 1 ? 32 :
                                             pageTextField == 2 || pageTextField == 4 ? 100 :
                                             pageTextField == 3 || pageTextField == 5 ? 2000 :
                                             pageTextField == 6 ? 80 :
                                             pageTextField == 7 ? 16384 :
                                             pageTextField == 8 ? 400 :
                                             pageTextField == 9 ? 64 : 0;
                    if (field->size() > maxLength)
                        field->resize(maxLength);
                }
            }
        }

        bool backspaceDown = window.IsKeyDown(GLFW_KEY_BACKSPACE);
        if (backspaceDown && !backspaceWasDown)
        {
            if (authScreen)
            {
                std::string* field = activeTextField == 0 ? &loginUsername :
                                     activeTextField == 1 ? &loginPassword :
                                     &signupDisplayName;
                if (!field->empty())
                    field->pop_back();
            }
            else if (chatOpen && !chatInput.empty())
            {
                chatInput.pop_back();
            }
            else if (pageTextField >= 0 && (homeScreen || menuOpen))
            {
                std::string* field = nullptr;
                switch (pageTextField)
                {
                case 0: field = &messageInput; break;
                case 1: field = &friendSearch; break;
                case 9: field = &discoverSearch; break;
                case 2: field = &groupNameInput; break;
                case 3: field = &groupDescriptionInput; break;
                case 4: field = &gameNameInput; break;
                case 5: field = &gameDescriptionInput; break;
                case 6: field = &studioProject.name; break;
                case 7: field = &studioProject.script; break;
                case 8: field = &reportReason; break;
                default: break;
                }
                if (field && !field->empty())
                    field->pop_back();
            }
        }
        backspaceWasDown = backspaceDown;
        if (homeScreen && activePage == 10)
        {
            const int lineCount = 1 + static_cast<int>(std::count(
                studioProject.script.begin(), studioProject.script.end(), '\n'));
            studioScriptScroll = std::clamp(
                studioScriptScroll, 0, std::max(0, lineCount - 4));
        }

        const bool shiftDown =
            window.IsKeyDown(GLFW_KEY_LEFT_SHIFT) ||
            window.IsKeyDown(GLFW_KEY_RIGHT_SHIFT);
        if (shiftDown && !shiftWasDown && clientSettings.shiftLockEnabled &&
            !homeScreen && !menuOpen && !chatOpen)
            shiftMouseLocked = !shiftMouseLocked;
        shiftWasDown = shiftDown;

        // --- Mouse capture: Alt temporarily frees the cursor; Shift Lock toggles it ---
        bool altDown = window.IsKeyDown(GLFW_KEY_LEFT_ALT);
        bool wantCaptured = !homeScreen && !menuOpen && !chatOpen && !altDown &&
                            (!clientSettings.shiftLockEnabled || shiftMouseLocked);
        if (wantCaptured != cursorCaptured)
        {
            window.SetCursorCaptured(wantCaptured);
            cursorCaptured = wantCaptured;
        }
        player.camera.mouseSensitivity = clientSettings.mouseSensitivity;
        player.camera.fov = clientSettings.fieldOfView;

        PlayerInput input;
        if (!homeScreen && !menuOpen)    // the menu pauses the game
        {
            if (!chatOpen)               // typing in chat must not move the player
            {
                if (window.IsKeyDown(clientSettings.moveForwardKey)) input.move.y += 1.0f;
                if (window.IsKeyDown(clientSettings.moveBackwardKey)) input.move.y -= 1.0f;
                if (window.IsKeyDown(clientSettings.moveRightKey)) input.move.x += 1.0f;
                if (window.IsKeyDown(clientSettings.moveLeftKey)) input.move.x -= 1.0f;
                input.jump = window.IsKeyDown(clientSettings.jumpKey);
                input.sprint = window.IsKeyDown(clientSettings.sprintKey);
            }
            if (cursorCaptured)
            {
                input.look = mouseDelta;
            }
            if (!chatOpen)
            {
                player.camera.AddZoom(scrollDelta);
            }

            if (combatState.IsDead())
            {
                input.move = glm::vec2(0.0f);
                input.look = glm::vec2(0.0f);
                input.jump = false;
                input.sprint = false;
            }
            player.Update(input, deltaTime, colliders);
            character.Update(player.velocity, deltaTime, player.onGround);

            const bool keyE = window.IsKeyDown(GLFW_KEY_E);
            const bool keyQ = window.IsKeyDown(GLFW_KEY_Q);
            if (blockSandboxMode && !chatOpen)
            {
                if (keyE && !keyEWasDown)
                {
                    const RayHit hit = Raycast(
                        player.camera.position, player.camera.Forward(), 7.0f, colliders);
                    if (hit.hit && hit.boxIndex >= 0)
                    {
                        const size_t index = static_cast<size_t>(hit.boxIndex);
                        gameBlocks.erase(gameBlocks.begin() + index);
                        colliders.erase(colliders.begin() + index);
                    }
                }
                if (keyQ && !keyQWasDown)
                {
                    const RayHit hit = Raycast(
                        player.camera.position, player.camera.Forward(), 7.0f, colliders);
                    if (hit.hit && hit.boxIndex >= 0)
                    {
                        const WorldBlock target = gameBlocks[static_cast<size_t>(hit.boxIndex)];
                        const glm::vec3 position = target.position + hit.normal;
                        const Box newBox{position - glm::vec3(0.5f),
                                         position + glm::vec3(0.5f, 1.0f, 0.5f)};
                        const Box playerBox{
                            player.position - glm::vec3(player.radius, 0.0f, player.radius),
                            player.position + glm::vec3(player.radius, player.height,
                                                         player.radius)};
                        const bool overlapsPlayer =
                            playerBox.min.x < newBox.max.x && playerBox.max.x > newBox.min.x &&
                            playerBox.min.y < newBox.max.y && playerBox.max.y > newBox.min.y &&
                            playerBox.min.z < newBox.max.z && playerBox.max.z > newBox.min.z;
                        const bool overlapsBlock = std::any_of(
                            colliders.begin(), colliders.end(), [&](const Box& existing)
                            {
                                return existing.min.x < newBox.max.x &&
                                       existing.max.x > newBox.min.x &&
                                       existing.min.y < newBox.max.y &&
                                       existing.max.y > newBox.min.y &&
                                       existing.min.z < newBox.max.z &&
                                       existing.max.z > newBox.min.z;
                            });
                        if (!overlapsPlayer && !overlapsBlock)
                            addGameBlock(position, glm::vec3(1.0f), target.color);
                    }
                }
            }
            keyEWasDown = keyE;
            keyQWasDown = keyQ;

        }

        if (!homeScreen && activeGameId > 0)
        {
            const glm::vec3 forward = player.camera.Forward();
            {
                std::lock_guard<std::mutex> lock(multiplayerMutex);
                multiplayerPosition = player.position;
                multiplayerYaw = std::atan2(-forward.x, -forward.z);
            }

            nlohmann::json snapshot;
            {
                std::lock_guard<std::mutex> lock(multiplayerMutex);
                snapshot = multiplayerSnapshot;
            }
            const auto updateTime = std::chrono::steady_clock::now();
            std::vector<long long> activeRemoteIds;
            for (const nlohmann::json& entry : snapshot)
            {
                if (!entry.is_object() || !entry.contains("userId") ||
                    !entry["userId"].is_number_integer() ||
                    !entry.contains("x") || !entry["x"].is_number() ||
                    !entry.contains("y") || !entry["y"].is_number() ||
                    !entry.contains("z") || !entry["z"].is_number() ||
                    !entry.contains("yaw") || !entry["yaw"].is_number())
                    continue;

                const long long userId = entry["userId"].get<long long>();
                if (userId == api.CurrentUser().id)
                    continue;
                const glm::vec3 nextPosition(
                    entry["x"].get<float>(), entry["y"].get<float>(),
                    entry["z"].get<float>());
                auto [avatarIt, inserted] = remoteAvatars.try_emplace(userId);
                RemoteAvatar& avatar = avatarIt->second;
                if (inserted)
                {
                    avatar.position = nextPosition;
                    avatar.targetPosition = nextPosition;
                    avatar.lastUpdate = updateTime;
                    avatar.character.SetShirtColor(AvatarColor(
                        entry.value("avatarColor", std::string("blue"))));
                }
                else if (glm::length(nextPosition - avatar.targetPosition) > 0.01f)
                {
                    const float elapsed = std::max(
                        std::chrono::duration<float>(updateTime - avatar.lastUpdate).count(),
                        0.1f);
                    avatar.velocity = (nextPosition - avatar.targetPosition) / elapsed;
                    const float speed = glm::length(avatar.velocity);
                    if (speed > 20.0f)
                        avatar.velocity *= 20.0f / speed;
                    avatar.targetPosition = nextPosition;
                    avatar.lastUpdate = updateTime;
                }
                avatar.yaw = entry["yaw"].get<float>();
                avatar.position += (avatar.targetPosition - avatar.position) *
                    std::clamp(deltaTime * 12.0f, 0.0f, 1.0f);
                avatar.velocity *= std::exp(-4.0f * std::max(deltaTime, 0.0f));
                avatar.character.Update(avatar.velocity, deltaTime,
                                        avatar.position.y <= 0.01f);
                avatar.character.SetFacingYaw(avatar.yaw);
                activeRemoteIds.push_back(userId);
            }
            for (auto avatarIt = remoteAvatars.begin(); avatarIt != remoteAvatars.end();)
            {
                if (std::find(activeRemoteIds.begin(), activeRemoteIds.end(),
                              avatarIt->first) == activeRemoteIds.end())
                    avatarIt = remoteAvatars.erase(avatarIt);
                else
                    ++avatarIt;
            }
        }

        std::string multiplayerNotice;
        nlohmann::json incomingProximityMessages = nlohmann::json::array();
        {
            std::lock_guard<std::mutex> lock(multiplayerMutex);
            multiplayerNotice = std::move(multiplayerError);
            multiplayerError.clear();
            incomingProximityMessages = proximityMessages;
        }
        if (incomingProximityMessages.is_array())
        {
            for (const nlohmann::json& message : incomingProximityMessages)
            {
                if (!message.is_object() ||
                    !message.contains("id") || !message["id"].is_number_integer() ||
                    !message.contains("body") || !message["body"].is_string())
                    continue;

                const long long messageId = message["id"].get<long long>();
                if (proximityMessageIds.find(messageId) != proximityMessageIds.end())
                    continue;
                proximityMessageIds.insert(messageId);

                const std::string senderName =
                    message.value("senderName", std::string("Player"));
                std::string text = "[" + senderName + "]: " +
                                   message["body"].get<std::string>();
                bool firstLine = true;
                while (!text.empty())
                {
                    const size_t take = std::min(text.size(), chatLineChars);
                    chatLog.push_back((firstLine ? "" : "  ") +
                                      text.substr(0, take));
                    text.erase(0, take);
                    firstLine = false;
                }
                if (chatLog.size() > 100)
                    chatLog.erase(chatLog.begin(), chatLog.begin() +
                                   (chatLog.size() - 100));
                chatShowTimer = 8.0f;
            }
        }
        if (!multiplayerNotice.empty())
        {
            const std::string message = "Multiplayer: " + multiplayerNotice;
            if (homeScreen)
            {
                pageStatus = message;
                pageStatusIsError = true;
            }
            else
            {
                chatLog.push_back(message);
                if (chatLog.size() > 100)
                    chatLog.erase(chatLog.begin());
                chatShowTimer = 8.0f;
            }
        }

        chatShowTimer = std::max(0.0f, chatShowTimer - deltaTime);

        combatState.Update(deltaTime);
        if (!homeScreen && activeStudioScript)
        {
            for (size_t i = 0; i < activeStudioScriptRuntime.timers.size();)
            {
                KlyroScriptTimer& timer = activeStudioScriptRuntime.timers[i];
                timer.remainingSeconds -= deltaTime;
                if (timer.remainingSeconds > 0.0f)
                {
                    ++i;
                    continue;
                }
                const std::string functionName = timer.functionName;
                activeStudioScriptRuntime.timers.erase(
                    activeStudioScriptRuntime.timers.begin() +
                    static_cast<std::vector<KlyroScriptTimer>::difference_type>(i));
                runStudioCallback(functionName);
            }

            if (!combatState.IsDead())
            {
                const Box playerBox{
                    player.position - glm::vec3(player.radius, 0.0f, player.radius),
                    player.position + glm::vec3(player.radius, player.height,
                                                 player.radius)};
                for (size_t eventIndex = 0;
                     eventIndex < activeStudioScriptRuntime.touchEvents.size();
                     ++eventIndex)
                {
                    const std::string partName =
                        activeStudioScriptRuntime.touchEvents[eventIndex].partName;
                    const std::string functionName =
                        activeStudioScriptRuntime.touchEvents[eventIndex].functionName;
                    bool touching = false;
                    for (size_t i = 0; i < gameBlocks.size() && i < colliders.size(); ++i)
                    {
                        if (gameBlocks[i].name != partName)
                            continue;
                        const Box& target = colliders[i];
                        touching =
                            playerBox.min.x < target.max.x && playerBox.max.x > target.min.x &&
                            playerBox.min.y <= target.max.y && playerBox.max.y > target.min.y &&
                            playerBox.min.z < target.max.z && playerBox.max.z > target.min.z;
                        break;
                    }
                    const bool entered = touching &&
                        !activeStudioScriptRuntime.touchEvents[eventIndex].touching;
                    activeStudioScriptRuntime.touchEvents[eventIndex].touching = touching;
                    if (entered)
                        runStudioCallback(functionName);
                }
            }
        }
        hazardDamageCooldown = std::max(0.0f, hazardDamageCooldown - deltaTime);
        if (!homeScreen && !combatState.IsDead() && hazardDamageCooldown <= 0.0f)
        {
            const Box playerBox{
                player.position - glm::vec3(player.radius, 0.0f, player.radius),
                player.position + glm::vec3(player.radius, player.height,
                                             player.radius)};
            for (size_t i = 0; i < gameBlocks.size() && i < colliders.size(); ++i)
            {
                if (gameBlocks[i].hazardDamage <= 0)
                    continue;
                const Box& hazard = colliders[i];
                const bool touching =
                    playerBox.min.x < hazard.max.x && playerBox.max.x > hazard.min.x &&
                    playerBox.min.y <= hazard.max.y && playerBox.max.y > hazard.min.y &&
                    playerBox.min.z < hazard.max.z && playerBox.max.z > hazard.min.z;
                if (!touching)
                    continue;
                combatState.TakeDamage(gameBlocks[i].hazardDamage);
                hazardDamageCooldown = 1.0f;
                chatLog.push_back("You were hurt by a hazard.");
                if (chatLog.size() > 100)
                    chatLog.erase(chatLog.begin());
                chatShowTimer = 4.0f;
                break;
            }
        }
        if (!combatState.IsDead() && player.position.y < -20.0f)
        {
            combatState.TakeDamage(CombatState::MaxHealth);
            chatLog.push_back("You fell and were eliminated.");
            if (chatLog.size() > 100)
                chatLog.erase(chatLog.begin());
            chatShowTimer = 8.0f;
        }
        if (combatState.IsRespawnReady())
        {
            player.position = combatSpawnPosition;
            player.velocity = glm::vec3(0.0f);
            combatState.Reset();
            hazardDamageCooldown = 1.0f;
        }

        if (authScreen && mousePressed)
        {
            const float panelWidth = std::min(460.0f, screenWidth * 0.75f);
            const float panelHeight = signupMode ? 430.0f : 390.0f;
            const float panelX = (screenWidth - panelWidth) * 0.5f;
            const float panelY = (screenHeight - panelHeight) * 0.5f;
            const float fieldX = panelX + 60.0f;
            const float fieldWidth = panelWidth - 120.0f;

            if (mousePosition.x >= fieldX && mousePosition.x <= fieldX + fieldWidth &&
                mousePosition.y >= panelY + 150.0f && mousePosition.y <= panelY + 190.0f)
                activeTextField = 0;
            if (mousePosition.x >= fieldX && mousePosition.x <= fieldX + fieldWidth &&
                mousePosition.y >= panelY + 210.0f && mousePosition.y <= panelY + 250.0f)
                activeTextField = 1;
            if (signupMode &&
                mousePosition.x >= fieldX && mousePosition.x <= fieldX + fieldWidth &&
                mousePosition.y >= panelY + 90.0f && mousePosition.y <= panelY + 130.0f)
                activeTextField = 2;

            if (mousePosition.x >= fieldX && mousePosition.x <= fieldX + fieldWidth &&
                mousePosition.y >= panelY + panelHeight - 92.0f &&
                mousePosition.y <= panelY + panelHeight - 52.0f)
            {
                ApiResult result;
                if (signupMode)
                {
                    result = api.Signup(loginUsername,
                                        loginPassword,
                                        signupDisplayName.empty() ? loginUsername : signupDisplayName);
                    if (result.ok)
                    {
                        result = api.Login(loginUsername, loginPassword);
                        if (result.ok)
                        {
                            authScreen = false;
                            homeScreen = true;
                            myGameRatings.clear();
                            const bool sessionSaved = saveAuthSession();
                            authStatus = sessionSaved ? "Signed in" :
                                "Sign-in will not be remembered on this device";
                            authStatusIsError = !sessionSaved;
                            const ApiResult gamesResult = api.FetchGames();
                            gameCatalogError = gamesResult.ok ? "" : gamesResult.message;
                            if (!gamesResult.ok)
                            {
                                pageStatus = "Could not load server games: " + gamesResult.message;
                                pageStatusIsError = true;
                            }
                        }
                    }
                }
                else
                {
                    result = api.Login(loginUsername, loginPassword);
                    if (result.ok)
                    {
                        authScreen = false;
                        homeScreen = true;
                        myGameRatings.clear();
                        const bool sessionSaved = saveAuthSession();
                        authStatus = sessionSaved ? "Signed in" :
                            "Sign-in will not be remembered on this device";
                        authStatusIsError = !sessionSaved;
                        const ApiResult gamesResult = api.FetchGames();
                        gameCatalogError = gamesResult.ok ? "" : gamesResult.message;
                        if (!gamesResult.ok)
                        {
                            pageStatus = "Could not load server games: " + gamesResult.message;
                            pageStatusIsError = true;
                        }
                    }
                }
                if (!result.ok)
                {
                    authStatus = result.message;
                    authStatusIsError = true;
                }
            }

            if (mousePosition.x >= panelX + 20.0f && mousePosition.x <= panelX + panelWidth - 20.0f &&
                mousePosition.y >= panelY + panelHeight - 42.0f &&
                mousePosition.y <= panelY + panelHeight - 18.0f)
                signupMode = !signupMode;

            mousePressed = false;
        }

        const float topbarHeight = 66.0f * ui;
        const float sidebarWidth = std::min(
            236.0f * ui, static_cast<float>(screenWidth) * 0.28f);
        const float contentMargin = 26.0f * ui;
        const float cardGap = 16.0f * ui;
        const float contentWidth = std::max(300.0f,
                                            static_cast<float>(screenWidth) - sidebarWidth - contentMargin * 2.0f);
        const float cardStartX = sidebarWidth + contentMargin;
        const char* sidebarLabels[] = {
            "Home", "Marketplace", "Create", "Studio", "Profile",
            "Messages", "Friends", "Avatar", "Inventory", "Groups",
        };
        const int sidebarPages[] = {0, 5, 9, 10, 1, 2, 3, 4, 5, 6};
        const int sidebarCount = static_cast<int>(
            sizeof(sidebarLabels) / sizeof(sidebarLabels[0]));
        const float sidebarNavStartY = topbarHeight + 26.0f * ui;
        const float sidebarRowStep = 42.0f * ui;
        auto sidebarRowY = [&](int index)
        {
            return sidebarNavStartY + static_cast<float>(index) * sidebarRowStep;
        };
        const float reportPanelWidth = std::min(
            540.0f * ui, static_cast<float>(screenWidth) - 48.0f * ui);
        const float reportPanelHeight = 276.0f * ui;
        const float reportPanelX =
            (static_cast<float>(screenWidth) - reportPanelWidth) * 0.5f;
        const float reportPanelY =
            (static_cast<float>(screenHeight) - reportPanelHeight) * 0.5f;
        const float reportInputX = reportPanelX + 24.0f * ui;
        const float reportInputY = reportPanelY + 108.0f * ui;
        const float reportInputW = reportPanelWidth - 48.0f * ui;
        const float reportInputH = 60.0f * ui;
        const float reportButtonW = 150.0f * ui;
        const float reportButtonH = 38.0f * ui;
        const float reportButtonY =
            reportPanelY + reportPanelHeight - 22.0f * ui - reportButtonH;
        const float reportCancelX = reportInputX;
        const float reportSubmitX =
            reportPanelX + reportPanelWidth - 24.0f * ui - reportButtonW;
        const float avatarButtonX = static_cast<float>(screenWidth) - 54.0f * ui;
        const float notificationButtonX = avatarButtonX - 54.0f * ui;
        const std::string coinText =
            std::to_string(std::max(0LL, api.CurrentUser().balance));
        const float coinButtonWidth = hud.TextWidth(coinText, 14.0f * ui) + 62.0f * ui;
        const float coinButtonX = notificationButtonX - 10.0f * ui - coinButtonWidth;
        const float discoverTitleY = topbarHeight + 20.0f * ui;
        const float discoverControlsY = discoverTitleY - 5.0f * ui;
        const float discoverControlsH = 32.0f * ui;
        const float discoverSortTotal = 228.0f * ui;
        const float discoverSortX = cardStartX + contentWidth - discoverSortTotal;
        const float discoverGenreW = 160.0f * ui;
        const float discoverGenreX = discoverSortX - 10.0f * ui - discoverGenreW;
        const float discoverSearchW = std::clamp(
            contentWidth - 528.0f * ui, 110.0f * ui, 170.0f * ui);
        const float discoverSearchX = discoverGenreX - 10.0f * ui - discoverSearchW;
        const float discoverSortOffsets[3] = {0.0f, 80.0f * ui, 142.0f * ui};
        const float discoverSortWidths[3] = {74.0f * ui, 56.0f * ui, 86.0f * ui};
        const char* discoverSortLabels[3] = {"Popular", "New", "Top rated"};
        const float discoverHeroY = discoverTitleY + 50.0f * ui;
        const float discoverHeroHeight = 170.0f * ui;
        const float discoverHeroArtSize = discoverHeroHeight - 24.0f * ui;
        const float discoverHeroArtX =
            cardStartX + contentWidth - discoverHeroArtSize - 16.0f * ui;
        const float discoverHeroPlayX = cardStartX + 24.0f * ui;
        const float discoverHeroPlayY =
            discoverHeroY + discoverHeroHeight - 50.0f * ui;
        const float discoverHeroPlayW = 148.0f * ui;
        const float discoverHeroPlayH = 40.0f * ui;
        const float discoverGridY =
            discoverHeroY + discoverHeroHeight + 50.0f * ui;
        const int discoverColumns =
            contentWidth < 640.0f * ui ? 2 : (contentWidth < 980.0f * ui ? 3 : 4);
        const float discoverGap = 16.0f * ui;
        const float discoverCardWidth =
            (contentWidth - discoverGap * static_cast<float>(discoverColumns - 1)) /
            static_cast<float>(discoverColumns);
        const float discoverThumbHeight = discoverCardWidth * 0.44f + 6.0f * ui;
        const float discoverCardHeight = discoverThumbHeight + 40.0f * ui;
        const int discoverVisibleRows = std::max(1, static_cast<int>(
            (static_cast<float>(screenHeight) - discoverGridY - contentMargin) /
            (discoverCardHeight + discoverGap)));
        const int discoverCapacity = discoverColumns * discoverVisibleRows;
        const float studioToolbarX = cardStartX + 16.0f;
        const float studioToolbarY = 145.0f;
        const float studioToolbarGap = 8.0f;
        const float studioToolbarButtonWidth =
            (contentWidth - 32.0f - studioToolbarGap * 7.0f) / 8.0f;
        const float studioViewportX = cardStartX + 16.0f;
        const float studioViewportY = 190.0f;
        const float studioViewportWidth =
            std::max(180.0f, std::min(contentWidth * 0.60f, contentWidth - 230.0f));
        const float studioViewportHeight = 300.0f;
        const float studioRightX = studioViewportX + studioViewportWidth + 12.0f;
        const float studioRightWidth =
            std::max(180.0f, cardStartX + contentWidth - 16.0f - studioRightX);
        const float studioScriptX = studioViewportX;
        const float studioScriptY = 510.0f;
        const float studioScriptWidth = contentWidth - 32.0f;
        const float studioScriptHeight = std::max(
            96.0f, std::min(128.0f, static_cast<float>(screenHeight) - 610.0f));
        if (homeScreen && activePage == 10 && scrollDelta != 0.0f &&
            mousePosition.x >= studioRightX &&
            mousePosition.x <= studioRightX + studioRightWidth &&
            mousePosition.y >= studioViewportY &&
            mousePosition.y <= studioViewportY + 100.0f)
        {
            const int maximumScroll = std::max(
                0, static_cast<int>(studioProject.parts.size()) - 4);
            studioExplorerScroll = std::clamp(
                studioExplorerScroll + (scrollDelta > 0.0f ? -1 : 1),
                0, maximumScroll);
        }
        if (homeScreen && activePage == 10 && scrollDelta != 0.0f &&
            mousePosition.x >= studioScriptX &&
            mousePosition.x <= studioScriptX + studioScriptWidth &&
            mousePosition.y >= studioScriptY &&
            mousePosition.y <= studioScriptY + studioScriptHeight)
        {
            const int lineCount = 1 + static_cast<int>(std::count(
                studioProject.script.begin(), studioProject.script.end(), '\n'));
            const int maximumScroll = std::max(0, lineCount - 4);
            studioScriptScroll = std::clamp(
                studioScriptScroll + (scrollDelta > 0.0f ? -1 : 1),
                0, maximumScroll);
        }

        const glm::vec3 gameColors[] = {
            glm::vec3(0.32f, 0.48f, 0.95f),
            glm::vec3(0.28f, 0.65f, 0.44f),
            glm::vec3(0.90f, 0.34f, 0.34f),
            glm::vec3(0.45f, 0.36f, 0.82f),
            glm::vec3(0.92f, 0.68f, 0.24f),
            glm::vec3(0.28f, 0.72f, 0.80f),
            glm::vec3(0.62f, 0.42f, 0.78f),
            glm::vec3(0.36f, 0.78f, 0.58f),
        };
        auto lowerAscii = [](std::string text)
        {
            for (char& ch : text)
            {
                if (ch >= 'A' && ch <= 'Z')
                    ch = static_cast<char>(ch - 'A' + 'a');
            }
            return text;
        };
        std::vector<std::string> discoverGenres{"All"};
        for (const auto& game : api.Games())
        {
            if (!game.genre.empty() && game.genre != "All" &&
                std::find(discoverGenres.begin() + 1, discoverGenres.end(), game.genre) ==
                    discoverGenres.end())
                discoverGenres.push_back(game.genre);
        }
        std::sort(discoverGenres.begin() + 1, discoverGenres.end());
        if (std::find(discoverGenres.begin(), discoverGenres.end(), discoverGenre) ==
            discoverGenres.end())
            discoverGenre = "All";
        const std::string discoverSearchLower = lowerAscii(discoverSearch);
        std::vector<const KlyroGame*> dashboardGames;
        long long dashboardTotalPlayers = 0;
        for (const auto& game : api.Games())
        {
            dashboardTotalPlayers += std::max(0LL, game.playing);
            if (discoverGenre != "All" && game.genre != discoverGenre)
                continue;
            if (!discoverSearchLower.empty() &&
                lowerAscii(game.name).find(discoverSearchLower) == std::string::npos)
                continue;
            dashboardGames.push_back(&game);
        }
        std::stable_sort(
            dashboardGames.begin(), dashboardGames.end(),
            [&](const KlyroGame* lhs, const KlyroGame* rhs)
            {
                if (discoverSort == 1)
                {
                    if (lhs->createdAt != rhs->createdAt)
                        return lhs->createdAt > rhs->createdAt;
                    return lhs->id > rhs->id;
                }
                if (discoverSort == 2)
                {
                    if (lhs->averageRating != rhs->averageRating)
                        return lhs->averageRating > rhs->averageRating;
                    if (lhs->ratingCount != rhs->ratingCount)
                        return lhs->ratingCount > rhs->ratingCount;
                }
                if (lhs->visits != rhs->visits)
                    return lhs->visits > rhs->visits;
                return lhs->name < rhs->name;
            });
        const bool discoverHasFilter =
            !discoverSearch.empty() || discoverGenre != "All";

#ifdef KLYRO_HAS_ULTIMATE_ANTICHEAT
        if (showDeviceConsent && mousePressed)
        {
            const float panelWidth = std::min(660.0f, screenWidth * 0.88f);
            const float panelHeight = 252.0f;
            const float panelX = (screenWidth - panelWidth) * 0.5f;
            const float panelY = (screenHeight - panelHeight) * 0.5f;
            const float buttonY = panelY + 190.0f;
            const float buttonWidth = (panelWidth - 56.0f) * 0.5f;
            const float leftButtonX = panelX + 16.0f;
            const float rightButtonX = leftButtonX + buttonWidth + 24.0f;

            if (mousePosition.x >= leftButtonX &&
                mousePosition.x <= leftButtonX + buttonWidth &&
                mousePosition.y >= buttonY && mousePosition.y <= buttonY + 40.0f)
            {
                deviceConsentDecided = true;
                reportDeviceIdentifier = true;
                showDeviceConsent = false;
                launchGame(pendingGameId, reportDeviceIdentifier);
            }
            else if (mousePosition.x >= rightButtonX &&
                     mousePosition.x <= rightButtonX + buttonWidth &&
                     mousePosition.y >= buttonY && mousePosition.y <= buttonY + 40.0f)
            {
                deviceConsentDecided = true;
                reportDeviceIdentifier = false;
                showDeviceConsent = false;
                launchGame(pendingGameId, reportDeviceIdentifier);
            }
            mousePressed = false;
        }
#endif

        if (!authScreen && homeScreen && reportOpen && mousePressed)
        {
            if (mousePosition.x >= reportInputX &&
                mousePosition.x <= reportInputX + reportInputW &&
                mousePosition.y >= reportInputY &&
                mousePosition.y <= reportInputY + reportInputH)
            {
                pageTextField = 8;
            }
            else if (mousePosition.x >= reportSubmitX &&
                     mousePosition.x <= reportSubmitX + reportButtonW &&
                     mousePosition.y >= reportButtonY &&
                     mousePosition.y <= reportButtonY + reportButtonH)
            {
                submitReport();
            }
            else if (mousePosition.x >= reportCancelX &&
                     mousePosition.x <= reportCancelX + reportButtonW &&
                     mousePosition.y >= reportButtonY &&
                     mousePosition.y <= reportButtonY + reportButtonH)
            {
                reportOpen = false;
                reportReason.clear();
                reportFeedback.clear();
                reportFeedbackIsError = false;
                pageTextField = -1;
            }
            mousePressed = false;
        }

        if (!authScreen && homeScreen && mousePressed)
        {
            if (mousePosition.y >= 12.0f * ui &&
                mousePosition.y <= 54.0f * ui)
            {
                if (mousePosition.x >= avatarButtonX &&
                    mousePosition.x <= avatarButtonX + 40.0f * ui)
                {
                    activePage = 1;
                    pageTextField = -1;
                    requestPageRefresh();
                }
                else if (mousePosition.x >= notificationButtonX &&
                         mousePosition.x <= notificationButtonX + 34.0f * ui)
                {
                    activePage = 2;
                    pageTextField = -1;
                    requestPageRefresh();
                }
                else if (mousePosition.x >= coinButtonX &&
                         mousePosition.x <= coinButtonX + coinButtonWidth)
                {
                    activePage = 5;
                    marketplaceSelected = true;
                    pageTextField = -1;
                    requestPageRefresh();
                }
            }

            for (int i = 0; i < sidebarCount; ++i)
            {
                const float rowY = sidebarRowY(i);
                if (mousePosition.x >= 10.0f * ui &&
                    mousePosition.x <= sidebarWidth - 10.0f * ui &&
                    mousePosition.y >= rowY - 6.0f * ui &&
                    mousePosition.y <= rowY + 32.0f * ui)
                {
                    activePage = sidebarPages[i];
                    pageTextField = -1;
                    if (i == 1)
                        marketplaceSelected = true;
                    else if (i == 8)
                        marketplaceSelected = false;
                    if (activePage == 0)
                        pageStatus.clear();
                    if (activePage == 10)
                        pageStatus.clear();
                    requestPageRefresh();
                }
            }

            const float refreshX = cardStartX + contentWidth - 112.0f;
            if (activePage >= 2 && activePage <= 6 &&
                mousePosition.x >= refreshX && mousePosition.x <= refreshX + 96.0f &&
                mousePosition.y >= 84.0f && mousePosition.y <= 118.0f)
            {
                requestPageRefresh();
            }

            if (activePage == 2)
            {
                const float paneX = cardStartX + 16.0f;
                const float paneWidth = 210.0f;
                const float inputY = screenHeight - 128.0f;
                if (mousePosition.x >= paneX && mousePosition.x <= paneX + paneWidth &&
                    mousePosition.y >= 154.0f && mousePosition.y <= 188.0f)
                {
                    selectedMessageFriend = 0;
                    requestPageRefresh();
                }
                for (size_t i = 0; i < pageFriends.size() && i < 8; ++i)
                {
                    const float rowY = 198.0f + static_cast<float>(i) * 38.0f;
                    if (mousePosition.x >= paneX && mousePosition.x <= paneX + paneWidth &&
                        mousePosition.y >= rowY && mousePosition.y <= rowY + 32.0f)
                    {
                        selectedMessageFriend = pageFriends[i].value("id", 0LL);
                        requestPageRefresh();
                        break;
                    }
                }
                if (mousePosition.x >= cardStartX + 250.0f &&
                    mousePosition.x <= cardStartX + contentWidth - 112.0f &&
                    mousePosition.y >= inputY && mousePosition.y <= inputY + 42.0f)
                    pageTextField = 0;
                else if (mousePosition.x >= cardStartX + contentWidth - 100.0f &&
                         mousePosition.x <= cardStartX + contentWidth - 16.0f &&
                         mousePosition.y >= inputY && mousePosition.y <= inputY + 42.0f &&
                         !messageInput.empty())
                {
                    ApiResult result = api.SendChatMessage(
                        messageInput,
                        selectedMessageFriend == 0 ? "global" : "direct",
                        selectedMessageFriend);
                    if (result.ok)
                    {
                        messageInput.clear();
                        pageTextField = -1;
                        if (readPageList(api.FetchMessages(
                                             selectedMessageFriend == 0 ? "global" : "direct"),
                                         pageMessages, "messages"))
                        {
                            pageStatus = "Message sent";
                            pageStatusIsError = false;
                        }
                        else
                        {
                            pageStatus = "Message sent; " + pageStatus;
                        }
                    }
                    else
                    {
                        pageStatus = result.message;
                        pageStatusIsError = true;
                    }
                    pageTextField = -1;
                }
            }
            else if (activePage == 3)
            {
                const float searchX = cardStartX + 20.0f;
                const float searchY = 154.0f;
                if (mousePosition.x >= searchX && mousePosition.x <= searchX + 268.0f &&
                    mousePosition.y >= searchY && mousePosition.y <= searchY + 36.0f)
                    pageTextField = 1;
                else if (mousePosition.x >= searchX + 278.0f &&
                         mousePosition.x <= searchX + 374.0f &&
                         mousePosition.y >= searchY && mousePosition.y <= searchY + 36.0f)
                {
                    pageStatus.clear();
                    pageStatusIsError = false;
                    readPageList(api.SearchUsers(friendSearch), pageUsers, "users");
                    pageTextField = -1;
                }
                const float leftActionX = cardStartX + 320.0f;
                for (size_t i = 0; i < pageUsers.size() && i < 4; ++i)
                {
                    const float rowY = 226.0f + static_cast<float>(i) * 38.0f;
                    const float searchReportX = cardStartX + 20.0f + 384.0f;
                    if (mousePosition.x >= searchReportX &&
                        mousePosition.x <= searchReportX + 70.0f &&
                        mousePosition.y >= rowY && mousePosition.y <= rowY + 30.0f)
                    {
                        if (pageUsers[i].value("id", 0LL) != api.CurrentUser().id)
                        {
                            reportOpen = true;
                            reportTargetType = "user";
                            reportTargetId = pageUsers[i].value("id", 0LL);
                            const std::string displayName =
                                pageUsers[i].value("displayName", std::string(""));
                            const std::string username =
                                pageUsers[i].value("username", std::string("User"));
                            reportTargetLabel = displayName.empty() ? username : displayName;
                            reportReason.clear();
                            reportFeedback.clear();
                            reportFeedbackIsError = false;
                            pageTextField = 8;
                        }
                        mousePressed = false;
                        break;
                    }
                    if (mousePosition.x >= leftActionX && mousePosition.x <= leftActionX + 78.0f &&
                        mousePosition.y >= rowY && mousePosition.y <= rowY + 30.0f)
                    {
                        if (pageUsers[i].value("id", 0LL) == api.CurrentUser().id)
                            continue;
                        ApiResult result = api.SendFriendRequest(pageUsers[i].value("id", 0LL));
                        if (result.ok)
                        {
                            refreshPage();
                            pageTextField = -1;
                            if (!pageStatusIsError)
                            {
                                pageStatus = result.data.value("status", "Friend request sent");
                                pageStatusIsError = false;
                            }
                        }
                        else
                        {
                            pageStatus = result.message;
                            pageStatusIsError = true;
                        }
                        break;
                    }
                }
                const float friendReportX = cardStartX + contentWidth - 86.0f;
                for (size_t i = 0; i < pageFriends.size() && i < 4; ++i)
                {
                    const float rowY = 184.0f + static_cast<float>(i) * 36.0f;
                    if (mousePosition.x >= friendReportX &&
                        mousePosition.x <= friendReportX + 70.0f &&
                        mousePosition.y >= rowY - 4.0f &&
                        mousePosition.y <= rowY + 22.0f)
                    {
                        reportOpen = true;
                        reportTargetType = "user";
                        reportTargetId = pageFriends[i].value("id", 0LL);
                        const std::string displayName =
                            pageFriends[i].value("displayName", std::string(""));
                        const std::string username =
                            pageFriends[i].value("username", std::string("Friend"));
                        reportTargetLabel = displayName.empty() ? username : displayName;
                        reportReason.clear();
                        reportFeedback.clear();
                        reportFeedbackIsError = false;
                        pageTextField = 8;
                        break;
                    }
                }
                const float requestActionX = cardStartX + contentWidth * 0.91f - 76.0f;
                for (size_t i = 0; i < pageFriendRequests.size() && i < 4; ++i)
                {
                    const float rowY = 378.0f + static_cast<float>(i) * 38.0f;
                    if (mousePosition.x >= requestActionX && mousePosition.x <= requestActionX + 76.0f &&
                        mousePosition.y >= rowY && mousePosition.y <= rowY + 30.0f)
                    {
                        ApiResult result = api.AcceptFriendRequest(
                            pageFriendRequests[i].value("id", 0LL));
                        if (result.ok)
                        {
                            refreshPage();
                            pageTextField = -1;
                            if (!pageStatusIsError)
                            {
                                pageStatus = "Friend request accepted";
                                pageStatusIsError = false;
                            }
                        }
                        else
                        {
                            pageStatus = result.message;
                            pageStatusIsError = true;
                        }
                        break;
                    }
                }
            }
            else if (activePage == 4)
            {
                const glm::vec2 swatchOrigin(cardStartX + contentWidth * 0.56f, 238.0f);
                static const char* colors[] = {"blue", "purple", "green", "red"};
                for (int i = 0; i < 4; ++i)
                {
                    const float x = swatchOrigin.x + i * 58.0f;
                    if (mousePosition.x >= x && mousePosition.x <= x + 42.0f &&
                        mousePosition.y >= swatchOrigin.y && mousePosition.y <= swatchOrigin.y + 42.0f)
                    {
                        ApiResult result = api.UpdateAvatarColor(colors[i]);
                        pageStatus = result.ok ? "Avatar appearance saved" : result.message;
                        pageStatusIsError = !result.ok;
                        break;
                    }
                }
            }
            else if (activePage == 5)
            {
                if (mousePosition.x >= cardStartX + 20.0f &&
                    mousePosition.x <= cardStartX + 142.0f &&
                    mousePosition.y >= 150.0f && mousePosition.y <= 186.0f)
                {
                    marketplaceSelected = false;
                    pageTextField = -1;
                    requestPageRefresh();
                }
                else if (mousePosition.x >= cardStartX + 154.0f &&
                         mousePosition.x <= cardStartX + 286.0f &&
                         mousePosition.y >= 150.0f && mousePosition.y <= 186.0f)
                {
                    marketplaceSelected = true;
                    pageTextField = -1;
                    requestPageRefresh();
                }
                if (marketplaceSelected)
                {
                    const float buyX = cardStartX + contentWidth - 164.0f;
                    for (size_t i = 0; i < pageAssets.size() && i < 7; ++i)
                    {
                        const float rowY = 206.0f + static_cast<float>(i) * 52.0f;
                        if (mousePosition.x >= buyX &&
                            mousePosition.x <= buyX + 144.0f &&
                            mousePosition.y >= rowY && mousePosition.y <= rowY + 36.0f)
                        {
                            bool owned = false;
                            for (const auto& item : pageInventory)
                                owned = owned || item.value("id", 0LL) ==
                                                 pageAssets[i].value("id", 0LL);
                            if (owned)
                            {
                                pageStatus = "You already own this item";
                                pageStatusIsError = false;
                                break;
                            }
                            const long long price =
                                std::max(0LL, pageAssets[i].value("price", 0LL));
                            const long long balance =
                                std::max(0LL, api.CurrentUser().balance);
                            if (balance < price)
                            {
                                pageStatus = "Not enough coins. This item costs " +
                                    std::to_string(price) + " coins and you have " +
                                    std::to_string(balance) + ".";
                                pageStatusIsError = true;
                                break;
                            }
                            ApiResult result = api.PurchaseAsset(pageAssets[i].value("id", 0LL));
                            if (result.ok)
                            {
                                api.FetchMe();
                                refreshPage();
                                pageStatus = "Item purchased";
                                pageStatusIsError = false;
                            }
                            else
                            {
                                pageStatus = result.message;
                                pageStatusIsError = true;
                            }
                            break;
                        }
                    }
                }
            }
            else if (activePage == 6)
            {
                const float formX = cardStartX + contentWidth * 0.57f;
                if (mousePosition.x >= formX && mousePosition.x <= formX + contentWidth * 0.38f &&
                    mousePosition.y >= 178.0f && mousePosition.y <= 216.0f)
                    pageTextField = 2;
                else if (mousePosition.x >= formX && mousePosition.x <= formX + contentWidth * 0.38f &&
                         mousePosition.y >= 233.0f && mousePosition.y <= 271.0f)
                    pageTextField = 3;
                else if (mousePosition.x >= formX && mousePosition.x <= formX + 120.0f &&
                         mousePosition.y >= 290.0f && mousePosition.y <= 330.0f)
                {
                    ApiResult result = api.CreateGroup(groupNameInput, groupDescriptionInput);
                    if (result.ok)
                    {
                        groupNameInput.clear();
                        groupDescriptionInput.clear();
                        refreshPage();
                        if (!pageStatusIsError)
                        {
                            pageStatus = "Group created";
                            pageStatusIsError = false;
                        }
                    }
                    else
                    {
                        pageStatus = result.message;
                        pageStatusIsError = true;
                    }
                    pageTextField = -1;
                }
                const float joinX = cardStartX + contentWidth * 0.42f;
                for (size_t i = 0; i < pageGroups.size() && i < 7; ++i)
                {
                    const float rowY = 194.0f + static_cast<float>(i) * 52.0f;
                    if (mousePosition.x >= joinX && mousePosition.x <= joinX + 82.0f &&
                        mousePosition.y >= rowY && mousePosition.y <= rowY + 36.0f)
                    {
                        ApiResult result = api.JoinGroup(pageGroups[i].value("id", 0LL));
                        refreshPage();
                        pageTextField = -1;
                        if (result.ok && !pageStatusIsError)
                            pageStatus = result.message;
                        else if (!result.ok)
                        {
                            pageStatus = result.message;
                            pageStatusIsError = true;
                        }
                        break;
                    }
                }
            }
            else if (activePage == 10)
            {
                studioDraggingPart = false;
                pageTextField = -1;
                const float buttonY = studioToolbarY;
                const float buttonHeight = 34.0f;
                const float toolbarWidth =
                    studioToolbarButtonWidth * 8.0f + studioToolbarGap * 7.0f;
                if (mousePosition.y >= buttonY &&
                    mousePosition.y <= buttonY + buttonHeight &&
                    mousePosition.x >= studioToolbarX &&
                    mousePosition.x <= studioToolbarX + toolbarWidth)
                {
                    const int buttonIndex = std::clamp(
                        static_cast<int>((mousePosition.x - studioToolbarX) /
                            (studioToolbarButtonWidth + studioToolbarGap)),
                        0, 7);
                    if (buttonIndex == 0)
                    {
                        if (studioProject.parts.size() >= 256)
                        {
                            pageStatus = "Project has reached the 256-part limit";
                            pageStatusIsError = true;
                        }
                        else
                        {
                            size_t partNumber = studioProject.parts.size() + 1;
                            std::string name;
                            do
                            {
                                name = "Part" + std::to_string(partNumber++);
                            }
                            while (std::any_of(
                                studioProject.parts.begin(), studioProject.parts.end(),
                                [&](const StudioPart& part) { return part.name == name; }));
                            studioProject.parts.push_back({
                                name, {0.0f, 0.5f, 0.0f}, {2.0f, 1.0f, 2.0f},
                                glm::vec3(0.0f), {0.25f, 0.72f, 0.48f},
                            });
                            studioSelectedPart =
                                static_cast<int>(studioProject.parts.size()) - 1;
                            studioExplorerScroll = std::max(
                                0, static_cast<int>(studioProject.parts.size()) - 4);
                            pageStatus = "Added " + name;
                            pageStatusIsError = false;
                        }
                    }
                    else if (buttonIndex == 1)
                    {
                        if (studioSelectedPart >= 0 &&
                            static_cast<size_t>(studioSelectedPart) <
                                studioProject.parts.size())
                        {
                            studioProject.parts.erase(
                                studioProject.parts.begin() + studioSelectedPart);
                            studioSelectedPart = studioProject.parts.empty()
                                ? -1
                                : std::min(studioSelectedPart,
                                    static_cast<int>(studioProject.parts.size()) - 1);
                            studioExplorerScroll = std::clamp(
                                studioExplorerScroll, 0,
                                std::max(0, static_cast<int>(
                                    studioProject.parts.size()) - 4));
                            pageStatus = "Scene part deleted";
                            pageStatusIsError = false;
                        }
                    }
                    else if (buttonIndex == 2)
                    {
                        std::string error;
                        if (SaveStudioProjectLocally(studioProject, error))
                        {
                            pageStatus = "Project saved in Documents/KlyroStudio";
                            pageStatusIsError = false;
                        }
                        else
                        {
                            pageStatus = error;
                            pageStatusIsError = true;
                        }
                    }
                    else if (buttonIndex == 3)
                    {
                        StudioProject loadedProject;
                        std::string error;
                        if (LoadStudioProjectLocally(
                                studioProject.name, loadedProject, error))
                        {
                            loadedProject.publishedGameId =
                                studioProject.publishedGameId;
                            studioProject = std::move(loadedProject);
                            studioSelectedPart =
                                studioProject.parts.empty() ? -1 : 0;
                            studioExplorerScroll = 0;
                            studioScriptScroll = 0;
                            studioScriptOutput.clear();
                            pageStatus = "Local project loaded";
                            pageStatusIsError = false;
                        }
                        else
                        {
                            pageStatus = error;
                            pageStatusIsError = true;
                        }
                    }
                    else if (buttonIndex == 4)
                    {
                        if (studioProject.publishedGameId <= 0)
                        {
                            pageStatus = "Load a published Studio game before loading from the server";
                            pageStatusIsError = true;
                        }
                        else
                        {
                            const ApiResult loadResult =
                                api.FetchGameProject(studioProject.publishedGameId);
                            StudioProject loadedProject;
                            std::string error;
                            if (!loadResult.ok)
                            {
                                pageStatus = loadResult.message;
                                pageStatusIsError = true;
                            }
                            else if (!loadResult.data.is_object() ||
                                     !loadResult.data.contains("project") ||
                                     !StudioProject::FromJson(
                                         loadResult.data["project"], loadedProject, error))
                            {
                                pageStatus = error.empty()
                                    ? "The server returned invalid Studio project data"
                                    : "The server returned an invalid Studio project: " + error;
                                pageStatusIsError = true;
                            }
                            else
                            {
                                loadedProject.publishedGameId =
                                    studioProject.publishedGameId;
                                studioProject = std::move(loadedProject);
                                studioSelectedPart =
                                    studioProject.parts.empty() ? -1 : 0;
                                studioExplorerScroll = 0;
                                studioScriptScroll = 0;
                                studioScriptOutput.clear();
                                pageStatus = "Server project loaded";
                                pageStatusIsError = false;
                            }
                        }
                    }
                    else if (buttonIndex == 5)
                    {
                        publishStudioProject();
                    }
                    else if (buttonIndex == 6)
                    {
                        StudioProject testProject = studioProject;
                        const KlyroScriptResult result = RunKlyroScript(testProject);
                        studioScriptOutput = result.output;
                        pageStatus = result.ok ? "KlyroScript ran successfully" :
                            "KlyroScript error: " + result.error;
                        pageStatusIsError = !result.ok;
                    }
                    else if (studioProject.publishedGameId > 0)
                    {
                        if (publishStudioProject())
                            launchGame(studioProject.publishedGameId, false);
                    }
                    else
                    {
                        StudioProject testProject = studioProject;
                        KlyroScriptRuntime scriptRuntime;
                        const KlyroScriptResult result =
                            RunKlyroScript(testProject, &scriptRuntime);
                        studioScriptOutput = result.output;
                        if (!result.ok)
                        {
                            pageStatus = "KlyroScript error: " + result.error;
                            pageStatusIsError = true;
                        }
                        else
                        {
                            activeGameId = 0;
                            activeGameGenre = "Studio";
                            activeStudioProject = std::move(testProject);
                            activeStudioScriptRuntime = std::move(scriptRuntime);
                            activeStudioScript = true;
                            enterGame(buildStudioWorld(activeStudioProject));
                            character.SetShirtColor(
                                AvatarColor(api.CurrentUser().avatarColor));
                        }
                    }
                }
                else if (mousePosition.x >= cardStartX + 156.0f &&
                         mousePosition.x <= cardStartX + contentWidth &&
                         mousePosition.y >= 84.0f && mousePosition.y <= 118.0f)
                {
                    pageTextField = 6;
                }
                else if (mousePosition.x >= studioScriptX &&
                         mousePosition.x <= studioScriptX + studioScriptWidth &&
                         mousePosition.y >= studioScriptY &&
                         mousePosition.y <= studioScriptY + studioScriptHeight)
                {
                    pageTextField = 7;
                }
                else if (mousePosition.x >= studioViewportX &&
                         mousePosition.x <= studioViewportX + studioViewportWidth &&
                         mousePosition.y >= studioViewportY &&
                         mousePosition.y <= studioViewportY + studioViewportHeight)
                {
                    const float pixelsPerUnit = std::min(
                        studioViewportWidth / 50.0f,
                        studioViewportHeight / 30.0f);
                    studioSelectedPart = -1;
                    for (int i = static_cast<int>(studioProject.parts.size()) - 1;
                         i >= 0; --i)
                    {
                        const StudioPart& part =
                            studioProject.parts[static_cast<size_t>(i)];
                        const float centerX = studioViewportX +
                            studioViewportWidth * 0.5f +
                            part.position.x * pixelsPerUnit;
                        const float centerY = studioViewportY +
                            studioViewportHeight * 0.5f -
                            part.position.z * pixelsPerUnit;
                        if (std::abs(mousePosition.x - centerX) <=
                                part.size.x * pixelsPerUnit * 0.5f &&
                            std::abs(mousePosition.y - centerY) <=
                                part.size.z * pixelsPerUnit * 0.5f)
                        {
                            studioSelectedPart = i;
                            studioDraggingPart = true;
                            break;
                        }
                    }
                }
                else if (mousePosition.x >= studioRightX &&
                         mousePosition.x <= studioRightX + studioRightWidth &&
                         mousePosition.y >= studioViewportY + 27.0f &&
                         mousePosition.y <= studioViewportY + 99.0f)
                {
                    const int row = static_cast<int>(
                        (mousePosition.y - (studioViewportY + 27.0f)) / 18.0f);
                    const int partIndex = studioExplorerScroll + row;
                    if (row >= 0 &&
                        static_cast<size_t>(partIndex) < studioProject.parts.size())
                        studioSelectedPart = partIndex;
                }
                else if (studioSelectedPart >= 0 &&
                         static_cast<size_t>(studioSelectedPart) <
                             studioProject.parts.size())
                {
                    StudioPart& part =
                        studioProject.parts[static_cast<size_t>(studioSelectedPart)];
                    const float controlsX = studioRightX + 8.0f;
                    const float controlWidth =
                        (studioRightWidth - 16.0f) / 6.0f;
                    auto adjustVector = [&](float rowY, glm::vec3& value,
                                            float step, float minimum, float maximum)
                    {
                        if (mousePosition.y < rowY ||
                            mousePosition.y > rowY + 24.0f ||
                            mousePosition.x < controlsX ||
                            mousePosition.x > controlsX + controlWidth * 6.0f)
                            return false;
                        const int control = std::clamp(
                            static_cast<int>((mousePosition.x - controlsX) /
                                controlWidth), 0, 5);
                        const int axis = control / 2;
                        const float direction = control % 2 == 0 ? -1.0f : 1.0f;
                        value[axis] = std::clamp(
                            value[axis] + direction * step, minimum, maximum);
                        return true;
                    };
                    if (!adjustVector(337.0f, part.position, 1.0f,
                                     -10000.0f, 10000.0f) &&
                        !adjustVector(375.0f, part.size, 0.25f,
                                     0.1f, 1000.0f) &&
                        !adjustVector(451.0f, part.color, 0.1f, 0.0f, 1.0f))
                    {
                        if (mousePosition.y >= 413.0f &&
                            mousePosition.y <= 437.0f &&
                            mousePosition.x >= controlsX &&
                            mousePosition.x <= controlsX + studioRightWidth - 16.0f)
                        {
                            part.rotation.y += mousePosition.x <
                                controlsX + (studioRightWidth - 16.0f) * 0.5f
                                ? -15.0f : 15.0f;
                            if (part.rotation.y > 360.0f)
                                part.rotation.y -= 360.0f;
                            if (part.rotation.y < -360.0f)
                                part.rotation.y += 360.0f;
                        }
                    }
                }
            }
            else if (activePage == 9)
            {
                const float formX = cardStartX + 24.0f;
                const float formWidth = contentWidth - 48.0f;
                const float tabY = 146.0f;
                const float tabWidth = 142.0f;
                if (mousePosition.y >= tabY && mousePosition.y <= tabY + 36.0f &&
                    mousePosition.x >= formX && mousePosition.x <= formX + tabWidth)
                {
                    showMyGames = false;
                    customGameEditor = false;
                    pageTextField = -1;
                    pendingDeleteGameId = 0;
                }
                else if (mousePosition.y >= tabY && mousePosition.y <= tabY + 36.0f &&
                         mousePosition.x >= formX + tabWidth + 10.0f &&
                         mousePosition.x <= formX + tabWidth * 2.0f + 10.0f)
                {
                    showMyGames = true;
                    pageTextField = -1;
                    pendingDeleteGameId = 0;
                    const ApiResult gamesResult = api.FetchGames();
                    gameCatalogError = gamesResult.ok ? "" : gamesResult.message;
                    if (!gamesResult.ok)
                    {
                        pageStatus = gamesResult.message;
                        pageStatusIsError = true;
                    }
                }
                else if (showMyGames)
                {
                    size_t ownedIndex = 0;
                    for (const KlyroGame& game : api.Games())
                    {
                        if (game.ownerId != api.CurrentUser().id)
                            continue;
                        if (ownedIndex >= 5)
                            break;
                        const float rowY = 204.0f + static_cast<float>(ownedIndex) * 46.0f;
                        const float editX = formX + formWidth - 312.0f;
                        const float confirmX = formX + formWidth - 210.0f;
                        const float cancelX = formX + formWidth - 106.0f;
                        if (game.genre == "Studio" &&
                            mousePosition.y >= rowY && mousePosition.y <= rowY + 36.0f &&
                            mousePosition.x >= editX && mousePosition.x <= editX + 96.0f)
                        {
                            const ApiResult loadResult = api.FetchGameProject(game.id);
                            StudioProject loadedProject;
                            std::string error;
                            if (!loadResult.ok)
                            {
                                pageStatus = loadResult.message;
                                pageStatusIsError = true;
                            }
                            else if (!loadResult.data.is_object() ||
                                     !loadResult.data.contains("project") ||
                                     !StudioProject::FromJson(
                                         loadResult.data["project"], loadedProject, error))
                            {
                                pageStatus = error.empty()
                                    ? "The server returned invalid Studio project data"
                                    : "The server returned an invalid Studio project: " + error;
                                pageStatusIsError = true;
                            }
                            else
                            {
                                loadedProject.publishedGameId = game.id;
                                studioProject = std::move(loadedProject);
                                studioSelectedPart =
                                    studioProject.parts.empty() ? -1 : 0;
                                studioExplorerScroll = 0;
                                studioScriptScroll = 0;
                                studioScriptOutput.clear();
                                activePage = 10;
                                pageTextField = -1;
                                pageStatus = "Studio project loaded";
                                pageStatusIsError = false;
                            }
                            break;
                        }
                        if (mousePosition.y >= rowY && mousePosition.y <= rowY + 36.0f &&
                            pendingDeleteGameId == game.id &&
                            mousePosition.x >= cancelX && mousePosition.x <= cancelX + 96.0f)
                        {
                            pendingDeleteGameId = 0;
                            break;
                        }
                        if (mousePosition.y >= rowY && mousePosition.y <= rowY + 36.0f &&
                            pendingDeleteGameId == game.id &&
                            mousePosition.x >= confirmX && mousePosition.x <= confirmX + 96.0f)
                        {
                            const ApiResult deleteResult = api.DeleteGame(game.id);
                            if (!deleteResult.ok)
                            {
                                pageStatus = deleteResult.message;
                                pageStatusIsError = true;
                            }
                            else
                            {
                                pendingDeleteGameId = 0;
                                const ApiResult gamesResult = api.FetchGames();
                                gameCatalogError = gamesResult.ok ? "" : gamesResult.message;
                                pageStatus = gamesResult.ok
                                    ? "Game deleted"
                                    : "Game deleted, but the catalog could not be refreshed: " +
                                          gamesResult.message;
                                pageStatusIsError = !gamesResult.ok;
                            }
                            break;
                        }
                        if (mousePosition.y >= rowY && mousePosition.y <= rowY + 36.0f &&
                            mousePosition.x >= cancelX && mousePosition.x <= cancelX + 96.0f)
                        {
                            pendingDeleteGameId = game.id;
                            break;
                        }
                        ++ownedIndex;
                    }
                }
                else if (!customGameEditor)
                {
                    const float choiceX = formX;
                    const float choiceWidth = std::min(formWidth, 520.0f);
                    if (mousePosition.x >= choiceX &&
                        mousePosition.x <= choiceX + choiceWidth &&
                        mousePosition.y >= 198.0f && mousePosition.y <= 248.0f)
                    {
                        customGameEditor = true;
                    }
                    else if (mousePosition.x >= choiceX &&
                             mousePosition.x <= choiceX + choiceWidth &&
                             mousePosition.y >= 270.0f && mousePosition.y <= 318.0f)
                    {
                        publishGame("Platformer Adventure",
                                    "Jump across floating platforms and reach the finish.",
                                    "Platformer");
                    }
                    else if (mousePosition.x >= choiceX &&
                             mousePosition.x <= choiceX + choiceWidth &&
                             mousePosition.y >= 330.0f && mousePosition.y <= 378.0f)
                    {
                        publishGame("Block Builder",
                                    "Explore a block-built landscape. Press E to break blocks and Q to place them.",
                                    "Block Sandbox");
                    }
                }
                else if (mousePosition.x >= formX &&
                         mousePosition.x <= formX + 92.0f &&
                         mousePosition.y >= 380.0f && mousePosition.y <= 422.0f)
                {
                    customGameEditor = false;
                    pageTextField = -1;
                }
                else if (mousePosition.x >= formX &&
                         mousePosition.x <= formX + formWidth &&
                         mousePosition.y >= 214.0f && mousePosition.y <= 256.0f)
                    pageTextField = 4;
                else if (mousePosition.x >= formX &&
                         mousePosition.x <= formX + formWidth &&
                         mousePosition.y >= 274.0f && mousePosition.y <= 350.0f)
                    pageTextField = 5;
                else if (mousePosition.x >= formX + 110.0f &&
                         mousePosition.x <= formX + 260.0f &&
                         mousePosition.y >= 380.0f && mousePosition.y <= 422.0f)
                {
                    if (gameNameInput.empty())
                    {
                        pageStatus = "Enter a game name before publishing";
                        pageStatusIsError = true;
                    }
                    else if (publishGame(gameNameInput, gameDescriptionInput, "Custom"))
                    {
                        gameNameInput.clear();
                        gameDescriptionInput.clear();
                        pageTextField = -1;
                    }
                    else
                    {
                        pageTextField = -1;
                    }
                }
                else if (mousePosition.x >= formX + 274.0f &&
                         mousePosition.x <= formX + 424.0f &&
                         mousePosition.y >= 380.0f && mousePosition.y <= 422.0f)
                {
                    studioProject = CreateDefaultStudioProject();
                    if (!gameNameInput.empty())
                        studioProject.name = gameNameInput;
                    studioProject.description = gameDescriptionInput;
                    studioSelectedPart = 0;
                    studioExplorerScroll = 0;
                    studioScriptScroll = 0;
                    studioScriptOutput.clear();
                    activePage = 10;
                    pageTextField = -1;
                    pageStatus.clear();
                }
                else
                {
                    pageTextField = -1;
                    if (showMyGames)
                    {
                        pendingDeleteGameId = 0;
                    }
                }
            }

            if (activePage == 1)
            {
                float logoutY = screenHeight - 92.0f;
                if (mousePosition.x >= cardStartX &&
                    mousePosition.x <= cardStartX + 180.0f &&
                    mousePosition.y >= logoutY &&
                    mousePosition.y <= logoutY + 40.0f)
                {
                    const ApiResult logoutResult = api.Logout();
                    api.ClearSession();
                    std::string deleteError;
                    const bool tokenRemoved = DeleteAuthSessionToken(deleteError);
                    if (!tokenRemoved)
                        std::cerr << deleteError << "\n";
                    authScreen = true;
                    homeScreen = true;
                    loginPassword.clear();
                    myGameRatings.clear();
                    reportOpen = false;
                    reportTargetId = 0;
                    reportTargetType.clear();
                    reportTargetLabel.clear();
                    reportReason.clear();
                    reportFeedback.clear();
                    reportFeedbackIsError = false;
#ifdef KLYRO_HAS_ULTIMATE_ANTICHEAT
                    showDeviceConsent = false;
                    deviceConsentDecided = false;
                    reportDeviceIdentifier = false;
                    pendingGameId = 0;
#endif
                    authStatus = !tokenRemoved ? "Could not remove saved sign-in" :
                        logoutResult.ok ? "Signed out" : "Signed out on this device";
                    authStatusIsError = !tokenRemoved || !logoutResult.ok;
                }
            }

            const float quitHitY = screenHeight - 56.0f * ui;
            if (mousePosition.x >= 10.0f * ui &&
                mousePosition.x <= sidebarWidth - 10.0f * ui &&
                mousePosition.y >= quitHitY &&
                mousePosition.y <= quitHitY + 38.0f * ui)
            {
                window.Close();
            }

            if (activePage == 0)
            {
                long long clickedGameId = 0;
                bool discoverControlClicked = false;
                const bool inDiscoverControls =
                    mousePosition.y >= discoverControlsY &&
                    mousePosition.y <= discoverControlsY + discoverControlsH;
                if (inDiscoverControls &&
                    mousePosition.x >= discoverSearchX &&
                    mousePosition.x <= discoverSearchX + discoverSearchW)
                {
                    pageTextField = 9;
                    discoverControlClicked = true;
                }
                else if (inDiscoverControls &&
                         mousePosition.x >= discoverGenreX &&
                         mousePosition.x <= discoverGenreX + discoverGenreW)
                {
                    pageTextField = -1;
                    size_t nextGenre = 0;
                    for (size_t i = 0; i < discoverGenres.size(); ++i)
                    {
                        if (discoverGenres[i] == discoverGenre)
                        {
                            nextGenre = (i + 1) % discoverGenres.size();
                            break;
                        }
                    }
                    discoverGenre = discoverGenres[nextGenre];
                    discoverControlClicked = true;
                }
                else if (inDiscoverControls)
                {
                    for (int i = 0; i < 3; ++i)
                    {
                        const float sortButtonX = discoverSortX + discoverSortOffsets[i];
                        if (mousePosition.x >= sortButtonX &&
                            mousePosition.x <= sortButtonX + discoverSortWidths[i])
                        {
                            discoverSort = i;
                            pageTextField = -1;
                            discoverControlClicked = true;
                            break;
                        }
                    }
                }
                if (!discoverControlClicked)
                {
                    if (!dashboardGames.empty() &&
                        mousePosition.x >= discoverHeroPlayX &&
                        mousePosition.x <= discoverHeroPlayX + discoverHeroPlayW &&
                        mousePosition.y >= discoverHeroPlayY &&
                        mousePosition.y <= discoverHeroPlayY + discoverHeroPlayH)
                    {
                        clickedGameId = dashboardGames.front()->id;
                    }
                    else
                    {
                        const size_t visibleCount = std::min(
                            static_cast<size_t>(discoverCapacity), dashboardGames.size());
                        for (size_t i = 0; i < visibleCount; ++i)
                        {
                            const int column = static_cast<int>(i) % discoverColumns;
                            const int row = static_cast<int>(i) / discoverColumns;
                            const float x = cardStartX +
                                static_cast<float>(column) * (discoverCardWidth + discoverGap);
                            const float y = discoverGridY +
                                static_cast<float>(row) * (discoverCardHeight + discoverGap);
                            if (mousePosition.x >= x &&
                                mousePosition.x <= x + discoverCardWidth &&
                                mousePosition.y >= y &&
                                mousePosition.y <= y + discoverCardHeight)
                            {
                                clickedGameId = dashboardGames[i]->id;
                                break;
                            }
                        }
                    }
                    if (clickedGameId <= 0)
                        pageTextField = -1;
                }
                if (clickedGameId > 0)
                {
#ifdef KLYRO_HAS_ULTIMATE_ANTICHEAT
                    if (!deviceConsentDecided)
                    {
                        pendingGameId = clickedGameId;
                        showDeviceConsent = true;
                    }
                    else
                    {
                        launchGame(clickedGameId, reportDeviceIdentifier);
                    }
#else
                    launchGame(clickedGameId, false);
#endif
                    mousePressed = false;
                }
            }
        }

        if (activePage == 10 && homeScreen && mouseDown && !mousePressed &&
            studioDraggingPart && studioSelectedPart >= 0 &&
            static_cast<size_t>(studioSelectedPart) < studioProject.parts.size())
        {
            const float pixelsPerUnit = std::min(
                studioViewportWidth / 50.0f,
                studioViewportHeight / 30.0f);
            StudioPart& part =
                studioProject.parts[static_cast<size_t>(studioSelectedPart)];
            part.position.x = std::clamp(
                part.position.x + mouseDelta.x / pixelsPerUnit,
                -10000.0f, 10000.0f);
            part.position.z = std::clamp(
                part.position.z - mouseDelta.y / pixelsPerUnit,
                -10000.0f, 10000.0f);
        }
        if (!mouseDown)
            studioDraggingPart = false;

        // --- Pass 1: draw the world from the sun's point of view (depth only) ---
        glm::mat4 lightSpace = sunShadow.Update(player.position, sunDirection);
        const float headAlpha = glm::smoothstep(
            0.2f, 1.25f, player.camera.CurrentZoomDistance());

        shadowShader.Bind();
        shadowShader.SetMat4("lightSpaceMatrix", lightSpace);
        sunShadow.BeginPass();
        for (const WorldBlock& block : gameBlocks)
        {
            shadowShader.SetMat4("model", BlockMatrix(block));
            cube->Draw();
        }
        for (const auto& entry : remoteAvatars)
            entry.second.character.DrawDepth(
                shadowShader, *cube, entry.second.position, headAlpha);
        if (!homeScreen)
        {
            character.DrawDepth(shadowShader, *cube, player.position, headAlpha);
        }
        sunShadow.EndPass(screenWidth, screenHeight);

        // --- Pass 2: the sky first, then the world on top ---
        glm::mat4 view = player.camera.GetView();
        glm::mat4 projection = player.camera.GetProjection(window.GetAspect());

        glClearColor(sky.horizonColor.r, sky.horizonColor.g, sky.horizonColor.b, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);

        sky.Draw(view, projection, sunDirection, static_cast<float>(now));

        shader.Bind();
        shader.SetMat4("view", view);
        shader.SetMat4("projection", projection);
        shader.SetVec3("viewPos", player.camera.position);
        shader.SetVec3("lightDir", sunDirection);
        shader.SetVec3("sunColor", sky.sunColor);
        shader.SetVec3("skyColor", ambientSky);
        shader.SetVec3("groundColor", groundBounce);
        shader.SetVec3("fogColor", sky.horizonColor);
        shader.SetFloat("fogDensity", fogDensity);
        shader.SetFloat("fill", 0.0f);               // no extra self-lighting for the world

        shader.SetMat4("lightSpaceMatrix", lightSpace);
        shader.SetInt("shadowMap", 3);
        sunShadow.BindTexture(3);

        // Ground
        groundMaterial.Apply(shader);
        shader.SetMat4("model", glm::mat4(1.0f));
        ground->Draw();

        for (const WorldBlock& block : gameBlocks)
        {
            Material material;
            material.color = block.color;
            material.specStrength = 0.03f;
            material.shininess = 12.0f;
            material.Apply(shader);
            shader.SetMat4("model", BlockMatrix(block));
            cube->Draw();
        }

        for (const auto& entry : remoteAvatars)
            entry.second.character.Draw(
                shader, *cube, entry.second.position, headAlpha);
        if (!homeScreen)
        {
            character.Draw(shader, *cube, player.position, headAlpha);
        }

        // --- The in-game overlay, on top of everything ---
        hud.SetVerticalOffset(homeScreen ? chromeHeight : 0.0f);
        hud.Begin(screenWidth, screenHeight);
        if (gameLaunchPending)
        {
            std::string loadingName;
            std::string loadingStage;
            {
                std::lock_guard<std::mutex> lock(gameLaunchMutex);
                loadingName = gameLaunchName.empty() ? "Game" : gameLaunchName;
                loadingStage = gameLaunchStage;
            }

            const float uiScale = static_cast<float>(screenHeight) / 720.0f;
            const float cardW = std::min(560.0f * uiScale,
                                         static_cast<float>(screenWidth) - 48.0f * uiScale);
            const float cardH = 224.0f * uiScale;
            const float cardX = static_cast<float>(screenWidth) * 0.5f - cardW * 0.5f;
            const float cardY = static_cast<float>(screenHeight) * 0.5f - cardH * 0.5f;

            // Dim the whole window, then center a clean loading card.
            hud.Rect(0.0f, 0.0f, static_cast<float>(screenWidth),
                     static_cast<float>(screenHeight), ui::bg, 0.94f);
            hud.Rect(cardX - 80.0f * uiScale, cardY - 120.0f * uiScale,
                     cardW + 160.0f * uiScale, cardH + 240.0f * uiScale,
                     ui::accent, 0.05f, (cardW + 160.0f * uiScale) * 0.5f);
            hud.Rect(cardX - 8.0f * uiScale, cardY + 10.0f * uiScale,
                     cardW + 16.0f * uiScale, cardH, glm::vec3(0.0f), 0.35f,
                     24.0f * uiScale);
            ui::Card(hud, cardX, cardY, cardW, cardH, ui::surface, 18.0f * uiScale);

            hud.Rect(cardX + 28.0f * uiScale, cardY + 24.0f * uiScale,
                     34.0f * uiScale, 34.0f * uiScale, ui::accent, 1.0f,
                     10.0f * uiScale);
            hud.DrawTextCentered("K", cardX + 45.0f * uiScale, cardY + 30.0f * uiScale,
                                 20.0f * uiScale, glm::vec3(1.0f));
            hud.DrawText("Klyro", cardX + 72.0f * uiScale, cardY + 31.0f * uiScale,
                         16.0f * uiScale, ui::textSoft);
            ui::Badge(hud, "Loading", cardX + cardW - 28.0f * uiScale -
                      (hud.TextWidth("Loading", 10.0f * uiScale) + 18.0f * uiScale),
                      cardY + 32.0f * uiScale, ui::surfaceRaised, ui::muted,
                      10.0f * uiScale, 18.0f * uiScale, 9.0f * uiScale);
            const float pulse = 0.70f + 0.30f * std::sin(static_cast<float>(now) * 4.5f);
            hud.Rect(cardX + cardW - 40.0f * uiScale, cardY + 36.0f * uiScale,
                     10.0f * uiScale, 10.0f * uiScale, ui::accent, pulse,
                     5.0f * uiScale);

            std::string displayName = loadingName;
            if (displayName.size() > 42)
                displayName = displayName.substr(0, 39) + "...";
            hud.DrawText(displayName, cardX + 30.0f * uiScale,
                         cardY + 78.0f * uiScale, 23.0f * uiScale, ui::text);
            std::string stage = loadingStage.empty() ? "Starting game..." : loadingStage;
            if (stage.size() > 70)
                stage = stage.substr(0, 67) + "...";
            hud.DrawText(stage, cardX + 30.0f * uiScale,
                         cardY + 112.0f * uiScale, 13.0f * uiScale, ui::muted);

            float progress = 0.15f;
            if (loadingStage.find("Loading Studio") != std::string::npos)
                progress = 0.30f;
            else if (loadingStage.find("Joining") != std::string::npos)
                progress = 0.62f;
            else if (loadingStage.find("anti-cheat") != std::string::npos)
                progress = 0.88f;

            const float barW = cardW - 60.0f * uiScale;
            const float barX = cardX + 30.0f * uiScale;
            const float barY = cardY + cardH - 52.0f * uiScale;
            hud.Rect(barX, barY, barW, 8.0f * uiScale, ui::surfaceRaised,
                     1.0f, 4.0f * uiScale);
            hud.Rect(barX, barY, std::max(8.0f * uiScale, barW * progress),
                     8.0f * uiScale, ui::accent, 1.0f, 4.0f * uiScale);
        }
        if (!homeScreen)
        {
            const float uiScale = static_cast<float>(screenHeight) / 720.0f;
            if (blockSandboxMode)
            {
                const std::string hint = "E: Break block    Q: Place block";
                const float hintW = hud.TextWidth(hint, 13.0f * uiScale) + 28.0f * uiScale;
                const float hintX = static_cast<float>(screenWidth) * 0.5f - hintW * 0.5f;
                hud.Rect(hintX, screenHeight - 46.0f * uiScale,
                         hintW, 30.0f * uiScale, glm::vec3(0.025f, 0.032f, 0.045f),
                         0.62f, 15.0f * uiScale);
                hud.DrawText(hint, hintX + 14.0f * uiScale, screenHeight - 38.0f * uiScale,
                             13.0f * uiScale, ui::textSoft);
            }

            // Health glass panel, bottom-left.
            const float healthX = 36.0f * uiScale;
            const float healthY = screenHeight - 46.0f * uiScale;
            const float healthW = 220.0f * uiScale;
            const float healthH = 12.0f * uiScale;
            hud.Rect(22.0f * uiScale, healthY - 34.0f * uiScale,
                     healthW + 28.0f * uiScale, 56.0f * uiScale,
                     glm::vec3(0.025f, 0.032f, 0.045f), 0.62f, 14.0f * uiScale);
            hud.DrawText("Health", healthX, healthY - 25.0f * uiScale,
                         12.0f * uiScale, ui::textSoft);
            const std::string healthValue = std::to_string(combatState.Health());
            hud.DrawText(healthValue,
                         healthX + healthW - hud.TextWidth(healthValue, 12.0f * uiScale),
                         healthY - 25.0f * uiScale, 12.0f * uiScale, ui::text);
            const float healthRatio =
                static_cast<float>(combatState.Health()) / CombatState::MaxHealth;
            const glm::vec3 healthColor = healthRatio <= 0.25f ? ui::danger : ui::success;
            hud.Rect(healthX, healthY, healthW, healthH, ui::surfaceRaised,
                     1.0f, 6.0f * uiScale);
            if (healthRatio > 0.0f)
                hud.Rect(healthX, healthY, std::max(6.0f * uiScale, healthW * healthRatio),
                         healthH, healthColor, 1.0f, 6.0f * uiScale);

            // Minimap glass card, top-right, under the window chrome.
            const float mapSize = 150.0f * uiScale;
            const float mapX = static_cast<float>(screenWidth) - mapSize - 24.0f * uiScale;
            const float mapY = chromeHeight + 12.0f * uiScale;
            const float mapCenterX = mapX + mapSize * 0.5f;
            const float mapCenterY = mapY + mapSize * 0.5f;
            hud.Rect(mapX, mapY, mapSize, mapSize, ui::borderSoft, 0.85f,
                     14.0f * uiScale);
            hud.Rect(mapX + 1.0f * uiScale, mapY + 1.0f * uiScale,
                     mapSize - 2.0f * uiScale, mapSize - 2.0f * uiScale,
                     glm::vec3(0.045f, 0.056f, 0.078f), 0.90f, 13.0f * uiScale);
            hud.Rect(mapX + 8.0f * uiScale, mapY + 8.0f * uiScale,
                     mapSize - 16.0f * uiScale, mapSize - 16.0f * uiScale,
                     ui::field, 0.80f, 9.0f * uiScale);

            const float minimapScale = 4.0f * uiScale;
            const float mapInset = 11.0f * uiScale;
            const float mapLeft = mapX + mapInset;
            const float mapTop = mapY + mapInset;
            const float mapRight = mapX + mapSize - mapInset;
            const float mapBottom = mapY + mapSize - mapInset;
            const float mapLimit = mapSize * 0.5f - mapInset - 2.0f * uiScale;
            for (const WorldBlock& block : gameBlocks)
            {
                float left = mapCenterX +
                    (block.position.x - block.size.x * 0.5f - player.position.x) * minimapScale;
                float right = mapCenterX +
                    (block.position.x + block.size.x * 0.5f - player.position.x) * minimapScale;
                float top = mapCenterY +
                    (block.position.z - block.size.z * 0.5f - player.position.z) * minimapScale;
                float bottom = mapCenterY +
                    (block.position.z + block.size.z * 0.5f - player.position.z) * minimapScale;
                if (right < mapLeft || left > mapRight || bottom < mapTop ||
                    top > mapBottom)
                    continue;
                left = std::max(left, mapLeft);
                right = std::min(right, mapRight);
                top = std::max(top, mapTop);
                bottom = std::min(bottom, mapBottom);
                if (right - left < uiScale || bottom - top < uiScale)
                    continue;
                hud.Rect(left, top, right - left, bottom - top, block.color, 0.95f);
            }
            for (const auto& entry : remoteAvatars)
            {
                glm::vec2 offset(
                    (entry.second.position.x - player.position.x) * minimapScale,
                    (entry.second.position.z - player.position.z) * minimapScale);
                const float distance = glm::length(offset);
                if (distance > mapLimit)
                    offset *= mapLimit / distance;
                hud.Rect(mapCenterX + offset.x - 3.0f * uiScale,
                         mapCenterY + offset.y - 3.0f * uiScale,
                         6.0f * uiScale, 6.0f * uiScale, ui::danger, 1.0f,
                         3.0f * uiScale);
            }
            const glm::vec3 forward = player.camera.Forward();
            glm::vec2 heading(forward.x, forward.z);
            if (glm::length(heading) < 0.0001f)
                heading = glm::vec2(0.0f, -1.0f);
            else
                heading = glm::normalize(heading);
            const glm::vec2 side(-heading.y, heading.x);
            const glm::vec2 arrowCenter(mapCenterX, mapCenterY);
            const float arrowSize = 9.0f * uiScale;
            const float arrowThickness = std::max(2.0f, 2.2f * uiScale);
            const glm::vec2 arrowTip = arrowCenter + heading * arrowSize;
            const glm::vec2 arrowLeft =
                arrowCenter - heading * arrowSize * 0.55f + side * arrowSize * 0.7f;
            const glm::vec2 arrowRight =
                arrowCenter - heading * arrowSize * 0.55f - side * arrowSize * 0.7f;
            hud.DrawLine(arrowTip, arrowLeft, arrowThickness, ui::accent);
            hud.DrawLine(arrowTip, arrowRight, arrowThickness, ui::accent);
            hud.DrawText("Map", mapX + 13.0f * uiScale,
                         mapY + 11.0f * uiScale, 11.0f * uiScale, ui::muted);
            const glm::vec3 right = glm::normalize(glm::cross(forward, glm::vec3(0.0f, 1.0f, 0.0f)));
            const float markerMinX = 70.0f * uiScale;
            const float markerMaxX = std::max(markerMinX, mapX - 40.0f * uiScale);
            for (const auto& entry : remoteAvatars)
            {
                const glm::vec3 delta = entry.second.position - player.position;
                const float depth = glm::dot(delta, forward);
                if (depth <= 2.0f || depth > 60.0f)
                    continue;
                const float horizontal = glm::dot(delta, right);
                const float markerX = std::clamp(
                    static_cast<float>(screenWidth) * 0.5f + horizontal * 8.0f * uiScale,
                    markerMinX, markerMaxX);
                const float markerY = 68.0f * uiScale;
                const std::string distanceText =
                    std::to_string(static_cast<int>(depth)) + " m";
                const float distanceW = hud.TextWidth(distanceText, 11.0f * uiScale);
                hud.Rect(markerX - distanceW * 0.5f - 8.0f * uiScale,
                         markerY + 6.0f * uiScale, distanceW + 16.0f * uiScale,
                         20.0f * uiScale, glm::vec3(0.025f, 0.032f, 0.045f),
                         0.60f, 10.0f * uiScale);
                hud.Rect(markerX - 5.0f * uiScale, markerY - 5.0f * uiScale,
                         10.0f * uiScale, 10.0f * uiScale, ui::danger, 0.95f,
                         5.0f * uiScale);
                hud.DrawTextCentered(distanceText, markerX,
                                     markerY + 10.0f * uiScale, 11.0f * uiScale,
                                     ui::text);
            }

            if (combatState.IsDead())
            {
                hud.Rect(0.0f, 0.0f, static_cast<float>(screenWidth),
                         static_cast<float>(screenHeight),
                         glm::vec3(0.08f, 0.012f, 0.016f), 0.72f);
                const float barW = 280.0f * uiScale;
                const float barX = static_cast<float>(screenWidth) * 0.5f - barW * 0.5f;
                const float barY = static_cast<float>(screenHeight) * 0.5f + 40.0f * uiScale;
                hud.DrawTextCentered("Respawning",
                                     static_cast<float>(screenWidth) * 0.5f,
                                     static_cast<float>(screenHeight) * 0.5f - 26.0f * uiScale,
                                     28.0f * uiScale, ui::text);
                hud.DrawTextCentered("You were eliminated",
                                     static_cast<float>(screenWidth) * 0.5f,
                                     static_cast<float>(screenHeight) * 0.5f + 10.0f * uiScale,
                                     13.0f * uiScale, ui::textSoft);
                hud.Rect(barX, barY, barW, 8.0f * uiScale, ui::surfaceRaised,
                         1.0f, 4.0f * uiScale);
                hud.Rect(barX, barY,
                         std::max(8.0f * uiScale, barW * combatState.RespawnProgress()),
                         8.0f * uiScale, ui::danger, 1.0f, 4.0f * uiScale);
            }

                        // ---- Full-screen pause menu ----
            if (menuOpen)
            {
                hud.Rect(0.0f, 0.0f, static_cast<float>(screenWidth),
                         static_cast<float>(screenHeight), ui::bg, 0.95f);
                hud.Rect(static_cast<float>(screenWidth) - 460.0f * ui,
                         -220.0f * ui, 640.0f * ui, 520.0f * ui, ui::accent,
                         0.05f, 260.0f * ui);
                hud.Rect(0.0f, 0.0f, static_cast<float>(screenWidth), menuNavHeight,
                         ui::topbar, 1.0f);
                hud.Rect(0.0f, menuNavHeight - 1.0f * ui,
                         static_cast<float>(screenWidth), 1.0f * ui, ui::borderSoft);

                const char* menuTabs[] = {
                    "Home", "People", "Settings", "Report", "Help", "Record",
                    "Passes",
                };
                const float menuTabWidth =
                    static_cast<float>(screenWidth) / 7.0f;
                for (int i = 0; i < 7; ++i)
                {
                    const float tabX = menuTabWidth * static_cast<float>(i);
                    const bool selected = i == menuTab;
                    const bool hovered = inside(tabX, chromeHeight, menuTabWidth,
                                                menuContentNavHeight);
                    if (selected || hovered)
                    {
                        hud.Rect(tabX + 8.0f * ui, chromeHeight + 8.0f * ui,
                                 menuTabWidth - 16.0f * ui, 38.0f * ui,
                                 selected ? ui::accent : ui::border, 1.0f,
                                 11.0f * ui);
                        hud.Rect(tabX + 9.0f * ui, chromeHeight + 9.0f * ui,
                                 menuTabWidth - 18.0f * ui, 36.0f * ui,
                                 selected ? ui::accentSoft : ui::surfaceRaised,
                                 1.0f, 10.0f * ui);
                    }
                    hud.DrawTextCentered(
                        menuTabs[i], tabX + menuTabWidth * 0.5f,
                        chromeHeight + (menuContentNavHeight - 13.0f * ui) * 0.5f,
                        13.0f * ui,
                        selected ? ui::text : (hovered ? ui::text : ui::muted));
                }

                const glm::vec3 rowColor = ui::surfaceRaised;
                if (menuTab == 0)
                {
                    hud.DrawTextCentered("Game menu", screenWidth * 0.5f,
                                         screenHeight * 0.28f, 28.0f * ui,
                                         ui::text);
                    hud.DrawTextCentered("Your game is paused", screenWidth * 0.5f,
                                         screenHeight * 0.28f + 40.0f * ui,
                                         13.0f * ui, ui::muted);
                    ui::Button(hud, menuHomeButtonX, menuResumeY, menuHomeButtonWidth,
                               menuHomeButtonHeight, "Resume",
                               inside(menuHomeButtonX, menuResumeY,
                                      menuHomeButtonWidth, menuHomeButtonHeight),
                               ui::Tone::Primary, false, 15.0f * ui, 12.0f * ui);
                    ui::Button(hud, menuHomeButtonX, menuLeaveY, menuHomeButtonWidth,
                               menuHomeButtonHeight, "Leave game",
                               inside(menuHomeButtonX, menuLeaveY,
                                      menuHomeButtonWidth, menuHomeButtonHeight),
                               ui::Tone::Danger, false, 15.0f * ui, 12.0f * ui);
                }
                else if (menuTab == 1)
                {
                    ui::Card(hud, menuMargin, menuInviteY,
                             screenWidth - 2.0f * menuMargin, menuInviteHeight,
                             ui::surface, 12.0f * ui);
                    ui::DrawIcon(hud, ui::Icon::Friends, menuMargin + 24.0f * ui,
                                 menuInviteY + menuInviteHeight * 0.5f,
                                 18.0f * ui, ui::accent, ui::surface);
                    hud.DrawText("Invite friends to join",
                                 menuMargin + 46.0f * ui,
                                 menuInviteY + 14.0f * ui, 13.5f * ui,
                                 ui::textSoft);

                    const size_t visibleCount = std::min(
                        menuVisiblePlayers,
                        menuPlayerList.size() -
                            std::min(static_cast<size_t>(menuPlayerScroll),
                                     menuPlayerList.size()));
                    for (size_t row = 0; row < visibleCount; ++row)
                    {
                        const size_t playerIndex =
                            static_cast<size_t>(menuPlayerScroll) + row;
                        const float rowY = menuPeopleRowsY +
                            static_cast<float>(row) * menuPlayerRowHeight;
                        const float rowH = menuPlayerRowHeight - 4.0f * ui;
                        const auto& playerEntry = menuPlayerList[playerIndex];
                        ui::Card(hud, menuMargin, rowY,
                                 screenWidth - 2.0f * menuMargin, rowH,
                                 ui::surface, 12.0f * ui, ui::borderSoft);
                        const std::string name = playerEntry.value(
                            "displayName", std::string("Player"));
                        const glm::vec3 avatarColor = AvatarColor(
                            playerEntry.value("avatarColor", std::string("blue")));
                        ui::Avatar(hud, menuMargin + 29.0f * ui,
                                   rowY + rowH * 0.5f, 15.0f * ui, avatarColor, name);
                        hud.DrawText(name.substr(0, 28),
                                     menuMargin + 56.0f * ui, rowY + 11.0f * ui,
                                     14.0f * ui, ui::text);
                        const bool isSelf = playerEntry.value("isSelf", false);
                        hud.DrawText(isSelf ? "You" : "In this server",
                                     menuMargin + 56.0f * ui, rowY + 31.0f * ui,
                                     11.0f * ui, ui::muted);
                        const float addFriendX =
                            screenWidth - menuMargin - 132.0f * ui;
                        const float buttonHeight =
                            menuPlayerRowHeight - 8.0f * ui;
                        const bool addHover = !isSelf &&
                            inside(addFriendX, rowY, 120.0f * ui, buttonHeight);
                        ui::Button(hud, addFriendX, rowY + 2.0f * ui,
                                   120.0f * ui, buttonHeight - 4.0f * ui,
                                   isSelf ? "You" : "Add friend", addHover,
                                   isSelf ? ui::Tone::Ghost : ui::Tone::Normal,
                                   false, 12.0f * ui, 9.0f * ui);
                    }
                    if (menuPlayerList.empty())
                    {
                        hud.DrawText("No players are currently listed.",
                                     menuMargin + 14.0f * ui,
                                     menuPeopleRowsY + 14.0f * ui,
                                     13.0f * ui, ui::muted);
                    }
                }
                else if (menuTab == 2)
                {
                    const float textX = menuMargin + 10.0f * ui;
                    const float cardTop = menuSettingsRowY - 16.0f * ui;
                    ui::Card(hud, menuMargin - 8.0f * ui, cardTop,
                             screenWidth - 2.0f * menuMargin + 16.0f * ui,
                             screenHeight - menuMargin - cardTop + 8.0f * ui,
                             ui::surface, 14.0f * ui);
                    hud.DrawText("Game settings", textX,
                                 menuSettingsRowY - 6.0f * ui, 17.0f * ui,
                                 ui::text);

                    const float sensitivityRowY = menuSettingsRowY + 92.0f * ui;
                    const float fovRowY = menuSettingsRowY + 132.0f * ui;
                    const float controlW = 42.0f * ui;
                    const float controlH = 28.0f * ui;
                    const float minusX = screenWidth - menuMargin - 92.0f * ui;
                    const float plusX = screenWidth - menuMargin - 44.0f * ui;
                    auto drawStepper = [&](const std::string& label,
                                           const std::string& value,
                                           float rowY)
                    {
                        hud.DrawText(label, textX, rowY + 6.0f * ui,
                                     14.0f * ui, ui::textSoft);
                        hud.DrawTextCentered(value, minusX - 54.0f * ui,
                                             rowY + 7.0f * ui, 13.0f * ui,
                                             ui::text);
                        ui::Button(hud, minusX, rowY, controlW, controlH, "-",
                                   inside(minusX, rowY, controlW, controlH),
                                   ui::Tone::Normal, false, 16.0f * ui,
                                   8.0f * ui);
                        ui::Button(hud, plusX, rowY, controlW, controlH, "+",
                                   inside(plusX, rowY, controlW, controlH),
                                   ui::Tone::Normal, false, 16.0f * ui,
                                   8.0f * ui);
                    };

                    hud.DrawText("Shift lock", textX,
                                 menuSettingsRowY + 28.0f * ui,
                                 14.0f * ui, ui::textSoft);
                    hud.DrawText("Press Shift to toggle mouse lock instead of holding Alt.",
                                 textX, menuSettingsRowY + 52.0f * ui,
                                 12.0f * ui, ui::muted);
                    ui::Toggle(hud, menuSettingsToggleX, menuSettingsToggleY,
                               120.0f * ui, 32.0f * ui,
                               clientSettings.shiftLockEnabled,
                               inside(menuSettingsToggleX, menuSettingsToggleY,
                                      120.0f * ui, 32.0f * ui),
                               12.0f * ui);
                    drawStepper("Mouse sensitivity",
                                std::to_string(static_cast<int>(
                                    clientSettings.mouseSensitivity * 100.0f)),
                                sensitivityRowY);

                    drawStepper("Field of view",
                                std::to_string(static_cast<int>(
                                    clientSettings.fieldOfView)),
                                fovRowY);

                    const char* qualityNames[] = {"Low", "Medium", "High"};
                    const float qualityRowY = menuSettingsRowY + 172.0f * ui;
                    drawStepper("Graphics quality",
                                qualityNames[clientSettings.graphicsQuality],
                                qualityRowY);

                    const float effectsRowY = menuSettingsRowY + 212.0f * ui;
                    const float chatRowY = menuSettingsRowY + 252.0f * ui;
                    const float toggleX = screenWidth - menuMargin - 120.0f * ui;
                    hud.DrawText("Visual effects", textX,
                                 effectsRowY + 6.0f * ui, 14.0f * ui,
                                 ui::textSoft);
                    ui::Toggle(hud, toggleX, effectsRowY, 120.0f * ui,
                               controlH, clientSettings.effectsEnabled,
                               inside(toggleX, effectsRowY, 120.0f * ui,
                                      controlH), 11.5f * ui);
                    hud.DrawText("Chat", textX, chatRowY + 6.0f * ui,
                                 14.0f * ui, ui::textSoft);
                    ui::Toggle(hud, toggleX, chatRowY, 120.0f * ui,
                               controlH, clientSettings.chatEnabled,
                               inside(toggleX, chatRowY, 120.0f * ui,
                                      controlH), 11.5f * ui);

                    const float masterRowY = menuSettingsRowY + 292.0f * ui;
                    const float effectsVolumeRowY = menuSettingsRowY + 332.0f * ui;
                    const float musicRowY = menuSettingsRowY + 372.0f * ui;
                    const float volumeRows[] = { masterRowY, effectsVolumeRowY, musicRowY };
                    const char* volumeLabels[] = { "Master volume", "Effects volume", "Music volume" };
                    const float* volumeValues[] = {
                        &clientSettings.masterVolume,
                        &clientSettings.effectsVolume,
                        &clientSettings.musicVolume,
                    };
                    for (int i = 0; i < 3; ++i)
                    {
                        drawStepper(
                            volumeLabels[i],
                            std::to_string(static_cast<int>(*volumeValues[i] * 100.0f)) + "%",
                            volumeRows[i]);
                    }

                    const float bindingStartY = menuSettingsRowY + 412.0f * ui;
                    const float bindingX = screenWidth - menuMargin - 130.0f * ui;
                    const char* bindingLabels[] = {
                        "Move forward", "Move backward", "Move left",
                        "Move right", "Jump", "Sprint",
                    };
                    const int bindingKeys[] = {
                        clientSettings.moveForwardKey,
                        clientSettings.moveBackwardKey,
                        clientSettings.moveLeftKey,
                        clientSettings.moveRightKey,
                        clientSettings.jumpKey,
                        clientSettings.sprintKey,
                    };
                    auto keyName = [](int key)
                    {
                        if (key >= GLFW_KEY_A && key <= GLFW_KEY_Z)
                            return std::string(1, static_cast<char>(
                                'A' + key - GLFW_KEY_A));
                        if (key >= GLFW_KEY_0 && key <= GLFW_KEY_9)
                            return std::string(1, static_cast<char>(
                                '0' + key - GLFW_KEY_0));
                        if (key == GLFW_KEY_SPACE) return std::string("SPACE");
                        if (key == GLFW_KEY_LEFT_SHIFT) return std::string("L-SHIFT");
                        if (key == GLFW_KEY_RIGHT_SHIFT) return std::string("R-SHIFT");
                        if (key == GLFW_KEY_TAB) return std::string("TAB");
                        if (key == GLFW_KEY_ENTER) return std::string("ENTER");
                        if (key == GLFW_KEY_BACKSPACE) return std::string("BACKSPACE");
                        return std::string("KEY ") + std::to_string(key);
                    };
                    hud.DrawText("Controls - click a binding, then press a key",
                                 textX, bindingStartY - 18.0f * ui,
                                 12.0f * ui, ui::muted);
                    for (int action = 0; action < 6; ++action)
                    {
                        const float bindingY =
                            bindingStartY + static_cast<float>(action) * 30.0f * ui;
                        const bool waiting = rebindingAction == action;
                        hud.DrawText(bindingLabels[action], textX,
                                     bindingY + 6.0f * ui, 13.0f * ui,
                                     ui::textSoft);
                        ui::Button(hud, bindingX, bindingY, 130.0f * ui,
                                   26.0f * ui,
                                   waiting ? "Press a key" : keyName(bindingKeys[action]),
                                   inside(bindingX, bindingY, 130.0f * ui,
                                          26.0f * ui),
                                   waiting ? ui::Tone::Primary : ui::Tone::Normal,
                                   false, 12.0f * ui, 7.0f * ui);
                    }
                    if (!pageStatus.empty())
                        hud.DrawText(pageStatus.substr(0, 90), textX,
                                     screenHeight - 22.0f * ui, 11.0f * ui,
                                     pageStatusIsError ? ui::danger : ui::success);
                }
                else if (menuTab == 3)
                {
                    hud.DrawText("Report a player", menuMargin, menuReportTitleY,
                                 18.0f * ui, ui::text);
                    hud.DrawText("Select a player, describe the problem, then submit.",
                                 menuMargin, menuReportSubtitleY + 4.0f * ui,
                                 12.0f * ui, ui::muted);
                    const size_t rowCapacity = static_cast<size_t>(std::max(
                        1.0f, std::floor((menuReportInputY - 28.0f * ui -
                                          menuReportRowsY) / menuReportRowHeight)));
                    const size_t rowCount =
                        std::min(rowCapacity, menuReportPlayers.size());
                    if (rowCount == 0)
                        hud.DrawText("No other players are listed in this server.",
                                     menuMargin + 14.0f * ui,
                                     menuReportRowsY + 10.0f * ui,
                                     13.0f * ui, ui::muted);
                    for (size_t row = 0; row < rowCount; ++row)
                    {
                        const float rowY = menuReportRowsY +
                            static_cast<float>(row) * menuReportRowHeight;
                        const float rowH = menuReportRowHeight - 4.0f * ui;
                        const auto& entry = *menuReportPlayers[row];
                        const bool selected = reportTargetType == "user" &&
                            reportTargetId == entry.value("userId", 0LL);
                        const bool hovered = inside(menuMargin, rowY,
                                                    screenWidth - 2.0f * menuMargin,
                                                    rowH);
                        hud.Rect(menuMargin, rowY, screenWidth - 2.0f * menuMargin,
                                 rowH, selected ? ui::dangerEdge
                                                : (hovered ? ui::border
                                                           : ui::borderSoft),
                                 1.0f, 10.0f * ui);
                        hud.Rect(menuMargin + 1.0f * ui, rowY + 1.0f * ui,
                                 screenWidth - 2.0f * menuMargin - 2.0f * ui,
                                 rowH - 2.0f * ui,
                                 selected ? ui::dangerSoft
                                          : (hovered ? ui::surfaceRaised
                                                     : ui::surface),
                                 1.0f, 9.0f * ui);
                        std::string name = entry.value("displayName", std::string("Player"));
                        if (name.size() > 32)
                            name = name.substr(0, 29) + "...";
                        ui::Avatar(hud, menuMargin + 23.0f * ui,
                                   rowY + rowH * 0.5f, 13.0f * ui,
                                   AvatarColor(entry.value("avatarColor", std::string("blue"))),
                                   name);
                        hud.DrawText(name, menuMargin + 46.0f * ui,
                                     rowY + 14.0f * ui, 13.0f * ui, ui::text);
                        hud.DrawText(selected ? "Selected" : "Click to select",
                                     screenWidth - menuMargin - 140.0f * ui,
                                     rowY + 15.0f * ui, 11.0f * ui,
                                     selected ? glm::vec3(1.0f, 0.72f, 0.68f)
                                              : ui::muted);
                    }

                    hud.DrawText("Reason", menuMargin, menuReportInputY - 18.0f * ui,
                                 11.0f * ui, ui::muted);
                    const bool reportFocused = pageTextField == 8;
                    hud.Rect(menuReportInputX, menuReportInputY, menuReportInputW,
                             menuReportInputH,
                             reportFocused ? ui::accent : ui::border, 1.0f,
                             10.0f * ui);
                    hud.Rect(menuReportInputX + 1.0f * ui, menuReportInputY + 1.0f * ui,
                             menuReportInputW - 2.0f * ui, menuReportInputH - 2.0f * ui,
                             ui::field, 1.0f, 9.0f * ui);
                    const float reportTextW = menuReportInputW - 24.0f * ui;
                    if (reportReason.empty())
                    {
                        hud.DrawText("Describe what happened (max 400 characters)",
                                     menuReportInputX + 12.0f * ui,
                                     menuReportInputY + 12.0f * ui, 13.0f * ui,
                                     glm::vec3(0.48f, 0.54f, 0.64f));
                    }
                    else
                    {
                        std::string remaining = reportReason;
                        float lineY = menuReportInputY + 9.0f * ui;
                        for (int line = 0; line < 3 && !remaining.empty(); ++line)
                        {
                            size_t take = remaining.size();
                            while (take > 1 &&
                                   hud.TextWidth(remaining.substr(0, take), 13.0f * ui) >
                                       reportTextW)
                                --take;
                            std::string part = remaining.substr(0, take);
                            remaining.erase(0, take);
                            if (line == 2 && !remaining.empty())
                            {
                                while (part.size() > 1 &&
                                       hud.TextWidth(part + "...", 13.0f * ui) >
                                           reportTextW)
                                    part.pop_back();
                                part += "...";
                                remaining.clear();
                            }
                            hud.DrawText(part, menuReportInputX + 12.0f * ui, lineY,
                                         13.0f * ui, glm::vec3(0.94f, 0.96f, 1.0f));
                            lineY += 20.0f * ui;
                        }
                    }

                    ui::Button(hud, menuReportSubmitX, menuReportSubmitY,
                               menuReportSubmitW, menuReportSubmitH, "Submit report",
                               inside(menuReportSubmitX, menuReportSubmitY,
                                      menuReportSubmitW, menuReportSubmitH),
                               ui::Tone::Danger, false, 13.0f * ui, 10.0f * ui);
                    if (!reportFeedback.empty())
                    {
                        std::string feedback = reportFeedback;
                        if (feedback.size() > 90)
                            feedback = feedback.substr(0, 87) + "...";
                        hud.DrawText(feedback, menuMargin,
                                     menuReportSubmitY + 14.0f * ui, 12.0f * ui,
                                     reportFeedbackIsError ? ui::danger : ui::success);
                    }
                }
                else if (menuTab == 4)
                {
                    const float cardX = menuMargin;
                    const float cardY = menuNavHeight + 24.0f * ui;
                    const float cardW = screenWidth - 2.0f * menuMargin;
                    ui::Card(hud, cardX, cardY, cardW, 236.0f * ui, ui::surface,
                             14.0f * ui);
                    hud.DrawText("Controls", cardX + 20.0f * ui,
                                 cardY + 18.0f * ui, 17.0f * ui, ui::text);
                    hud.DrawText("Keyboard and mouse shortcuts during a game.",
                                 cardX + 20.0f * ui, cardY + 42.0f * ui,
                                 12.0f * ui, ui::muted);
                    const char* helpActions[] = {
                        "Move", "Jump", "Sprint", "Open or close this menu",
                        "Open chat",
                    };
                    const char* helpKeys[] = {
                        "W A S D", "Space", "Shift", "Esc", "/",
                    };
                    for (int i = 0; i < 5; ++i)
                    {
                        const float rowY = cardY + 78.0f * ui +
                            static_cast<float>(i) * 29.0f * ui;
                        hud.DrawText(helpActions[i], cardX + 20.0f * ui, rowY,
                                     13.0f * ui, ui::textSoft);
                        const float keyW =
                            hud.TextWidth(helpKeys[i], 11.0f * ui) + 18.0f * ui;
                        const float keyX = cardX + cardW - 20.0f * ui - keyW;
                        hud.Rect(keyX, rowY - 4.0f * ui, keyW, 22.0f * ui,
                                 ui::border, 1.0f, 6.0f * ui);
                        hud.Rect(keyX + 1.0f * ui, rowY - 3.0f * ui,
                                 keyW - 2.0f * ui, 20.0f * ui, ui::field,
                                 1.0f, 5.0f * ui);
                        hud.DrawTextCentered(helpKeys[i], keyX + keyW * 0.5f,
                                             rowY, 11.0f * ui, ui::text);
                    }
                }
                else if (menuTab == 5)
                {
                    const float cardX = menuMargin;
                    const float cardY = menuNavHeight + 24.0f * ui;
                    const float cardW = screenWidth - 2.0f * menuMargin;
                    ui::Card(hud, cardX, cardY, cardW, 190.0f * ui, ui::surface,
                             14.0f * ui);
                    ui::DrawIcon(hud, ui::Icon::Info, cardX + cardW * 0.5f,
                                 cardY + 58.0f * ui, 30.0f * ui, ui::muted,
                                 ui::surface);
                    hud.DrawTextCentered("Recording is not available",
                                         cardX + cardW * 0.5f,
                                         cardY + 92.0f * ui, 17.0f * ui,
                                         ui::text);
                    hud.DrawTextCentered("This build does not record gameplay yet.",
                                         cardX + cardW * 0.5f,
                                         cardY + 122.0f * ui, 12.0f * ui,
                                         ui::muted);
                }
                else if (menuTab == 6)
                {
                    hud.DrawText("Game passes", menuMargin, menuPassTitleY,
                                 18.0f * ui, ui::text);
                    hud.DrawText("Unlock perks in this game with coins.",
                                 menuMargin, menuPassSubtitleY + 4.0f * ui,
                                 12.0f * ui, ui::muted);
                    const std::string passBalanceText =
                        "Balance: " +
                        std::to_string(std::max(0LL, api.CurrentUser().balance)) +
                        " coins";
                    const float passBalanceWidth =
                        hud.TextWidth(passBalanceText, 13.0f * ui) + 48.0f * ui;
                    const float passBalanceX =
                        screenWidth - menuMargin - passBalanceWidth;
                    hud.Rect(passBalanceX, menuPassTitleY - 4.0f * ui,
                             passBalanceWidth, 32.0f * ui, ui::borderSoft,
                             1.0f, 10.0f * ui);
                    hud.Rect(passBalanceX + 1.0f * ui, menuPassTitleY - 3.0f * ui,
                             passBalanceWidth - 2.0f * ui, 30.0f * ui,
                             ui::surface, 1.0f, 9.0f * ui);
                    ui::DrawIcon(hud, ui::Icon::Coin, passBalanceX + 18.0f * ui,
                                 menuPassTitleY + 12.0f * ui, 16.0f * ui,
                                 ui::gold, ui::surface);
                    hud.DrawText(passBalanceText, passBalanceX + 32.0f * ui,
                                 menuPassTitleY + 5.0f * ui, 13.0f * ui, ui::text);

                    size_t shownPasses = 0;
                    for (size_t i = 0; i < gamePasses.size() &&
                                        shownPasses < menuPassVisible; ++i)
                    {
                        if (!gamePasses[i].is_object())
                            continue;
                        const auto& pass = gamePasses[i];
                        const float rowY = menuPassRowsY +
                            static_cast<float>(shownPasses) *
                                (menuPassRowHeight + menuPassRowGap);
                        ++shownPasses;
                        const bool owned = pass.value("owned", false);
                        const long long price =
                            std::max(0LL, pass.value("price", 0LL));
                        ui::Card(hud, menuMargin, rowY,
                                 screenWidth - 2.0f * menuMargin,
                                 menuPassRowHeight, ui::surface,
                                 12.0f * ui, ui::borderSoft);
                        std::string passName =
                            pass.value("name", std::string("Game pass"));
                        if (passName.size() > 44)
                            passName = passName.substr(0, 41) + "...";
                        std::string passDescription =
                            pass.value("description", std::string(""));
                        if (passDescription.size() > 84)
                            passDescription =
                                passDescription.substr(0, 81) + "...";
                        hud.DrawText(passName, menuMargin + 18.0f * ui,
                                     rowY + 12.0f * ui, 15.0f * ui, ui::text);
                        hud.DrawText(passDescription, menuMargin + 18.0f * ui,
                                     rowY + 36.0f * ui, 11.5f * ui, ui::muted);
                        const float passButtonX =
                            screenWidth - menuMargin - menuPassButtonW - 14.0f * ui;
                        const float passButtonY =
                            rowY + (menuPassRowHeight - menuPassButtonH) * 0.5f;
                        const std::string passButtonLabel = owned
                            ? std::string("Owned")
                            : "Buy - " + std::to_string(price) + " coins";
                        ui::Button(hud, mousePosition, passButtonX, passButtonY,
                                   menuPassButtonW, menuPassButtonH,
                                   passButtonLabel,
                                   owned ? ui::Tone::Normal : ui::Tone::Primary,
                                   owned, 12.5f * ui, 9.0f * ui);
                    }
                    if (shownPasses == 0)
                    {
                        hud.DrawText(
                            gamePassesError.empty()
                                ? "No game passes are available for this game."
                                : "Game passes are not available: " + gamePassesError,
                            menuMargin, menuPassRowsY + 10.0f * ui,
                            13.0f * ui, ui::muted);
                    }
                }

                if (!pageStatus.empty() && (menuTab == 1 || menuTab == 6))
                {
                    hud.DrawText(pageStatus.substr(0, 80),
                                 menuMargin, screenHeight - 22.0f * ui,
                                 11.0f * ui,
                                 pageStatusIsError ? ui::danger : ui::success);
                }
            }

            // ---- The two buttons, top left ----
            if (!menuOpen)
            {
                const bool menuHover = !cursorCaptured && inside(menuBtnX, btnY, btnSize, btnSize);
                const bool chatHover = !cursorCaptured && inside(chatBtnX, btnY, btnSize, btnSize);
                auto drawHudButton = [&](float x, bool hovered, bool active, ui::Icon icon)
                {
                    const glm::vec3 edge = active ? ui::accent
                                                  : (hovered ? ui::border : ui::borderSoft);
                    const glm::vec3 fill = active ? ui::accentSoft
                                                  : (hovered ? ui::surfaceRaised : ui::surface);
                    hud.Rect(x, btnY, btnSize, btnSize, edge, 0.92f, 12.0f * ui);
                    hud.Rect(x + 1.0f * ui, btnY + 1.0f * ui, btnSize - 2.0f * ui,
                             btnSize - 2.0f * ui, fill, 0.92f, 11.0f * ui);
                    ui::DrawIcon(hud, icon, x + btnSize * 0.5f,
                                 btnY + btnSize * 0.5f, btnSize * 0.44f,
                                 active ? ui::text : ui::textSoft, fill);
                };
                drawHudButton(menuBtnX, menuHover, false, ui::Icon::Menu);
                drawHudButton(chatBtnX, chatHover, chatOpen, ui::Icon::Chat);

                // Coins pill, next to the menu buttons.
                const float coinPillX = chatBtnX + btnSize + btnGap;
                const float coinPillWidth =
                    hud.TextWidth(coinText, 14.0f * ui) + 58.0f * ui;
                hud.Rect(coinPillX, btnY, coinPillWidth, btnSize, ui::borderSoft,
                         0.92f, 12.0f * ui);
                hud.Rect(coinPillX + 1.0f * ui, btnY + 1.0f * ui,
                         coinPillWidth - 2.0f * ui, btnSize - 2.0f * ui,
                         glm::vec3(0.025f, 0.032f, 0.045f), 0.86f, 11.0f * ui);
                ui::DrawIcon(hud, ui::Icon::Coin, coinPillX + 20.0f * ui,
                             btnY + btnSize * 0.5f, 16.0f * ui, ui::gold,
                             glm::vec3(0.025f, 0.032f, 0.045f));
                hud.DrawText(coinText, coinPillX + 34.0f * ui,
                             btnY + (btnSize - 14.0f * ui) * 0.5f,
                             14.0f * ui, ui::text);
                if (coinRewardFlashTimer > 0.0f)
                {
                    const std::string flash =
                        "+" + std::to_string(coinRewardFlashAmount) + " Coins";
                    const float fade = std::min(1.0f, coinRewardFlashTimer);
                    hud.DrawText(flash, coinPillX + 4.0f * ui,
                                 btnY + btnSize + 6.0f * ui, 12.0f * ui,
                                 ui::gold, fade);
                }
            }

            // ---- Chat window: full while typing, or briefly after a message arrives ----
            if (chatOpen || chatShowTimer > 0.0f)
            {
                const float fade = chatOpen ? 1.0f : std::min(1.0f, chatShowTimer);
                hud.Rect(chatX, chatY, chatW, chatBoxH,
                         glm::vec3(0.025f, 0.032f, 0.045f), 0.55f * fade,
                         12.0f * ui);

                int total = static_cast<int>(chatLog.size());
                int shown = std::min(total, chatVisibleLines);
                // Newest message sits at the bottom of the box
                float lineY = chatY + chatBoxH - 8.0f * ui - chatLineH * shown;
                for (int i = total - shown; i < total; ++i)
                {
                    hud.DrawText(chatLog[i], chatX + 12.0f * ui, lineY, 12.5f * ui,
                                 glm::vec3(ui::text.r * fade, ui::text.g * fade,
                                           ui::text.b * fade));
                    lineY += chatLineH;
                }

                if (chatOpen)
                {
                    const float inputY = chatY + chatBoxH + 4.0f * ui;
                    hud.Rect(chatX, inputY, chatW, chatInputH, ui::accent, 1.0f,
                             10.0f * ui);
                    hud.Rect(chatX + 1.0f * ui, inputY + 1.0f * ui, chatW - 2.0f * ui,
                             chatInputH - 2.0f * ui, ui::field, 1.0f, 9.0f * ui);
                    if (chatInput.empty())
                    {
                        hud.DrawText("Proximity chat (30 units) - press Enter",
                                     chatX + 12.0f * ui,
                                     inputY + (chatInputH - 13.0f * ui) * 0.5f,
                                     12.5f * ui, ui::muted);
                    }
                    else
                    {
                        std::string shownText = chatInput.size() > chatLineChars
                                                    ? chatInput.substr(chatInput.size() - chatLineChars)
                                                    : chatInput;
                        if (std::fmod(static_cast<float>(now), 1.0f) < 0.5f)
                            shownText += "_";
                        hud.DrawText(shownText, chatX + 12.0f * ui,
                                     inputY + (chatInputH - 13.0f * ui) * 0.5f,
                                     12.5f * ui, ui::text);
                    }
                }
            }

            // Small hint at the bottom left
            if (clientSettings.shiftLockEnabled)
            {
                hud.DrawText(cursorCaptured ? "Shift to unlock mouse" : "Shift to lock mouse",
                             12.0f * ui, screenHeight - 24.0f * ui, 11.0f * ui,
                             ui::faint);
            }
            else if (cursorCaptured)
            {
                hud.DrawText("Esc menu    / chat    Hold Alt for cursor", 12.0f * ui,
                             screenHeight - 24.0f * ui, 11.0f * ui, ui::faint);
            }
        }
        else if (authScreen)
        {
            const float panelWidth = std::min(460.0f, static_cast<float>(screenWidth) * 0.75f);
            const float panelHeight = signupMode ? 430.0f : 390.0f;
            const float panelX = (screenWidth - panelWidth) * 0.5f;
            const float panelY = (screenHeight - panelHeight) * 0.5f;
            const float fieldX = panelX + 60.0f;
            const float fieldWidth = panelWidth - 120.0f;
            const float centerX = panelX + panelWidth * 0.5f;

            // Deep navy backdrop with two soft colour blooms.
            hud.Rect(0.0f, 0.0f, static_cast<float>(screenWidth),
                     static_cast<float>(screenHeight), ui::bg);
            hud.Rect(-170.0f, -220.0f, 560.0f, 560.0f, ui::accent, 0.08f, 280.0f);
            hud.Rect(static_cast<float>(screenWidth) - 330.0f,
                     static_cast<float>(screenHeight) - 290.0f, 520.0f, 520.0f,
                     glm::vec3(0.45f, 0.36f, 0.92f), 0.07f, 260.0f);

            hud.Rect(panelX - 10.0f, panelY + 10.0f, panelWidth + 20.0f, panelHeight,
                     glm::vec3(0.0f), 0.35f, 26.0f);
            ui::Card(hud, panelX, panelY, panelWidth, panelHeight, ui::surface, 18.0f);

            // Brand row.
            hud.Rect(panelX + 24.0f, panelY + 20.0f, 32.0f, 32.0f, ui::accent, 1.0f, 9.0f);
            hud.DrawTextCentered("K", panelX + 40.0f, panelY + 25.0f, 21.0f,
                                 glm::vec3(1.0f));
            hud.DrawText("Klyro", panelX + 66.0f, panelY + 26.0f, 20.0f, ui::text);
            const std::string desktopBadge = "Desktop app";
            const float desktopBadgeW = hud.TextWidth(desktopBadge, 10.0f) + 18.0f;
            ui::Badge(hud, desktopBadge, panelX + panelWidth - 24.0f - desktopBadgeW,
                      panelY + 27.0f, ui::surfaceRaised, ui::muted, 10.0f, 18.0f, 9.0f);

            hud.DrawText(signupMode ? "Create your account" : "Welcome back",
                         fieldX, panelY + 64.0f, 20.0f, ui::text);
            if (!signupMode)
                hud.DrawText("Sign in to play, create, and connect.",
                             fieldX, panelY + 106.0f, 12.0f, ui::muted);

            if (signupMode)
                ui::Field(hud, fieldX, panelY + 90.0f, fieldWidth, 40.0f,
                          signupDisplayName, "Display name",
                          activeTextField == 2, 14.0f, 10.0f);
            ui::Field(hud, fieldX, panelY + 150.0f, fieldWidth, 40.0f,
                      loginUsername, "Username", activeTextField == 0, 14.0f, 10.0f);
            const std::string passwordDisplay(loginPassword.size(), '*');
            ui::Field(hud, fieldX, panelY + 210.0f, fieldWidth, 40.0f,
                      passwordDisplay, "Password", activeTextField == 1, 14.0f, 10.0f);

            ui::Button(hud, mousePosition, fieldX, panelY + panelHeight - 92.0f,
                       fieldWidth, 40.0f, signupMode ? "Create account" : "Sign in",
                       ui::Tone::Primary, false, 14.0f, 10.0f);
            if (!authStatus.empty())
            {
                const float statusY = panelY + 264.0f;
                hud.Rect(fieldX, statusY, fieldWidth, 24.0f,
                         authStatusIsError ? ui::dangerSoft : ui::surfaceRaised,
                         1.0f, 7.0f);
                hud.DrawTextCentered(authStatus, centerX, statusY + 5.0f, 11.0f,
                                     authStatusIsError ? ui::danger : ui::textSoft);
            }

            const std::string footerPrefix =
                signupMode ? "Already have an account?" : "New to Klyro?";
            const std::string footerAction = signupMode ? "Sign in" : "Create account";
            const float prefixWidth = hud.TextWidth(footerPrefix, 12.0f);
            const float actionWidth = hud.TextWidth(footerAction, 12.0f);
            const float footerGap = 5.0f;
            const float footerStart =
                centerX - (prefixWidth + footerGap + actionWidth) * 0.5f;
            const float footerY = panelY + panelHeight - 31.0f;
            hud.DrawText(footerPrefix, footerStart, footerY, 12.0f, ui::muted);
            hud.DrawText(footerAction, footerStart + prefixWidth + footerGap, footerY,
                         12.0f, ui::accent);
        }
        else
        {
            hud.Rect(0.0f, 0.0f, static_cast<float>(screenWidth),
                     static_cast<float>(screenHeight), ui::bg);

            // ---- Top bar ----
            hud.Rect(0.0f, 0.0f, static_cast<float>(screenWidth), topbarHeight, ui::topbar);
            hud.Rect(0.0f, topbarHeight - 1.0f, static_cast<float>(screenWidth),
                     1.0f, ui::borderSoft);

            hud.Rect(18.0f * ui, 13.0f * ui, 40.0f * ui, 40.0f * ui,
                     ui::accent, 1.0f, 11.0f * ui);
            hud.DrawTextCentered("K", 38.0f * ui, 21.0f * ui, 22.0f * ui,
                                 glm::vec3(1.0f));
            hud.DrawText("Klyro", 69.0f * ui, 22.0f * ui, 21.0f * ui, ui::text);

            const float searchX = sidebarWidth + 26.0f * ui;
            const float searchWidth = std::max(
                150.0f * ui,
                std::min(460.0f * ui,
                         static_cast<float>(screenWidth) - searchX -
                             (154.0f * ui + coinButtonWidth + 10.0f * ui)));
            const bool searchHovered = ui::Hot(mousePosition, searchX, 13.0f * ui,
                                               searchWidth, 38.0f * ui);
            hud.Rect(searchX, 13.0f * ui, searchWidth, 38.0f * ui,
                     searchHovered ? ui::border : ui::borderSoft, 1.0f, 19.0f * ui);
            hud.Rect(searchX + 1.0f, 14.0f * ui, searchWidth - 2.0f, 36.0f * ui,
                     ui::field, 1.0f, 18.0f * ui);
            ui::DrawIcon(hud, ui::Icon::Search, searchX + 21.0f * ui, 32.0f * ui,
                         15.0f * ui, ui::muted, ui::field);
            hud.DrawText("Search games, creators, and more", searchX + 38.0f * ui,
                         25.0f * ui, 13.0f * ui, ui::muted);

            const bool coinHovered = ui::Hot(mousePosition, coinButtonX,
                                             13.0f * ui, coinButtonWidth, 38.0f * ui);
            hud.Rect(coinButtonX, 13.0f * ui, coinButtonWidth, 38.0f * ui,
                     coinHovered ? ui::border : ui::borderSoft, 1.0f, 19.0f * ui);
            hud.Rect(coinButtonX + 1.0f, 14.0f * ui, coinButtonWidth - 2.0f,
                     36.0f * ui, ui::field, 1.0f, 18.0f * ui);
            ui::DrawIcon(hud, ui::Icon::Coin, coinButtonX + 22.0f * ui,
                         32.0f * ui, 16.0f * ui, ui::gold, ui::field);
            hud.DrawText(coinText, coinButtonX + 36.0f * ui, 25.0f * ui,
                         14.0f * ui, ui::text);

            const bool bellHovered = ui::Hot(mousePosition, notificationButtonX,
                                             13.0f * ui, 36.0f * ui, 38.0f * ui);
            hud.Rect(notificationButtonX, 13.0f * ui, 36.0f * ui, 38.0f * ui,
                     bellHovered ? ui::surfaceHover : ui::surface, 1.0f, 10.0f * ui);
            ui::DrawIcon(hud, ui::Icon::Bell, notificationButtonX + 18.0f * ui,
                         32.0f * ui, 17.0f * ui, ui::textSoft,
                         bellHovered ? ui::surfaceHover : ui::surface);
            hud.Rect(notificationButtonX + 24.0f * ui, 18.0f * ui,
                     6.0f * ui, 6.0f * ui, ui::accent, 1.0f, 3.0f * ui);

            const KlyroUser& shellUser = api.CurrentUser();
            const std::string shellName = shellUser.displayName.empty()
                ? shellUser.username : shellUser.displayName;
            const bool avatarHovered = ui::Hot(mousePosition, avatarButtonX,
                                               12.0f * ui, 40.0f * ui, 40.0f * ui);
            ui::Avatar(hud, avatarButtonX + 20.0f * ui, 32.0f * ui, 19.0f * ui,
                       avatarHovered ? ui::accentHover : ui::accent, shellName);

            // ---- Sidebar ----
            hud.Rect(0.0f, topbarHeight, sidebarWidth,
                     static_cast<float>(screenHeight) - topbarHeight, ui::sidebar);
            hud.Rect(sidebarWidth - 1.0f, topbarHeight, 1.0f,
                     static_cast<float>(screenHeight) - topbarHeight, ui::borderSoft);
            hud.DrawText("Explore", 20.0f * ui, sidebarNavStartY - 15.0f * ui,
                         10.0f * ui, ui::faint);
            const ui::Icon sidebarIcons[] = {
                ui::Icon::Home, ui::Icon::Store, ui::Icon::Plus, ui::Icon::Sliders,
                ui::Icon::User, ui::Icon::Chat, ui::Icon::Friends, ui::Icon::Shirt,
                ui::Icon::Bag, ui::Icon::Group,
            };
            for (int i = 0; i < sidebarCount; ++i)
            {
                const float rowY = sidebarRowY(i);
                bool selected = false;
                if (i == 0) selected = activePage == 0;
                else if (i == 1) selected = activePage == 5 && marketplaceSelected;
                else if (i == 2) selected = activePage == 9;
                else if (i == 3) selected = activePage == 10;
                else if (i == 4) selected = activePage == 1;
                else if (i == 5) selected = activePage == 2;
                else if (i == 6) selected = activePage == 3;
                else if (i == 7) selected = activePage == 4;
                else if (i == 8) selected = activePage == 5 && !marketplaceSelected;
                else if (i == 9) selected = activePage == 6;
                const bool rowHovered = ui::Hot(mousePosition, 10.0f * ui,
                                                rowY - 6.0f * ui,
                                                sidebarWidth - 20.0f * ui, 38.0f * ui);
                if (selected)
                {
                    hud.Rect(10.0f * ui, rowY - 6.0f * ui,
                             sidebarWidth - 20.0f * ui, 38.0f * ui,
                             ui::accentSoft, 1.0f, 10.0f * ui);
                    hud.Rect(10.0f * ui, rowY + 3.0f * ui,
                             3.0f * ui, 20.0f * ui, ui::accent, 1.0f, 1.5f * ui);
                }
                else if (rowHovered)
                {
                    hud.Rect(10.0f * ui, rowY - 6.0f * ui,
                             sidebarWidth - 20.0f * ui, 38.0f * ui,
                             ui::surface, 1.0f, 10.0f * ui);
                }
                const glm::vec3 iconClear = selected ? ui::accentSoft
                    : (rowHovered ? ui::surface : ui::sidebar);
                ui::DrawIcon(hud, sidebarIcons[i], 31.0f * ui, rowY + 13.0f * ui,
                             16.0f * ui,
                             selected ? ui::accent
                                      : (rowHovered ? ui::text : ui::muted),
                             iconClear);
                hud.DrawText(sidebarLabels[i], 48.0f * ui, rowY + 4.0f * ui,
                             14.0f * ui, selected ? ui::text : ui::textSoft);
            }

            const float quitY = screenHeight - 56.0f * ui;
            const bool quitHovered = ui::Hot(mousePosition, 10.0f * ui, quitY,
                                             sidebarWidth - 20.0f * ui, 38.0f * ui);
            hud.Rect(10.0f * ui, quitY, sidebarWidth - 20.0f * ui, 38.0f * ui,
                     quitHovered ? ui::dangerHover : ui::dangerSoft, 1.0f, 10.0f * ui);
            ui::DrawIcon(hud, ui::Icon::LogOut, 31.0f * ui, quitY + 19.0f * ui,
                         16.0f * ui, ui::danger,
                         quitHovered ? ui::dangerHover : ui::dangerSoft);
            hud.DrawText("Quit", 48.0f * ui, quitY + 10.0f * ui, 14.0f * ui,
                         ui::danger);

            if (activePage == 0)
            {
                auto formatCount = [](long long value)
                {
                    std::string text = std::to_string(std::max(0LL, value));
                    for (int position = static_cast<int>(text.size()) - 3;
                         position > 0; position -= 3)
                        text.insert(static_cast<size_t>(position), ",");
                    return text;
                };
                auto fitText = [&](std::string text, float height, float maxWidth)
                {
                    if (hud.TextWidth(text, height) <= maxWidth)
                        return text;
                    while (text.size() > 1 &&
                           hud.TextWidth(text + "...", height) > maxWidth)
                        text.pop_back();
                    return text + "...";
                };
                auto drawRightText = [&](const std::string& text, float rightX,
                                         float y, float height,
                                         const glm::vec3& color)
                {
                    hud.DrawText(text, rightX - hud.TextWidth(text, height),
                                 y, height, color);
                };
                auto initialFor = [](const std::string& name)
                {
                    for (char c : name)
                    {
                        if (c > ' ')
                        {
                            return std::string(1, static_cast<char>(
                                c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c));
                        }
                    }
                    return std::string("?");
                };

                // ---- Discover header ----
                hud.DrawText("Discover", cardStartX, discoverTitleY,
                             22.0f * ui, ui::text);
                const std::string onlineText =
                    formatCount(dashboardTotalPlayers) + " players in games right now";
                const float onlineX = cardStartX + 126.0f * ui;
                if (onlineX + hud.TextWidth(onlineText, 12.0f * ui) + 12.0f * ui <=
                    discoverSearchX)
                    hud.DrawText(onlineText, onlineX, discoverTitleY + 8.0f * ui,
                                 12.0f * ui, ui::muted);

                // ---- Search, genre, and sort controls ----
                const bool searchFocused = pageTextField == 9;
                if (searchFocused)
                    hud.Rect(discoverSearchX - 3.0f * ui, discoverControlsY - 3.0f * ui,
                             discoverSearchW + 6.0f * ui, discoverControlsH + 6.0f * ui,
                             ui::accent, 0.22f, 11.0f * ui);
                hud.Rect(discoverSearchX, discoverControlsY, discoverSearchW,
                         discoverControlsH, searchFocused ? ui::accent : ui::border,
                         1.0f, 8.0f * ui);
                hud.Rect(discoverSearchX + 1.0f, discoverControlsY + 1.0f,
                         discoverSearchW - 2.0f * ui, discoverControlsH - 2.0f * ui,
                         ui::field, 1.0f, 7.0f * ui);
                ui::DrawIcon(hud, ui::Icon::Search, discoverSearchX + 18.0f * ui,
                             discoverControlsY + discoverControlsH * 0.5f,
                             13.0f * ui, ui::muted, ui::field);
                if (discoverSearch.empty())
                    hud.DrawText("Search games", discoverSearchX + 32.0f * ui,
                                 discoverControlsY + (discoverControlsH - 13.0f * ui) * 0.5f,
                                 13.0f * ui, ui::muted);
                else
                    hud.DrawText(fitText(discoverSearch, 13.0f * ui,
                                         discoverSearchW - 44.0f * ui),
                                 discoverSearchX + 32.0f * ui,
                                 discoverControlsY + (discoverControlsH - 13.0f * ui) * 0.5f,
                                 13.0f * ui, ui::text);
                const std::string genreLabel = fitText("Genre: " + discoverGenre,
                    12.0f * ui, discoverGenreW - 18.0f * ui);
                ui::Button(hud, discoverGenreX, discoverControlsY, discoverGenreW,
                           discoverControlsH, genreLabel,
                           ui::Hot(mousePosition, discoverGenreX, discoverControlsY,
                                   discoverGenreW, discoverControlsH),
                           ui::Tone::Normal, discoverGenre != "All", 12.0f * ui, 8.0f * ui);
                for (int i = 0; i < 3; ++i)
                {
                    const float sortButtonX = discoverSortX + discoverSortOffsets[i];
                    ui::Button(hud, sortButtonX, discoverControlsY,
                               discoverSortWidths[i], discoverControlsH, discoverSortLabels[i],
                               ui::Hot(mousePosition, sortButtonX, discoverControlsY,
                                       discoverSortWidths[i], discoverControlsH),
                               ui::Tone::Normal, discoverSort == i, 11.5f * ui, 8.0f * ui);
                }

                // ---- Featured game hero ----
                if (!dashboardGames.empty())
                {
                    const KlyroGame& hero = *dashboardGames.front();
                    const glm::vec3 heroTint = gameColors[0];
                    ui::Card(hud, cardStartX, discoverHeroY, contentWidth,
                             discoverHeroHeight, ui::surface, 16.0f * ui);
                    hud.Rect(cardStartX + contentWidth * 0.45f, discoverHeroY + 1.0f,
                             contentWidth * 0.55f - 17.0f * ui,
                             discoverHeroHeight - 2.0f * ui, heroTint, 0.09f,
                             15.0f * ui);
                    hud.Rect(discoverHeroArtX, discoverHeroY + 12.0f * ui,
                             discoverHeroArtSize, discoverHeroArtSize, heroTint,
                             1.0f, 13.0f * ui);
                    hud.Rect(discoverHeroArtX + discoverHeroArtSize * 0.44f,
                             discoverHeroY + 12.0f * ui + discoverHeroArtSize * 0.44f,
                             discoverHeroArtSize * 0.56f - 2.0f * ui,
                             discoverHeroArtSize * 0.56f - 2.0f * ui,
                             glm::vec3(heroTint.r * 0.52f, heroTint.g * 0.52f,
                                       heroTint.b * 0.56f),
                             0.55f, 12.0f * ui);
                    hud.DrawTextCentered(initialFor(hero.name),
                        discoverHeroArtX + discoverHeroArtSize * 0.5f,
                        discoverHeroY + 12.0f * ui +
                            discoverHeroArtSize * 0.5f - 36.0f * ui,
                        52.0f * ui, glm::vec3(1.0f), 0.92f);

                    const float heroTextWidth = std::max(160.0f * ui,
                        discoverHeroArtX - cardStartX - 48.0f * ui);
                    ui::Badge(hud, discoverHasFilter ? "Top result" : "Featured",
                              cardStartX + 24.0f * ui,
                              discoverHeroY + 16.0f * ui, ui::gold, ui::ink,
                              10.0f * ui, 20.0f * ui, 9.0f * ui);
                    hud.DrawText(fitText(hero.name, 22.0f * ui, heroTextWidth),
                                 cardStartX + 24.0f * ui,
                                 discoverHeroY + 42.0f * ui, 22.0f * ui, ui::text);
                    const std::string heroCreator = "By " +
                        (hero.creatorName.empty() ? std::string("Klyro creator")
                                                  : hero.creatorName) +
                        "  -  " + hero.genre;
                    hud.DrawText(fitText(heroCreator, 12.0f * ui, heroTextWidth),
                                 cardStartX + 24.0f * ui,
                                 discoverHeroY + 72.0f * ui, 12.0f * ui, ui::textSoft);
                    const int heroTenths = static_cast<int>(
                        hero.averageRating * 10.0 + 0.5);
                    const std::string heroStats =
                        "Rating " + std::to_string(heroTenths / 10) + "." +
                        std::to_string(heroTenths % 10) + "  -  " +
                        formatCount(hero.visits) + " visits  -  " +
                        formatCount(hero.playing) + " playing";
                    hud.DrawText(fitText(heroStats, 11.0f * ui, heroTextWidth),
                                 cardStartX + 24.0f * ui,
                                 discoverHeroY + 90.0f * ui, 11.0f * ui, ui::muted);
                    const std::string heroDescription = hero.description.empty()
                        ? std::string("Jump into a Klyro game.") : hero.description;
                    hud.DrawText(fitText(heroDescription, 11.0f * ui, heroTextWidth),
                                 cardStartX + 24.0f * ui,
                                 discoverHeroY + 106.0f * ui, 11.0f * ui, ui::faint);

                    const bool heroPlayHovered = ui::Hot(mousePosition,
                        discoverHeroPlayX, discoverHeroPlayY,
                        discoverHeroPlayW, discoverHeroPlayH);
                    const glm::vec3 playFill =
                        heroPlayHovered ? ui::accentHover : ui::accent;
                    ui::Button(hud, discoverHeroPlayX, discoverHeroPlayY,
                               discoverHeroPlayW, discoverHeroPlayH, "Play",
                               heroPlayHovered, ui::Tone::Primary, false,
                               15.0f * ui, 10.0f * ui);
                    ui::DrawIcon(hud, ui::Icon::Play,
                                 discoverHeroPlayX + 34.0f * ui,
                                 discoverHeroPlayY + discoverHeroPlayH * 0.5f,
                                 12.0f * ui, glm::vec3(1.0f), playFill);
                }
                else
                {
                    ui::Card(hud, cardStartX, discoverHeroY, contentWidth,
                             discoverHeroHeight, ui::surface, 16.0f * ui);
                    const std::string emptyText = !gameCatalogError.empty()
                        ? "Catalog could not be loaded: " +
                              fitText(gameCatalogError, 14.0f * ui,
                                      contentWidth - 48.0f * ui)
                        : discoverHasFilter
                            ? std::string("No games match your search.")
                            : std::string("No games are published yet.");
                    hud.DrawText(emptyText, cardStartX + 24.0f * ui,
                                 discoverHeroY + 84.0f * ui, 14.0f * ui,
                                 gameCatalogError.empty() ? ui::muted : ui::danger);
                }

                // ---- Game grid ----
                const std::string gridTitle = discoverHasFilter
                    ? "Results (" + std::to_string(dashboardGames.size()) + ")"
                    : std::string("Recommended for you");
                hud.DrawText(gridTitle, cardStartX,
                             discoverGridY - 30.0f * ui, 16.0f * ui, ui::text);
                if (dashboardGames.size() > static_cast<size_t>(discoverCapacity))
                {
                    drawRightText(
                        "+" + std::to_string(dashboardGames.size() -
                               static_cast<size_t>(discoverCapacity)) + " more games",
                        cardStartX + contentWidth, discoverGridY - 26.0f * ui,
                        11.0f * ui, ui::muted);
                }
                const size_t discoverCount = std::min(
                    static_cast<size_t>(discoverCapacity), dashboardGames.size());
                for (size_t i = 0; i < discoverCount; ++i)
                {
                    const KlyroGame& game = *dashboardGames[i];
                    const int column = static_cast<int>(i) % discoverColumns;
                    const int row = static_cast<int>(i) / discoverColumns;
                    const float x = cardStartX +
                        static_cast<float>(column) * (discoverCardWidth + discoverGap);
                    const float y = discoverGridY +
                        static_cast<float>(row) * (discoverCardHeight + discoverGap);
                    const bool hovered = ui::Hot(mousePosition, x, y,
                                                 discoverCardWidth, discoverCardHeight);
                    const glm::vec3 tint =
                        gameColors[i % (sizeof(gameColors) / sizeof(gameColors[0]))];
                    ui::Card(hud, x, y, discoverCardWidth, discoverCardHeight,
                             hovered ? ui::surfaceRaised : ui::surface,
                             12.0f * ui, hovered ? ui::accent : ui::border);
                    const float thumbX = x + 8.0f * ui;
                    const float thumbY = y + 8.0f * ui;
                    const float thumbW = discoverCardWidth - 16.0f * ui;
                    const float thumbH = discoverThumbHeight - 6.0f * ui;
                    hud.Rect(thumbX, thumbY, thumbW, thumbH, tint, 1.0f, 9.0f * ui);
                    hud.Rect(thumbX, thumbY + thumbH * 0.52f, thumbW,
                             thumbH * 0.48f,
                             glm::vec3(tint.r * 0.50f, tint.g * 0.50f,
                                       tint.b * 0.56f),
                             0.55f, 9.0f * ui);
                    hud.DrawTextCentered(initialFor(game.name),
                                         thumbX + thumbW * 0.5f,
                                         thumbY + thumbH * 0.5f - 22.0f * ui,
                                         40.0f * ui, glm::vec3(1.0f), 0.88f);
                    ui::Badge(hud, game.genre, thumbX + 8.0f * ui,
                              thumbY + 8.0f * ui, glm::vec3(0.03f, 0.04f, 0.06f),
                              ui::text, 9.5f * ui, 17.0f * ui, 7.0f * ui);
                    const std::string playingText =
                        formatCount(game.playing) + " playing";
                    const float playingWidth =
                        hud.TextWidth(playingText, 9.5f * ui) + 14.0f * ui;
                    hud.Rect(thumbX + thumbW - playingWidth - 8.0f * ui,
                             thumbY + thumbH - 25.0f * ui, playingWidth,
                             17.0f * ui, glm::vec3(0.03f, 0.04f, 0.06f),
                             0.72f, 8.5f * ui);
                    hud.DrawText(playingText,
                                 thumbX + thumbW - playingWidth - 1.0f * ui,
                                 thumbY + thumbH - 21.0f * ui, 9.5f * ui,
                                 ui::text);
                    const float textY = y + discoverThumbHeight + 2.0f * ui;
                    hud.DrawText(fitText(game.name, 13.0f * ui,
                                         discoverCardWidth - 24.0f * ui),
                                 x + 12.0f * ui, textY, 13.0f * ui, ui::text);
                    const std::string creatorLine = "By " +
                        (game.creatorName.empty() ? std::string("Klyro creator")
                                                  : game.creatorName);
                    hud.DrawText(fitText(creatorLine, 10.5f * ui,
                                         discoverCardWidth * 0.46f),
                                 x + 12.0f * ui, textY + 18.0f * ui,
                                 10.5f * ui, ui::muted);
                    const int tenths = static_cast<int>(
                        game.averageRating * 10.0 + 0.5);
                    const std::string ratingText =
                        std::to_string(tenths / 10) + "." +
                        std::to_string(tenths % 10) + "  " +
                        formatCount(game.visits);
                    drawRightText(ratingText, x + discoverCardWidth - 12.0f * ui,
                                  textY + 18.5f * ui, 10.0f * ui, ui::faint);
                }
                if (!pageStatus.empty())
                    hud.DrawText(pageStatus, cardStartX, topbarHeight + 5.0f * ui,
                                 11.0f * ui,
                                 pageStatusIsError ? ui::danger : ui::success);
            }
            else
            {
                std::string pageTitle = "Page";
                ui::Icon pageIcon = ui::Icon::Home;
                if (activePage == 1) { pageTitle = "Profile"; pageIcon = ui::Icon::User; }
                else if (activePage == 2) { pageTitle = "Messages"; pageIcon = ui::Icon::Chat; }
                else if (activePage == 3) { pageTitle = "Friends"; pageIcon = ui::Icon::Friends; }
                else if (activePage == 4) { pageTitle = "Avatar"; pageIcon = ui::Icon::Shirt; }
                else if (activePage == 5) { pageTitle = "Inventory"; pageIcon = ui::Icon::Bag; }
                else if (activePage == 6) { pageTitle = "Groups"; pageIcon = ui::Icon::Group; }
                else if (activePage == 8) { pageTitle = "Marketplace"; pageIcon = ui::Icon::Store; }
                else if (activePage == 9) { pageTitle = "Create"; pageIcon = ui::Icon::Plus; }
                else if (activePage == 10) { pageTitle = "Studio"; pageIcon = ui::Icon::Sliders; }
                if (activePage == 5 && marketplaceSelected)
                {
                    pageTitle = "Marketplace";
                    pageIcon = ui::Icon::Store;
                }

                hud.Rect(cardStartX, 82.0f, 34.0f, 34.0f, ui::accentSoft, 1.0f, 10.0f);
                ui::DrawIcon(hud, pageIcon, cardStartX + 17.0f, 99.0f, 18.0f,
                             ui::accent, ui::accentSoft);
                hud.DrawText(pageTitle, cardStartX + 46.0f, 85.0f, 21.0f, ui::text);

                const bool featurePage = activePage >= 2 && activePage <= 6;
                const float pageCardHeight = activePage == 1
                    ? std::max(300.0f, static_cast<float>(screenHeight) - 158.0f)
                    : activePage == 10
                    ? std::max(460.0f, static_cast<float>(screenHeight) - 166.0f)
                    : activePage == 9 ? 340.0f
                    : featurePage ? std::max(230.0f, static_cast<float>(screenHeight) - 206.0f)
                                  : 230.0f;
                ui::Card(hud, cardStartX, 132.0f, contentWidth, pageCardHeight,
                         ui::surface, 14.0f);
                if (activePage == 1)
                {
                    const KlyroUser& user = api.CurrentUser();
                    const std::string displayName =
                        user.displayName.empty() ? "Guest" : user.displayName;
                    const std::string username =
                        user.username.empty() ? "guest" : user.username;
                    ui::Avatar(hud, cardStartX + 62.0f, 196.0f, 30.0f, ui::accent,
                               displayName);
                    hud.DrawText(displayName, cardStartX + 108.0f, 164.0f, 24.0f,
                                 ui::text);
                    hud.DrawText("@" + username, cardStartX + 108.0f, 196.0f, 13.0f,
                                 ui::muted);
                    ui::Badge(hud, "Signed in", cardStartX + 108.0f, 218.0f,
                              ui::successSoft, ui::success, 10.0f, 20.0f, 9.0f);
                    ui::Divider(hud, cardStartX + 30.0f, 252.0f, contentWidth - 60.0f);
                    hud.DrawText("Account status", cardStartX + 30.0f, 268.0f, 13.0f,
                                 ui::textSoft);
                    if (!pageStatus.empty())
                    {
                        hud.DrawText(pageStatus, cardStartX + 30.0f, 294.0f, 12.0f,
                                     pageStatusIsError ? ui::danger : ui::success);
                    }
                    else if (pageModerationActions.empty())
                    {
                        hud.DrawText("No active warnings or restrictions",
                                     cardStartX + 30.0f, 294.0f, 12.0f, ui::muted);
                    }
                    else
                    {
                        float actionY = 294.0f;
                        size_t displayedActions = 0;
                        for (const auto& action : pageModerationActions)
                        {
                            if (!action.is_object())
                                continue;
                            if (displayedActions == 2)
                                break;
                            const std::string name = action.value("action", "moderation");
                            const std::string reason = action.value("reason", "");
                            const std::string summary = name + ": " +
                                (reason.size() > 60 ? reason.substr(0, 57) + "..." : reason);
                            hud.DrawText(summary, cardStartX + 30.0f, actionY, 12.0f,
                                         ui::warning);
                            actionY += 20.0f;
                            ++displayedActions;
                        }
                    }
#ifdef KLYRO_HAS_ULTIMATE_ANTICHEAT
                    hud.DrawText("UltimateAntiCheat by AlSch092; AGPL-3.0; no warranty.",
                                 cardStartX + 30.0f, 374.0f, 11.0f, ui::faint);
                    hud.DrawText("License: assets/Legal/UltimateAntiCheat-LICENSE.txt",
                                 cardStartX + 30.0f, 392.0f, 11.0f, ui::faint);
                    hud.DrawText("Source: source/UltimateAntiCheat; Klyro source: github.com/klyrox101010/klyro",
                                 cardStartX + 30.0f, 410.0f, 11.0f, ui::faint);
#endif
                    ui::Button(hud, mousePosition, cardStartX + 30.0f,
                               screenHeight - 92.0f, 180.0f, 40.0f, "Log out",
                               ui::Tone::Danger, false, 13.0f, 9.0f);
                }
                else if (featurePage)
                {
                    const glm::vec3 accent = ui::accent;
                    auto drawButton = [&](const std::string& label, float x, float y,
                                          float width, float height, bool selected)
                    {
                        ui::Button(hud, mousePosition, x, y, width, height, label,
                                   ui::Tone::Normal, selected, 12.5f, 8.0f);
                    };
                    auto drawInput = [&](const std::string& value, const std::string& hint,
                                         float x, float y, float width, float height,
                                         bool focused)
                    {
                        ui::Field(hud, x, y, width, height, value, hint, focused,
                                 13.5f, 8.0f);
                    };
                    if (!pageStatus.empty())
                    {
                        std::string status = pageStatus;
                        if (status.size() > 110)
                            status = status.substr(0, 107) + "...";
                        hud.DrawText(status, cardStartX, 118.0f, 12.0f,
                                     pageStatusIsError ? ui::danger : ui::success);
                    }
                    ui::Button(hud, mousePosition, cardStartX + contentWidth - 112.0f,
                               86.0f, 96.0f, 32.0f, "Refresh", ui::Tone::Ghost,
                               false, 12.0f, 8.0f);

                    if (activePage == 2)
                    {
                        const float paneX = cardStartX + 16.0f;
                        const float paneWidth = 210.0f;
                        const float rightX = cardStartX + 250.0f;
                        const float inputY = screenHeight - 128.0f;
                        const float rightLimit = cardStartX + contentWidth - 16.0f;

                        hud.DrawText("Conversations", paneX + 4.0f, 138.0f, 12.0f, ui::muted);
                        auto drawConversation = [&](const std::string& label, float y,
                                                    bool selected)
                        {
                            const bool hovered = ui::Hot(mousePosition, paneX, y,
                                                         paneWidth, 32.0f);
                            if (selected)
                            {
                                hud.Rect(paneX, y, paneWidth, 32.0f, ui::accentSoft,
                                         1.0f, 8.0f);
                                hud.Rect(paneX, y + 7.0f, 3.0f, 18.0f, ui::accent,
                                         1.0f, 1.5f);
                            }
                            else if (hovered)
                            {
                                hud.Rect(paneX, y, paneWidth, 32.0f, ui::surfaceRaised,
                                         1.0f, 8.0f);
                            }
                            hud.DrawText(label, paneX + 14.0f, y + 9.0f, 12.5f,
                                         selected ? ui::text
                                                  : (hovered ? ui::text : ui::textSoft));
                        };
                        drawConversation("Global chat", 154.0f, selectedMessageFriend == 0);
                        for (size_t i = 0; i < pageFriends.size() && i < 8; ++i)
                        {
                            const float rowY = 198.0f + static_cast<float>(i) * 38.0f;
                            std::string name = pageFriends[i].value("displayName", "");
                            if (name.empty())
                                name = pageFriends[i].value("username", "Friend");
                            if (name.size() > 19) name.resize(19);
                            drawConversation(name, rowY,
                                selectedMessageFriend == pageFriends[i].value("id", 0LL));
                        }
                        hud.Rect(cardStartX + 236.0f, 146.0f, 1.0f,
                                 std::max(0.0f, pageCardHeight - 28.0f), ui::borderSoft);

                        std::string conversationTitle = "Global chat";
                        if (selectedMessageFriend != 0)
                        {
                            conversationTitle = "Direct message";
                            for (const auto& friendInfo : pageFriends)
                            {
                                if (friendInfo.value("id", 0LL) == selectedMessageFriend)
                                {
                                    conversationTitle = friendInfo.value("displayName",
                                        friendInfo.value("username", conversationTitle));
                                    break;
                                }
                            }
                            if (conversationTitle.size() > 40) conversationTitle.resize(40);
                        }
                        hud.DrawText(conversationTitle, rightX, 148.0f, 16.0f, ui::text);
                        const std::string channelTag =
                            selectedMessageFriend == 0 ? "Public" : "Private";
                        const float channelTagW = hud.TextWidth(channelTag, 10.0f) + 16.0f;
                        ui::Badge(hud, channelTag, rightLimit - channelTagW, 150.0f,
                                  ui::surfaceRaised, ui::muted, 10.0f, 18.0f, 8.0f);

                        std::vector<size_t> visibleMessages;
                        for (size_t i = 0; i < pageMessages.size(); ++i)
                        {
                            const auto& item = pageMessages[i];
                            if (selectedMessageFriend == 0 ||
                                (item.value("channel", "") == "direct" &&
                                 ((item.value("senderId", 0LL) == api.CurrentUser().id &&
                                   item.value("recipientId", 0LL) == selectedMessageFriend) ||
                                  (item.value("senderId", 0LL) == selectedMessageFriend &&
                                   item.value("recipientId", 0LL) == api.CurrentUser().id))))
                                visibleMessages.push_back(i);
                        }
                        const size_t firstMessage = visibleMessages.size() > 6
                            ? visibleMessages.size() - 6 : 0;
                        if (visibleMessages.empty())
                            hud.DrawText(selectedMessageFriend == 0
                                             ? "No messages yet. Start the conversation."
                                             : "No messages with this friend yet.",
                                         rightX, 190.0f, 13.0f, ui::muted);
                        for (size_t i = firstMessage; i < visibleMessages.size(); ++i)
                        {
                            const auto& item = pageMessages[visibleMessages[i]];
                            const float rowY = 180.0f +
                                static_cast<float>(i - firstMessage) * 56.0f;
                            const bool ownMessage =
                                item.value("senderId", 0LL) == api.CurrentUser().id;
                            std::string sender = ownMessage ? "You" :
                                item.value("senderName", "User");
                            if (sender.size() > 28) sender.resize(28);
                            hud.DrawText(sender, rightX, rowY, 11.0f,
                                         ownMessage ? ui::accent : ui::muted);
                            std::string body = item.value("body", "");
                            if (body.size() > 70)
                                body = body.substr(0, 67) + "...";
                            const float bubbleW = std::min(
                                hud.TextWidth(body, 13.0f) + 24.0f,
                                rightLimit - rightX);
                            const float bubbleH = 30.0f;
                            hud.Rect(rightX, rowY + 16.0f, bubbleW, bubbleH,
                                     ownMessage ? ui::accent : ui::borderSoft,
                                     1.0f, 9.0f);
                            hud.Rect(rightX + 1.0f, rowY + 17.0f, bubbleW - 2.0f,
                                     bubbleH - 2.0f,
                                     ownMessage ? glm::vec3(0.135f, 0.205f, 0.350f)
                                                : ui::surfaceRaised,
                                     1.0f, 8.0f);
                            hud.DrawText(body, rightX + 12.0f, rowY + 24.0f, 13.0f,
                                         ui::text);
                        }
                        const float inputWidth = contentWidth - 364.0f;
                        drawInput(messageInput, "Write a message...", rightX, inputY,
                                  inputWidth, 42.0f, pageTextField == 0);
                        ui::Button(hud, mousePosition, cardStartX + contentWidth - 100.0f,
                                   inputY, 84.0f, 42.0f, "Send", ui::Tone::Primary,
                                   false, 13.0f, 9.0f);
                    }
                    else if (activePage == 3)
                    {
                        const float leftX = cardStartX + 20.0f;
                        const float rightX = cardStartX + contentWidth * 0.52f;
                        drawInput(friendSearch, "Search usernames...", leftX, 154.0f,
                                  268.0f, 36.0f, pageTextField == 1);
                        drawButton("Search", leftX + 278.0f, 154.0f, 96.0f, 36.0f, false);
                        hud.DrawText("Search results", leftX, 202.0f, 12.0f, accent);
                        for (size_t i = 0; i < pageUsers.size() && i < 4; ++i)
                        {
                            const float rowY = 226.0f + static_cast<float>(i) * 38.0f;
                            std::string name = pageUsers[i].value("displayName",
                                pageUsers[i].value("username", "User"));
                            if (name.size() > 24) name.resize(24);
                            ui::Avatar(hud, leftX + 14.0f, rowY + 15.0f, 13.0f,
                                       glm::vec3(0.22f, 0.32f, 0.50f), name);
                            hud.DrawText(name, leftX + 36.0f, rowY + 8.0f, 13.5f, ui::text);
                            const bool isSelf =
                                pageUsers[i].value("id", 0LL) == api.CurrentUser().id;
                            drawButton(isSelf ? "You" : "Add", leftX + 300.0f, rowY,
                                       74.0f, 30.0f, isSelf);
                            if (!isSelf)
                                drawButton("Report", leftX + 384.0f, rowY,
                                           70.0f, 30.0f, false);
                        }
                        hud.Rect(cardStartX + contentWidth * 0.49f, 150.0f, 1.0f,
                                 std::max(0.0f, pageCardHeight - 32.0f), ui::borderSoft);
                        hud.DrawText("Your friends", rightX, 158.0f, 12.0f, accent);
                        for (size_t i = 0; i < pageFriends.size() && i < 4; ++i)
                        {
                            const float rowY = 184.0f + static_cast<float>(i) * 36.0f;
                            std::string name = pageFriends[i].value("displayName",
                                pageFriends[i].value("username", "Friend"));
                            if (name.size() > 24) name.resize(24);
                            ui::Avatar(hud, rightX + 13.0f, rowY + 9.0f, 12.0f,
                                       glm::vec3(0.24f, 0.34f, 0.52f), name);
                            hud.DrawText(name, rightX + 32.0f, rowY + 2.0f, 13.5f,
                                         ui::text);
                            drawButton("Report", cardStartX + contentWidth - 86.0f,
                                       rowY - 4.0f, 70.0f, 26.0f, false);
                        }
                        if (pageFriends.empty())
                            hud.DrawText("Your friends will appear here.",
                                         rightX, 184.0f, 12.5f, ui::muted);
                        hud.DrawText("Incoming requests", rightX, 350.0f, 12.0f, accent);
                        for (size_t i = 0; i < pageFriendRequests.size() && i < 4; ++i)
                        {
                            const float rowY = 378.0f + static_cast<float>(i) * 38.0f;
                            std::string name = pageFriendRequests[i].value("displayName",
                                pageFriendRequests[i].value("username", "User"));
                            if (name.size() > 23) name.resize(23);
                            ui::Avatar(hud, rightX + 13.0f, rowY + 15.0f, 13.0f,
                                       glm::vec3(0.24f, 0.34f, 0.52f), name);
                            hud.DrawText(name, rightX + 34.0f, rowY + 8.0f, 13.5f,
                                         ui::text);
                            drawButton("Accept",
                                       cardStartX + contentWidth * 0.91f - 76.0f,
                                       rowY, 76.0f, 30.0f, false);
                        }
                        if (pageFriendRequests.empty())
                            hud.DrawText("No incoming requests.",
                                         rightX, 378.0f, 12.5f, ui::muted);
                    }
                    else if (activePage == 4)
                    {
                        const float avatarX = cardStartX + 64.0f;
                        const float avatarY = 190.0f;
                        const std::string colorName = api.CurrentUser().avatarColor;
                        glm::vec3 shirtColor(0.28f, 0.48f, 0.90f);
                        if (colorName == "purple") shirtColor = glm::vec3(0.60f, 0.34f, 0.83f);
                        else if (colorName == "green") shirtColor = glm::vec3(0.26f, 0.68f, 0.42f);
                        else if (colorName == "red") shirtColor = glm::vec3(0.84f, 0.30f, 0.30f);

                        const float previewX = cardStartX + 34.0f;
                        const float previewY = 176.0f;
                        const float previewW = 280.0f;
                        const float previewH = 256.0f;
                        ui::Card(hud, previewX, previewY, previewW, previewH, ui::field,
                                 14.0f, ui::borderSoft);
                        hud.Rect(previewX + 14.0f, previewY + 12.0f, 92.0f, 20.0f,
                                 ui::surfaceRaised, 1.0f, 10.0f);
                        hud.DrawText("Avatar preview", previewX + 24.0f, previewY + 17.0f,
                                     10.0f, ui::textSoft);

                        // Soft halo and floor shadow behind the character.
                        hud.Rect(avatarX + 62.0f, avatarY - 2.0f, 90.0f, 90.0f,
                                 ui::accent, 0.14f, 45.0f);
                        hud.Rect(avatarX + 58.0f, avatarY + 214.0f, 98.0f, 16.0f,
                                 glm::vec3(0.0f), 0.28f, 8.0f);

                        hud.Rect(avatarX + 78.0f, avatarY, 58.0f, 58.0f,
                                 glm::vec3(0.90f, 0.72f, 0.58f), 1.0f, 18.0f);
                        hud.Rect(avatarX + 58.0f, avatarY + 62.0f, 98.0f, 102.0f,
                                 shirtColor, 1.0f, 14.0f);
                        const glm::vec3 skinColor(0.94f, 0.70f, 0.50f);
                        hud.Rect(avatarX + 35.0f, avatarY + 68.0f, 23.0f, 86.0f,
                                 skinColor, 1.0f, 10.0f);
                        hud.Rect(avatarX + 156.0f, avatarY + 68.0f, 23.0f, 86.0f,
                                 skinColor, 1.0f, 10.0f);
                        hud.Rect(avatarX + 92.0f, avatarY + 20.0f, 6.0f, 8.0f,
                                 glm::vec3(0.08f, 0.10f, 0.15f), 1.0f, 3.0f);
                        hud.Rect(avatarX + 116.0f, avatarY + 20.0f, 6.0f, 8.0f,
                                 glm::vec3(0.08f, 0.10f, 0.15f), 1.0f, 3.0f);
                        hud.Rect(avatarX + 101.0f, avatarY + 39.0f, 14.0f, 4.0f,
                                 glm::vec3(0.08f, 0.10f, 0.15f), 1.0f, 2.0f);
                        hud.Rect(avatarX + 63.0f, avatarY + 164.0f, 38.0f, 66.0f,
                                 glm::vec3(0.20f, 0.25f, 0.36f), 1.0f, 8.0f);
                        hud.Rect(avatarX + 113.0f, avatarY + 164.0f, 38.0f, 66.0f,
                                 glm::vec3(0.20f, 0.25f, 0.36f), 1.0f, 8.0f);

                        const float paletteX = cardStartX + contentWidth * 0.56f;
                        hud.DrawText("Choose your color", paletteX, 194.0f, 18.0f, ui::text);
                        hud.DrawText("Shown on your character in every game.",
                                     paletteX, 220.0f, 12.0f, ui::muted);
                        const char* colorLabels[] = {"Blue", "Purple", "Green", "Red"};
                        const glm::vec3 colors[] = {
                            glm::vec3(0.28f, 0.48f, 0.90f),
                            glm::vec3(0.60f, 0.34f, 0.83f),
                            glm::vec3(0.26f, 0.68f, 0.42f),
                            glm::vec3(0.84f, 0.30f, 0.30f),
                        };
                        for (int i = 0; i < 4; ++i)
                        {
                            const float x = paletteX + i * 58.0f;
                            const bool selected = colorName == std::string(
                                i == 0 ? "blue" : i == 1 ? "purple" : i == 2 ? "green" : "red");
                            if (selected)
                            {
                                hud.Rect(x - 4.0f, 234.0f, 50.0f, 50.0f, ui::accent,
                                         1.0f, 15.0f);
                                hud.Rect(x - 1.0f, 237.0f, 44.0f, 44.0f, ui::surface,
                                         1.0f, 12.0f);
                            }
                            hud.Rect(x, 238.0f, 42.0f, 42.0f, colors[i], 1.0f, 10.0f);
                            if (selected)
                                ui::DrawIcon(hud, ui::Icon::Check, x + 21.0f, 259.0f,
                                             18.0f, glm::vec3(1.0f), colors[i]);
                            hud.DrawText(colorLabels[i], x - 1.0f, 294.0f, 12.0f,
                                         selected ? ui::text : ui::muted);
                        }
                        hud.DrawText("Your choice is saved to your account.",
                                     paletteX, 342.0f, 12.5f, ui::muted);
                    }
                    else if (activePage == 5)
                    {
                        drawButton("My items", cardStartX + 20.0f, 150.0f, 122.0f, 36.0f,
                                   !marketplaceSelected);
                        drawButton("Marketplace", cardStartX + 154.0f, 150.0f, 132.0f,
                                   36.0f, marketplaceSelected);
                        const std::string marketBalanceText = "Balance: " +
                            std::to_string(std::max(0LL, api.CurrentUser().balance)) +
                            " coins";
                        const float marketBalanceWidth =
                            hud.TextWidth(marketBalanceText, 13.0f) + 48.0f;
                        const float marketBalanceX =
                            cardStartX + contentWidth - 24.0f - marketBalanceWidth;
                        hud.Rect(marketBalanceX, 154.0f, marketBalanceWidth, 30.0f,
                                 ui::field, 1.0f, 10.0f);
                        ui::DrawIcon(hud, ui::Icon::Coin, marketBalanceX + 17.0f,
                                     169.0f, 15.0f, ui::gold, ui::field);
                        hud.DrawText(marketBalanceText, marketBalanceX + 31.0f,
                                     161.0f, 13.0f, ui::text);
                        if (marketplaceSelected)
                        {
                            hud.DrawText("Item", cardStartX + 24.0f, 196.0f, 11.0f, ui::muted);
                            hud.DrawText("Price (coins)", cardStartX + contentWidth - 232.0f,
                                         196.0f, 11.0f, ui::muted);
                            for (size_t i = 0; i < pageAssets.size() && i < 7; ++i)
                            {
                                const auto& asset = pageAssets[i];
                                const float rowY = 206.0f + static_cast<float>(i) * 52.0f;
                                hud.Rect(cardStartX + 16.0f, rowY, contentWidth - 32.0f,
                                         42.0f, glm::vec3(0.084f, 0.102f, 0.135f),
                                         1.0f, 10.0f);
                                std::string name = asset.value("name", "Item");
                                if (name.size() > 38) name.resize(38);
                                ui::Monogram(hud, cardStartX + 24.0f, rowY + 6.0f, 30.0f,
                                             glm::vec3(0.22f, 0.34f, 0.56f), name,
                                             glm::vec3(1.0f), 8.0f);
                                hud.DrawText(name, cardStartX + 64.0f, rowY + 14.0f,
                                             13.5f, ui::text);
                                const long long price =
                                    std::max(0LL, asset.value("price", 0LL));
                                hud.DrawText(std::to_string(price),
                                             cardStartX + contentWidth - 232.0f, rowY + 14.0f,
                                             13.5f, ui::textSoft);
                                bool owned = false;
                                for (const auto& item : pageInventory)
                                    owned = owned || item.value("id", 0LL) == asset.value("id", 0LL);
                                const std::string buyLabel = owned
                                    ? std::string("Owned")
                                    : (price > 0
                                           ? "Buy - " + std::to_string(price) + " coins"
                                           : std::string("Get"));
                                ui::Button(hud, mousePosition,
                                           cardStartX + contentWidth - 164.0f,
                                           rowY, 144.0f, 36.0f,
                                           buyLabel,
                                           owned ? ui::Tone::Normal : ui::Tone::Primary,
                                           owned, 12.5f, 8.0f);
                            }
                            if (pageAssets.empty())
                                hud.DrawText("No items are available right now.",
                                             cardStartX + 24.0f, 222.0f, 13.0f, ui::muted);
                        }
                        else
                        {
                            for (size_t i = 0; i < pageInventory.size() && i < 8; ++i)
                            {
                                const auto& item = pageInventory[i];
                                const float rowY = 198.0f + static_cast<float>(i) * 48.0f;
                                hud.Rect(cardStartX + 16.0f, rowY, contentWidth - 32.0f,
                                         40.0f, glm::vec3(0.084f, 0.102f, 0.135f),
                                         1.0f, 10.0f);
                                std::string name = item.value("name", "Item");
                                if (name.size() > 56) name.resize(56);
                                ui::Monogram(hud, cardStartX + 24.0f, rowY + 5.0f, 30.0f,
                                             glm::vec3(0.22f, 0.34f, 0.56f), name,
                                             glm::vec3(1.0f), 8.0f);
                                hud.DrawText(name, cardStartX + 64.0f, rowY + 13.0f,
                                             13.5f, ui::text);
                                const std::string assetType =
                                    item.value("assetType", "Item");
                                const float typeWidth =
                                    hud.TextWidth(assetType, 10.0f) + 16.0f;
                                ui::Badge(hud, assetType,
                                          cardStartX + contentWidth - 24.0f - typeWidth,
                                          rowY + 11.0f, ui::surfaceRaised, ui::muted,
                                          10.0f, 18.0f, 8.0f);
                            }
                            if (pageInventory.empty())
                                hud.DrawText("Your inventory is empty. Visit the marketplace to find items.",
                                             cardStartX + 24.0f, 214.0f, 13.0f, ui::muted);
                        }
                    }
                    else if (activePage == 6)
                    {
                        const float formX = cardStartX + contentWidth * 0.57f;
                        hud.DrawText("Discover groups", cardStartX + 20.0f, 158.0f,
                                     12.0f, accent);
                        for (size_t i = 0; i < pageGroups.size() && i < 7; ++i)
                        {
                            const auto& group = pageGroups[i];
                            const float rowY = 194.0f + static_cast<float>(i) * 52.0f;
                            std::string name = group.value("name", "Group");
                            if (name.size() > 28) name.resize(28);
                            const long long memberCount = group.value("memberCount", 0LL);
                            ui::Monogram(hud, cardStartX + 20.0f, rowY + 2.0f, 30.0f,
                                         glm::vec3(0.24f, 0.32f, 0.52f), name,
                                         glm::vec3(1.0f), 8.0f);
                            hud.DrawText(name, cardStartX + 58.0f, rowY + 3.0f,
                                         13.5f, ui::text);
                            hud.DrawText(std::to_string(memberCount) +
                                         (memberCount == 1 ? " member" : " members"),
                                         cardStartX + 58.0f, rowY + 22.0f,
                                         11.0f, ui::muted);
                            drawButton("Join",
                                       cardStartX + contentWidth * 0.42f,
                                       rowY, 82.0f, 36.0f, false);
                        }
                        if (pageGroups.empty())
                            hud.DrawText("No groups yet. Create one to get started.",
                                         cardStartX + 20.0f, 198.0f, 13.0f, ui::muted);
                        hud.Rect(cardStartX + contentWidth * 0.52f, 150.0f, 1.0f,
                                 std::max(0.0f, pageCardHeight - 32.0f), ui::borderSoft);
                        hud.DrawText("Create a group", formX, 158.0f, 12.0f, accent);
                        drawInput(groupNameInput, "Group name", formX, 178.0f,
                                  contentWidth * 0.38f, 38.0f, pageTextField == 2);
                        drawInput(groupDescriptionInput, "Description", formX, 233.0f,
                                  contentWidth * 0.38f, 38.0f, pageTextField == 3);
                        drawButton("Create", formX, 290.0f, 120.0f, 40.0f, false);
                    }
                }
                else if (activePage == 9)
                {
                    const float formX = cardStartX + 24.0f;
                    const float formWidth = contentWidth - 48.0f;
                    auto drawTab = [&](const std::string& label, float x, bool selected)
                    {
                        ui::Button(hud, mousePosition, x, 146.0f, 142.0f, 36.0f, label,
                                   ui::Tone::Normal, selected, 13.0f, 9.0f);
                    };
                    drawTab("Create", formX, !showMyGames);
                    drawTab("My games", formX + 152.0f, showMyGames);

                    auto drawButton = [&](const std::string& label, float x, float y,
                                          float width, float height, bool destructive = false)
                    {
                        ui::Button(hud, mousePosition, x, y, width, height, label,
                                   destructive ? ui::Tone::Danger : ui::Tone::Normal,
                                   false, 12.5f, 9.0f);
                    };
                    auto drawGameInput = [&](const std::string& value,
                                             const std::string& hint,
                                             float y, float height, bool focused)
                    {
                        std::string display = value;
                        if (display.size() > 84)
                            display = display.substr(0, 81) + "...";
                        ui::Field(hud, formX, y, formWidth, height, display, hint,
                                  focused, 14.0f, 10.0f);
                    };

                    if (showMyGames)
                    {
                        hud.DrawText("Your published games", formX, 190.0f, 15.0f,
                                     ui::text);
                        size_t ownedIndex = 0;
                        for (const KlyroGame& game : api.Games())
                        {
                            if (game.ownerId != api.CurrentUser().id)
                                continue;
                            if (ownedIndex >= 5)
                                break;
                            const float rowY = 204.0f + static_cast<float>(ownedIndex) * 46.0f;
                            hud.Rect(formX - 8.0f, rowY - 4.0f, formWidth + 16.0f, 44.0f,
                                     glm::vec3(0.084f, 0.102f, 0.135f), 1.0f, 10.0f);
                            std::string label = game.name + "  -  " + game.genre;
                            if (label.size() > 42)
                                label = label.substr(0, 39) + "...";
                            ui::Monogram(hud, formX, rowY + 2.0f, 30.0f,
                                         glm::vec3(0.22f, 0.34f, 0.56f), game.name,
                                         glm::vec3(1.0f), 8.0f);
                            hud.DrawText(label, formX + 40.0f, rowY + 10.0f, 13.5f,
                                         ui::text);
                            if (pendingDeleteGameId == game.id)
                            {
                                drawButton("Confirm", formX + formWidth - 210.0f,
                                           rowY, 96.0f, 36.0f, true);
                                drawButton("Cancel", formX + formWidth - 106.0f,
                                           rowY, 96.0f, 36.0f);
                            }
                            else
                            {
                                if (game.genre == "Studio")
                                {
                                    drawButton("Edit",
                                               formX + formWidth - 312.0f,
                                               rowY, 96.0f, 36.0f);
                                }
                                drawButton("Delete", formX + formWidth - 106.0f,
                                           rowY, 96.0f, 36.0f, true);
                            }
                            ++ownedIndex;
                        }
                        if (ownedIndex == 0 && gameCatalogError.empty())
                            hud.DrawText("You have not published any games yet.",
                                         formX, 222.0f, 13.0f, ui::muted);
                    }
                    else if (customGameEditor)
                    {
                        hud.DrawText("Make your own game", formX, 190.0f, 15.0f,
                                     ui::text);
                        drawGameInput(gameNameInput, "Game name (required)", 214.0f,
                                      42.0f, pageTextField == 4);
                        drawGameInput(gameDescriptionInput, "Description (optional)", 274.0f,
                                      76.0f, pageTextField == 5);
                        ui::Button(hud, mousePosition, formX, 380.0f, 92.0f, 42.0f,
                                   "Back", ui::Tone::Ghost, false, 13.0f, 10.0f);
                        ui::Button(hud, mousePosition, formX + 110.0f, 380.0f, 150.0f,
                                   42.0f, "Publish", ui::Tone::Primary, false, 13.0f,
                                   10.0f);
                        ui::Button(hud, mousePosition, formX + 274.0f, 380.0f, 150.0f,
                                   42.0f, "Open Studio", ui::Tone::Normal, false, 13.0f,
                                   10.0f);
                    }
                    else
                    {
                        hud.DrawText("Choose how to start your game", formX, 190.0f,
                                     15.0f, ui::text);
                        const float choiceW = std::min(formWidth, 520.0f);
                        auto drawChoice = [&](const std::string& title,
                                              const std::string& detail,
                                              float y, float height)
                        {
                            const bool hovered = ui::Hot(mousePosition, formX, y,
                                                         choiceW, height);
                            const glm::vec3 fill = hovered
                                ? glm::vec3(0.105f, 0.130f, 0.175f)
                                : ui::surfaceRaised;
                            hud.Rect(formX, y, choiceW, height,
                                     hovered ? ui::accent : ui::border, 1.0f, 12.0f);
                            hud.Rect(formX + 1.0f, y + 1.0f, choiceW - 2.0f,
                                     height - 2.0f, fill, 1.0f, 11.0f);
                            hud.DrawText(title, formX + 18.0f, y + 8.0f, 14.0f, ui::text);
                            hud.DrawText(detail, formX + 18.0f, y + 27.0f, 11.0f, ui::muted);
                            ui::DrawIcon(hud, ui::Icon::ChevronRight,
                                         formX + choiceW - 22.0f, y + height * 0.5f,
                                         14.0f, hovered ? ui::accent : ui::muted, fill);
                        };
                        drawChoice("Make your own game",
                                   "Start from a blank page and publish it",
                                   198.0f, 50.0f);
                        drawChoice("Platformer",
                                   "Jump between platforms and reach the finish",
                                   270.0f, 48.0f);
                        drawChoice("Block sandbox",
                                   "Build and explore a world of blocks",
                                   330.0f, 48.0f);
                    }
                    if (!pageStatus.empty())
                    {
                        std::string status = pageStatus;
                        if (status.size() > 110)
                            status = status.substr(0, 107) + "...";
                        hud.DrawText(status, formX, 444.0f, 12.0f,
                                     pageStatusIsError ? ui::danger : ui::success);
                    }
                }
                else if (activePage == 10)
                {
                    auto drawButton = [&](const std::string& label, float x, float y,
                                          float width, float height, bool selected)
                    {
                        ui::Button(hud, mousePosition, x, y, width, height, label,
                                   ui::Tone::Normal, selected, 11.5f, 8.0f);
                    };
                    auto shortValue = [](float value)
                    {
                        std::string text = std::to_string(value);
                        if (text.size() > 6)
                            text.resize(6);
                        return text;
                    };

                    const float nameX = cardStartX + 156.0f;
                    const float nameWidth = contentWidth - 156.0f;
                    ui::Field(hud, nameX, 84.0f, nameWidth, 30.0f, studioProject.name,
                              "Project name", pageTextField == 6, 13.5f, 9.0f);
                    const bool projectPublished = studioProject.publishedGameId > 0;
                    const std::string projectBadge = projectPublished
                        ? "Published game " + std::to_string(studioProject.publishedGameId)
                        : "Local project";
                    const float projectBadgeW =
                        hud.TextWidth(projectBadge, 10.0f) + 18.0f;
                    ui::Badge(hud, projectBadge,
                              nameX + nameWidth - 10.0f - projectBadgeW, 89.0f,
                              projectPublished ? ui::successSoft : ui::surfaceRaised,
                              projectPublished ? ui::success : ui::muted,
                              10.0f, 20.0f, 9.0f);
                    if (!pageStatus.empty())
                    {
                        std::string status = pageStatus;
                        if (status.size() > 100)
                            status = status.substr(0, 97) + "...";
                        hud.DrawText(status, cardStartX, 118.0f, 11.0f,
                                     pageStatusIsError ? ui::danger : ui::success);
                    }

                    const char* toolbarLabels[] = {
                        "Add part", "Delete", "Save", "Load local",
                        "Load cloud", "Publish", "Run", "Play test",
                    };
                    for (int i = 0; i < 8; ++i)
                    {
                        const float x = studioToolbarX +
                            static_cast<float>(i) *
                                (studioToolbarButtonWidth + studioToolbarGap);
                        drawButton(toolbarLabels[i], x, studioToolbarY,
                                   studioToolbarButtonWidth, 34.0f, false);
                    }

                    ui::Card(hud, studioViewportX, studioViewportY,
                             studioViewportWidth, studioViewportHeight,
                             ui::field, 10.0f);
                    hud.DrawText("Scene view  -  top-down X/Z",
                                 studioViewportX + 12.0f, studioViewportY + 8.0f,
                                 11.5f, ui::accent);
                    const float pixelsPerUnit = std::min(
                        studioViewportWidth / 50.0f,
                        studioViewportHeight / 30.0f);
                    const float originX =
                        studioViewportX + studioViewportWidth * 0.5f;
                    const float originY =
                        studioViewportY + studioViewportHeight * 0.5f;
                    for (int unit = -25; unit <= 25; unit += 5)
                    {
                        const float x = originX + unit * pixelsPerUnit;
                        const float y = originY - unit * pixelsPerUnit;
                        if (x >= studioViewportX &&
                            x <= studioViewportX + studioViewportWidth)
                            hud.Rect(x, studioViewportY + 24.0f, 1.0f,
                                     studioViewportHeight - 24.0f,
                                     ui::borderSoft, 0.60f);
                        if (y >= studioViewportY + 24.0f &&
                            y <= studioViewportY + studioViewportHeight)
                            hud.Rect(studioViewportX, y,
                                     studioViewportWidth, 1.0f,
                                     ui::borderSoft, 0.60f);
                    }
                    hud.Rect(originX, studioViewportY + 24.0f, 2.0f,
                             studioViewportHeight - 24.0f,
                             ui::accent, 0.85f);
                    hud.Rect(studioViewportX, originY, studioViewportWidth, 2.0f,
                             ui::accent, 0.85f);

                    for (size_t i = 0; i < studioProject.parts.size(); ++i)
                    {
                        const StudioPart& part = studioProject.parts[i];
                        const float centerX =
                            originX + part.position.x * pixelsPerUnit;
                        const float centerY =
                            originY - part.position.z * pixelsPerUnit;
                        const float partWidth =
                            std::max(5.0f, part.size.x * pixelsPerUnit);
                        const float partHeight =
                            std::max(5.0f, part.size.z * pixelsPerUnit);
                        const float left = std::max(
                            studioViewportX, centerX - partWidth * 0.5f);
                        const float top = std::max(
                            studioViewportY + 24.0f, centerY - partHeight * 0.5f);
                        const float right = std::min(
                            studioViewportX + studioViewportWidth,
                            centerX + partWidth * 0.5f);
                        const float bottom = std::min(
                            studioViewportY + studioViewportHeight,
                            centerY + partHeight * 0.5f);
                        if (right <= left || bottom <= top)
                            continue;
                        hud.Rect(left, top, right - left, bottom - top, part.color);
                        if (static_cast<int>(i) == studioSelectedPart)
                        {
                            hud.Rect(left, top, right - left, 2.0f,
                                     glm::vec3(1.0f));
                            hud.Rect(left, bottom - 2.0f, right - left, 2.0f,
                                     glm::vec3(1.0f));
                            hud.Rect(left, top, 2.0f, bottom - top,
                                     glm::vec3(1.0f));
                            hud.Rect(right - 2.0f, top, 2.0f, bottom - top,
                                     glm::vec3(1.0f));
                        }
                        std::string label = part.name;
                        if (label.size() > 16)
                            label = label.substr(0, 13) + "...";
                        hud.DrawText(label, left + 3.0f, top + 3.0f,
                                     10.0f, glm::vec3(0.08f));
                    }

                    ui::Card(hud, studioRightX, studioViewportY,
                             studioRightWidth, 100.0f, ui::surface, 10.0f);
                    hud.DrawText("Explorer", studioRightX + 10.0f,
                                 studioViewportY + 8.0f, 12.0f, ui::accent);
                    if (studioProject.parts.empty())
                    {
                        hud.DrawText("No parts yet - use Add part",
                                     studioRightX + 10.0f, studioViewportY + 34.0f,
                                     11.0f, ui::muted);
                    }
                    for (size_t visibleRow = 0;
                         visibleRow < 4 &&
                             static_cast<size_t>(studioExplorerScroll) + visibleRow <
                                 studioProject.parts.size();
                         ++visibleRow)
                    {
                        const size_t i =
                            static_cast<size_t>(studioExplorerScroll) + visibleRow;
                        const float rowY = studioViewportY + 27.0f +
                            static_cast<float>(visibleRow) * 18.0f;
                        const bool selected =
                            static_cast<int>(i) == studioSelectedPart;
                        if (selected)
                            hud.Rect(studioRightX + 4.0f, rowY - 2.0f,
                                     studioRightWidth - 8.0f, 16.0f,
                                     ui::accentSoft, 1.0f, 5.0f);
                        std::string name = studioProject.parts[i].name;
                        if (name.size() > 30)
                            name = name.substr(0, 27) + "...";
                        hud.DrawText(name, studioRightX + 10.0f, rowY,
                                     11.0f, selected ? ui::text : ui::textSoft);
                    }

                    ui::Card(hud, studioRightX, 300.0f, studioRightWidth, 190.0f,
                             ui::surface, 10.0f);
                    hud.DrawText("Properties", studioRightX + 10.0f,
                                 305.0f, 12.0f, ui::accent);
                    if (studioSelectedPart >= 0 &&
                        static_cast<size_t>(studioSelectedPart) <
                            studioProject.parts.size())
                    {
                        const StudioPart& part = studioProject.parts[
                            static_cast<size_t>(studioSelectedPart)];
                        std::string name = part.name;
                        if (name.size() > 34)
                            name = name.substr(0, 31) + "...";
                        hud.DrawText(name, studioRightX + 100.0f, 306.0f,
                                     11.0f, ui::textSoft);
                        auto drawSixControls = [&](float rowY,
                                                   const char* labels[6])
                        {
                            const float controlsX = studioRightX + 8.0f;
                            const float controlWidth =
                                (studioRightWidth - 16.0f) / 6.0f;
                            for (int i = 0; i < 6; ++i)
                            {
                                drawButton(labels[i],
                                    controlsX + controlWidth * i, rowY,
                                    controlWidth - 2.0f, 24.0f, false);
                            }
                        };
                        const char* vectorLabels[] = {
                            "X-", "X+", "Y-", "Y+", "Z-", "Z+",
                        };
                        hud.DrawText(
                            "Pos " + shortValue(part.position.x) + " " +
                                shortValue(part.position.y) + " " +
                                shortValue(part.position.z),
                            studioRightX + 8.0f, 323.0f, 10.0f, ui::muted);
                        drawSixControls(337.0f, vectorLabels);
                        hud.DrawText(
                            "Size " + shortValue(part.size.x) + " " +
                                shortValue(part.size.y) + " " +
                                shortValue(part.size.z),
                            studioRightX + 8.0f, 361.0f, 10.0f, ui::muted);
                        drawSixControls(375.0f, vectorLabels);
                        hud.DrawText("Rot Y " + shortValue(part.rotation.y),
                                     studioRightX + 8.0f, 399.0f, 10.0f, ui::muted);
                        const float rotateButtonWidth =
                            (studioRightWidth - 24.0f) * 0.5f;
                        drawButton("ROTATE -15", studioRightX + 8.0f,
                                   413.0f, rotateButtonWidth, 24.0f, false);
                        drawButton("ROTATE +15",
                                   studioRightX + 16.0f + rotateButtonWidth,
                                   413.0f, rotateButtonWidth, 24.0f, false);
                        hud.DrawText(
                            "Color " + shortValue(part.color.r) + " " +
                                shortValue(part.color.g) + " " +
                                shortValue(part.color.b),
                            studioRightX + 8.0f, 437.0f, 10.0f, ui::muted);
                        const char* colorLabels[] = {
                            "R-", "R+", "G-", "G+", "B-", "B+",
                        };
                        drawSixControls(451.0f, colorLabels);
                    }
                    else
                    {
                        hud.DrawText("Select a scene part",
                                     studioRightX + 10.0f, 334.0f,
                                     12.0f, ui::muted);
                    }

                    const bool scriptFocused = pageTextField == 7;
                    hud.Rect(studioScriptX, studioScriptY, studioScriptWidth,
                             studioScriptHeight,
                             scriptFocused ? ui::accent : ui::border, 1.0f, 10.0f);
                    hud.Rect(studioScriptX + 1.0f, studioScriptY + 1.0f,
                             studioScriptWidth - 2.0f, studioScriptHeight - 2.0f,
                             ui::field, 1.0f, 9.0f);
                    hud.DrawText("KlyroScript  -  print(\"Hello\"), move(\"Part\", 1, 0, 0)",
                                 studioScriptX + 10.0f, studioScriptY + 7.0f,
                                 10.5f, ui::accent);
                    float scriptY = studioScriptY + 25.0f;
                    std::string scriptLine;
                    size_t displayedLines = 0;
                    const size_t firstScriptLine =
                        static_cast<size_t>(studioScriptScroll);
                    for (size_t i = 0; i <= studioProject.script.size(); ++i)
                    {
                        if (i < studioProject.script.size() &&
                            studioProject.script[i] != '\n')
                        {
                            scriptLine.push_back(studioProject.script[i]);
                            continue;
                        }
                        if (displayedLines >= firstScriptLine &&
                            displayedLines < firstScriptLine + 4)
                        {
                            if (scriptLine.size() > 128)
                                scriptLine = scriptLine.substr(0, 125) + "...";
                            hud.DrawText(
                                scriptLine.empty() ? " " : scriptLine,
                                studioScriptX + 10.0f, scriptY, 11.0f,
                                ui::textSoft);
                            scriptY += 16.0f;
                        }
                        ++displayedLines;
                        scriptLine.clear();
                    }
                    if (!studioScriptOutput.empty())
                    {
                        std::string output = "OUTPUT: " + studioScriptOutput;
                        if (output.size() > 140)
                            output = output.substr(0, 137) + "...";
                        hud.DrawText(output, studioScriptX + 10.0f,
                                     studioScriptY + studioScriptHeight - 17.0f,
                                     10.0f, ui::success);
                    }
                }
                else
                {
                    ui::DrawIcon(hud, ui::Icon::Info, cardStartX + contentWidth * 0.5f,
                                 210.0f, 28.0f, ui::faint, ui::surface);
                    hud.DrawTextCentered("Coming soon", cardStartX + contentWidth * 0.5f,
                                         250.0f, 20.0f, ui::muted);
                }
            }
        }

        if (!authScreen && homeScreen && reportOpen)
        {
            hud.Rect(0.0f, 0.0f, static_cast<float>(screenWidth),
                     static_cast<float>(screenHeight),
                     glm::vec3(0.015f, 0.020f, 0.030f), 0.78f);
            ui::Card(hud, reportPanelX, reportPanelY, reportPanelWidth, reportPanelHeight,
                     ui::surface, 16.0f * ui);
            const bool reportIsUser = reportTargetType == "user";
            const glm::vec3 reportAccent = reportIsUser ? ui::danger : ui::warning;
            const glm::vec3 reportTile = reportIsUser ? ui::dangerSoft
                                                     : glm::vec3(0.260f, 0.200f, 0.110f);
            hud.Rect(reportPanelX + 24.0f * ui, reportPanelY + 22.0f * ui,
                     34.0f * ui, 34.0f * ui, reportTile, 1.0f, 10.0f * ui);
            ui::DrawIcon(hud, ui::Icon::Shield, reportPanelX + 41.0f * ui,
                         reportPanelY + 39.0f * ui, 20.0f * ui, reportAccent,
                         reportTile);
            hud.DrawText(reportIsUser ? "Report player" : "Report game",
                         reportPanelX + 68.0f * ui, reportPanelY + 22.0f * ui,
                         17.0f * ui, ui::text);
            std::string reportTarget =
                (reportIsUser ? "Player: " : "Game: ") + reportTargetLabel;
            if (reportTarget.size() > 58)
                reportTarget = reportTarget.substr(0, 55) + "...";
            hud.DrawText(reportTarget, reportPanelX + 68.0f * ui,
                         reportPanelY + 46.0f * ui, 12.5f * ui, ui::textSoft);
            hud.DrawText("A moderator reviews every report. Do not include personal data.",
                         reportPanelX + 24.0f * ui, reportPanelY + 78.0f * ui,
                         11.0f * ui, ui::muted);

            const bool reportFocused = pageTextField == 8;
            hud.Rect(reportInputX, reportInputY, reportInputW, reportInputH,
                     reportFocused ? ui::accent : ui::border, 1.0f, 10.0f * ui);
            hud.Rect(reportInputX + 1.0f * ui, reportInputY + 1.0f * ui,
                     reportInputW - 2.0f * ui, reportInputH - 2.0f * ui,
                     ui::field, 1.0f, 9.0f * ui);
            const float reportTextW = reportInputW - 24.0f * ui;
            if (reportReason.empty())
            {
                hud.DrawText("Describe the problem...", reportInputX + 12.0f * ui,
                             reportInputY + 11.0f * ui, 12.0f * ui, ui::muted);
            }
            else
            {
                std::string remaining = reportReason;
                float lineY = reportInputY + 9.0f * ui;
                for (int line = 0; line < 3 && !remaining.empty(); ++line)
                {
                    size_t take = remaining.size();
                    while (take > 1 &&
                           hud.TextWidth(remaining.substr(0, take), 12.0f * ui) > reportTextW)
                        --take;
                    std::string part = remaining.substr(0, take);
                    remaining.erase(0, take);
                    if (line == 2 && !remaining.empty())
                    {
                        while (part.size() > 1 &&
                               hud.TextWidth(part + "...", 12.0f * ui) > reportTextW)
                            part.pop_back();
                        part += "...";
                        remaining.clear();
                    }
                    hud.DrawText(part, reportInputX + 12.0f * ui, lineY, 12.0f * ui,
                                 glm::vec3(0.94f, 0.96f, 1.0f));
                    lineY += 16.0f * ui;
                }
            }

            if (!reportFeedback.empty())
            {
                std::string feedback = reportFeedback;
                if (feedback.size() > 70)
                    feedback = feedback.substr(0, 67) + "...";
                hud.DrawText(feedback, reportInputX,
                             reportInputY + reportInputH + 9.0f * ui, 11.0f * ui,
                             reportFeedbackIsError ? ui::danger : ui::success);
            }

            const bool cancelHovered = mousePosition.x >= reportCancelX &&
                mousePosition.x <= reportCancelX + reportButtonW &&
                mousePosition.y >= reportButtonY &&
                mousePosition.y <= reportButtonY + reportButtonH;
            ui::Button(hud, reportCancelX, reportButtonY, reportButtonW,
                       reportButtonH, "Cancel", cancelHovered, ui::Tone::Normal,
                       false, 12.5f * ui, 9.0f * ui);
            const bool submitHovered = mousePosition.x >= reportSubmitX &&
                mousePosition.x <= reportSubmitX + reportButtonW &&
                mousePosition.y >= reportButtonY &&
                mousePosition.y <= reportButtonY + reportButtonH;
            ui::Button(hud, reportSubmitX, reportButtonY, reportButtonW,
                       reportButtonH, "Submit report", submitHovered,
                       ui::Tone::Danger, false, 12.5f * ui, 9.0f * ui);
        }

#ifdef KLYRO_HAS_ULTIMATE_ANTICHEAT
        if (showDeviceConsent)
        {
            const float panelWidth = std::min(660.0f, screenWidth * 0.88f);
            const float panelHeight = 252.0f;
            const float panelX = (screenWidth - panelWidth) * 0.5f;
            const float panelY = (screenHeight - panelHeight) * 0.5f;
            const float buttonY = panelY + 190.0f;
            const float buttonWidth = (panelWidth - 56.0f) * 0.5f;
            const float leftButtonX = panelX + 16.0f;
            const float rightButtonX = leftButtonX + buttonWidth + 24.0f;

            hud.Rect(0.0f, 0.0f, static_cast<float>(screenWidth),
                     static_cast<float>(screenHeight), glm::vec3(0.0f), 0.72f);
            ui::Card(hud, panelX, panelY, panelWidth, panelHeight, ui::surface, 16.0f);
            hud.Rect(panelX + 24.0f, panelY + 22.0f, 34.0f, 34.0f, ui::successSoft,
                     1.0f, 10.0f);
            ui::DrawIcon(hud, ui::Icon::Shield, panelX + 41.0f, panelY + 39.0f,
                         20.0f, ui::success, ui::successSoft);
            hud.DrawText("Optional device identifier reporting",
                         panelX + 68.0f, panelY + 22.0f, 17.0f, ui::text);
            const float optionalW = hud.TextWidth("Optional", 10.0f) + 18.0f;
            ui::Badge(hud, "Optional", panelX + panelWidth - 24.0f - optionalW,
                      panelY + 26.0f, ui::surfaceRaised, ui::muted, 10.0f, 18.0f,
                      9.0f);
            const char* consentLines[] = {
                "UAC's device ID includes your Windows account name and",
                "system volume serial. If allowed, it is sent to your configured API.",
                "The database stores only a keyed hash, not the raw identifier.",
                "Declining still allows generic anti-cheat event reports.",
                "Reporting requires HTTPS; declining does not block the game.",
            };
            for (int i = 0; i < 5; ++i)
                hud.DrawText(consentLines[i], panelX + 24.0f,
                             panelY + 68.0f + static_cast<float>(i) * 23.0f, 13.0f,
                             i < 3 ? ui::textSoft : ui::muted);

            ui::Button(hud, leftButtonX, buttonY, buttonWidth, 40.0f,
                       "Allow this session",
                       inside(leftButtonX, buttonY, buttonWidth, 40.0f),
                       ui::Tone::Primary, false, 13.0f, 10.0f);
            ui::Button(hud, rightButtonX, buttonY, buttonWidth, 40.0f,
                       "Continue without it",
                       inside(rightButtonX, buttonY, buttonWidth, 40.0f),
                       ui::Tone::Normal, false, 13.0f, 10.0f);
        }
#endif

        hud.SetVerticalOffset(0.0f);
#ifdef _WIN32
        DrawWindowChrome(hud, chromeMousePosition, screenWidth, screenHeight);
#endif

        hud.End();

#ifdef _WIN32
        for (klyro::DebugCommand& command : debugServer.TakeCommands())
        {
            if (command.name == "state")
            {
                debugServer.Reply(command.id, true, debugServer.CurrentState());
            }
            else if (command.name == "ping")
            {
                debugServer.Reply(command.id, true,
                    nlohmann::json{{"pong", true}, {"uptimeMs", debugServer.UptimeMs()}});
            }
            else if (command.name == "notify")
            {
                std::string message;
                if (command.args.is_object() && command.args.contains("message")
                    && command.args["message"].is_string())
                {
                    message = command.args["message"].get<std::string>();
                }
                if (message.empty())
                {
                    debugServer.Reply(command.id, false, nlohmann::json::object(),
                        "notify needs a message");
                }
                else
                {
                    pageStatus = message;
                    pageStatusIsError = false;
                    debugServer.Reply(command.id, true, nlohmann::json{{"shown", message}});
                }
            }
            else if (command.name == "open_page")
            {
                std::string wanted;
                if (command.args.is_object() && command.args.contains("page")
                    && command.args["page"].is_string())
                {
                    wanted = command.args["page"].get<std::string>();
                }
                for (char& character : wanted)
                {
                    if (character >= 'A' && character <= 'Z')
                        character = static_cast<char>(character - 'A' + 'a');
                }
                int targetPage = -1;
                if (wanted == "overview" || wanted == "dashboard" || wanted == "home")
                    targetPage = 0;
                else if (wanted == "profile")
                    targetPage = 1;
                else if (wanted == "messages")
                    targetPage = 2;
                else if (wanted == "friends")
                    targetPage = 3;
                else if (wanted == "avatar")
                    targetPage = 4;
                else if (wanted == "marketplace" || wanted == "inventory")
                    targetPage = 5;
                else if (wanted == "groups")
                    targetPage = 6;
                else if (wanted == "create" || wanted == "create game")
                    targetPage = 9;
                else if (wanted == "studio")
                    targetPage = 10;
                if (targetPage < 0)
                {
                    debugServer.Reply(command.id, false, nlohmann::json::object(),
                        "unknown page; use Overview, Marketplace, Create game, Studio, "
                        "Profile, Messages, Friends, Avatar, or Groups");
                }
                else if (!homeScreen)
                {
                    debugServer.Reply(command.id, false, nlohmann::json::object(),
                        "the client is in a game");
                }
                else
                {
                    activePage = targetPage;
                    pageTextField = -1;
                    if (targetPage == 5)
                        marketplaceSelected = true;
                    if (targetPage == 0 || targetPage == 10)
                        pageStatus.clear();
                    requestPageRefresh();
                    debugServer.Reply(command.id, true, nlohmann::json{{"page", targetPage}});
                }
            }
            else if (command.name == "quit")
            {
                debugServer.Reply(command.id, true, nlohmann::json{{"closing", true}});
                window.Close();
            }
            else
            {
                debugServer.Reply(command.id, false, nlohmann::json::object(),
                    "unknown command");
            }
        }
        {
            nlohmann::json debugState = nlohmann::json::object();
            debugState["pid"] = static_cast<unsigned long>(GetCurrentProcessId());
            debugState["version"] = KLYRO_CLIENT_VERSION;
            debugState["pageId"] = activePage;
            debugState["page"] = PageNameForDebug(activePage, marketplaceSelected);
            debugState["home"] = homeScreen;
            debugState["signedIn"] = api.IsLoggedIn();
            debugState["user"] = api.IsLoggedIn() ? api.CurrentUser().username : std::string();
            debugState["status"] = pageStatus;
            debugState["statusError"] = pageStatusIsError;
            debugState["gameId"] = activeGameId;
            debugState["genre"] = activeGameGenre;
            debugState["antiCheat"] = antiCheat.IsRunning();
            debugState["uptimeSeconds"] = debugServer.UptimeMs() / 1000;
            debugState["position"] = {
                {"x", player.position.x},
                {"y", player.position.y},
                {"z", player.position.z}};
            debugState["blockCount"] = gameBlocks.size();
            debugServer.UpdateState(debugState);
        }
#endif

        window.SwapBuffers();
    }

    // ---- Clean shutdown: the X button, Alt+F4 and the menu's quit all end up here ----
    window.SetCursorCaptured(false);
    debugServer.Stop();

    // 1. Let a game start that is still in flight finish.
    if (gameLaunchThread.joinable())
        gameLaunchThread.join();
    if (gameLaunchComplete && gameLaunchSucceeded && gameLaunchGameId > 0)
    {
        const ApiResult leaveResult = api.LeaveGame(gameLaunchGameId);
        if (!leaveResult.ok)
            std::cerr << "Could not leave game server: " << leaveResult.message << "\n";
    }
    stopMultiplayer();
    if (pageStatusIsError && !pageStatus.empty())
        std::cerr << pageStatus << "\n";

    // 2. Stop the anti-cheat while everything else is still alive.
    try
    {
        antiCheat.Stop();
    }
    catch (const std::exception& failure)
    {
        std::cerr << "Anti-cheat shutdown failed: " << failure.what() << "\n";
    }
    catch (...)
    {
        std::cerr << "Anti-cheat shutdown failed\n";
    }

    // 3. Make sure the GPU is done before the GL objects are destroyed.
    glFinish();
    return 0;
}

#ifdef _WIN32
static int ReportFatalError(const char* detail)
{
    klyro::CrashLog::WriteError(L"Client", detail);
    std::wstring message = L"Klyro stopped because of an unexpected error.";
    const std::wstring logPath = klyro::CrashLog::FilePath();
    if (!logPath.empty())
    {
        message += L"\r\n\r\nA crash log was saved to:\r\n" + logPath
            + L"\r\n\r\nSend this file to Klyro support so they can find the cause.";
    }
    MessageBoxW(nullptr, message.c_str(), L"Klyro", MB_OK | MB_ICONERROR);
    return 1;
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int)
{
    klyro::CrashLog::InstallHandler();
    {
        const std::wstring debuggerReason = klyro::DebugGuard::CheckNow();
        if (!debuggerReason.empty())
        {
            klyro::CrashLog::WriteError(L"Debug lock", debuggerReason);
            std::wstring message =
                L"Klyro cannot start because another debugger was found.\n\n"
                + debuggerReason + L"\n\nOnly the Klyro Debugger app can debug Klyro.";
            const std::wstring logPath = klyro::CrashLog::FilePath();
            if (!logPath.empty())
            {
                message += L"\n\nA report was saved to:\n" + logPath;
            }
            MessageBoxW(nullptr, message.c_str(), L"Klyro", MB_OK | MB_ICONERROR);
            return 1;
        }
    }
#ifdef KLYRO_HAS_ULTIMATE_ANTICHEAT
    Process::SetLaunchParentName(
        Process::GetProcessName(Process::GetParentProcessId()));
#endif
    try
    {
        if (CheckForUpdatesAndLaunch())
            return 0;
        return RunApp();
    }
    catch (const std::exception& failure)
    {
        return ReportFatalError(failure.what());
    }
    catch (...)
    {
        return ReportFatalError("Unknown fatal error");
    }
}
#else
int main()
{
    return RunApp();
}
#endif
