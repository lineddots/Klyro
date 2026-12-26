#pragma once

#include <filesystem>
#include <string>

int RunApiServer(const std::string& host, int port,
                 const std::filesystem::path& databasePath,
                 const std::filesystem::path& migrationDirectory,
                 const std::filesystem::path& assetDirectory,
                 const std::filesystem::path& webDirectory,
                 const std::string& publicBaseUrl,
                 const std::string& deviceIdHmacSecret,
                 const std::string& webDecoyPropertyId = {},
                 const std::string& webDecoyScannerId = {});
