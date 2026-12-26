#include "ApiServer.h"

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace
{
std::string Environment(const char* key, const std::string& fallback)
{
    const char* value = std::getenv(key);
    return value && *value ? value : fallback;
}

int ReadPort(const std::string& value)
{
    size_t consumed = 0;
    const int port = std::stoi(value, &consumed);
    if (consumed != value.size() || port < 1 || port > 65535)
        throw std::invalid_argument("Port must be between 1 and 65535");
    return port;
}
}

int main(int argc, char** argv)
{
    try
    {
        std::string host = Environment("KLYRO_HOST", "0.0.0.0");
        int port = ReadPort(Environment(
            "KLYRO_PORT", Environment("PORT", "8080")));
        std::filesystem::path database = Environment("KLYRO_DATABASE", "/data/klyro.sqlite");
        std::filesystem::path migrations = Environment("KLYRO_MIGRATIONS", "/app/migrations");
        std::filesystem::path assets = Environment("KLYRO_ASSETS", "/data/assets");
        std::filesystem::path web = Environment("KLYRO_WEB", "/app/web");
        std::string publicBaseUrl = Environment(
            "PUBLIC_BASE_URL", "https://klyro-production-10d25636.up.railway.app");
        const std::string deviceSecret = Environment("DEVICE_ID_HMAC_SECRET", "");
        const std::string webDecoyPropertyId = Environment("WEBDECOY_PROPERTY_ID", "");
        const std::string webDecoyScannerId = Environment("WEBDECOY_SCANNER_ID", "");

        for (int index = 1; index < argc; ++index)
        {
            const std::string argument = argv[index];
            if (argument == "--help")
            {
                std::cout << "Usage: klyro-backend [--host HOST] [--port PORT] "
                             "[--database PATH] [--migrations PATH] [--asset-directory PATH] "
                             "[--web-directory PATH]\n";
                return 0;
            }
            if (index + 1 >= argc)
                throw std::invalid_argument("Missing value for " + argument);
            const std::string value = argv[++index];
            if (argument == "--host")
                host = value;
            else if (argument == "--port")
                port = ReadPort(value);
            else if (argument == "--database")
                database = value;
            else if (argument == "--migrations")
                migrations = value;
            else if (argument == "--asset-directory")
                assets = value;
            else if (argument == "--web-directory")
                web = value;
            else if (argument == "--public-base-url")
                publicBaseUrl = value;
            else
                throw std::invalid_argument("Unknown option: " + argument);
        }

        return RunApiServer(host, port, database, migrations, assets, web,
                            publicBaseUrl, deviceSecret, webDecoyPropertyId,
                            webDecoyScannerId);
    }
    catch (const std::exception& exception)
    {
        std::cerr << "klyro-backend: " << exception.what() << '\n';
        return 1;
    }
}
