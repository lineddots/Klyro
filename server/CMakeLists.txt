cmake_minimum_required(VERSION 3.20)
project(KlyroBackend LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(nlohmann_json REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(HTTPLIB REQUIRED IMPORTED_TARGET cpp-httplib)

add_executable(klyro-backend
    src/main.cpp
    src/ApiServer.cpp
    src/AgentIdentity.cpp
    src/AiDetections.cpp
    src/Captcha.cpp
    src/Database.cpp
    src/Decoys.cpp
    src/EdgeSensor.cpp
    src/ResponseActions.cpp
)
target_include_directories(klyro-backend PRIVATE src)
target_link_libraries(klyro-backend
    PRIVATE
    nlohmann_json::nlohmann_json
    SQLite::SQLite3
    OpenSSL::Crypto
    OpenSSL::SSL
    Threads::Threads
    PkgConfig::HTTPLIB
)

if(UNIX)
    target_compile_options(klyro-backend PRIVATE
        -Wall -Wextra -Wpedantic -Werror=return-type
        -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
    )
    target_link_options(klyro-backend PRIVATE -pie -Wl,-z,relro,-z,now)
endif()

include(CTest)
if(BUILD_TESTING)
    add_test(NAME backend-help COMMAND klyro-backend --help)
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME backend-multiplayer-smoke
            COMMAND Python3::Interpreter
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/multiplayer_smoke.py"
                "$<TARGET_FILE:klyro-backend>"
                "${CMAKE_CURRENT_SOURCE_DIR}/migrations"
                "${CMAKE_CURRENT_SOURCE_DIR}/web"
        )
    endif()
endif()
