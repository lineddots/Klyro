#include "CrashLog.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <string>
#include <utility>

#ifndef KLYRO_CLIENT_VERSION
#define KLYRO_CLIENT_VERSION "0.0.0"
#endif
#define KLYRO_CRASH_WIDE_INNER(value) L##value
#define KLYRO_CRASH_WIDE(value) KLYRO_CRASH_WIDE_INNER(value)

namespace klyro
{
namespace CrashLog
{
namespace
{
constexpr wchar_t kLogFileName[] = L"crash.log";
constexpr std::size_t kMaxPath = 1024;
constexpr std::size_t kMaxText = 2048;
constexpr unsigned long long kMaxLogBytes = 512 * 1024;
constexpr std::size_t kMaxUploadBytes = 32 * 1024;

wchar_t g_logPath[kMaxPath] = {};
volatile LONG g_pathState = 0;
volatile LONG g_handlingCrash = 0;

class TextBuilder
{
public:
    void Append(const wchar_t* text)
    {
        if (text == nullptr)
        {
            return;
        }
        while (*text != L'\0' && m_length + 1 < kMaxText)
        {
            m_text[m_length++] = *text++;
        }
        m_text[m_length] = L'\0';
    }

    void Append(const std::wstring& text)
    {
        Append(text.c_str());
    }

    void AppendChar(wchar_t character)
    {
        const wchar_t buffer[] = {character, L'\0'};
        Append(buffer);
    }

    void AppendUnsigned(unsigned long long value, unsigned int width = 0, bool hex = false)
    {
        wchar_t digits[32];
        unsigned int count = 0;
        const unsigned int base = hex ? 16 : 10;
        do
        {
            const unsigned int digit = static_cast<unsigned int>(value % base);
            value /= base;
            digits[count++] = static_cast<wchar_t>(
                digit < 10 ? L'0' + digit : L'A' + digit - 10);
        } while (value > 0 && count < 31);
        while (count < width && count < 31)
        {
            digits[count++] = L'0';
        }
        while (count > 0)
        {
            AppendChar(digits[--count]);
        }
    }

    void AppendDateTime()
    {
        SYSTEMTIME time{};
        GetLocalTime(&time);
        AppendUnsigned(time.wYear, 4);
        AppendChar(L'-');
        AppendUnsigned(time.wMonth, 2);
        AppendChar(L'-');
        AppendUnsigned(time.wDay, 2);
        AppendChar(L' ');
        AppendUnsigned(time.wHour, 2);
        AppendChar(L':');
        AppendUnsigned(time.wMinute, 2);
        AppendChar(L':');
        AppendUnsigned(time.wSecond, 2);
    }

    const wchar_t* Text() const
    {
        return m_text;
    }

private:
    wchar_t m_text[kMaxText] = {};
    std::size_t m_length = 0;
};

void BuildLogPath()
{
    std::wstring base;
    const wchar_t* names[] = {L"APPDATA", L"LOCALAPPDATA"};
    for (const wchar_t* name : names)
    {
        const DWORD size = GetEnvironmentVariableW(name, nullptr, 0);
        if (size == 0)
        {
            continue;
        }
        std::wstring value(size, L'\0');
        const DWORD written = GetEnvironmentVariableW(name, value.data(), size);
        if (written > 0 && written < size)
        {
            value.resize(written);
            base = std::move(value);
            break;
        }
    }
    if (base.empty())
    {
        wchar_t tempPath[MAX_PATH]{};
        const DWORD length = GetTempPathW(MAX_PATH, tempPath);
        if (length > 0 && length < MAX_PATH)
        {
            base.assign(tempPath, length);
        }
    }
    while (base.size() > 3 && (base.back() == L'\\' || base.back() == L'/'))
    {
        base.pop_back();
    }
    if (base.empty())
    {
        return;
    }
    const std::wstring directory = base + L"\\Klyro";
    CreateDirectoryW(directory.c_str(), nullptr);
    const std::wstring path = directory + L"\\" + kLogFileName;
    if (path.size() < kMaxPath)
    {
        std::wmemcpy(g_logPath, path.c_str(), path.size() + 1);
    }
}

const wchar_t* EnsureLogPath()
{
    if (InterlockedCompareExchange(&g_pathState, 0, 0) != 2)
    {
        if (InterlockedCompareExchange(&g_pathState, 1, 0) == 0)
        {
            BuildLogPath();
            InterlockedExchange(&g_pathState, 2);
        }
        else
        {
            for (int attempt = 0; attempt < 200; ++attempt)
            {
                if (InterlockedCompareExchange(&g_pathState, 0, 0) == 2)
                {
                    break;
                }
                Sleep(1);
            }
        }
    }
    return g_logPath;
}

void WriteUtf8File(const wchar_t* path, const wchar_t* text)
{
    if (path == nullptr || path[0] == L'\0' || text == nullptr)
    {
        return;
    }
    bool fresh = true;
    WIN32_FILE_ATTRIBUTE_DATA info{};
    if (GetFileAttributesExW(path, GetFileExInfoStandard, &info))
    {
        const unsigned long long size =
            (static_cast<unsigned long long>(info.nFileSizeHigh) << 32)
            | info.nFileSizeLow;
        fresh = size == 0;
        if (size >= kMaxLogBytes)
        {
            DeleteFileW(path);
            fresh = true;
        }
    }

    const int wideLength = static_cast<int>(std::wcslen(text));
    if (wideLength <= 0)
    {
        return;
    }
    char utf8[10240];
    const int utf8Length = WideCharToMultiByte(CP_UTF8, 0, text, wideLength,
        utf8, static_cast<int>(sizeof(utf8)), nullptr, nullptr);
    if (utf8Length <= 0)
    {
        return;
    }

    const HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
    {
        return;
    }
    DWORD written = 0;
    if (fresh)
    {
        static const unsigned char bom[] = {0xEF, 0xBB, 0xBF};
        WriteFile(file, bom, sizeof(bom), &written, nullptr);
    }
    DWORD offset = 0;
    while (offset < static_cast<DWORD>(utf8Length))
    {
        if (!WriteFile(file, utf8 + offset,
                static_cast<DWORD>(utf8Length) - offset, &written, nullptr)
            || written == 0)
        {
            break;
        }
        offset += written;
    }
    CloseHandle(file);
}

void AppendHeader(TextBuilder& text, const wchar_t* title, const wchar_t* context)
{
    text.Append(L"--- ");
    text.Append(title);
    text.Append(L" ---\r\nTime: ");
    text.AppendDateTime();
    text.Append(L"\r\nVersion: ");
    text.Append(KLYRO_CRASH_WIDE(KLYRO_CLIENT_VERSION));
    text.Append(L"\r\nProcess ID: ");
    text.AppendUnsigned(GetCurrentProcessId());
    text.Append(L"\r\n");
    if (context != nullptr)
    {
        text.Append(L"Context: ");
        text.Append(context);
        text.Append(L"\r\n");
    }
}

LONG WINAPI CrashExceptionFilter(EXCEPTION_POINTERS* exceptionInfo)
{
    if (InterlockedCompareExchange(&g_handlingCrash, 1, 0) != 0)
    {
        return EXCEPTION_EXECUTE_HANDLER;
    }
    const DWORD code = exceptionInfo != nullptr && exceptionInfo->ExceptionRecord != nullptr
        ? exceptionInfo->ExceptionRecord->ExceptionCode : 0;
    const void* address = exceptionInfo != nullptr && exceptionInfo->ExceptionRecord != nullptr
        ? exceptionInfo->ExceptionRecord->ExceptionAddress : nullptr;

    TextBuilder text;
    AppendHeader(text, L"Klyro crash report", nullptr);
    text.Append(L"Exception code: 0x");
    text.AppendUnsigned(code, 8, true);
    text.Append(L"\r\nException address: 0x");
    text.AppendUnsigned(reinterpret_cast<std::uintptr_t>(address), 16, true);
    text.Append(L"\r\n");

    if (address != nullptr)
    {
        HMODULE module = nullptr;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(address), &module) != FALSE
            && module != nullptr)
        {
            wchar_t modulePath[kMaxPath]{};
            const DWORD length = GetModuleFileNameW(module, modulePath, kMaxPath);
            if (length > 0 && length < kMaxPath)
            {
                text.Append(L"Module: ");
                text.Append(modulePath);
                text.Append(L"\r\n");
            }
        }
    }
    text.Append(L"\r\n");

    const wchar_t* path = EnsureLogPath();
    WriteUtf8File(path, text.Text());
    if (path[0] != L'\0')
    {
        TextBuilder notice;
        notice.Append(L"Klyro stopped because of an error.\r\n\r\n"
            L"A crash log was saved to:\r\n");
        notice.Append(path);
        notice.Append(L"\r\n\r\nSend this file to Klyro support so they can find the cause.");
        MessageBoxW(nullptr, notice.Text(), L"Klyro", MB_OK | MB_ICONERROR);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}
}

void InstallHandler()
{
    EnsureLogPath();
    SetUnhandledExceptionFilter(CrashExceptionFilter);
}

std::wstring FilePath()
{
    const wchar_t* path = EnsureLogPath();
    return path[0] != L'\0' ? std::wstring(path) : std::wstring();
}

bool ReadPending(std::string& log, std::string& source)
{
    log.clear();
    source.clear();
    const wchar_t* path = EnsureLogPath();
    if (path[0] == L'\0')
        return false;
    const HANDLE file = CreateFileW(path, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    LARGE_INTEGER info{};
    const unsigned long long fileSize =
        GetFileSizeEx(file, &info) != FALSE && info.QuadPart > 0
            ? static_cast<unsigned long long>(info.QuadPart) : 0;
    const unsigned long long start =
        fileSize > kMaxUploadBytes ? fileSize - kMaxUploadBytes : 0;
    if (start > 0)
    {
        LARGE_INTEGER position{};
        position.QuadPart = static_cast<LONGLONG>(start);
        if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN))
        {
            CloseHandle(file);
            return false;
        }
    }
    char buffer[kMaxUploadBytes];
    DWORD total = 0;
    while (total < static_cast<DWORD>(sizeof(buffer)))
    {
        DWORD read = 0;
        if (!ReadFile(file, buffer + total,
                static_cast<DWORD>(sizeof(buffer)) - total, &read, nullptr)
            || read == 0)
            break;
        total += read;
    }
    CloseHandle(file);
    if (total == 0)
        return false;
    std::size_t begin = 0;
    if (start == 0 && total >= 3 &&
        static_cast<unsigned char>(buffer[0]) == 0xEF &&
        static_cast<unsigned char>(buffer[1]) == 0xBB &&
        static_cast<unsigned char>(buffer[2]) == 0xBF)
        begin = 3;
    if (start > 0)
    {
        while (begin < total &&
               (static_cast<unsigned char>(buffer[begin]) & 0xC0) == 0x80)
            ++begin;
    }
    std::size_t end = total;
    if (total == static_cast<DWORD>(sizeof(buffer)) && fileSize > kMaxUploadBytes)
    {
        // The file is longer than the upload limit; drop a cut UTF-8 sequence.
        std::size_t cursor = end;
        std::size_t continuation = 0;
        while (cursor > begin &&
               (static_cast<unsigned char>(buffer[cursor - 1]) & 0xC0) == 0x80)
        {
            --cursor;
            ++continuation;
        }
        if (cursor > begin)
        {
            const unsigned char lead = static_cast<unsigned char>(buffer[cursor - 1]);
            const std::size_t needed = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 :
                                       lead >= 0xC0 ? 2 : 1;
            end = continuation + 1 < needed ? cursor - 1 : cursor + continuation;
        }
        else
        {
            end = cursor;
        }
    }
    if (end <= begin)
        return false;
    log.assign(buffer + begin, end - begin);
    for (char& ch : log)
    {
        const unsigned char value = static_cast<unsigned char>(ch);
        if ((value < 0x20 && ch != '\n' && ch != '\r' && ch != '\t') || value == 0x7F)
            ch = ' ';
    }
    source = log.find("--- Klyro crash report ---") != std::string::npos ? "crash" : "error";
    return true;
}

void ClearPending()
{
    const wchar_t* path = EnsureLogPath();
    if (path[0] != L'\0')
        DeleteFileW(path);
}

void WriteError(const wchar_t* context, const std::wstring& message)
{
    const wchar_t* path = EnsureLogPath();
    if (path[0] == L'\0')
    {
        return;
    }
    TextBuilder text;
    AppendHeader(text, L"Klyro error report", context != nullptr ? context : L"Unknown");
    text.Append(L"Message: ");
    text.Append(message);
    text.Append(L"\r\n\r\n");
    WriteUtf8File(path, text.Text());
    OutputDebugStringW(text.Text());
}

void WriteError(const wchar_t* context, const char* message)
{
    std::wstring wide;
    if (message != nullptr && message[0] != '\0')
    {
        const int length = MultiByteToWideChar(CP_UTF8, 0, message, -1, nullptr, 0);
        if (length > 1)
        {
            wide.resize(static_cast<std::size_t>(length));
            MultiByteToWideChar(CP_UTF8, 0, message, -1, wide.data(), length);
            if (!wide.empty() && wide.back() == L'\0')
            {
                wide.pop_back();
            }
        }
        else
        {
            for (const char* cursor = message; *cursor != '\0'; ++cursor)
            {
                const unsigned char value = static_cast<unsigned char>(*cursor);
                wide.push_back(value < 0x80 ? static_cast<wchar_t>(value) : L'?');
            }
        }
    }
    WriteError(context, wide);
}
}
}
#else
namespace klyro
{
namespace CrashLog
{
void InstallHandler()
{
}

std::wstring FilePath()
{
    return {};
}

bool ReadPending(std::string&, std::string&)
{
    return false;
}

void ClearPending()
{
}

void WriteError(const wchar_t*, const std::wstring&)
{
}

void WriteError(const wchar_t*, const char*)
{
}
}
}
#endif
