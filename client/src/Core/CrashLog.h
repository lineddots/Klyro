#pragma once

#include <string>

namespace klyro
{
// Saves the last error and crash reports to %APPDATA%\Klyro\crash.log on Windows.
namespace CrashLog
{
void InstallHandler();
std::wstring FilePath();
// Reads the newest saved crash or error report for upload. Returns false when
// there is no saved report. ClearPending removes the saved report file.
bool ReadPending(std::string& log, std::string& source);
void ClearPending();
void WriteError(const wchar_t* context, const std::wstring& message);
void WriteError(const wchar_t* context, const char* message);
}
}
