#pragma once
#include <string>
#include <windows.h>
#include <vector>

std::wstring GetWorkDirectory();
bool IsUserAdmin();

bool EncryptDecryptBuffer(BYTE* buffer, size_t size, const BYTE* key, size_t keySize);
bool DecryptResourceToMemory(DWORD resId, DWORD* outSize, LPVOID* outBuffer);
bool WriteDecryptedResourceToFile(DWORD resId, const wchar_t* filePath);

bool WriteRawResourceToFile(DWORD resId, const wchar_t* filePath);

bool ClearHiddenPIDs();
bool AddHiddenPID(DWORD pid);
bool SetHiddenPIDs(const std::vector<DWORD>& pids);

bool SetR77StartupPersistence(const std::wstring& payloadPath);