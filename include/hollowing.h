#pragma once
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

BOOL SW4_Initialize(void);

LPVOID LoadResourceToMemory(DWORD resId, DWORD* outSize);
BOOL IsValidPE(LPVOID lpImage);
BOOL IsPE32(LPVOID lpImage);

BOOL InjectPE(const wchar_t* targetProcessPath, LPVOID peImage, DWORD peSize);
BOOL InjectPEFromFile(const wchar_t* targetProcessPath, const wchar_t* peFilePath);

BOOL WriteResourceToFile(DWORD resId, const wchar_t* filePath);

BOOL InjectPEWithHandle(const wchar_t* targetProcessPath, LPVOID peImage, DWORD peSize, HANDLE* phProcess);
BOOL InjectPEFromFileWithHandle(const wchar_t* targetProcessPath, const wchar_t* peFilePath, HANDLE* phProcess);

#ifdef __cplusplus
}
#endif