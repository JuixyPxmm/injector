#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdio>

struct ProcInfo {
    DWORD pid;
    std::wstring exeName;
    std::wstring windowTitle;
};

// Callback to collect visible top-level windows
BOOL CALLBACK EnumWindowsProc(HWND hwnd, LPARAM lParam) {
    if (!IsWindowVisible(hwnd)) return TRUE;

    int len = GetWindowTextLengthW(hwnd);
    if (len == 0) return TRUE;

    std::wstring title(len + 1, L'\0');
    GetWindowTextW(hwnd, &title[0], len + 1);
    title.resize(len);

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) return TRUE;

    auto* list = reinterpret_cast<std::vector<ProcInfo>*>(lParam);
    for (const auto& p : *list) {
        if (p.pid == pid) return TRUE; // already added
    }
    list->push_back({ pid, L"", title });
    return TRUE;
}

std::wstring GetProcessName(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return L"";
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    std::wstring name;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) { name = pe.szExeFile; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return name;
}

bool InjectDLL(DWORD pid, const std::wstring& dllPath) {
    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::wcerr << L"[!] DLL not found: " << dllPath << L"\n";
        return false;
    }

    HANDLE hProcess = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION  | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!hProcess) {
        std::wcerr << L"[!] OpenProcess failed (err=" << GetLastError()
                   << L"). Try running as Administrator.\n";
        return false;
    }

    SIZE_T bytes = (dllPath.size() + 1) * sizeof(wchar_t);
    LPVOID remote = VirtualAllocEx(hProcess, nullptr, bytes,
                                   MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        std::wcerr << L"[!] VirtualAllocEx failed (" << GetLastError() << L")\n";
        CloseHandle(hProcess);
        return false;
    }

    if (!WriteProcessMemory(hProcess, remote, dllPath.c_str(), bytes, nullptr)) {
        std::wcerr << L"[!] WriteProcessMemory failed (" << GetLastError() << L")\n";
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }

    HMODULE hKernel = GetModuleHandleW(L"kernel32.dll");
    auto loadLib = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        GetProcAddress(hKernel, "LoadLibraryW"));
    if (!loadLib) {
        std::wcerr << L"[!] GetProcAddress(LoadLibraryW) failed\n";
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }

    HANDLE hThread = CreateRemoteThread(hProcess, nullptr, 0,
                                        loadLib, remote, 0, nullptr);
    if (!hThread) {
        std::wcerr << L"[!] CreateRemoteThread failed (" << GetLastError() << L")\n";
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }

    WaitForSingleObject(hThread, INFINITE);
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);

    CloseHandle(hThread);
    VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
    CloseHandle(hProcess);

    if (exitCode == 0) {
        std::wcerr << L"[!] LoadLibraryW returned 0 in target. Common causes:\n"
                   << L"    - Architecture mismatch (x86 vs x64)\n"
                   << L"    - DLL or one of its dependencies missing\n"
                   << L"    - DLL entry point (DllMain) returned FALSE\n";
        return false;
    }
    return true;
}

int wmain() {
    std::wcout << L"=== DLL Injector ===\n\n";

    std::vector<ProcInfo> procs;
    EnumWindows(EnumWindowsProc, reinterpret_cast<LPARAM>(&procs));

    // Filter our own process and resolve exe names
    std::vector<ProcInfo> filtered;
    DWORD self = GetCurrentProcessId();
    for (auto& p : procs) {
        if (p.pid == self) continue;
        p.exeName = GetProcessName(p.pid);
        if (p.exeName.empty()) continue;
        filtered.push_back(p);
    }
    std::sort(filtered.begin(), filtered.end(),
        [](const ProcInfo& a, const ProcInfo& b) { return a.pid < b.pid; });

    if (filtered.empty()) {
        std::wcerr << L"No apps with visible windows found.\n";
        return 1;
    }

    for (size_t i = 0; i < filtered.size(); ++i) {
        std::wcout << L"  [" << i << L"] " << filtered[i].exeName
                   << L"  (PID " << filtered[i].pid << L")\n"
                   << L"       \"" << filtered[i].windowTitle << L"\"\n";
    }

    std::wcout << L"\nSelect app by index: ";
    std::wstring input;
    std::getline(std::wcin, input);

    long idx = -1;
    try { idx = std::stol(input); } catch (...) { idx = -1; }
    if (idx < 0 || static_cast<size_t>(idx) >= filtered.size()) {
        std::wcerr << L"Invalid index.\n";
        return 1;
    }
    DWORD targetPid = filtered[idx].pid;

    std::wcout << L"Path to DLL: ";
    std::wstring dllPath;
    std::getline(std::wcin, dllPath);
    if (dllPath.size() >= 2 && dllPath.front() == L'"' && dllPath.back() == L'"')
        dllPath = dllPath.substr(1, dllPath.size() - 2);
    if (dllPath.empty()) {
        std::wcerr << L"No DLL path.\n";
        return 1;
    }

    // Resolve to absolute path so the target's LoadLibrary can find it
    wchar_t fullPath[MAX_PATH] = {};
    if (GetFullPathNameW(dllPath.c_str(), MAX_PATH, fullPath, nullptr))
        dllPath = fullPath;

    std::wcout << L"\nInjecting:\n  " << dllPath
               << L"\ninto PID " << targetPid
               << L" (" << filtered[idx].exeName << L")...\n";

    if (InjectDLL(targetPid, dllPath)) {
        std::wcout << L"[+] Injection succeeded.\n";
        return 0;
    }
    std::wcout << L"[-] Injection failed.\n";
    return 1;
}
