#include <windows.h>
#include <bcrypt.h>
#include <shellapi.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "cli.hpp"

#if !defined(_M_X64)
#error Build this launcher for x64.
#endif

namespace
{

    namespace fs = std::filesystem;
    using Bytes = std::vector<unsigned char>;
    constexpr char ExpectedHash[] = "10a6e32022613dc6592233ef7c279fb2da1cd3885f40a4529a4fa40edce4a167";
    constexpr std::uint64_t ExpectedSize = 15030784;
    constexpr std::string_view LicenseHost = "agawtesr.workers.dev";
    constexpr std::string_view DisabledHost = "scatter-auth.invalid";
    static_assert(LicenseHost.size() == DisabledHost.size());

    [[noreturn]] void fail(const std::string &text, DWORD code = GetLastError())
    {
        throw std::runtime_error(text + " (Windows status " + std::to_string(code) + ")");
    }
    struct Handle
    {
        HANDLE h = nullptr;
        Handle() = default;
        explicit Handle(HANDLE value) : h(value) {}
        Handle(const Handle &) = delete;
        Handle &operator=(const Handle &) = delete;
        ~Handle()
        {
            if (h && h != INVALID_HANDLE_VALUE)
                CloseHandle(h);
        }
    };
    Bytes unhex(const std::string &text)
    {
        if (text.size() % 2)
            throw std::runtime_error("Odd hex string");
        Bytes out;
        for (size_t i = 0; i < text.size(); i += 2)
            out.push_back(static_cast<unsigned char>(std::stoul(text.substr(i, 2), nullptr, 16)));
        return out;
    }
    void appendJump(Bytes &code, DWORD instructionRva, DWORD destinationRva)
    {
        const auto next = static_cast<std::int64_t>(instructionRva) + static_cast<std::int64_t>(code.size()) + 5;
        const auto delta = static_cast<std::int64_t>(destinationRva) - next;
        if (delta < INT32_MIN || delta > INT32_MAX)
            throw std::runtime_error("Jump out of range");
        code.push_back(0xe9);
        const auto displacement = static_cast<std::int32_t>(delta);
        const auto p = reinterpret_cast<const unsigned char *>(&displacement);
        code.insert(code.end(), p, p + sizeof(displacement));
    }
    struct Patch
    {
        const char *name;
        DWORD rva;
        Bytes before;
        Bytes after;
    };
    std::vector<Patch> patchPlan()
    {
        // r12: license future state; r14b/sil: success bits for the state writer.
        Bytes bootstrap = unhex("41c604240141be0100000040b601");
        appendJump(bootstrap, 0x1aca15, 0x1ada05);
        bootstrap.resize(20, 0x90);
        // Continue app initialization after the startup updater.
        Bytes skipUpdate;
        appendJump(skipUpdate, 0x1ada37, 0x1b061c);
        skipUpdate.resize(6, 0x90);
        // Poll::Pending for the explicit verification command.
        Bytes verifyPending = unhex("48b806000000000000804889014889c8c3");
        verifyPending.resize(20, 0x90);
        std::vector<Patch> patches = {
            {"local startup license state", 0x1aca15,
             unhex("488d8b001a0000e8ff151b0090488b8b001a0000"), bootstrap},
            {"skip startup updater", 0x1ada37, unhex("0f84ea010000"), skipUpdate},
            {"disable remote auth/events poller", 0x1b72b0,
             unhex("554157415641"), unhex("b803000000c3")},
            {"disable standalone update download/install poller", 0x22ee40,
             unhex("554157415641"), unhex("b801000000c3")},
            {"disable explicit online verification IPC", 0x21fad0,
             unhex("5541574156415541545657534881ec480a000048"), verifyPending}};
        // Includes the split constant used by the version-check URL.
        for (DWORD rva : {0x93fa3eUL, 0x9458eeUL, 0x95e5b5UL, 0xa948e0UL})
        {
            patches.push_back({"neutralize embedded license host", rva,
                               Bytes(LicenseHost.begin(), LicenseHost.end()),
                               Bytes(DisabledHost.begin(), DisabledHost.end())});
        }
        return patches;
    }

    struct Image
    {
        Handle file;
        Bytes data;
        IMAGE_NT_HEADERS64 nt{};
        std::vector<IMAGE_SECTION_HEADER> sections;
        explicit Image(const fs::path &path)
        {
            // Prevent file replacement between verification and launch.
            file.h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file.h == INVALID_HANDLE_VALUE)
                fail("Open Scatter.exe");
            LARGE_INTEGER size{};
            if (!GetFileSizeEx(file.h, &size))
                fail("Read file size");
            if (size.QuadPart != ExpectedSize)
                throw std::runtime_error("Unsupported Scatter.exe size");
            data.resize(static_cast<size_t>(size.QuadPart));
            DWORD read = 0;
            if (!ReadFile(file.h, data.data(), static_cast<DWORD>(data.size()), &read, nullptr) || read != data.size())
                fail("Read Scatter.exe");
            BCRYPT_ALG_HANDLE algorithm = nullptr;
            auto status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
            if (status < 0)
                fail("Open SHA-256 provider", static_cast<DWORD>(status));
            std::array<unsigned char, 32> digest{};
            status = BCryptHash(algorithm, nullptr, 0, data.data(), static_cast<ULONG>(data.size()),
                                digest.data(), static_cast<ULONG>(digest.size()));
            BCryptCloseAlgorithmProvider(algorithm, 0);
            if (status < 0)
                fail("Hash Scatter.exe", static_cast<DWORD>(status));
            std::ostringstream hash;
            for (auto b : digest)
                hash << std::hex << std::setfill('0') << std::setw(2) << unsigned(b);
            if (hash.str() != ExpectedHash)
                throw std::runtime_error("Unsupported Scatter.exe found perhaps update the hash?; nothing launched");
            const auto dos = get<IMAGE_DOS_HEADER>(0);
            if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0)
                throw std::runtime_error("Invalid PE header");
            const auto pe = static_cast<size_t>(dos.e_lfanew);
            nt = get<IMAGE_NT_HEADERS64>(pe);
            if (nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
                throw std::runtime_error("Expected an x64 PE image");
            const auto table = pe + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
            for (unsigned i = 0; i < nt.FileHeader.NumberOfSections; ++i)
                sections.push_back(get<IMAGE_SECTION_HEADER>(table + i * sizeof(IMAGE_SECTION_HEADER)));
            for (const auto &patch : patchPlan())
            {
                if (patch.before.size() != patch.after.size())
                    throw std::runtime_error("Patch length mismatch");
                const auto offset = fileOffset(patch.rva, patch.before.size());
                if (!std::equal(patch.before.begin(), patch.before.end(), data.begin() + offset))
                    throw std::runtime_error(std::string("Unexpected instruction bytes: ") + patch.name);
            }
        }
        template <class T>
        T get(size_t offset) const
        {
            if (offset > data.size() || sizeof(T) > data.size() - offset)
                throw std::runtime_error("PE outside file");
            T result{};
            std::memcpy(&result, data.data() + offset, sizeof(T));
            return result;
        }
        size_t fileOffset(DWORD rva, size_t length) const
        {
            for (const auto &section : sections)
            {
                if (rva >= section.VirtualAddress)
                {
                    const auto delta = static_cast<size_t>(rva - section.VirtualAddress);
                    if (delta <= section.SizeOfRawData && length <= section.SizeOfRawData - delta)
                    {
                        const auto offset = static_cast<size_t>(section.PointerToRawData) + delta;
                        if (offset <= data.size() && length <= data.size() - offset)
                            return offset;
                    }
                }
            }
            throw std::runtime_error("Patch RVA outside file-backed section");
        }
    };

    void readRemote(HANDLE process, std::uintptr_t address, void *output, size_t length)
    {
        SIZE_T count = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<void *>(address), output, length, &count) || count != length)
            fail("Read suspended process image");
    }
    bool elevated()
    {
        Handle token;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.h))
            fail("Open process token");
        TOKEN_ELEVATION value{};
        DWORD count = 0;
        if (!GetTokenInformation(token.h, TokenElevation, &value, sizeof(value), &count))
            fail("Query elevation");
        return value.TokenIsElevated != 0;
    }
    struct ElevationRequired
    {
    };
    void launch(const fs::path &path, const Image &image)
    {
        Handle job(CreateJobObjectW(nullptr, nullptr));
        if (!job.h)
            fail("Create child job");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
            fail("Configure kill-on-close child job");
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION child{};
        auto command = L"\"" + path.wstring() + L"\"";
        const auto directory = path.parent_path().wstring();
        if (!CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED,
                            nullptr, directory.c_str(), &startup, &child))
        {
            const DWORD error = GetLastError();
            if (error == ERROR_ELEVATION_REQUIRED && !elevated())
                throw ElevationRequired{};
            fail("Create suspended Scatter.exe", error);
        }
        Handle process(child.hProcess), thread(child.hThread);
        bool finished = false;
        try
        {
            if (!AssignProcessToJobObject(job.h, process.h))
                fail("Assign suspended Scatter to child job");
            CONTEXT context{};
            context.ContextFlags = CONTEXT_INTEGER;
            if (!GetThreadContext(thread.h, &context))
                fail("Read initial x64 thread context");
            // The initial x64 thread has its PEB in RDX; ImageBaseAddress is at +0x10.
            std::uintptr_t base = 0;
            readRemote(process.h, context.Rdx + 0x10, &base, sizeof(base));
            IMAGE_DOS_HEADER dos{};
            readRemote(process.h, base, &dos, sizeof(dos));
            if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 || dos.e_lfanew > 0x100000)
                throw std::runtime_error("Unexpected suspended process image base");
            IMAGE_NT_HEADERS64 loaded{};
            readRemote(process.h, base + dos.e_lfanew, &loaded, sizeof(loaded));
            if (loaded.Signature != IMAGE_NT_SIGNATURE || loaded.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || loaded.OptionalHeader.SizeOfImage != image.nt.OptionalHeader.SizeOfImage || loaded.FileHeader.TimeDateStamp != image.nt.FileHeader.TimeDateStamp)
                throw std::runtime_error("Loaded PE does not match supported image");
            const auto patches = patchPlan();
            // Check every region before writing any patches.
            for (const auto &patch : patches)
            {
                Bytes bytes(patch.before.size());
                readRemote(process.h, base + patch.rva, bytes.data(), bytes.size());
                if (bytes != patch.before)
                    throw std::runtime_error(std::string("Loaded byte mismatch: ") + patch.name);
            }
            for (const auto &patch : patches)
            {
                auto address = reinterpret_cast<void *>(base + patch.rva);
                DWORD previous = 0;
                if (!VirtualProtectEx(process.h, address, patch.after.size(), PAGE_EXECUTE_READWRITE, &previous))
                    fail("Make patch region writable");
                SIZE_T count = 0;
                const BOOL written = WriteProcessMemory(process.h, address, patch.after.data(), patch.after.size(), &count);
                const DWORD writeError = GetLastError();
                DWORD ignored = 0;
                const BOOL restored = VirtualProtectEx(process.h, address, patch.after.size(), previous, &ignored);
                if (!written || count != patch.after.size())
                    fail("Write in-memory patch", writeError);
                if (!restored)
                    fail("Restore image page protection");
                if (!FlushInstructionCache(process.h, address, patch.after.size()))
                    fail("Flush patched instruction cache");
                Bytes actual(patch.after.size());
                readRemote(process.h, base + patch.rva, actual.data(), actual.size());
                if (actual != patch.after)
                    throw std::runtime_error("Patch read-back failed");
                std::cout << "Applied: " << patch.name << '\n';
            }
            if (ResumeThread(thread.h) == static_cast<DWORD>(-1))
                fail("Resume patched Scatter");
            std::cout << "Scatter resumed. license endpoints are patched.\n"
                         "Keep this launcher open. Closing it will close Scatter\n";
            if (WaitForSingleObject(process.h, INFINITE) != WAIT_OBJECT_0)
                fail("Wait for Scatter");
            DWORD exitCode = 0;
            if (!GetExitCodeProcess(process.h, &exitCode))
                fail("Read Scatter exit status");
            finished = true;
            std::cout << "Scatter exited with status " << exitCode << ".\n";
        }
        catch (...)
        {
            if (!finished)
            {
                TerminateProcess(process.h, ERROR_PROCESS_ABORTED);
                WaitForSingleObject(process.h, 5000);
            }
            throw;
        }
        // Clean up remaining WebView2 children.
        if (!TerminateJobObject(job.h, 0))
            fail("Terminate remaining child processes");
    }
    int relaunchElevated(const fs::path &target)
    {
        std::array<wchar_t, 32768> executable{};
        const DWORD length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        if (!length || length >= executable.size())
            fail("Locate scatter-patcher.exe");
        const auto parameters = L"--launch " + patcher::quoteArgument(target.wstring());
        SHELLEXECUTEINFOW request{};
        request.cbSize = sizeof(request);
        request.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        request.lpVerb = L"runas";
        request.lpFile = executable.data();
        request.lpParameters = parameters.c_str();
        request.nShow = SW_SHOWNORMAL;
        std::cout << "Scatter requires Administrator privileges. Requesting elevation for the patcher.\n";
        if (!ShellExecuteExW(&request))
            fail("Elevation cancelled or unavailable");
        Handle process(request.hProcess);
        if (!process.h)
            throw std::runtime_error("Elevated patcher did not return a process handle");
        if (WaitForSingleObject(process.h, INFINITE) != WAIT_OBJECT_0)
            fail("Wait for elevated patcher");
        DWORD status = 0;
        if (!GetExitCodeProcess(process.h, &status))
            fail("Read elevated patcher status");
        return static_cast<int>(status);
    }
} // namespace

int wmain(int argc, wchar_t **argv)
{
    const auto options = patcher::parseArguments(argc, argv);
    try
    {
        if (options.action == patcher::Action::help)
        {
            std::cout << "Drag Scatter.exe onto scatter-patcher.exe to patch and launch.\n"
                         "Usage:\n  scatter-patcher.exe <Scatter.exe>\n"
                         "  scatter-patcher.exe --launch <Scatter.exe>\n";
            return 2;
        }
        const auto path = fs::canonical(options.target);
        Image image(path);
        std::cout << "Supported Scatter.exe found\n";
        if (options.action == patcher::Action::check)
            return 0;
        try
        {
            launch(path, image);
        }
        catch (const ElevationRequired &)
        {
            return relaunchElevated(path);
        }
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << "Stopped: " << error.what() << '\n';
        if (options.dragDrop)
            MessageBoxA(nullptr, error.what(), "scatter-patcher", MB_OK | MB_ICONERROR);
        return 1;
    }
}
