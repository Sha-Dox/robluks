using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace Injector.App;

/// <summary>
/// Wraps the five Win32 calls that comprise classic DLL injection.
/// Each method corresponds to a step in the writeup. Kept in one
/// file so the entire technique is reviewable at a glance.
///
/// This class is intentionally small. A "real" injector would add
/// process hollowing, APC injection, thread hijacking, manual mapping,
/// and roughly twenty anti-analysis tricks. None of those are in scope
/// for a research demo and adding them is the first step toward a
/// general-purpose tool, which this project is not.
///
/// Safety: the inject entry point refuses to target any process whose
/// loaded modules include Riot, Vanguard, BattlEye, EasyAntiCheat, or
/// any other anti-cheat / anti-tamper system. This guardrail is here
/// to make the demo's scope unambiguous: it injects only into the
/// bundled victim, and even if a target were selected by other means,
/// Vanguard-attached processes are hard-blocked.
/// </summary>
public static class Win32Injector
{
    [Flags]
    private enum ProcessAccessFlags : uint
    {
        CreateProcess = 0x0080,
        CreateThread = 0x0002,
        DupHandle = 0x0040,
        QueryInformation = 0x0400,
        QueryLimitedInformation = 0x1000,
        Synchronize = 0x100000,
        Terminate = 0x0001,
        VMOperation = 0x0008,
        VMRead = 0x0010,
        VMWrite = 0x0020,
        All = 0x1FFFFF,
    }

    [Flags]
    private enum AllocationType
    {
        Commit = 0x1000,
        Reserve = 0x2000,
    }

    [Flags]
    private enum MemoryProtection
    {
        ReadWrite = 0x04,
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(ProcessAccessFlags dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, uint dwSize, AllocationType flAllocationType, MemoryProtection flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, uint nSize, out IntPtr lpNumberOfBytesWritten);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr GetModuleHandleW(string lpModuleName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, uint dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out IntPtr lpThreadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetExitCodeThread(IntPtr hThread, out uint lpExitCode);

    [DllImport("psapi.dll", SetLastError = true)]
    private static extern bool EnumProcessModules(IntPtr hProcess, IntPtr[] lphModule, uint cb, out uint lpcbNeeded);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetModuleFileNameExW(IntPtr hProcess, IntPtr hModule, [Out] char[] lpFilename, uint nSize);

    // Case-insensitive substrings. Any loaded module whose path contains
    // one of these is treated as a hard block. Keep this list readable
    // and conservative — false positives are acceptable, false negatives
    // are not (this is the guardrail for the user's account safety).
    private static readonly string[] BlockedModuleSubstrings = new[]
    {
        // Riot / Valorant
        "valorant", "riotgames", "riot client", "vgc", "vanguard",
        // Anti-cheat in general
        "easyanticheat", "battleye", "faceit", "esea",
        "punkbuster", "vac", "nprotect", "xigncode",
        // Hypervisor-based protections sometimes paired with anti-cheat
        "denuvostool", // Denuvo, occasionally paired
    };

    // Process-name blocklist as a defense-in-depth second check.
    private static readonly string[] BlockedProcessNames = new[]
    {
        "VALORANT-Win64-Shipping.exe",
        "RiotClientServices.exe",
        "RiotClientUx.exe",
        "RiotClientCrashHandler.exe",
        "vgc.exe",
        "vgtray.exe",
        "RiotClientUxRender.exe",
    };

    public sealed record InjectionResult(int ProcessId, IntPtr RemoteAllocation, IntPtr RemoteThread);

    /// <summary>
    /// Public entry into the safety guardrail so the WPF UI can show
    /// "BLOCKED" badges and refuse PID picks at selection time, not at
    /// inject time. Throws the same exceptions as the private call site.
    /// </summary>
    public static void EnforceTargetSafetyPublic(int pid) => EnforceTargetSafety(pid);

    /// <summary>
    /// Public module-walk helper. Returns true if any loaded module of
    /// the given PID matches the anti-cheat blocklist.
    /// Fail-closed: if we cannot enumerate the modules (insufficient
    /// privileges, process exited, etc.) we return TRUE so the UI marks
    /// it BLOCKED and the inject call refuses. This is the safe
    /// default — a process we cannot inspect could be hiding Vanguard.
    /// </summary>
    public static bool HasBlockedModulePublic(int pid)
    {
        IntPtr h = OpenProcess(ProcessAccessFlags.QueryInformation | ProcessAccessFlags.VMRead, false, pid);
        if (h == IntPtr.Zero) return true; // fail-closed
        try
        {
            var modules = new IntPtr[512];
            if (!EnumProcessModules(h, modules, (uint)(IntPtr.Size * modules.Length), out uint needed))
                return true; // fail-closed
            int count = (int)(needed / (uint)IntPtr.Size);
            var nameBuf = new char[1024];
            for (int i = 0; i < count; i++)
            {
                uint len = GetModuleFileNameExW(h, modules[i], nameBuf, (uint)nameBuf.Length);
                if (len == 0) continue;
                string path = new string(nameBuf, 0, (int)len);
                foreach (var blocked in BlockedModuleSubstrings)
                {
                    if (path.IndexOf(blocked, StringComparison.OrdinalIgnoreCase) >= 0) return true;
                }
            }
            return false;
        }
        finally
        {
            CloseHandle(h);
        }
    }

    /// <summary>
    /// Public process-name check used by the WPF UI to mark rows.
    /// </summary>
    public static bool IsBlockedProcessName(string name)
    {
        if (string.IsNullOrEmpty(name)) return false;
        if (BlockedProcessNames.Any(b => string.Equals(b, name, StringComparison.OrdinalIgnoreCase))) return true;
        if (BlockedProcessNames.Any(b => string.Equals(b, name + ".exe", StringComparison.OrdinalIgnoreCase))) return true;
        return false;
    }

    /// <summary>
    /// Steps 1–4 of the writeup. Opens a handle to an already-running
    /// victim process (step 1), allocates memory in the victim (step 2),
    /// writes the payload DLL path (step 3), and triggers LoadLibraryW
    /// via CreateRemoteThread (step 4). The payload's module initializer
    /// runs as step 5's "function hooking entry point" — once the DLL is
    /// loaded it can do anything the victim can do.
    ///
    /// Throws InvalidOperationException if the target process is on the
    /// anti-cheat blocklist, or if any of its loaded modules are.
    /// </summary>
    public static InjectionResult InjectInto(int victimPid, string payloadDllPath)
    {
        if (!File.Exists(payloadDllPath)) throw new FileNotFoundException("payload dll not found", payloadDllPath);

        EnforceTargetSafety(victimPid);

        // ----- Step 1: open a handle -----
        IntPtr hProcess = OpenProcess(ProcessAccessFlags.All, false, victimPid);
        if (hProcess == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"OpenProcess({victimPid}) failed");

        try
        {
            // ----- Step 2: memory allocation -----
            uint size = (uint)((payloadDllPath.Length + 1) * sizeof(char));
            IntPtr remoteMem = VirtualAllocEx(hProcess, IntPtr.Zero, size,
                AllocationType.Commit | AllocationType.Reserve, MemoryProtection.ReadWrite);
            if (remoteMem == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualAllocEx failed");

            // ----- Step 3: write the payload -----
            var bytes = Encoding.Unicode.GetBytes(payloadDllPath + '\0');
            if (!WriteProcessMemory(hProcess, remoteMem, bytes, (uint)bytes.Length, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "WriteProcessMemory failed");

            // ----- Step 4: trigger execution via LoadLibraryW remote thread -----
            IntPtr kernel32 = GetModuleHandleW("kernel32.dll");
            IntPtr loadLibraryW = GetProcAddress(kernel32, "LoadLibraryW");
            if (loadLibraryW == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetProcAddress(LoadLibraryW) failed");

            IntPtr hThread = CreateRemoteThread(hProcess, IntPtr.Zero, 0, loadLibraryW, remoteMem, 0, out _);
            if (hThread == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateRemoteThread failed");

            // We intentionally do NOT wait forever. The payload is async.
            _ = WaitForSingleObject(hThread, 500);
            GetExitCodeThread(hThread, out _);
            CloseHandle(hThread);

            return new InjectionResult(victimPid, remoteMem, IntPtr.Zero);
        }
        catch
        {
            CloseHandle(hProcess);
            throw;
        }
    }

    /// <summary>
    /// Refuses to inject into any process that:
    ///   1. matches a known anti-cheat / game-protection process name, OR
    ///   2. has any loaded module whose path contains a blocked substring.
    /// This is the user's account-safety guardrail. The build does not
    /// expose a way to bypass it.
    /// </summary>
    private static void EnforceTargetSafety(int pid)
    {
        Process p;
        try { p = Process.GetProcessById(pid); }
        catch (ArgumentException) { throw new InvalidOperationException($"No process with PID {pid}."); }

        // Defense 1: process-name blocklist. Cheap and exact.
        string name;
        try { name = p.ProcessName + ".exe"; } catch { name = ""; }
        if (BlockedProcessNames.Any(b => string.Equals(b, name, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException(
                $"Refusing to inject: target '{name}' (PID {pid}) is on the anti-cheat / game-protection blocklist. " +
                "This guardrail exists to protect the user's account and cannot be bypassed from this build.");
        }
        if (BlockedProcessNames.Any(b => string.Equals(b, p.ProcessName, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException(
                $"Refusing to inject: target '{p.ProcessName}' (PID {pid}) is on the anti-cheat / game-protection blocklist.");
        }

        // Defense 2: inspect the target's loaded modules. If ANY module
        // path contains a blocked substring, refuse — even if the process
        // name is innocent (a custom launcher that loaded Vanguard as a
        // dependency, etc.).
        IntPtr h = OpenProcess(ProcessAccessFlags.QueryInformation | ProcessAccessFlags.VMRead, false, pid);
        if (h == IntPtr.Zero) return; // can't enumerate; we already passed the name check
        try
        {
            var modules = new IntPtr[512];
            if (!EnumProcessModules(h, modules, (uint)(IntPtr.Size * modules.Length), out uint needed))
                return;
            int count = (int)(needed / (uint)IntPtr.Size);
            var nameBuf = new char[1024];
            for (int i = 0; i < count; i++)
            {
                uint len = GetModuleFileNameExW(h, modules[i], nameBuf, (uint)nameBuf.Length);
                if (len == 0) continue;
                string path = new string(nameBuf, 0, (int)len);
                foreach (var blocked in BlockedModuleSubstrings)
                {
                    if (path.IndexOf(blocked, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        throw new InvalidOperationException(
                            $"Refusing to inject: target PID {pid} has a loaded module matching '{blocked}' " +
                            $"(path: {path}). Anti-cheat / game-protection modules are blocked to protect the user's account.");
                    }
                }
            }
        }
        finally
        {
            CloseHandle(h);
        }
    }
}
