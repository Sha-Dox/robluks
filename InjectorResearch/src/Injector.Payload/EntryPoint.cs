using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Injector.Payload;

public static class EntryPoint
{
    // ── AOB pattern store ──────────────────────────────────────────
    // Patterns from public Roblox-dump repos (Entitynt, 0x90Vold).
    // Update these when RobloxPlayerBeta.exe ships a new build.
    //
    // Finding patterns:
    //   1. Open RobloxPlayerBeta.exe in Ghidra / IDA / x64dbg
    //   2. Search for a known function by name or string xref
    //   3. Copy unique byte sequence, replace version-specific bytes with ??
    //   4. Offset resolves from the match to the actual function addr

    private static readonly (string Name, string Module, string Pattern, int Offset)[] LuauSignatures =
    {
        // print (Entitynt) — stable anchor, also gives us a hook point for lua_State*
        ("print",          "RobloxPlayerBeta.exe",
         "48 8B C4 48 89 50 10 4C 89 40 18 4C 89 48 20 53 57 48 83 EC 78", 0),

        // luau_execute (Entitynt + 0x90Vold) — the VM entry point
        ("lua_execute",    "RobloxPlayerBeta.exe",
         "80 79 06 00 0F 85 ?? ?? ?? ?? E9 ?? ?? ?? ??", 0),

        // luaD_throw (0x90Vold) — error handling, useful as a third anchor
        ("luaD_throw",     "RobloxPlayerBeta.exe",
         "48 83 EC ?? 44 8B C2 48 8B D1 48 8D 4C 24", 0),
    };

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string lpText, string lpCaption, uint uType);

    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint CREATE_ALWAYS = 0x00000002;
    private static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);

    [ModuleInitializer]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Style", "CA2255", Justification = "Module initializer is the managed equivalent of DllMain for this injection demo.")]
    public static void OnLoad()
    {
        try { Run(); }
        catch { /* ModuleInitializer exceptions are loader-level. Swallow. */ }
    }

    private static readonly Dictionary<string, nuint> _results = new();

    private static void Run()
    {
        uint hostPid = (uint)Environment.ProcessId;
        var log = new StringBuilder();

        log.AppendLine("lua_symbols.txt");
        log.AppendLine($"timestamp_utc={DateTime.UtcNow:o}");
        log.AppendLine($"host_pid={hostPid}");
        log.AppendLine();

        // ── 1. AOB scan for known Luau functions ────────────────────
        log.AppendLine("=== AOB Signature Scan ===");
        foreach (var (name, module, pattern, offset) in LuauSignatures)
        {
            nuint addr = SignatureScanner.FindPattern(module, pattern, offset);
            _results[name] = addr;
            log.AppendLine($"  {name,-20} = 0x{addr:X}  (module={module})");
        }

        // ── 2. Initialise the native Luau compiler ──────────────────
        log.AppendLine();
        log.AppendLine("=== Luau Bytecode Compiler ===");
        bool compilerOk = LuauCompiler.Initialize();
        log.AppendLine($"  LuauCompiler.Initialize() = {compilerOk}");

        if (compilerOk)
        {
            const string testSource = "return 1 + 2";
            try
            {
                byte[] bc = LuauCompiler.Compile(testSource);
                log.AppendLine($"  Compile(\"{testSource}\") = {bc.Length} bytes");
            }
            catch (Exception ex)
            {
                log.AppendLine($"  Compile() failed: {ex.Message}");
            }
        }
        else
        {
            log.AppendLine("  Skipped — update AOB patterns in LuauCompiler.Patterns for this build");
        }

        // ── 3. Initialise the scheduler hook (non-fatal if it fails) ─
        log.AppendLine();
        log.AppendLine("=== Scheduler Hook ===");
        bool schedOk = SchedulerHook.Initialize();
        log.AppendLine($"  SchedulerHook.Initialize() = {schedOk}");

        // ── 4. Start the named-pipe server for live script execution ─
        log.AppendLine();
        log.AppendLine("=== Pipe Server ===");
        if (compilerOk && schedOk)
        {
            PipeServer.Start();
            string pipeName = $"InjectorResearch.Payload.Script.{hostPid}";
            log.AppendLine($"  PipeServer started on {pipeName}");
            log.AppendLine($"  Connect from UI: InjectorResearch.Payload.Script.{hostPid}");
        }
        else
        {
            log.AppendLine("  Skipped — compiler or scheduler hook unavailable");
        }

        // ── 5. List all available native modules (debug info) ────────
        log.AppendLine();
        log.AppendLine("=== Loaded Modules ===");
        var modules = Process.GetCurrentProcess().Modules
            .Cast<ProcessModule>()
            .OrderBy(m => m.ModuleName);
        foreach (var m in modules)
            log.AppendLine($"  0x{(nuint)m.BaseAddress:X16}  {m.ModuleName}");

        WriteSymbolsFile(log.ToString());

        string summary = FormatSummary(compilerOk, schedOk, (int)hostPid);
        _ = MessageBoxW(IntPtr.Zero, summary, "InjectorResearch.Payload — AOB Scan + Compiler + Hook", 0x40);
    }

    private static string FormatSummary(bool compilerAvailable, bool schedAvailable, int pid)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"PID {pid}");
        sb.AppendLine();

        sb.AppendLine("AOB Signatures:");
        foreach (var (name, _, _, _) in LuauSignatures)
        {
            if (_results.TryGetValue(name, out nuint addr))
                sb.AppendLine($"  {name.PadRight(20)} 0x{addr:X}");
            else
                sb.AppendLine($"  {name.PadRight(20)} NOT FOUND");
        }

        sb.AppendLine();
        sb.AppendLine(compilerAvailable
            ? "LuauCompiler: AVAILABLE"
            : "LuauCompiler: NOT AVAILABLE");
        sb.AppendLine(schedAvailable
            ? "SchedulerHook: AVAILABLE"
            : "SchedulerHook: NOT AVAILABLE");

        if (compilerAvailable && schedAvailable)
        {
            sb.AppendLine();
            sb.AppendLine($"Pipe: \\\\.\\pipe\\InjectorResearch.Payload.Script.{pid}");
            sb.AppendLine("Ready to receive scripts from UI.");
        }

        sb.AppendLine();
        sb.AppendLine($"See %TEMP%\\lua_symbols.txt for full log");

        return sb.ToString();
    }

    private static void WriteSymbolsFile(string text)
    {
        string path = Path.Combine(Path.GetTempPath(), "lua_symbols.txt");
        IntPtr h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, IntPtr.Zero, CREATE_ALWAYS, 0, IntPtr.Zero);
        if (h == INVALID_HANDLE_VALUE) return;
        try
        {
            var bytes = Encoding.UTF8.GetBytes(text);
            WriteFile(h, bytes, (uint)bytes.Length, out _, IntPtr.Zero);
        }
        finally { CloseHandle(h); }
    }
}
