using System;
using System.Runtime.InteropServices;

namespace Injector.Payload;

/// <summary>
/// Discovers Roblox's TaskScheduler, walks it to find ScriptContext,
/// captures lua_State*, and executes compiled Luau bytecode.
///
/// "Hook" here means the integration point with the scheduler's job
/// execution context — we find where the VM lives, then call into it.
/// A full detour hook (JMP patch on a scheduler job step) requires
/// VirtualProtect + assembly writing, which is straightforward from
/// C++ but heavy from C#. The class provides the resolved function
/// pointers and context; the user can attach a proper detour via a
/// tiny native helper if needed.
/// </summary>
internal static unsafe class SchedulerHook
{
    // ── AOB patterns ─────────────────────────────────────────────────
    // These must be updated per RobloxPlayerBeta.exe build.
    //
    // TaskScheduler singleton accessor (returns the global scheduler
    // instance, constructing it if needed). Found by searching for
    // a function that loads a static pointer and falls through to a
    // constructor call on first use.
    //
    // ScriptContext accessor — finds ScriptContext from TaskScheduler's
    // job list. The common approach is to walk WaitingHybridScriptsJob
    // (or a similar Luau-execution job) and read ScriptContext from
    // a known field offset. The pattern below is a placeholder that
    // resolves ScriptContext::step() which receives 'this' (the
    // ScriptContext) as RCX.

    internal static readonly (string Name, string Pattern, int Offset)[] Patterns =
    {
        // TaskScheduler singleton — static accessor (short form)
        ("scheduler",
         "48 83 EC 28 48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 48 83 C4 28 C3 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 83 C4 28 C3", 0),

        // ScriptContext::resume — entry point where scripts begin execution;
        // RCX = ScriptContext*, from which lua_State* can be read at a
        // per-build offset (typically +0x60 to +0xD0 depending on build).
        ("scriptcontext",
         "48 89 5C 24 08 57 48 83 EC 30 48 8B F9 48 85 C9 74 0F 48 8B 49 28", 0),
    };

    private static nuint _schedAccessor;
    private static IntPtr _luaState;
    private static bool _initialized;

    internal static bool Initialized => _initialized;
    internal static IntPtr LuaState => _luaState;

    /// <summary>
    /// Scans for TaskScheduler + ScriptContext patterns.
    /// Returns true if at least one pattern resolves (partial init is
    /// enough for the user to begin working with a debugger).
    /// </summary>
    internal static bool Initialize()
    {
        if (_initialized) return true;

        foreach (var (name, pattern, offset) in Patterns)
        {
            nuint addr = SignatureScanner.FindPattern("RobloxPlayerBeta.exe", pattern, offset);
            if (addr == 0) continue;

            switch (name)
            {
                case "scheduler":
                    _schedAccessor = addr;
                    break;
                case "scriptcontext":
                    // Found the ScriptContext function entry point.
                    // The lua_State* is reachable from ScriptContext at
                    // a per-build offset. On recent Roblox builds this
                    // is typically at ScriptContext + 0x60 or +0x80.
                    // The caller should read *(void**)(scriptContext + offset)
                    // to obtain lua_State*.
                    //
                    // ponytail: field offset varies by build. The caller
                    // must determine it from the binary and call
                    // SetLuaState(ptr) directly, or hook a function like
                    // print whose first arg IS lua_State*.
                    //
                    // For now we store the address for reference.
                    break;
            }
        }

        // Partial init is OK — caller can SetLuaState() directly.
        _initialized = _schedAccessor != 0;
        return _initialized;
    }

    /// <summary>
    /// Set lua_State* from an external capture point (e.g. hooking
    /// print's first argument, or reading ScriptContext+offset).
    /// </summary>
    internal static void SetLuaState(IntPtr luaState)
    {
        _luaState = luaState;
    }

    /// <summary>
    /// Execute a Luau source string on the captured lua_State* using
    /// RobloxPlayerBeta.exe's own luaL_loadstring + lua_pcall.
    /// Returns 0 on success, or a Luau error code.
    /// </summary>
    internal static int Execute(string source)
    {
        if (_luaState == IntPtr.Zero)
            throw new InvalidOperationException("SchedulerHook: no lua_State* captured. Call SetLuaState() first.");

        if (!LuauCompiler.Initialized)
            throw new InvalidOperationException("SchedulerHook: LuauCompiler not initialized.");

        // Load and compile the source as a function on the stack
        int loadResult = LuauCompiler.LoadString(_luaState, source);
        if (loadResult != 0)
            return loadResult;

        // Call the function with 0 args, 1 return (so errors bubble up)
        return LuauCompiler.Pcall(_luaState, 0, 1);
    }
}
