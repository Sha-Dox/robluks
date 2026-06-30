using System;
using System.Runtime.InteropServices;
using System.Text;

namespace Injector.Payload;

internal static unsafe class LuauCompiler
{
    // ── Native function delegates ────────────────────────────────────
    // luau_compile(source, sourceSize, options, &bytecodeSize) → malloc'd bytecode
    private delegate byte* LuauCompileDelegate(byte* source, UIntPtr sourceSize, void* options, out UIntPtr bytecodeSize);

    // luau_load(L, chunkname, bytecode, bytecodeSize, env) → 0 on success
    private delegate int LuauLoadDelegate(void* luaState, byte* chunkName, byte* bytecode, UIntPtr bytecodeSize, int env);

    // lua_pcall(L, nargs, nresults, errfunc) → 0 on success (LUA_OK)
    private delegate int LuaPcallDelegate(void* luaState, int nargs, int nresults, int errfunc);

    // luaL_loadstring(L, source) → compiles + loads source as a function on the stack
    private delegate int LuaLLoadstringDelegate(void* luaState, byte* source);

    // free(ptr) — needed to free luau_compile output
    [DllImport("ucrtbase.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern void free(IntPtr ptr);

    private static LuauCompileDelegate? _compile;
    private static LuauLoadDelegate? _load;
    private static LuaPcallDelegate? _pcall;
    private static LuaLLoadstringDelegate? _luaL_loadstring;
    private static bool _initialized;

    // ── AOB patterns ─────────────────────────────────────────────────
    // These must be updated per RobloxPlayerBeta.exe build.
    //
    // Finding patterns:
    //   1. Open RobloxPlayerBeta.exe in Ghidra / IDA / x64dbg
    //   2. Search for the function by name, its string xrefs, or debug symbols
    //   3. Copy unique byte sequence, replace version-specific offsets with ??
    //
    // For luaL_loadstring, find it by its call to strlen + luaL_loadbuffer.
    // This is the standard Lua auxiliary helper (lauxlib) used by Roblox
    // to compile+load source from a C string in one call.

    // ponytail: patterns are version-dependent. The struct declares the slots so
    // that the extraction workflow is clear: fill these for your target build.
    internal static readonly (string Name, string Pattern, int Offset)[] Patterns =
    {
        // luau_compile — scratch alloc → Luau::compile → return bytecode
        ("luau_compile", "48 89 5C 24 ?? 48 89 74 24 ?? 57 48 83 EC ?? 48 8B F2 48 8B D9 48 8D 4C 24 ?? E8 ?? ?? ?? ?? 48 8B D8", 0),

        // luau_load — deserializes bytecode into a Proto on the stack
        ("luau_load",    "48 89 5C 24 ?? 48 89 6C 24 ?? 48 89 74 24 ?? 48 89 7C 24 ?? 41 56 48 83 EC ?? 48 8B F1 48 8B FA 4C 8B F1", 0),

        // lua_pcall — protected-call wrapper around luaD_pcall with MULTIRET check
        ("lua_pcall",    "48 89 5C 24 ?? 48 89 74 24 ?? 57 48 83 EC ?? 8B FA 48 8B F1 85 D2 0F 84 ?? ?? ?? ?? 83 FF FF", 0),

        // luaL_loadstring — strlen + luaL_loadbuffer thin wrapper; compile+load in one call
        ("luaL_loadstring",
         "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B F2 48 8B D9 48 8B D2 48 8B CB E8 ?? ?? ?? ?? 48 8B C3", 0),
    };

    internal static bool Initialized => _initialized;

    internal static bool Initialize()
    {
        if (_initialized) return true;

        foreach (var (name, pattern, offset) in Patterns)
        {
            nuint addr = SignatureScanner.FindPattern("RobloxPlayerBeta.exe", pattern, offset);
            if (addr == 0)
            {
                _initialized = false;
                return false;
            }

            switch (name)
            {
                case "luau_compile":
                    _compile = Marshal.GetDelegateForFunctionPointer<LuauCompileDelegate>((IntPtr)addr);
                    break;
                case "luau_load":
                    _load = Marshal.GetDelegateForFunctionPointer<LuauLoadDelegate>((IntPtr)addr);
                    break;
                case "lua_pcall":
                    _pcall = Marshal.GetDelegateForFunctionPointer<LuaPcallDelegate>((IntPtr)addr);
                    break;
                case "luaL_loadstring":
                    _luaL_loadstring = Marshal.GetDelegateForFunctionPointer<LuaLLoadstringDelegate>((IntPtr)addr);
                    break;
            }
        }

        _initialized = _compile != null && _load != null && _pcall != null;
        return _initialized;
    }

    // ── Separate compile → load → pcall pipeline ─────────────────────

    internal static byte[] Compile(string source)
    {
        if (_compile == null)
            throw new InvalidOperationException("LuauCompiler not initialized");

        int byteCount = Encoding.UTF8.GetByteCount(source);
        byte* sourceBytes = stackalloc byte[byteCount + 1];
        fixed (char* src = source)
            Encoding.UTF8.GetBytes(src, source.Length, sourceBytes, byteCount);
        sourceBytes[byteCount] = 0;

        UIntPtr bytecodeSize;
        byte* result = _compile(sourceBytes, (UIntPtr)byteCount, null, out bytecodeSize);

        if (result == null)
            return [];

        int size = (int)bytecodeSize;
        var bytecode = new byte[size];
        Marshal.Copy((IntPtr)result, bytecode, 0, size);

        free((IntPtr)result);
        return bytecode;
    }

    internal static int Load(IntPtr luaState, string chunkName, byte[] bytecode)
    {
        if (_load == null)
            throw new InvalidOperationException("LuauCompiler not initialized");

        int cnLen = Encoding.UTF8.GetByteCount(chunkName);
        byte* cnBytes = stackalloc byte[cnLen + 1];
        fixed (char* cn = chunkName)
            Encoding.UTF8.GetBytes(cn, chunkName.Length, cnBytes, cnLen);
        cnBytes[cnLen] = 0;

        fixed (byte* bc = bytecode)
            return _load((void*)luaState, cnBytes, bc, (UIntPtr)bytecode.Length, 0);
    }

    internal static int Pcall(IntPtr luaState, int nargs, int nresults)
    {
        if (_pcall == null)
            throw new InvalidOperationException("LuauCompiler not initialized");

        return _pcall((void*)luaState, nargs, nresults, 0);
    }

    // ── Compile+load in one call (uses RobloxPlayerBeta's luaL_loadstring) ──

    internal static int LoadString(IntPtr luaState, string source)
    {
        if (_luaL_loadstring == null)
            throw new InvalidOperationException("luaL_loadstring delegate not resolved");

        int byteCount = Encoding.UTF8.GetByteCount(source);
        byte* srcBytes = stackalloc byte[byteCount + 1];
        fixed (char* src = source)
            Encoding.UTF8.GetBytes(src, source.Length, srcBytes, byteCount);
        srcBytes[byteCount] = 0;

        return _luaL_loadstring((void*)luaState, srcBytes);
    }
}
