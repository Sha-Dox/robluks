using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;

namespace Injector.Payload;

internal static unsafe class SignatureScanner
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void* VirtualQuery(void* lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, uint dwLength);

    private const uint MEM_COMMIT = 0x1000;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;
    private const uint PAGE_EXECUTE_READ = 0x20;
    private const uint PAGE_READWRITE = 0x04;
    private const uint PAGE_READONLY = 0x02;

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public void* BaseAddress;
        public void* AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public nuint RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    public static nuint FindPattern(string moduleName, string pattern, int offset = 0)
    {
        nuint baseAddr;
        nuint regionSize;
        try
        {
            var mod = Process.GetCurrentProcess().Modules
                .Cast<ProcessModule>()
                .First(m => m.ModuleName.Equals(moduleName, StringComparison.OrdinalIgnoreCase));
            baseAddr = (nuint)mod.BaseAddress;
            regionSize = (nuint)mod.ModuleMemorySize;
        }
        catch
        {
            return 0;
        }

        return ScanRegion(baseAddr, regionSize, ParsePattern(pattern), offset);
    }

    public static List<nuint> FindAllPatterns(nuint start, nuint size, string pattern, int offset = 0)
    {
        var results = new List<nuint>();
        var (bytes, mask) = ParsePattern(pattern);
        ScanRange(start, size, bytes, mask, offset, results);
        return results;
    }

    private static (byte[] bytes, bool[] mask) ParsePattern(string pattern)
    {
        var parts = pattern.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var bytes = new byte[parts.Length];
        var mask = new bool[parts.Length];

        for (int i = 0; i < parts.Length; i++)
        {
            if (parts[i] == "??" || parts[i] == "?")
            {
                bytes[i] = 0;
                mask[i] = false;
            }
            else
            {
                bytes[i] = Convert.ToByte(parts[i], 16);
                mask[i] = true;
            }
        }

        return (bytes, mask);
    }

    private static nuint ScanRegion(nuint baseAddr, nuint regionSize, (byte[] bytes, bool[] mask) sig, int offset)
    {
        var results = new List<nuint>();
        ScanRange(baseAddr, regionSize, sig.bytes, sig.mask, offset, results);
        return results.Count > 0 ? results[0] : 0;
    }

    private static void ScanRange(nuint start, nuint size, byte[] pattern, bool[] mask, int offset, List<nuint> results)
    {
        nuint end = start + size;
        nuint pos = start;

        while (pos < end)
        {
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery((void*)pos, out mbi, (uint)sizeof(MEMORY_BASIC_INFORMATION)) == 0)
                break;

            uint protect = mbi.Protect;
            bool readable = (protect & 0x100) == 0 && (
                protect == PAGE_EXECUTE_READWRITE ||
                protect == PAGE_EXECUTE_READ ||
                protect == PAGE_READWRITE ||
                protect == PAGE_READONLY);

            if (mbi.State == MEM_COMMIT && readable && mbi.RegionSize > 0)
            {
                nuint regionEnd = (nuint)mbi.BaseAddress + mbi.RegionSize;

                for (nuint i = (nuint)mbi.BaseAddress; i < regionEnd - (nuint)pattern.Length; i++)
                {
                    bool match = true;
                    for (int j = 0; j < pattern.Length; j++)
                    {
                        if (mask[j] && ((byte*)i)[j] != pattern[j])
                        {
                            match = false;
                            break;
                        }
                    }

                    if (match)
                        results.Add(i + (nuint)offset);
                }
            }

            pos = (nuint)mbi.BaseAddress + mbi.RegionSize;
        }
    }
}
