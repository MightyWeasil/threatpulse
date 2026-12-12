using System.Runtime.InteropServices;

namespace ThreatPulse.Core.LocalAi;

/// <summary>RAM via GlobalMemoryStatusEx and GPUs via DXGI on Windows; safe fallbacks elsewhere. Never throws.</summary>
public sealed unsafe class WindowsHardwareProbe : IHardwareProbe
{
    public HardwareInfo Probe(string modelsDirectory)
    {
        long ram = 0; IReadOnlyList<GpuInfo> gpus = []; long disk = 0;
        try { ram = ReadRam(); } catch { }
        if (ram <= 0) { try { ram = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes; } catch { } }
        if (OperatingSystem.IsWindows())
        {
            try { gpus = ReadGpus(); } catch { }
        }
        try
        {
            var full = Path.GetFullPath(modelsDirectory);
            var root = Path.GetPathRoot(full);
            if (!string.IsNullOrEmpty(root)) disk = new DriveInfo(root).AvailableFreeSpace;
        }
        catch { }
        return new HardwareInfo(ram, gpus, disk);
    }

    private static long ReadRam()
    {
        if (!OperatingSystem.IsWindows()) return 0;
        var st = new MEMORYSTATUSEX { dwLength = (uint)sizeof(MEMORYSTATUSEX) };
        return GlobalMemoryStatusEx(ref st) ? (long)st.ullTotalPhys : 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength, dwMemoryLoad;
        public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    [DllImport("dxgi.dll")]
    private static extern int CreateDXGIFactory1(in Guid riid, out IntPtr ppFactory);

    [StructLayout(LayoutKind.Sequential)]
    private struct DXGI_ADAPTER_DESC1
    {
        public fixed char Description[128];
        public uint VendorId, DeviceId, SubSysId, Revision;
        public nuint DedicatedVideoMemory, DedicatedSystemMemory, SharedSystemMemory;
        public long AdapterLuid;
        public uint Flags;
    }

    private const uint DXGI_ADAPTER_FLAG_SOFTWARE = 2;
    private static readonly Guid IID_IDXGIFactory1 = new("770aae78-f26f-4dba-a829-253c83d1b387");

    // COM vtable slots
    private const int Release = 2;
    private const int Factory_EnumAdapters1 = 12;
    private const int Adapter1_GetDesc1 = 10;

    private static IReadOnlyList<GpuInfo> ReadGpus()
    {
        var list = new List<GpuInfo>();
        IntPtr factory = IntPtr.Zero;
        try
        {
            if (CreateDXGIFactory1(IID_IDXGIFactory1, out factory) < 0 || factory == IntPtr.Zero) return list;
            var enumAdapters1 = (delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr*, int>)(*(void***)factory)[Factory_EnumAdapters1];
            for (uint i = 0; i < 16; i++)
            {
                IntPtr adapter;
                if (enumAdapters1(factory, i, &adapter) < 0 || adapter == IntPtr.Zero) break;
                try
                {
                    var vt = *(void***)adapter;
                    var getDesc1 = (delegate* unmanaged[Stdcall]<IntPtr, DXGI_ADAPTER_DESC1*, int>)vt[Adapter1_GetDesc1];
                    DXGI_ADAPTER_DESC1 desc;
                    if (getDesc1(adapter, &desc) >= 0 && (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) == 0)
                        list.Add(new GpuInfo(new string(desc.Description).Trim(), (long)desc.DedicatedVideoMemory));
                }
                finally { ReleaseCom(adapter); }
            }
        }
        catch { }
        finally { if (factory != IntPtr.Zero) ReleaseCom(factory); }
        return list;
    }

    private static void ReleaseCom(IntPtr p)
    {
        var rel = (delegate* unmanaged[Stdcall]<IntPtr, uint>)(*(void***)p)[Release];
        rel(p);
    }
}
