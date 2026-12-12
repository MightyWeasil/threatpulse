using System.Runtime.InteropServices;

namespace ThreatPulse.Core.LocalAi;

public static class PowerStatus
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_POWER_STATUS
    {
        public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag;
        public uint BatteryLifeTime, BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS status);

    /// <summary>True only when Windows reports the machine is definitely running on battery.</summary>
    public static bool IsOnBattery()
    {
        try
        {
            if (!OperatingSystem.IsWindows()) return false;
            return GetSystemPowerStatus(out var s) && s.ACLineStatus == 0;
        }
        catch { return false; }
    }
}
