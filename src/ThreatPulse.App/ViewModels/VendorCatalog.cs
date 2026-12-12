namespace ThreatPulse.App.ViewModels;

/// <summary>The vendors offered as one-click watchlist chips (first-run window and Settings).</summary>
public static class VendorCatalog
{
    public static readonly IReadOnlyList<string> Common =
    [
        "Microsoft", "Google", "Apple", "Cisco", "Fortinet", "Palo Alto Networks", "Ivanti", "VMware", "Citrix", "Linux",
        "Oracle", "Adobe", "SAP", "Atlassian", "Juniper", "SonicWall", "F5", "Zoho", "WordPress", "Mozilla",
    ];
}
