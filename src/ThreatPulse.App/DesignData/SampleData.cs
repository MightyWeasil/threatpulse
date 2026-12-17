using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.DesignData;

/// <summary>Realistic-looking sample content used by the design-time fakes and the screenshot tests.</summary>
public static class SampleData
{
    private sealed record Row(string Id, double HoursAgo, double? Cvss, string Vendor, string Product, string Title,
        string Desc, string? Summary, bool Kev, double Epss, bool Ransom = false, int KevDaysAgo = 0);

    public static IReadOnlyList<CveRecord> Cves(DateTimeOffset now) => Rows.Select(r => ToRecord(r, now)).ToList();

    private sealed record Fix(string Action, string Source, FixedVersion[] Versions);

    /// <summary>Recommended action / fix data for some High and Critical samples (all four sources, incl. one AI-extracted).</summary>
    private static readonly Dictionary<string, Fix> Fixes = new()
    {
        ["CVE-2026-31044"] = new("Install version 7.4.9 or later", "cna",
            [new("Fortinet", "FortiOS 7.4", "7.4.9"), new("Fortinet", "FortiOS 7.2", "7.2.12"), new("Fortinet", "FortiOS 7.0", "7.0.18", Note: "FortiOS 6.4 and earlier are not fixed; migrate to a supported branch.")]),
        ["CVE-2026-31190"] = new("Install version 22.7R2.4 or later", "nvd", [new("Ivanti", "Connect Secure", "22.7R2.4")]),
        ["CVE-2026-30871"] = new("Install update KB5071234", "msrc",
            [new("Microsoft", "Windows 11 24H2", "10.0.26100.2605", "KB5071234"), new("Microsoft", "Windows 10 22H2", "10.0.19045.5247", "KB5071546"), new("Microsoft", "Windows Server 2022", "10.0.20348.3091", "KB5071544", "Included in the December cumulative update.")]),
        ["CVE-2026-31221"] = new("Install version 131.0.6778.204 or later", "cna", [new("Google", "Chrome", "131.0.6778.204")]),
        ["CVE-2026-31302"] = new("Install version 10.1.35 or later", "ai", [new("Apache", "Tomcat", "10.1.35", Note: "Guessed from the description; check the Apache advisory.")]),
        ["CVE-2026-31377"] = new("Install version 8.0 Update 3d or later", "cna", [new("VMware", "ESXi 8.0", "8.0 U3d"), new("VMware", "ESXi 7.0", "7.0 U3s")]),
        ["CVE-2026-30512"] = new("Install version 131.0.6778.139 or later", "cna", [new("Google", "Chrome", "131.0.6778.139")]),
        ["CVE-2026-31105"] = new("Install version 14.1-38.53 or later", "nvd", [new("Citrix", "NetScaler ADC 14.1", "14.1-38.53"), new("Citrix", "NetScaler ADC 13.1", "13.1-55.34")]),
        ["CVE-2026-31288"] = new("Install version 2.479 or later", "cna", [new("Jenkins", "Core", "2.479")]),
        ["CVE-2026-31010"] = new("Install version 9.20.3.7 or later", "nvd", [new("Cisco", "ASA", "9.20.3.7")]),
        ["CVE-2026-30199"] = new("Install version 2025.1.4 or later", "cna", [new("Progress", "MOVEit Transfer", "2025.1.4")]),
        ["CVE-2026-29871"] = new("Apply mitigations per vendor instructions.", "kev", []),
        ["CVE-2026-29511"] = new("Install iOS 18.2 or later", "cna", [new("Apple", "iOS", "18.2")]),
    };

    private static CveRecord ToRecord(Row r, DateTimeOffset now)
    {
        var sev = SeverityExtensions.FromCvss(r.Cvss);
        var pub = now.AddHours(-r.HoursAgo);
        return new CveRecord
        {
            CveId = r.Id,
            Published = pub,
            LastModified = pub.AddMinutes(20),
            Title = r.Title,
            Description = r.Desc,
            CvssScore = r.Cvss,
            CvssVector = r.Cvss is null ? null : "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            Severity = sev,
            Cwe = "CWE-787",
            Vendors = r.Vendor.ToLowerInvariant(),
            Products = r.Product.ToLowerInvariant(),
            References = $"https://nvd.nist.gov/vuln/detail/{r.Id}\nhttps://vendor.example.com/security/advisory/{r.Id.ToLowerInvariant()}\nhttps://github.com/advisories/{r.Id}",
            InKev = r.Kev,
            KevDateAdded = r.Kev ? DateOnly.FromDateTime(now.AddDays(-r.KevDaysAgo).Date) : null,
            KevDueDate = r.Kev ? DateOnly.FromDateTime(now.AddDays(-r.KevDaysAgo + 21).Date) : null,
            KevRansomwareUse = r.Ransom,
            KevRequiredAction = r.Kev ? "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable." : null,
            Epss = r.Epss,
            EpssPercentile = Math.Min(0.999, r.Epss + 0.05),
            Summary = r.Summary,
            SummaryModel = r.Summary is null ? null : "Qwen3.5 2B",
            IsRead = r.HoursAgo > 30,
            IsPinned = r.Id == "CVE-2026-31044",
            RecommendedAction = Fixes.TryGetValue(r.Id, out var fix) ? fix.Action : null,
            RecommendedActionSource = fix?.Source,
            FixedVersions = fix is null ? [] : fix.Versions.ToList(),
        };
    }

    /// <summary>
    /// Recorded changes for a few samples (what the Live feed "Updated" tag, the CVE page "What's new" banner and the Change history show).
    /// Newer ones are unseen; older ones are already seen.
    /// </summary>
    public static IReadOnlyList<CveChange> Changes(DateTimeOffset now)
    {
        CveChange C(string id, CveChangeKind k, string field, string? o, string? n, string src, double hoursAgo, bool seen = false) =>
            new(id, k, field, o, n, src, now.AddHours(-hoursAgo)) { Seen = seen };
        var kevDate = DateOnly.FromDateTime(now.Date).ToString("d MMM yyyy", System.Globalization.CultureInfo.CurrentCulture);
        return
        [
            C("CVE-2026-31044", CveChangeKind.AddedToKev, "CISA KEV", null, kevDate, "CISA KEV", 0.8),
            C("CVE-2026-31044", CveChangeKind.SeverityRaised, "CVSS", "7.5", "9.8", "NVD", 1.0),
            C("CVE-2026-31044", CveChangeKind.FixAvailable, "Fix", null, "FortiOS 7.4.9", "Vendor CNA", 1.1),
            C("CVE-2026-31044", CveChangeKind.EpssRose, "EPSS", "12%", "95%", "FIRST EPSS", 1.5),
            C("CVE-2026-31044", CveChangeKind.NewReferences, "References", null, "https://github.com/advisories/CVE-2026-31044", "NVD", 1.8),
            C("CVE-2026-31044", CveChangeKind.RelatedNews, "Related news", null, "Fortinet warns of actively exploited FortiOS SSL-VPN authentication bypass", "News feeds", 1.5),
            C("CVE-2026-31044", CveChangeKind.DescriptionChanged, "Description", "Awaiting analysis.", "An improper authentication vulnerability in the SSL-VPN web portal of FortiOS...", "Vendor CNA", 30, seen: true),
            C("CVE-2026-31190", CveChangeKind.EpssRose, "EPSS", "8%", "91%", "FIRST EPSS", 2.0),
            C("CVE-2026-31190", CveChangeKind.RecommendedActionChanged, "Fix", null, "Install version 22.7R2.4 or later", "NVD", 2.2),
            C("CVE-2026-31190", CveChangeKind.NewReferences, "References", null, "https://github.com/advisories/CVE-2026-31190", "NVD", 2.4),
            C("CVE-2026-30871", CveChangeKind.RansomwareUse, "Ransomware use", "Unknown", "Known", "CISA KEV", 2.9),
            C("CVE-2026-31105", CveChangeKind.SeverityRaised, "CVSS", "8.1", "9.6", "NVD", 18),
            C("CVE-2026-31377", CveChangeKind.FixAvailable, "Fix", null, "ESXi 8.0 U3d", "Vendor CNA", 11),
            C("CVE-2026-30512", CveChangeKind.AddedToKev, "CISA KEV", null, kevDate, "CISA KEV", 40, seen: true),
        ];
    }

    /// <summary>Vendor suggestions with counts (what ICveRepository.GetTopVendorsAsync would return), most common first.</summary>
    public static IReadOnlyList<VendorCount> TopVendors { get; } =
    [
        new("microsoft", 212), new("google", 118), new("linux", 96), new("cisco", 71), new("apple", 64), new("oracle", 58),
        new("adobe", 47), new("fortinet", 34), new("vmware", 29), new("palo alto networks", 26), new("ivanti", 22), new("citrix", 19),
        new("sap", 17), new("atlassian", 15), new("juniper", 14), new("sonicwall", 12), new("f5", 12), new("zoho", 9),
        new("wordpress", 9), new("mozilla", 8), new("apache", 31), new("jenkins", 7), new("gitlab", 7), new("progress", 5), new("dell", 5),
    ];

    public static IReadOnlyList<NewsItem> News(DateTimeOffset now) => NewsRows.Select((n, i) => new NewsItem
    {
        Id = i + 1,
        Url = n.Url,
        Source = n.Source,
        Title = n.Title,
        Published = now.AddHours(-n.HoursAgo),
        Snippet = n.Snippet,
        Summary = n.Summary,
        Tags = n.Tags,
        SummaryModel = n.Summary is null ? null : "Qwen3.5 2B",
        IsRead = n.HoursAgo > 40,
        LinkedCves = n.Cves,
    }).ToList();

    public static string BriefingMarkdown(DateOnly date) => $"""
        # Daily briefing - {date:dddd, MMMM d}

        ## Headline
        Two **actively exploited** flaws need attention today: a Fortinet FortiOS SSL-VPN bug and a Windows kernel privilege escalation, both now in the CISA KEV catalog.

        ## Act on today
        - **CVE-2026-31044** (Fortinet FortiOS, CVSS 9.8): authentication bypass in the SSL-VPN portal, exploited in the wild. Patch to the fixed release or disable the portal.
        - **CVE-2026-30871** (Microsoft Windows, CVSS 7.8): kernel elevation of privilege used by a ransomware crew. Install the December cumulative update.
        - **CVE-2026-31190** (Ivanti Connect Secure, CVSS 9.1): command injection; EPSS 91%, expect mass scanning.

        ## Worth watching
        - Palo Alto Networks published an advisory for PAN-OS GlobalProtect; no exploitation reported yet.
        - A new **supply-chain** campaign targets npm maintainers with fake 2FA prompts.
        - Oracle released its quarterly patch bundle with 38 critical fixes.

        ## In the news
        Ransomware affiliates are moving to **living-off-the-land** tooling after law-enforcement takedowns. Several healthcare providers confirmed outages this week.

        ### Numbers
        1. 41 new CVEs in the last 24 hours (6 High, 3 Critical)
        2. 3 additions to the KEV catalog
        3. 12 security news items summarized
        """;

    public static IReadOnlyList<Briefing> Briefings(DateTimeOffset now) =>
        Enumerable.Range(0, 5).Select(i => new Briefing
        {
            Date = DateOnly.FromDateTime(now.AddDays(-i).Date),
            Content = BriefingMarkdown(DateOnly.FromDateTime(now.AddDays(-i).Date)),
            Model = "Qwen3.5 2B",
            CreatedAt = now.AddDays(-i).AddHours(-3),
        }).ToList();

    private sealed record NewsRow(string Source, string Title, double HoursAgo, string Url, string Snippet, string? Summary, string Tags, IReadOnlyList<string> Cves);

    private static readonly NewsRow[] NewsRows =
    [
        new("BleepingComputer", "Fortinet warns of actively exploited FortiOS SSL-VPN authentication bypass", 1.5, "https://www.bleepingcomputer.com/news/security/fortinet-sslvpn-bypass/", "Fortinet has released emergency patches...", "Fortinet says attackers are bypassing authentication on the FortiOS SSL-VPN portal. Patches are available; admins should upgrade or disable the portal.", "vulnerability,major", ["CVE-2026-31044"]),
        new("The Record", "Hospital network in Ohio restores systems after weekend ransomware attack", 3.2, "https://therecord.media/ohio-hospital-ransomware", "The health system said patient care continued on downtime procedures...", "A regional hospital network recovered after a ransomware attack and says patient care continued on paper procedures.", "ransomware,breach", []),
        new("SecurityWeek", "Windows kernel zero-day tied to ransomware campaigns", 5.0, "https://www.securityweek.com/windows-kernel-zero-day/", "Microsoft confirmed exploitation of a privilege escalation flaw...", "Microsoft confirmed in-the-wild exploitation of a Windows kernel elevation-of-privilege bug used in ransomware intrusions.", "vulnerability,ransomware", ["CVE-2026-30871"]),
        new("Krebs on Security", "Phishing kits now bypass hardware token prompts, researchers say", 9.4, "https://krebsonsecurity.com/2026/12/phishing-kits-token-prompts/", "A new generation of adversary-in-the-middle phishing kits...", null, "phishing", []),
        new("CISA Advisories", "CISA adds three vulnerabilities to the Known Exploited Vulnerabilities catalog", 11, "https://www.cisa.gov/news-events/alerts/kev-additions", "CISA added three flaws affecting Fortinet, Microsoft and Ivanti...", "CISA added three actively exploited flaws affecting Fortinet, Microsoft and Ivanti to the KEV catalog.", "vulnerability,major", ["CVE-2026-31044", "CVE-2026-30871", "CVE-2026-31190"]),
        new("The Hacker News", "North Korean group hides malware in fake npm packages aimed at crypto developers", 16, "https://thehackernews.com/2026/12/npm-supply-chain.html", "Researchers found 40 malicious packages...", "A state-linked group published about 40 malicious npm packages that steal wallet credentials from developers.", "supply-chain,nation-state,malware", []),
        new("Microsoft MSRC", "December 2026 Security Update Guide: release notes", 20, "https://msrc.microsoft.com/blog/2026/12/release-notes/", "The December update addresses 62 vulnerabilities...", "Microsoft's December update fixes 62 vulnerabilities, including one zero-day under active exploitation.", "vulnerability", ["CVE-2026-30871"]),
        new("BleepingComputer", "Data breach at travel platform exposes 3.4 million customer records", 27, "https://www.bleepingcomputer.com/news/security/travel-platform-breach/", "The company says passport numbers were not stored...", null, "breach", []),
        new("SecurityWeek", "Ivanti patches Connect Secure command injection flaw", 33, "https://www.securityweek.com/ivanti-connect-secure-command-injection/", "Ivanti urged customers to apply the update immediately...", "Ivanti released a fix for a command injection bug in Connect Secure; scanning activity has already started.", "vulnerability", ["CVE-2026-31190"]),
        new("The Record", "EU agency warns of rising attacks on industrial control systems", 48, "https://therecord.media/eu-ics-warning", "ENISA's threat landscape report shows...", "ENISA reports a sharp rise in attacks on industrial control systems, mostly by financially motivated groups.", "malware", []),
        new("Krebs on Security", "Who is behind the latest wave of SMS toll scams?", 60, "https://krebsonsecurity.com/2026/12/sms-toll-scams/", "A Chinese-speaking crime group...", null, "phishing", []),
        new("The Hacker News", "Critical Oracle E-Business Suite flaws patched in quarterly update", 72, "https://thehackernews.com/2026/12/oracle-cpu.html", "Oracle shipped 270 patches...", "Oracle's quarterly update ships 270 patches including critical fixes for E-Business Suite.", "vulnerability", []),
        new("CISA Advisories", "ICS advisory: multiple vulnerabilities in Siemens SCALANCE devices", 90, "https://www.cisa.gov/news-events/ics-advisories/icsa-26-345-01", "Successful exploitation could allow denial of service...", null, "vulnerability", []),
        new("BleepingComputer", "New RansomHub variant targets VMware ESXi hosts", 110, "https://www.bleepingcomputer.com/news/security/ransomhub-esxi/", "The encryptor shuts down virtual machines before encrypting...", "A new ransomware variant encrypts VMware ESXi datastores after forcibly shutting down VMs.", "ransomware,malware", []),
        new("SecurityWeek", "Google fixes Chrome zero-day exploited in targeted attacks", 130, "https://www.securityweek.com/chrome-zero-day-fixed/", "The V8 type confusion bug was reported by Google's TAG...", "Google patched a Chrome V8 type confusion bug that was exploited in targeted attacks.", "vulnerability,major", ["CVE-2026-30512"]),
    ];

    private static readonly Row[] Rows =
    [
        new("CVE-2026-31044", 1.2, 9.8, "Fortinet", "FortiOS", "FortiOS SSL-VPN authentication bypass", "An improper authentication vulnerability in the SSL-VPN web portal of FortiOS allows a remote unauthenticated attacker to bypass authentication via crafted HTTP requests.", "Remote attackers can skip login on the FortiOS SSL-VPN portal. It is already being exploited; upgrade FortiOS or disable the portal.", true, 0.9512, true, 0),
        new("CVE-2026-31190", 2.6, 9.1, "Ivanti", "Connect Secure", "Ivanti Connect Secure command injection", "A command injection vulnerability in Ivanti Connect Secure before 22.7R2.4 allows a remote authenticated attacker to achieve remote code execution.", "An authenticated user can run commands on Ivanti Connect Secure appliances. Patch to 22.7R2.4 or later.", false, 0.9104),
        new("CVE-2026-30871", 3.1, 7.8, "Microsoft", "Windows", "Windows kernel elevation of privilege", "Use after free in the Windows Kernel allows an authorized attacker to elevate privileges locally.", "A local user can become SYSTEM through a Windows kernel use-after-free. Exploited by ransomware crews; install the December update.", true, 0.4310, true, 0),
        new("CVE-2026-31221", 4.4, 8.8, "Google", "Chrome", "Chromium V8 type confusion", "Type confusion in V8 in Google Chrome prior to 131.0.6778.204 allowed a remote attacker to execute arbitrary code via a crafted HTML page.", "Visiting a malicious web page could run attacker code in Chrome. Update to the latest stable release.", false, 0.2210),
        new("CVE-2026-30955", 5.0, 6.5, "Cisco", "IOS XE", "Cisco IOS XE web UI information disclosure", "A vulnerability in the web UI of Cisco IOS XE Software could allow an authenticated, remote attacker to read sensitive configuration data.", "Authenticated users of the Cisco IOS XE web UI can read configuration data they should not see.", false, 0.0210),
        new("CVE-2026-31302", 6.3, 9.8, "Apache", "Tomcat", "Apache Tomcat deserialization RCE", "Deserialization of untrusted data in Apache Tomcat allows remote code execution when the session persistence feature is enabled.", null, false, 0.3801),
        new("CVE-2026-31018", 7.8, 4.3, "Atlassian", "Confluence", "Confluence stored XSS", "A stored cross-site scripting issue in Atlassian Confluence Data Center allows an authenticated user to inject script into pages.", "A logged-in user can plant script in Confluence pages that runs for other readers.", false, 0.0092),
        new("CVE-2026-30844", 9.0, 7.5, "Palo Alto Networks", "PAN-OS", "PAN-OS GlobalProtect denial of service", "A flaw in the GlobalProtect gateway of PAN-OS allows an unauthenticated attacker to cause a denial of service by sending crafted packets.", "Unauthenticated attackers can crash GlobalProtect gateways with crafted packets. Apply the hotfix.", false, 0.0640),
        new("CVE-2026-30990", 11, 5.3, "Oracle", "MySQL Server", "MySQL Server optimizer flaw", "Vulnerability in the MySQL Server product of Oracle MySQL (component: Server: Optimizer). Easily exploitable by a low privileged attacker with network access.", "A low-privileged MySQL user can cause the server to hang. Apply the October 2026 CPU.", false, 0.0041),
        new("CVE-2026-31377", 12.5, 8.1, "VMware", "ESXi", "ESXi heap overflow in VMX", "VMware ESXi contains a heap-overflow vulnerability in the VMX process. A malicious actor with privileges within a VM may exploit this to execute code as the VMX process.", "A malicious VM guest with admin rights could escape to the ESXi host. Update ESXi.", true, 0.1840, true, 1),
        new("CVE-2026-30712", 14, 3.7, "Linux", "Kernel", "Linux kernel net/sched race condition", "In the Linux kernel, a race condition in net/sched cls_u32 has been fixed; it could cause a minor information leak.", "A minor race in the Linux traffic scheduler could leak a small amount of kernel memory.", false, 0.0004),
        new("CVE-2026-30512", 17, 8.8, "Google", "Chrome", "Chromium V8 out-of-bounds write", "Out of bounds write in V8 in Google Chrome prior to 131.0.6778.139 allowed a remote attacker to potentially exploit heap corruption via a crafted HTML page.", "A crafted web page can corrupt Chrome's memory. Exploited in targeted attacks; update Chrome.", true, 0.5530, false, 2),
        new("CVE-2026-31105", 19, 9.6, "Citrix", "NetScaler ADC", "NetScaler memory overread", "Insufficient input validation in NetScaler ADC and Gateway leads to memory overread when configured as a Gateway or AAA virtual server.", "NetScaler gateways can leak session data to remote attackers. Upgrade to the fixed build.", true, 0.9402, false, 3),
        new("CVE-2026-30677", 22, 6.1, "Adobe", "Acrobat Reader", "Acrobat Reader use-after-free", "Acrobat Reader versions 24.005.20320 and earlier are affected by a Use After Free vulnerability that could result in arbitrary code execution when opening a malicious file.", null, false, 0.0312),
        new("CVE-2026-31150", 26, 7.2, "Apple", "macOS", "macOS Sequoia privilege escalation", "A permissions issue was addressed with additional restrictions. An app may be able to gain root privileges.", "A malicious app could gain root on macOS Sequoia. Fixed in 15.2.", false, 0.0188),
        new("CVE-2026-30601", 30, 5.9, "Microsoft", "Exchange Server", "Exchange Server spoofing", "Microsoft Exchange Server spoofing vulnerability allows an attacker to spoof the sender of messages.", "Attackers can fake the sender shown by Exchange Server. Apply the November SU.", false, 0.0115),
        new("CVE-2026-31288", 34, 9.9, "Jenkins", "Core", "Jenkins arbitrary file read", "Jenkins 2.478 and earlier allows unauthenticated attackers to read arbitrary files from the controller file system via the CLI.", "Anyone who can reach Jenkins can read files off the controller. Upgrade Jenkins.", true, 0.9621, true, 4),
        new("CVE-2026-30433", 40, 2.4, "Mozilla", "Firefox", "Firefox spoofable permission prompt", "A bug in Firefox allowed a permission prompt to be partially obscured by a crafted page.", "A web page could partly hide a Firefox permission prompt. Low risk; update Firefox.", false, 0.0007),
        new("CVE-2026-30388", 46, 7.4, "SonicWall", "SonicOS", "SonicOS SSLVPN improper access control", "Improper access control in the SonicOS SSLVPN allows a remote attacker to access restricted resources.", null, false, 0.1203),
        new("CVE-2026-31010", 52, 8.6, "Cisco", "ASA", "Cisco ASA web services denial of service", "A vulnerability in the web services of Cisco ASA could allow an unauthenticated, remote attacker to cause the device to reload.", "A remote attacker can reboot Cisco ASA devices via the web service. Upgrade ASA software.", true, 0.7745, false, 6),
        new("CVE-2026-30270", 60, 6.8, "Zoom", "Workplace", "Zoom Workplace improper input validation", "Improper input validation in Zoom Workplace for Windows may allow an authenticated user to conduct privilege escalation.", "A local Zoom user may gain higher privileges on Windows. Update the client.", false, 0.0033),
        new("CVE-2026-30199", 72, 10.0, "Progress", "MOVEit Transfer", "MOVEit Transfer SQL injection", "SQL injection in MOVEit Transfer allows unauthenticated access to the database and execution of arbitrary SQL.", "Attackers can read and change the MOVEit database without logging in. Patch immediately.", true, 0.9733, true, 8),
        new("CVE-2026-30144", 80, 5.5, "Dell", "iDRAC", "iDRAC9 insecure default", "Dell iDRAC9 contains an insecure default configuration that may expose a debug interface.", "Dell iDRAC9 may expose a debug interface by default. Apply the firmware update.", false, 0.0025),
        new("CVE-2026-30087", 96, 7.0, "Microsoft", "SharePoint", "SharePoint Server remote code execution", "Microsoft SharePoint Server remote code execution vulnerability for authenticated site owners.", "A SharePoint site owner can run code on the server. Install the November update.", false, 0.0840),
        new("CVE-2026-29990", 110, 4.0, "Linux", "Kernel", "Linux kernel USB gadget null deref", "In the Linux kernel, a null pointer dereference in the USB gadget subsystem has been fixed.", null, false, 0.0002),
        new("CVE-2026-29871", 130, 8.2, "Fortinet", "FortiManager", "FortiManager missing authentication", "A missing authentication for critical function vulnerability in FortiManager may allow a remote unauthenticated attacker to execute arbitrary code via crafted requests.", "FortiManager lets unauthenticated remote attackers run code. Exploited; update FortiManager.", true, 0.8921, false, 10),
        new("CVE-2026-29740", 160, 6.0, "GitLab", "CE/EE", "GitLab account takeover via SSO", "An issue in GitLab CE/EE allows account takeover under certain SSO configurations.", "Under some SSO setups an attacker could take over a GitLab account. Upgrade.", false, 0.0511),
        new("CVE-2026-29655", 200, null, "Acme", "Widgets", "Unscored advisory", "Vendor advisory awaiting analysis from NVD; no CVSS score has been assigned yet.", null, false, 0.0001),
        new("CVE-2026-29511", 260, 7.8, "Apple", "iOS", "iOS WebKit memory corruption", "Processing maliciously crafted web content may lead to arbitrary code execution. Apple is aware of a report that this issue may have been exploited.", "Malicious web content can run code on iPhones via WebKit. Update to iOS 18.2.", true, 0.3320, false, 12),
        new("CVE-2026-29402", 320, 3.1, "Cisco", "Webex", "Webex client information exposure", "A vulnerability in Cisco Webex could expose limited meeting metadata.", "Webex could reveal limited meeting metadata to other participants.", false, 0.0009),
    ];
}
