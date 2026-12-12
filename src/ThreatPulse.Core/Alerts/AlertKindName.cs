namespace ThreatPulse.Core.Alerts;

/// <summary>Mirror of Models.AlertKind for settings serialization (kept separate so settings JSON stays stable).</summary>
public enum AlertKindName { ExploitedWatchlist, CriticalWatchlist, HighEpss, BigNews, DailyBriefing }
