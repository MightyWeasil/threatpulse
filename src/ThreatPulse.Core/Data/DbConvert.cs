using System.Data;
using System.Globalization;
using Dapper;

namespace ThreatPulse.Core.Data;

/// <summary>ISO-8601 (UTC) text conversion helpers shared by the repositories.</summary>
internal static class DbConvert
{
    public static string ToDb(DateTimeOffset d) =>
        d.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    public static string? ToDb(DateTimeOffset? d) => d is null ? null : ToDb(d.Value);

    public static string ToDb(DateOnly d) => d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    public static string? ToDb(DateOnly? d) => d is null ? null : ToDb(d.Value);

    public static DateTimeOffset ParseDto(string s) =>
        DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

    public static DateOnly ParseDate(string s) => DateOnly.ParseExact(s[..10], "yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static int _registered;

    public static void RegisterHandlers()
    {
        if (Interlocked.Exchange(ref _registered, 1) == 1) return;
        SqlMapper.AddTypeHandler(new DtoHandler());
        SqlMapper.AddTypeHandler(new DateOnlyHandler());
    }

    private sealed class DtoHandler : SqlMapper.TypeHandler<DateTimeOffset>
    {
        public override DateTimeOffset Parse(object value) => value is DateTimeOffset d ? d : ParseDto(Convert.ToString(value, CultureInfo.InvariantCulture)!);
        public override void SetValue(IDbDataParameter parameter, DateTimeOffset value)
        {
            parameter.DbType = DbType.String;
            parameter.Value = ToDb(value);
        }
    }

    private sealed class DateOnlyHandler : SqlMapper.TypeHandler<DateOnly>
    {
        public override DateOnly Parse(object value) => value is DateOnly d ? d : ParseDate(Convert.ToString(value, CultureInfo.InvariantCulture)!);
        public override void SetValue(IDbDataParameter parameter, DateOnly value)
        {
            parameter.DbType = DbType.String;
            parameter.Value = ToDb(value);
        }
    }
}
