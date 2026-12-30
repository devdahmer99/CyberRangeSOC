using System.ComponentModel.DataAnnotations;

namespace CorpSOC.Web.Data;

public static class AppRoles
{
    public const string Admin = "Admin";
    public const string AnalystL2 = "AnalystL2";
    public const string AnalystL1 = "AnalystL1";
    public const string Auditor = "Auditor";
    public const string ReadOnly = "ReadOnly";

    public static readonly string[] All = [Admin, AnalystL2, AnalystL1, Auditor, ReadOnly];
    public const string CanManageCases = "Admin,AnalystL2,AnalystL1";
    public const string CanManageRules = "Admin,AnalystL2";
    public const string CanViewAudit = "Admin,Auditor";
}

public static class CaseStatuses
{
    public const string Open = "Open";
    public const string Investigating = "Investigating";
    public const string Contained = "Contained";
    public const string Resolved = "Resolved";
    public const string Closed = "Closed";

    public static readonly string[] All = [Open, Investigating, Contained, Resolved, Closed];
}

public static class CaseSeverities
{
    public const string Critical = "Critical";
    public const string High = "High";
    public const string Medium = "Medium";
    public const string Low = "Low";

    public static readonly string[] All = [Critical, High, Medium, Low];

    public static TimeSpan GetSlaTarget(string severity) => severity switch
    {
        Critical => TimeSpan.FromHours(1),
        High => TimeSpan.FromHours(4),
        Medium => TimeSpan.FromHours(24),
        _ => TimeSpan.FromHours(72)
    };
}

public sealed class AppUser
{
    public int Id { get; set; }
    [MaxLength(64)] public required string Username { get; set; }
    [MaxLength(128)] public required string DisplayName { get; set; }
    [MaxLength(160)] public string Email { get; set; } = string.Empty;
    [MaxLength(32)] public string Role { get; set; } = AppRoles.AnalystL1;
    public required string PasswordHash { get; set; }
    public bool IsActive { get; set; } = true;
    public bool IsDomainAccount { get; set; }
    public bool MustChangePassword { get; set; }
    public int FailedLoginCount { get; set; }
    public DateTimeOffset? LockoutUntil { get; set; }
    public bool TotpEnabled { get; set; }
    [MaxLength(128)] public string? TotpSecret { get; set; }
    [MaxLength(64)] public string TenantId { get; set; } = "default";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastLoginAt { get; set; }
}

public sealed class IncidentCase
{
    public int Id { get; set; }
    [MaxLength(32)] public required string CaseNumber { get; set; }
    [MaxLength(200)] public required string Title { get; set; }
    public string Description { get; set; } = string.Empty;
    [MaxLength(16)] public string Severity { get; set; } = CaseSeverities.Medium;
    [MaxLength(24)] public string Status { get; set; } = CaseStatuses.Open;
    [MaxLength(32)] public string SourceType { get; set; } = "Manual"; // Manual | Alert | Incident | FIM | CVE
    [MaxLength(128)] public string? SourceRefId { get; set; }
    [MaxLength(128)] public string? PrimaryActor { get; set; }
    [MaxLength(128)] public string? AffectedHost { get; set; }
    [MaxLength(256)] public string MitreTags { get; set; } = string.Empty;

    public int? AssigneeUserId { get; set; }
    public AppUser? Assignee { get; set; }

    [MaxLength(64)] public required string CreatedBy { get; set; }
    [MaxLength(64)] public string TenantId { get; set; } = "default";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset SlaDueAt { get; set; } = DateTimeOffset.UtcNow.AddHours(24);
    public DateTimeOffset? ClosedAt { get; set; }

    public List<CaseComment> Comments { get; set; } = [];
    public List<CaseHistoryEntry> History { get; set; } = [];
}

public sealed class CaseComment
{
    public int Id { get; set; }
    public int CaseId { get; set; }
    public IncidentCase? Case { get; set; }
    [MaxLength(64)] public required string Author { get; set; }
    public required string Content { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class CaseHistoryEntry
{
    public int Id { get; set; }
    public int CaseId { get; set; }
    public IncidentCase? Case { get; set; }
    [MaxLength(64)] public required string Actor { get; set; }
    [MaxLength(64)] public required string Action { get; set; }
    public string Details { get; set; } = string.Empty;
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class ApiKeyRecord
{
    public int Id { get; set; }
    [MaxLength(100)] public required string Name { get; set; }
    [MaxLength(24)] public required string KeyPrefix { get; set; }
    [MaxLength(128)] public required string KeyHash { get; set; }
    [MaxLength(64)] public string Scope { get; set; } = "agent:ingest";
    [MaxLength(64)] public string TenantId { get; set; } = "default";
    [MaxLength(64)] public required string CreatedBy { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastUsedAt { get; set; }
    public bool IsRevoked { get; set; }
}

public sealed class PlatformSetting
{
    [Key, MaxLength(100)] public required string Key { get; set; }
    public string Value { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    [MaxLength(64)] public string UpdatedBy { get; set; } = "system";
}

public sealed class PlatformAuditLog
{
    public long Id { get; set; }
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
    [MaxLength(64)] public string TenantId { get; set; } = "default";
    [MaxLength(64)] public required string Actor { get; set; }
    [MaxLength(64)] public required string Action { get; set; }
    [MaxLength(160)] public string Target { get; set; } = string.Empty;
    [MaxLength(16)] public string Outcome { get; set; } = "Success";
    [MaxLength(64)] public string? IpAddress { get; set; }
    public string Details { get; set; } = string.Empty;
    [MaxLength(64)] public string PrevHash { get; set; } = string.Empty;
    [MaxLength(64)] public string EntryHash { get; set; } = string.Empty;
}
