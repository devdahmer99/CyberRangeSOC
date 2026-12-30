using CorpSOC.Web.Data;

namespace CorpSOC.Web.Services;

public sealed class AuditTrailService(CorpSocDbContext db, IHttpContextAccessor httpContextAccessor)
{
    public async Task LogAsync(
        string actor,
        string action,
        string target = "",
        string outcome = "Success",
        string details = "",
        CancellationToken ct = default)
    {
        var ip = httpContextAccessor.HttpContext?.Connection.RemoteIpAddress?.ToString();
        db.AuditLogs.Add(new PlatformAuditLog
        {
            Timestamp = DateTimeOffset.UtcNow,
            Actor = string.IsNullOrWhiteSpace(actor) ? "anonymous" : actor,
            Action = action,
            Target = target,
            Outcome = outcome,
            IpAddress = ip,
            Details = details
        });
        await db.SaveChangesAsync(ct);
    }
}
