using System.Security.Cryptography;
using System.Text;
using CorpSOC.Web.Data;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Services;

public sealed record AuditChainVerification(bool Valid, int TotalEntries, long? BrokenAtId, string Message);

/// <summary>
/// Trilha de auditoria imutavel (hash-chain SHA-256) para conformidade LGPD / ISO 27001 / PCI-DSS.
/// </summary>
public sealed class AuditTrailService(CorpSocDbContext db, IHttpContextAccessor httpContextAccessor)
{
    private const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    public async Task LogAsync(
        string actor,
        string action,
        string target = "",
        string outcome = "Success",
        string details = "",
        string tenantId = "default",
        CancellationToken ct = default)
    {
        var ip = httpContextAccessor.HttpContext?.Connection.RemoteIpAddress?.ToString();
        var lastHash = await db.AuditLogs
            .OrderByDescending(a => a.Id)
            .Select(a => a.EntryHash)
            .FirstOrDefaultAsync(ct);

        var prevHash = string.IsNullOrEmpty(lastHash) ? GenesisHash : lastHash;
        var ts = DateTimeOffset.UtcNow;
        var safeActor = string.IsNullOrWhiteSpace(actor) ? "anonymous" : actor;
        var entryHash = ComputeHash(prevHash, ts, tenantId, safeActor, action, target, outcome, details);

        db.AuditLogs.Add(new PlatformAuditLog
        {
            Timestamp = ts,
            TenantId = tenantId,
            Actor = safeActor,
            Action = action,
            Target = target,
            Outcome = outcome,
            IpAddress = ip,
            Details = details,
            PrevHash = prevHash,
            EntryHash = entryHash
        });
        await db.SaveChangesAsync(ct);
    }

    public async Task<AuditChainVerification> VerifyChainAsync(CancellationToken ct = default)
    {
        var entries = await db.AuditLogs.OrderBy(a => a.Id).ToListAsync(ct);
        var chained = entries.Where(e => !string.IsNullOrEmpty(e.EntryHash)).ToList();
        if (chained.Count == 0)
            return new AuditChainVerification(true, entries.Count, null, "Nenhum registro com hash-chain ainda (entradas legadas).");

        string? expectedPrev = null;
        foreach (var e in chained)
        {
            if (expectedPrev is not null && e.PrevHash != expectedPrev)
                return new AuditChainVerification(false, chained.Count, e.Id, $"Quebra de cadeia detectada no registro #{e.Id} (PrevHash divergente).");

            var recomputed = ComputeHash(e.PrevHash, e.Timestamp, e.TenantId, e.Actor, e.Action, e.Target, e.Outcome, e.Details);
            if (!string.Equals(e.EntryHash, recomputed, StringComparison.OrdinalIgnoreCase))
                return new AuditChainVerification(false, chained.Count, e.Id, $"Adulteração detectada no registro #{e.Id} (EntryHash inválido).");

            expectedPrev = e.EntryHash;
        }
        return new AuditChainVerification(true, chained.Count, null, $"Cadeia íntegra: {chained.Count} registros auditados com SHA-256.");
    }

    public static string ComputeHash(
        string prevHash,
        DateTimeOffset timestamp,
        string tenantId,
        string actor,
        string action,
        string target,
        string outcome,
        string details)
    {
        var raw = $"{prevHash}|{timestamp.ToUnixTimeMilliseconds()}|{tenantId}|{actor}|{action}|{target}|{outcome}|{details}";
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexStringLower(bytes);
    }
}
