using System.Security.Cryptography;
using System.Text;
using CorpSOC.Web.Data;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Services;

public sealed class ApiKeyService(CorpSocDbContext db)
{
    public static string ComputeHash(string plaintextKey)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(plaintextKey));
        return Convert.ToHexStringLower(bytes);
    }

    public async Task<(ApiKeyRecord Record, string PlaintextKey)> CreateAsync(
        string name,
        string scope,
        string createdBy,
        CancellationToken ct = default)
    {
        var randomBytes = RandomNumberGenerator.GetBytes(24);
        var secret = Convert.ToHexStringLower(randomBytes);
        var plaintext = $"csiem_{secret}";
        var prefix = plaintext[..14];

        var rec = new ApiKeyRecord
        {
            Name = name.Trim(),
            Scope = string.IsNullOrWhiteSpace(scope) ? "agent:ingest" : scope.Trim(),
            KeyPrefix = prefix,
            KeyHash = ComputeHash(plaintext),
            CreatedBy = createdBy,
            CreatedAt = DateTimeOffset.UtcNow,
            IsRevoked = false
        };

        db.ApiKeys.Add(rec);
        await db.SaveChangesAsync(ct);
        return (rec, plaintext);
    }

    public Task<List<ApiKeyRecord>> ListAsync(CancellationToken ct = default) =>
        db.ApiKeys.OrderByDescending(k => k.Id).ToListAsync(ct);

    public async Task<bool> RevokeAsync(int id, CancellationToken ct = default)
    {
        var rec = await db.ApiKeys.FirstOrDefaultAsync(k => k.Id == id, ct);
        if (rec is null) return false;
        rec.IsRevoked = true;
        await db.SaveChangesAsync(ct);
        return true;
    }
}
