using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.EntityFrameworkCore;

namespace CorpSec.Tests;

public class FullWebAppTests
{
    [Fact]
    public void Yaml_validator_accepts_valid_rule_and_rejects_broken_yaml()
    {
        var good = """
            id: CSIEM-TEST-1
            name: Teste
            severity: 5
            match:
              source: pfirewall
              action: drop
            """;
        var (ok, err) = RuleCatalogService.ValidateYaml(good);
        Assert.True(ok, err);

        var (badOk, badErr) = RuleCatalogService.ValidateYaml("id: [unclosed");
        Assert.False(badOk);
        Assert.NotNull(badErr);
    }

    [Fact]
    public async Task Sqlite_apikey_service_stores_only_hash_and_revokes()
    {
        var opts = new DbContextOptionsBuilder<CorpSocDbContext>()
            .UseSqlite("Data Source=:memory:")
            .Options;

        await using var db = new CorpSocDbContext(opts);
        await db.Database.OpenConnectionAsync();
        await db.Database.EnsureCreatedAsync();

        var svc = new ApiKeyService(db);
        var (rec, plaintext) = await svc.CreateAsync("Agent-APP01", "agent:ingest", "admin");

        Assert.StartsWith("csiem_", plaintext);
        Assert.NotEqual(plaintext, rec.KeyHash);
        Assert.Equal(ApiKeyService.ComputeHash(plaintext), rec.KeyHash);
        Assert.False(rec.IsRevoked);

        var revoked = await svc.RevokeAsync(rec.Id);
        Assert.True(revoked);

        var reloaded = await svc.ListAsync();
        Assert.True(reloaded.Single().IsRevoked);
    }

    [Fact]
    public void Sla_targets_scale_with_severity()
    {
        Assert.True(CaseSeverities.GetSlaTarget(CaseSeverities.Critical) < CaseSeverities.GetSlaTarget(CaseSeverities.High));
        Assert.True(CaseSeverities.GetSlaTarget(CaseSeverities.High) < CaseSeverities.GetSlaTarget(CaseSeverities.Medium));
        Assert.True(CaseSeverities.GetSlaTarget(CaseSeverities.Medium) < CaseSeverities.GetSlaTarget(CaseSeverities.Low));
    }

    [Fact]
    public void Totp_generates_and_verifies_rfc6238_codes()
    {
        var secret = TotpService.GenerateSecret();
        Assert.NotEmpty(secret);

        var uri = TotpService.BuildProvisioningUri("CorpSIEM", "admin", secret);
        Assert.StartsWith("otpauth://totp/", uri);
        Assert.Contains(secret, uri);

        var now = DateTimeOffset.UtcNow;
        var code = TotpService.ComputeCode(secret, now);
        Assert.Equal(6, code.Length);
        Assert.True(TotpService.VerifyCode(secret, code, allowedDriftSteps: 1, now: now));
        Assert.True(TotpService.VerifyCode(secret, code, allowedDriftSteps: 1, now: now.AddSeconds(25)));
        Assert.False(TotpService.VerifyCode(secret, "000000", allowedDriftSteps: 0, now: now) && code != "000000");
    }
}
