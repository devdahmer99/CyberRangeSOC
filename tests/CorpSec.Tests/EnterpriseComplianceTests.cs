using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;

namespace CorpSec.Tests;

public sealed class EnterpriseComplianceTests
{
    private static CorpSocDbContext CreateSqliteDb(out string dbPath)
    {
        dbPath = Path.Combine(Path.GetTempPath(), $"corpsiem-ent-{Guid.NewGuid():N}.db");
        var opts = new DbContextOptionsBuilder<CorpSocDbContext>()
            .UseSqlite($"Data Source={dbPath}")
            .Options;
        var db = new CorpSocDbContext(opts);
        db.Database.EnsureCreated();
        return db;
    }

    [Fact]
    public async Task AuditTrail_hash_chain_validates_and_detects_tampering()
    {
        using var db = CreateSqliteDb(out var path);
        try
        {
            var audit = new AuditTrailService(db, new HttpContextAccessor());
            await audit.LogAsync("admin", "auth.login", "web", "Success", "login ok");
            await audit.LogAsync("admin", "host.isolation", "APP01", "Success", "webshell");
            await audit.LogAsync("auditor", "report.export", "lgpd", "Success", "pdf");

            var ok = await audit.VerifyChainAsync();
            Assert.True(ok.Valid);
            Assert.Equal(3, ok.TotalEntries);

            // Adultera o 2o registro no banco
            var target = await db.AuditLogs.OrderBy(a => a.Id).Skip(1).FirstAsync();
            target.Details = "ADULTERADO";
            await db.SaveChangesAsync();

            var broken = await audit.VerifyChainAsync();
            Assert.False(broken.Valid);
            Assert.Equal(target.Id, broken.BrokenAtId);
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }

    [Fact]
    public async Task ComplianceService_scores_controls_from_live_db()
    {
        using var db = CreateSqliteDb(out var path);
        try
        {
            db.Users.Add(new AppUser
            {
                Username = "admin",
                DisplayName = "Admin",
                Role = AppRoles.Admin,
                PasswordHash = "hash",
                IsActive = true,
                TotpEnabled = true
            });
            db.ApiKeys.Add(new ApiKeyRecord
            {
                Name = "key1",
                KeyPrefix = "ck_1",
                KeyHash = "abc123",
                CreatedBy = "admin"
            });
            await db.SaveChangesAsync();

            var audit = new AuditTrailService(db, new HttpContextAccessor());
            await audit.LogAsync("admin", "bootstrap", "db", "Success", "ok");

            var siem = new SiemEngineClient(
                new HttpClient { BaseAddress = new Uri("http://127.0.0.1:19999"), Timeout = TimeSpan.FromMilliseconds(200) },
                Microsoft.Extensions.Options.Options.Create(new SiemEngineOptions()));

            var svc = new ComplianceService(db, audit, siem);
            var report = await svc.GenerateAsync("lgpd");

            Assert.Equal("LGPD", report.Framework);
            Assert.Equal(6, report.TotalControls);
            Assert.Contains(report.Controls, c => c.Id == "LGPD-AUDIT-01" && c.Status == "PASS");
            Assert.Contains(report.Controls, c => c.Id == "LGPD-IAM-01" && c.Status == "PASS");
            Assert.Contains(report.Controls, c => c.Id == "LGPD-PRIV-01" && c.Status == "PASS");
            Assert.Contains(report.Controls, c => c.Id == "LGPD-MON-01" && c.Status == "FAIL");
            Assert.True(report.ScorePercent >= 60);
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }
}
