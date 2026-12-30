using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Data;

public sealed class CorpSocDbContext(DbContextOptions<CorpSocDbContext> options) : DbContext(options)
{
    public DbSet<AppUser> Users => Set<AppUser>();
    public DbSet<IncidentCase> Cases => Set<IncidentCase>();
    public DbSet<CaseComment> CaseComments => Set<CaseComment>();
    public DbSet<CaseHistoryEntry> CaseHistory => Set<CaseHistoryEntry>();
    public DbSet<ApiKeyRecord> ApiKeys => Set<ApiKeyRecord>();
    public DbSet<PlatformSetting> Settings => Set<PlatformSetting>();
    public DbSet<PlatformAuditLog> AuditLogs => Set<PlatformAuditLog>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        base.OnModelCreating(b);

        b.Entity<AppUser>()
            .HasIndex(u => u.Username)
            .IsUnique();

        b.Entity<IncidentCase>()
            .HasIndex(c => c.CaseNumber)
            .IsUnique();

        b.Entity<IncidentCase>()
            .HasIndex(c => new { c.Status, c.Severity });

        b.Entity<IncidentCase>()
            .HasOne(c => c.Assignee)
            .WithMany()
            .HasForeignKey(c => c.AssigneeUserId)
            .OnDelete(DeleteBehavior.SetNull);

        b.Entity<CaseComment>()
            .HasOne(c => c.Case)
            .WithMany(ic => ic.Comments)
            .HasForeignKey(c => c.CaseId)
            .OnDelete(DeleteBehavior.Cascade);

        b.Entity<CaseHistoryEntry>()
            .HasOne(h => h.Case)
            .WithMany(ic => ic.History)
            .HasForeignKey(h => h.CaseId)
            .OnDelete(DeleteBehavior.Cascade);

        b.Entity<ApiKeyRecord>()
            .HasIndex(k => k.KeyHash)
            .IsUnique();

        b.Entity<PlatformAuditLog>()
            .HasIndex(a => a.Timestamp);
    }
}
