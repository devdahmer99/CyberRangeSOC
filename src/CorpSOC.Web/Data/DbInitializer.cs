using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Data;

public static class DbInitializer
{
    public static async Task InitializeAsync(IServiceProvider services, IConfiguration config)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CorpSocDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<AppUser>>();

        await db.Database.EnsureCreatedAsync();
        await EnsureUserColumnsAsync(db);

        if (!await db.Users.AnyAsync())
        {
            var adminPass = config["CorpSOC:Auth:DefaultAdminPassword"];
            if (string.IsNullOrWhiteSpace(adminPass))
            {
                adminPass = "Admin@CorpSec2026!";
            }

            var admin = new AppUser
            {
                Username = "admin",
                DisplayName = "Administrador SOC",
                Email = "admin@corp.local",
                Role = AppRoles.Admin,
                PasswordHash = string.Empty,
                IsActive = true,
                MustChangePassword = true
            };
            admin.PasswordHash = hasher.HashPassword(admin, adminPass);

            var analyst = new AppUser
            {
                Username = "analista",
                DisplayName = "Analista SOC L2",
                Email = "analista@corp.local",
                Role = AppRoles.AnalystL2,
                PasswordHash = string.Empty,
                IsActive = true,
                MustChangePassword = false
            };
            analyst.PasswordHash = hasher.HashPassword(analyst, "Soc@2026!");

            db.Users.AddRange(admin, analyst);
            db.AuditLogs.Add(new PlatformAuditLog
            {
                Actor = "system",
                Action = "platform.bootstrap",
                Target = "database",
                Outcome = "Success",
                Details = "Banco SQLite inicializado com usuários padrão (admin / analista)."
            });
            await db.SaveChangesAsync();
        }

        var defaults = new Dictionary<string, string>
        {
            ["OrganizationName"] = "CorpSec Cyber Range",
            ["EnginePublicUrl"] = "http://192.168.10.1:9201",
            ["RetentionDays"] = "30",
            ["AllowActiveDirectoryAuth"] = "false",
            ["AdDomainName"] = "corp.local",
            ["AdAdminGroup"] = "GRP_TI",
            ["AdAnalystGroup"] = "GRP_SOC"
        };

        var existingKeys = await db.Settings.Select(s => s.Key).ToListAsync();
        var added = false;
        foreach (var (k, v) in defaults)
        {
            if (!existingKeys.Contains(k))
            {
                db.Settings.Add(new PlatformSetting { Key = k, Value = v, UpdatedBy = "system" });
                added = true;
            }
        }
        if (added)
        {
            await db.SaveChangesAsync();
        }

        if (!await db.Cases.AnyAsync())
        {
            var now = DateTimeOffset.UtcNow;
            var sampleCase = new IncidentCase
            {
                CaseNumber = "CASE-2026-0001",
                Title = "[EXEMPLO] Varredura de portas e Password Spraying contra APP01/DC01",
                Description = "Caso inicial de demonstração para validar fluxo de triagem, SLA, atribuição de analista e notas de investigação.",
                Severity = CaseSeverities.High,
                Status = CaseStatuses.Investigating,
                SourceType = "Incident",
                SourceRefId = "INC-192-168-10-99",
                PrimaryActor = "192.168.10.99",
                AffectedHost = "APP01",
                MitreTags = "T1046,T1110.003,T1021",
                CreatedBy = "system",
                CreatedAt = now,
                UpdatedAt = now,
                SlaDueAt = now.Add(CaseSeverities.GetSlaTarget(CaseSeverities.High)),
                Comments =
                [
                    new CaseComment
                    {
                        Author = "system",
                        Content = "Caso criado automaticamente como exemplo. Edite, atribua um analista ou adicione novas evidências abaixo."
                    }
                ],
                History =
                [
                    new CaseHistoryEntry
                    {
                        Actor = "system",
                        Action = "case.created",
                        Details = "Caso inicial criado com SLA de 4h (High)."
                    }
                ]
            };
            db.Cases.Add(sampleCase);
            await db.SaveChangesAsync();
        }
    }

    private static async Task EnsureUserColumnsAsync(CorpSocDbContext db)
    {
        if (!db.Database.IsSqlite()) return;

        var tableCols = new (string Table, (string Name, string Definition)[] Cols)[]
        {
            ("Users", [
                ("FailedLoginCount", "INTEGER NOT NULL DEFAULT 0"),
                ("LockoutUntil", "TEXT NULL"),
                ("TotpEnabled", "INTEGER NOT NULL DEFAULT 0"),
                ("TotpSecret", "TEXT NULL"),
                ("TenantId", "TEXT NOT NULL DEFAULT 'default'")
            ]),
            ("Cases", [
                ("TenantId", "TEXT NOT NULL DEFAULT 'default'")
            ]),
            ("ApiKeys", [
                ("TenantId", "TEXT NOT NULL DEFAULT 'default'")
            ]),
            ("AuditLogs", [
                ("TenantId", "TEXT NOT NULL DEFAULT 'default'"),
                ("PrevHash", "TEXT NOT NULL DEFAULT ''"),
                ("EntryHash", "TEXT NOT NULL DEFAULT ''")
            ])
        };

        var conn = db.Database.GetDbConnection();
        var shouldClose = conn.State != System.Data.ConnectionState.Open;
        if (shouldClose) await conn.OpenAsync();
        try
        {
            foreach (var (table, cols) in tableCols)
            {
                var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                await using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = $"PRAGMA table_info('{table}');";
                    await using var reader = await cmd.ExecuteReaderAsync();
                    while (await reader.ReadAsync())
                        existing.Add(reader.GetString(1));
                }

                foreach (var (name, def) in cols)
                {
                    if (existing.Contains(name)) continue;
                    await using var alter = conn.CreateCommand();
                    alter.CommandText = $"ALTER TABLE \"{table}\" ADD COLUMN \"{name}\" {def};";
                    await alter.ExecuteNonQueryAsync();
                }
            }
        }
        finally
        {
            if (shouldClose) await conn.CloseAsync();
        }
    }
}
