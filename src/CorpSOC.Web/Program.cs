using System.Text;
using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<FirewallLogOptions>(
    builder.Configuration.GetSection(FirewallLogOptions.SectionName));
builder.Services.Configure<SiemEngineOptions>(
    builder.Configuration.GetSection(SiemEngineOptions.SectionName));

// Banco relacional: SQLite (default zero-config) ou PostgreSQL (Enterprise HA via Database:Provider=Postgres)
var dbProvider = (builder.Configuration["Database:Provider"] ?? "sqlite").Trim().ToLowerInvariant();
var connStr = builder.Configuration.GetConnectionString("CorpSocDb") ?? "Data Source=corpsoc.db";
builder.Services.AddDbContext<CorpSocDbContext>(opts =>
{
    if (dbProvider is "postgres" or "postgresql" or "npgsql")
        opts.UseNpgsql(connStr);
    else
        opts.UseSqlite(connStr);
});

// Autenticacao Hibrida (Cookie local com PBKDF2 + suporte futuro a Windows/AD)
builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<IPasswordHasher<AppUser>, PasswordHasher<AppUser>>();
builder.Services.AddSingleton<LdapAuthService>();
builder.Services.AddSingleton<SamlAuthService>();
builder.Services.AddSingleton<NotificationService>();
builder.Services.AddScoped<ComplianceService>();
builder.Services.AddHostedService<CloudPollerService>();
var authBuilder = builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(opts =>
    {
        opts.LoginPath = "/Account/Login";
        opts.LogoutPath = "/Account/Logout";
        opts.AccessDeniedPath = "/Account/AccessDenied";
        opts.Cookie.Name = "CorpSIEM.Auth";
        opts.Cookie.HttpOnly = true;
        opts.Cookie.SameSite = SameSiteMode.Lax;
        opts.ExpireTimeSpan = TimeSpan.FromHours(8);
    });

if (builder.Configuration.GetValue<bool>("Oidc:Enabled"))
{
    authBuilder.AddOpenIdConnect("oidc", opts =>
    {
        opts.Authority = builder.Configuration["Oidc:Authority"];
        opts.ClientId = builder.Configuration["Oidc:ClientId"];
        opts.ClientSecret = builder.Configuration["Oidc:ClientSecret"];
        opts.CallbackPath = builder.Configuration["Oidc:CallbackPath"] ?? "/signin-oidc";
        opts.ResponseType = "code";
        opts.SaveTokens = false;
        opts.GetClaimsFromUserInfoEndpoint = true;
        opts.Scope.Add("openid");
        opts.Scope.Add("profile");
        opts.Scope.Add("email");
    });
}

builder.Services.AddAuthorization(opts =>
{
    opts.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
});

builder.Services.AddScoped<AuditTrailService>();
builder.Services.AddScoped<ApiKeyService>();
builder.Services.AddScoped<RuleCatalogService>();
builder.Services.AddSingleton<FirewallLogService>();
builder.Services.AddSingleton<WazuhRuleSyncService>();
builder.Services.AddHttpClient<SiemEngineClient>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(8);
});
builder.Services.AddHostedService<RustEngineHostService>();
builder.Services.AddRazorPages();

var app = builder.Build();

await DbInitializer.InitializeAsync(app.Services, app.Configuration);
app.Lifetime.ApplicationStarted.Register(() =>
{
    var sync = app.Services.GetRequiredService<WazuhRuleSyncService>();
    sync.TryStartSync(allowRemoteFetch: true);
});

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

// ---------------- Health (publico apenas status basico) ----------------
app.MapGet("/health", () => Results.Ok(new { status = "ok", app = "CorpSIEM.Web" })).AllowAnonymous();

// ---------------- CorpSIEM & XDR Engine (Rust) BFF Endpoints ----------------

app.MapGet("/api/siem/overview", async (
    SiemEngineClient siem,
    string? q,
    string? kind,
    string? source,
    string? host,
    int? minSeverity,
    int? windowMinutes,
    int? limit,
    CancellationToken ct) =>
{
    var res = await siem.GetOverviewAsync(
        q: q,
        kind: kind,
        source: source,
        host: host,
        minSeverity: minSeverity,
        windowMinutes: windowMinutes ?? 1440,
        limit: limit ?? 200,
        ct: ct);
    return Results.Ok(res);
}).RequireAuthorization();

static async Task<IResult> ProxyGet(SiemEngineClient siem, string path, CancellationToken ct)
{
    try
    {
        return Results.Ok(await siem.GetJsonAsync(path, ct));
    }
    catch (Exception ex)
    {
        return Results.Problem(detail: ex.Message, statusCode: 503);
    }
}

app.MapGet("/api/siem/rules", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/rules", ct)).RequireAuthorization();
app.MapGet("/api/siem/sync-status", (WazuhRuleSyncService sync) => Results.Ok(sync.GetStatus())).RequireAuthorization();
app.MapPost("/api/siem/sync-rules", (WazuhRuleSyncService sync) =>
{
    var started = sync.TryStartSync(allowRemoteFetch: true);
    return Results.Ok(new { started, status = sync.GetStatus() });
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });
app.MapGet("/api/siem/iocs", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/iocs", ct)).RequireAuthorization();
app.MapGet("/api/siem/mitre-matrix", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/mitre-matrix", ct)).RequireAuthorization();
app.MapGet("/api/siem/playbooks", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/playbooks", ct)).RequireAuthorization();
app.MapPost("/api/siem/rules/import-sigma", async (SiemEngineClient siem, System.Text.Json.JsonElement payload, CancellationToken ct) =>
{
    var (code, body) = await siem.PostJsonRawAsync("/api/v1/rules/import-sigma", payload, ct);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });
app.MapGet("/api/siem/stream", async (HttpContext ctx, SiemEngineClient siem, IHttpClientFactory httpFactory, CancellationToken ct) =>
{
    ctx.Response.Headers.ContentType = "text/event-stream";
    ctx.Response.Headers.CacheControl = "no-cache";
    ctx.Response.Headers["X-Accel-Buffering"] = "no";
    using var client = httpFactory.CreateClient();
    client.Timeout = Timeout.InfiniteTimeSpan;
    try
    {
        using var resp = await client.GetAsync($"{siem.BaseUrl}/api/v1/stream", HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();
        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        await stream.CopyToAsync(ctx.Response.Body, ct);
    }
    catch
    {
        // Cliente desconectou ou motor Rust offline
    }
}).RequireAuthorization();
app.MapGet("/api/siem/agents", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/agents", ct)).RequireAuthorization();
app.MapGet("/api/siem/fim", (SiemEngineClient siem, string? host, CancellationToken ct) =>
    ProxyGet(siem, string.IsNullOrWhiteSpace(host) ? "/api/v1/fim" : $"/api/v1/fim?host={Uri.EscapeDataString(host)}", ct)).RequireAuthorization();
app.MapGet("/api/siem/sca", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/sca", ct)).RequireAuthorization();
app.MapGet("/api/siem/vulnerabilities", (SiemEngineClient siem, string? host, CancellationToken ct) =>
    ProxyGet(siem, string.IsNullOrWhiteSpace(host) ? "/api/v1/vulnerabilities" : $"/api/v1/vulnerabilities?host={Uri.EscapeDataString(host)}", ct)).RequireAuthorization();
app.MapGet("/api/siem/inventory", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/inventory", ct)).RequireAuthorization();
app.MapGet("/api/siem/active-response", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/active-response", ct)).RequireAuthorization();
app.MapGet("/api/siem/ueba/baselines", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/ueba/baselines", ct)).RequireAuthorization();
app.MapGet("/api/siem/diagnostics", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/diagnostics", ct)).RequireAuthorization();
app.MapPost("/api/siem/cves/reload", async (
    SiemEngineClient siem,
    AuditTrailService audit,
    HttpContext http,
    CancellationToken ct) =>
{
    var (code, body) = await siem.PostJsonRawAsync("/api/v1/cves/reload", new { }, ct);
    await audit.LogAsync(http.User.Identity?.Name ?? "unknown", "cves.reload", "engine", code is >= 200 and < 300 ? "Success" : "Failure", body);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });
app.MapGet("/api/siem/suppressions", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/suppressions", ct)).RequireAuthorization();

app.MapPost("/api/siem/suppressions", async (
    SiemEngineClient siem,
    AuditTrailService audit,
    HttpContext http,
    System.Text.Json.JsonElement payload,
    CancellationToken ct) =>
{
    var (code, body) = await siem.PostJsonRawAsync("/api/v1/suppressions", payload, ct);
    await audit.LogAsync(http.User.Identity?.Name ?? "unknown", "suppression.create", "engine", code is >= 200 and < 300 ? "Success" : "Failure", body);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });

app.MapDelete("/api/siem/suppressions/{id}", async (
    SiemEngineClient siem,
    AuditTrailService audit,
    HttpContext http,
    string id,
    CancellationToken ct) =>
{
    var (code, body) = await siem.DeleteJsonRawAsync($"/api/v1/suppressions/{Uri.EscapeDataString(id)}", ct);
    await audit.LogAsync(http.User.Identity?.Name ?? "unknown", "suppression.delete", id, code is >= 200 and < 300 ? "Success" : "Failure", body);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });

app.MapPost("/api/siem/active-response", async (
    SiemEngineClient siem,
    AuditTrailService audit,
    HttpContext http,
    System.Text.Json.JsonElement payload,
    CancellationToken ct) =>
{
    var (code, body) = await siem.PostJsonRawAsync("/api/v1/active-response", payload, ct);
    await audit.LogAsync(http.User.Identity?.Name ?? "unknown", "active_response.create", "engine", code is >= 200 and < 300 ? "Success" : "Denied", body);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });

app.MapPost("/api/siem/active-response/{id}/decision", async (
    SiemEngineClient siem,
    AuditTrailService audit,
    HttpContext http,
    string id,
    System.Text.Json.JsonElement payload,
    CancellationToken ct) =>
{
    var (code, body) = await siem.PostJsonRawAsync($"/api/v1/active-response/{Uri.EscapeDataString(id)}/decision", payload, ct);
    await audit.LogAsync(http.User.Identity?.Name ?? "unknown", "active_response.decision", id, code is >= 200 and < 300 ? "Success" : "Failure", body);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });

app.MapPost("/api/siem/isolation", async (
    SiemEngineClient siem,
    AuditTrailService audit,
    HttpContext http,
    System.Text.Json.JsonElement payload,
    CancellationToken ct) =>
{
    var user = http.User.Identity?.Name ?? "unknown";
    var enriched = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, object?>>(payload.GetRawText()) ?? [];
    enriched["requested_by"] = user;
    var (code, body) = await siem.PostJsonRawAsync("/api/v1/isolation", enriched, ct);
    var host = enriched.TryGetValue("host", out var h) ? h?.ToString() ?? "host" : "host";
    await audit.LogAsync(user, "host.isolation", host, code is >= 200 and < 300 ? "Success" : "Denied", body);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });

app.MapGet("/api/siem/forensics", (SiemEngineClient siem, string? host, CancellationToken ct) =>
    ProxyGet(siem, string.IsNullOrWhiteSpace(host) ? "/api/v1/forensics" : $"/api/v1/forensics?host={Uri.EscapeDataString(host)}", ct)).RequireAuthorization();

app.MapPost("/api/siem/forensics", async (
    SiemEngineClient siem,
    AuditTrailService audit,
    HttpContext http,
    System.Text.Json.JsonElement payload,
    CancellationToken ct) =>
{
    var user = http.User.Identity?.Name ?? "unknown";
    var enriched = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, object?>>(payload.GetRawText()) ?? [];
    enriched["requested_by"] = user;
    var (code, body) = await siem.PostJsonRawAsync("/api/v1/forensics", enriched, ct);
    var host = enriched.TryGetValue("host", out var h) ? h?.ToString() ?? "host" : "host";
    var action = enriched.TryGetValue("action", out var a) ? a?.ToString() ?? "forensics" : "forensics";
    await audit.LogAsync(user, $"forensics.{action}", host, code is >= 200 and < 300 ? "Success" : "Denied", body);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });

app.MapPost("/api/siem/forensics/to-case", async (
    CorpSocDbContext db,
    AuditTrailService audit,
    NotificationService notify,
    HttpContext http,
    System.Text.Json.JsonElement payload,
    CancellationToken ct) =>
{
    var user = http.User.Identity?.Name ?? "unknown";
    var host = payload.TryGetProperty("host", out var h) ? h.GetString() ?? "HOST" : "HOST";
    var taskId = payload.TryGetProperty("taskId", out var t) ? t.GetString() ?? "FOR" : "FOR";
    var action = payload.TryGetProperty("action", out var a) ? a.GetString() ?? "forensics" : "forensics";
    var evidence = payload.TryGetProperty("evidence", out var e) ? e.GetRawText() : "{}";
    if (evidence.Length > 12000) evidence = evidence[..12000] + "\n... (truncado)";

    var caseNum = $"INC-{DateTime.UtcNow:yyyyMMdd}-{Random.Shared.Next(1000, 9999)}";
    var c = new IncidentCase
    {
        CaseNumber = caseNum,
        Title = $"Forense {action} em {host} ({taskId})",
        Description = $"Evidência forense coletada automaticamente via CorpSIEM Live Response ({taskId}).",
        Severity = action is "quarantine_file" or "kill_process" ? CaseSeverities.High : CaseSeverities.Medium,
        Status = CaseStatuses.Investigating,
        SourceType = "Forensics",
        SourceRefId = taskId,
        AffectedHost = host,
        CreatedBy = user,
        SlaDueAt = DateTimeOffset.UtcNow.Add(CaseSeverities.GetSlaTarget(CaseSeverities.High))
    };
    c.Comments.Add(new CaseComment { Author = user, Content = $"Evidência ({action}):\n```json\n{evidence}\n```" });
    c.History.Add(new CaseHistoryEntry { Actor = user, Action = "created_from_forensics", Details = $"Tarefa {taskId} vinculada de {host}." });
    db.Cases.Add(c);
    await db.SaveChangesAsync(ct);
    await audit.LogAsync(user, "case.create_from_forensics", caseNum, "Success", $"Host {host} / {taskId}");
    await notify.NotifyIncidentAsync(c.CaseNumber, c.Title, c.Severity, host, ct);
    return Results.Ok(new { id = c.Id, caseNumber = c.CaseNumber });
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageCases });

app.MapGet("/api/siem/audit/verify", async (AuditTrailService audit, CancellationToken ct) =>
    Results.Ok(await audit.VerifyChainAsync(ct)))
    .RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanViewAudit });

app.MapGet("/api/siem/compliance/report", async (
    ComplianceService compliance,
    string? framework,
    string? tenantId,
    CancellationToken ct) =>
    Results.Ok(await compliance.GenerateAsync(framework ?? "lgpd", tenantId ?? "default", ct)))
    .RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanViewAudit });

app.MapGet("/api/siem/compliance/export-csv", async (
    ComplianceService compliance,
    string? framework,
    string? tenantId,
    CancellationToken ct) =>
{
    var r = await compliance.GenerateAsync(framework ?? "lgpd", tenantId ?? "default", ct);
    var sb = new StringBuilder();
    sb.AppendLine("framework,tenant_id,control_id,status,title,evidence");
    foreach (var c in r.Controls)
        sb.AppendLine($"{r.Framework},{r.TenantId},{c.Id},{c.Status},\"{c.Title.Replace('"', '\'')}\",\"{c.Evidence.Replace('"', '\'')}\"");
    return Results.File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv; charset=utf-8", $"corpsiem-compliance-{r.Framework.ToLowerInvariant()}.csv");
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanViewAudit });

app.MapGet("/Account/Saml/Metadata", (SamlAuthService saml, HttpRequest req) =>
{
    var acsUrl = $"{req.Scheme}://{req.Host}/Account/Saml/Acs";
    return Results.Content(saml.BuildSpMetadataXml(acsUrl), "application/xml", Encoding.UTF8);
}).AllowAnonymous();

app.MapGet("/Account/Saml/Login", (SamlAuthService saml, HttpRequest req) =>
{
    if (!saml.IsEnabled)
        return Results.BadRequest(new { error = "SAML 2.0 desabilitado (defina Saml:Enabled=true)." });
    var acsUrl = $"{req.Scheme}://{req.Host}/Account/Saml/Acs";
    var url = saml.BuildLoginRedirectUrl(acsUrl);
    return url is null ? Results.BadRequest(new { error = "Saml:IdpSsoUrl não configurado." }) : Results.Redirect(url);
}).AllowAnonymous();

app.MapPost("/Account/Saml/Acs", async (
    SamlAuthService saml,
    CorpSocDbContext db,
    AuditTrailService audit,
    HttpContext http,
    CancellationToken ct) =>
{
    if (!saml.IsEnabled)
        return Results.BadRequest(new { error = "SAML 2.0 desabilitado." });
    var form = await http.Request.ReadFormAsync(ct);
    var samlResp = form["SAMLResponse"].ToString();
    var parsed = saml.ParseAssertion(samlResp);
    if (!parsed.Valid || string.IsNullOrWhiteSpace(parsed.NameId))
    {
        await audit.LogAsync("anonymous", "auth.saml_failed", "saml", "Denied", parsed.Error ?? "Asserção inválida.");
        return Results.Unauthorized();
    }

    var uname = parsed.NameId.Split('@')[0].ToLowerInvariant();
    var user = await db.Users.FirstOrDefaultAsync(u => u.Username.ToLower() == uname, ct);
    if (user is null)
    {
        user = new AppUser
        {
            Username = uname,
            DisplayName = parsed.DisplayName ?? uname,
            Email = parsed.Email ?? string.Empty,
            Role = parsed.Role,
            PasswordHash = "SAML_MANAGED",
            IsActive = true,
            IsDomainAccount = true
        };
        db.Users.Add(user);
    }
    else
    {
        user.Role = parsed.Role;
        user.LastLoginAt = DateTimeOffset.UtcNow;
    }
    await db.SaveChangesAsync(ct);

    var claims = new List<System.Security.Claims.Claim>
    {
        new(System.Security.Claims.ClaimTypes.NameIdentifier, user.Id.ToString()),
        new(System.Security.Claims.ClaimTypes.Name, user.Username),
        new("display_name", user.DisplayName),
        new(System.Security.Claims.ClaimTypes.Email, user.Email),
        new(System.Security.Claims.ClaimTypes.Role, user.Role)
    };
    var identity = new System.Security.Claims.ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await Microsoft.AspNetCore.Authentication.AuthenticationHttpContextExtensions.SignInAsync(
        http, CookieAuthenticationDefaults.AuthenticationScheme, new System.Security.Claims.ClaimsPrincipal(identity));
    await audit.LogAsync(user.Username, "auth.saml_login", "saml", "Success", $"Login SAML 2.0 OK -> {user.Role}");
    return Results.Redirect("/");
}).AllowAnonymous();

app.MapPost("/api/siem/demo-seed", async (
    SiemEngineClient siem,
    AuditTrailService audit,
    HttpContext http,
    CancellationToken ct) =>
{
    try
    {
        await siem.SeedDemoScenarioAsync(ct);
        await audit.LogAsync(http.User.Identity?.Name ?? "unknown", "demo.seed", "engine", "Success", "Cenário XDR [SIMULADO] injetado.");
        return Results.Ok(new { seeded = true, note = "Cenário XDR completo rotulado [SIMULADO] enviado ao CorpSIEM Engine." });
    }
    catch (Exception ex)
    {
        return Results.Problem(detail: ex.Message, statusCode: 503);
    }
}).RequireAuthorization(new AuthorizeAttribute { Roles = AppRoles.CanManageRules });

// ---------------- Leitor Local Direto do pfirewall.log ----------------

app.MapGet("/api/firewall/snapshot", (
    FirewallLogService svc,
    string? action,
    string? protocol,
    string? srcIp,
    string? dstPort,
    string? path,
    string? search,
    int? limit,
    bool? simulate) =>
{
    var filter = new FirewallQueryFilter(
        Action: action,
        Protocol: protocol,
        SourceIp: srcIp,
        DestinationPort: dstPort,
        Path: path,
        Search: search,
        Limit: limit ?? 200,
        Simulate: simulate ?? false);

    return Results.Ok(svc.GetSnapshot(filter));
}).RequireAuthorization();

app.MapGet("/api/firewall/export", (
    FirewallLogService svc,
    string? action,
    string? protocol,
    string? srcIp,
    string? dstPort,
    string? path,
    string? search,
    bool? simulate) =>
{
    var filter = new FirewallQueryFilter(
        Action: action,
        Protocol: protocol,
        SourceIp: srcIp,
        DestinationPort: dstPort,
        Path: path,
        Search: search,
        Limit: 5000,
        Simulate: simulate ?? false);

    var csv = svc.ExportCsv(filter);
    var fileName = $"corpsoc-firewall-{DateTime.Now:yyyyMMdd-HHmmss}.csv";
    return Results.File(Encoding.UTF8.GetBytes(csv), "text/csv; charset=utf-8", fileName);
}).RequireAuthorization();

app.MapRazorPages();

app.Run();
