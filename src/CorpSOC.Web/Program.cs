using System.Text;
using CorpSOC.Web.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<FirewallLogOptions>(
    builder.Configuration.GetSection(FirewallLogOptions.SectionName));
builder.Services.Configure<SiemEngineOptions>(
    builder.Configuration.GetSection(SiemEngineOptions.SectionName));

builder.Services.AddSingleton<FirewallLogService>();
builder.Services.AddHttpClient<SiemEngineClient>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(8);
});
builder.Services.AddRazorPages();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

app.UseRouting();
app.UseStaticFiles();
app.UseAuthorization();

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
});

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

app.MapGet("/api/siem/rules", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/rules", ct));
app.MapGet("/api/siem/agents", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/agents", ct));
app.MapGet("/api/siem/fim", (SiemEngineClient siem, string? host, CancellationToken ct) =>
    ProxyGet(siem, string.IsNullOrWhiteSpace(host) ? "/api/v1/fim" : $"/api/v1/fim?host={Uri.EscapeDataString(host)}", ct));
app.MapGet("/api/siem/sca", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/sca", ct));
app.MapGet("/api/siem/vulnerabilities", (SiemEngineClient siem, string? host, CancellationToken ct) =>
    ProxyGet(siem, string.IsNullOrWhiteSpace(host) ? "/api/v1/vulnerabilities" : $"/api/v1/vulnerabilities?host={Uri.EscapeDataString(host)}", ct));
app.MapGet("/api/siem/inventory", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/inventory", ct));
app.MapGet("/api/siem/active-response", (SiemEngineClient siem, CancellationToken ct) => ProxyGet(siem, "/api/v1/active-response", ct));

app.MapPost("/api/siem/active-response", async (SiemEngineClient siem, System.Text.Json.JsonElement payload, CancellationToken ct) =>
{
    var (code, body) = await siem.PostJsonRawAsync("/api/v1/active-response", payload, ct);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
});

app.MapPost("/api/siem/active-response/{id}/decision", async (SiemEngineClient siem, string id, System.Text.Json.JsonElement payload, CancellationToken ct) =>
{
    var (code, body) = await siem.PostJsonRawAsync($"/api/v1/active-response/{Uri.EscapeDataString(id)}/decision", payload, ct);
    return Results.Content(body, "application/json", Encoding.UTF8, code);
});

app.MapPost("/api/siem/demo-seed", async (SiemEngineClient siem, CancellationToken ct) =>
{
    try
    {
        await siem.SeedDemoScenarioAsync(ct);
        return Results.Ok(new { seeded = true, note = "Cenário XDR completo rotulado [SIMULADO] enviado ao CorpSIEM Engine." });
    }
    catch (Exception ex)
    {
        return Results.Problem(detail: ex.Message, statusCode: 503);
    }
});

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
});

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
});

app.MapRazorPages();

app.Run();
