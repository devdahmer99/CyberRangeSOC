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

// ---------------- CorpSIEM Engine (Rust Tantivy) BFF Endpoints ----------------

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

app.MapGet("/api/siem/rules", async (SiemEngineClient siem, CancellationToken ct) =>
{
    try
    {
        var rules = await siem.GetRulesAsync(ct);
        return Results.Ok(rules);
    }
    catch (Exception ex)
    {
        return Results.Problem(detail: ex.Message, statusCode: 503);
    }
});

app.MapPost("/api/siem/demo-seed", async (SiemEngineClient siem, CancellationToken ct) =>
{
    try
    {
        await siem.SeedDemoScenarioAsync(ct);
        return Results.Ok(new { seeded = true, note = "Eventos rotulados [SIMULADO] enviados ao CorpSIEM Engine." });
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
