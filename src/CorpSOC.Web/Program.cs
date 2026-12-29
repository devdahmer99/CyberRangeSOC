using System.Text;
using CorpSOC.Web.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<FirewallLogOptions>(
    builder.Configuration.GetSection(FirewallLogOptions.SectionName));
builder.Services.AddSingleton<FirewallLogService>();
builder.Services.AddRazorPages();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

app.UseRouting();
app.UseStaticFiles();
app.UseAuthorization();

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
