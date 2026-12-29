using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace CorpSOC.Web.Services;

public sealed class SiemEngineOptions
{
    public const string SectionName = "CorpSOC:Engine";

    /// <summary>
    /// URL do CorpSIEM Engine em Rust (sobrescrevivel via CorpSOC__Engine__BaseUrl).
    /// </summary>
    public string BaseUrl { get; set; } = "http://127.0.0.1:9201";

    /// <summary>Chave opcional enviada em X-Api-Key para ingestao/reload.</summary>
    public string? ApiKey { get; set; }
}

public sealed record SiemHealthDto(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("started_at")] DateTimeOffset StartedAt,
    [property: JsonPropertyName("uptime_secs")] long UptimeSecs,
    [property: JsonPropertyName("indexed_docs")] ulong IndexedDocs,
    [property: JsonPropertyName("ingested_events_total")] ulong IngestedEventsTotal,
    [property: JsonPropertyName("generated_alerts_total")] ulong GeneratedAlertsTotal,
    [property: JsonPropertyName("skipped_lines_total")] ulong SkippedLinesTotal,
    [property: JsonPropertyName("active_rules")] int ActiveRules
);

public sealed record SiemBucketDto(
    [property: JsonPropertyName("key")] string Key,
    [property: JsonPropertyName("count")] ulong Count
);

public sealed record SiemTimeBucketDto(
    [property: JsonPropertyName("ts")] string Ts,
    [property: JsonPropertyName("events")] ulong Events,
    [property: JsonPropertyName("alerts")] ulong Alerts
);

public sealed record SiemStatsDto(
    [property: JsonPropertyName("from")] DateTimeOffset From,
    [property: JsonPropertyName("to")] DateTimeOffset To,
    [property: JsonPropertyName("took_ms")] ulong TookMs,
    [property: JsonPropertyName("total_events")] int TotalEvents,
    [property: JsonPropertyName("total_alerts")] int TotalAlerts,
    [property: JsonPropertyName("by_source")] IReadOnlyList<SiemBucketDto> BySource,
    [property: JsonPropertyName("by_category")] IReadOnlyList<SiemBucketDto> ByCategory,
    [property: JsonPropertyName("by_host")] IReadOnlyList<SiemBucketDto> ByHost,
    [property: JsonPropertyName("by_outcome")] IReadOnlyList<SiemBucketDto> ByOutcome,
    [property: JsonPropertyName("top_src_ip")] IReadOnlyList<SiemBucketDto> TopSrcIp,
    [property: JsonPropertyName("top_dst_port")] IReadOnlyList<SiemBucketDto> TopDstPort,
    [property: JsonPropertyName("top_users")] IReadOnlyList<SiemBucketDto> TopUsers,
    [property: JsonPropertyName("alerts_by_rule")] IReadOnlyList<SiemBucketDto> AlertsByRule,
    [property: JsonPropertyName("alerts_by_severity")] IReadOnlyList<SiemBucketDto> AlertsBySeverity,
    [property: JsonPropertyName("alerts_by_mitre")] IReadOnlyList<SiemBucketDto> AlertsByMitre,
    [property: JsonPropertyName("alerts_by_host")] IReadOnlyList<SiemBucketDto> AlertsByHost,
    [property: JsonPropertyName("timeline")] IReadOnlyList<SiemTimeBucketDto> Timeline,
    [property: JsonPropertyName("interval")] string Interval
);

public sealed record SiemEventDto(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("timestamp")] DateTimeOffset Timestamp,
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("source")] string Source,
    [property: JsonPropertyName("host")] string? Host,
    [property: JsonPropertyName("category")] string? Category,
    [property: JsonPropertyName("action")] string? Action,
    [property: JsonPropertyName("outcome")] string? Outcome,
    [property: JsonPropertyName("severity")] ulong Severity,
    [property: JsonPropertyName("src_ip")] string? SrcIp,
    [property: JsonPropertyName("dst_ip")] string? DstIp,
    [property: JsonPropertyName("src_port")] ulong? SrcPort,
    [property: JsonPropertyName("dst_port")] ulong? DstPort,
    [property: JsonPropertyName("protocol")] string? Protocol,
    [property: JsonPropertyName("user")] string? User,
    [property: JsonPropertyName("event_code")] string? EventCode,
    [property: JsonPropertyName("rule_id")] string? RuleId,
    [property: JsonPropertyName("rule_name")] string? RuleName,
    [property: JsonPropertyName("mitre")] IReadOnlyList<string>? Mitre,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("raw")] JsonElement? Raw
);

public sealed record SiemSearchResultDto(
    [property: JsonPropertyName("total")] int Total,
    [property: JsonPropertyName("took_ms")] ulong TookMs,
    [property: JsonPropertyName("events")] IReadOnlyList<SiemEventDto> Events
);

public sealed record SiemOverviewResponse(
    bool EngineOnline,
    string EngineUrl,
    string? ErrorMessage,
    SiemHealthDto? Health,
    SiemStatsDto? Stats,
    SiemSearchResultDto? Alerts,
    SiemSearchResultDto? Events
);

public sealed class SiemEngineClient(HttpClient http, IOptions<SiemEngineOptions> options)
{
    private readonly SiemEngineOptions _options = options.Value;
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNameCaseInsensitive = true };

    public string BaseUrl => _options.BaseUrl.TrimEnd('/');

    public async Task<SiemOverviewResponse> GetOverviewAsync(
        string? q,
        string? kind,
        string? source,
        string? host,
        int? minSeverity,
        int windowMinutes,
        int limit,
        CancellationToken ct = default)
    {
        try
        {
            var win = Math.Clamp(windowMinutes, 5, 60 * 24 * 30);
            var lim = Math.Clamp(limit, 10, 500);

            var qs = new List<string> { $"window_minutes={win}", $"limit={lim}" };
            if (!string.IsNullOrWhiteSpace(q)) qs.Add($"q={Uri.EscapeDataString(q)}");
            if (!string.IsNullOrWhiteSpace(kind)) qs.Add($"kind={Uri.EscapeDataString(kind)}");
            if (!string.IsNullOrWhiteSpace(source)) qs.Add($"source={Uri.EscapeDataString(source)}");
            if (!string.IsNullOrWhiteSpace(host)) qs.Add($"host={Uri.EscapeDataString(host)}");
            if (minSeverity is > 0) qs.Add($"min_severity={minSeverity.Value}");

            var alertQs = new List<string> { $"window_minutes={win}", "limit=50" };
            if (!string.IsNullOrWhiteSpace(host)) alertQs.Add($"host={Uri.EscapeDataString(host)}");

            var healthTask = http.GetFromJsonAsync<SiemHealthDto>($"{BaseUrl}/health", JsonOpts, ct);
            var statsTask = http.GetFromJsonAsync<SiemStatsDto>($"{BaseUrl}/api/v1/stats?window_minutes={win}", JsonOpts, ct);
            var alertsTask = http.GetFromJsonAsync<SiemSearchResultDto>($"{BaseUrl}/api/v1/alerts?{string.Join("&", alertQs)}", JsonOpts, ct);
            var eventsTask = http.GetFromJsonAsync<SiemSearchResultDto>($"{BaseUrl}/api/v1/search?{string.Join("&", qs)}", JsonOpts, ct);

            await Task.WhenAll(healthTask, statsTask, alertsTask, eventsTask);

            return new SiemOverviewResponse(
                EngineOnline: true,
                EngineUrl: BaseUrl,
                ErrorMessage: null,
                Health: await healthTask,
                Stats: await statsTask,
                Alerts: await alertsTask,
                Events: await eventsTask
            );
        }
        catch (Exception ex)
        {
            return new SiemOverviewResponse(
                EngineOnline: false,
                EngineUrl: BaseUrl,
                ErrorMessage: $"CorpSIEM Engine em '{BaseUrl}' não respondeu ({ex.Message}). Inicie o motor Rust (`corpsiem-engine`) ou alterne para a aba 'Firewall Local'.",
                Health: null,
                Stats: null,
                Alerts: null,
                Events: null
            );
        }
    }

    public async Task<JsonElement> GetRulesAsync(CancellationToken ct = default)
    {
        return await http.GetFromJsonAsync<JsonElement>($"{BaseUrl}/api/v1/rules", JsonOpts, ct);
    }

    public async Task<JsonElement> IngestRawAsync(
        string source,
        string host,
        string payload,
        bool commit = true,
        CancellationToken ct = default)
    {
        var uri = $"{BaseUrl}/api/v1/ingest?source={Uri.EscapeDataString(source)}&host={Uri.EscapeDataString(host)}&tz=-180&commit={(commit ? "true" : "false")}";
        using var req = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(payload, Encoding.UTF8, "text/plain")
        };
        if (!string.IsNullOrWhiteSpace(_options.ApiKey))
        {
            req.Headers.Add("X-Api-Key", _options.ApiKey);
        }
        using var resp = await http.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<JsonElement>(JsonOpts, ct);
    }

    /// <summary>
    /// Injeta um cenario multi-estagio claramente rotulado [SIMULADO] no motor Rust
    /// apenas quando o operador aciona manualmente o botao de demonstracao.
    /// </summary>
    public async Task SeedDemoScenarioAsync(CancellationToken ct = default)
    {
        var fwLines = new StringBuilder();
        var ports = new[] { 21, 22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 5985, 5986, 8080, 8443 };
        for (var i = 0; i < ports.Length; i++)
        {
            var ts = DateTime.UtcNow.AddHours(-3).AddSeconds(-90 + i * 2).ToString("yyyy-MM-dd HH:mm:ss");
            fwLines.AppendLine($"{ts} DROP TCP 192.168.10.1 192.168.10.20 {44000 + i} {ports[i]} 52 S 1 0 64240 - - - RECEIVE");
        }
        var okTs = DateTime.UtcNow.AddHours(-3).AddSeconds(-15).ToString("yyyy-MM-dd HH:mm:ss");
        fwLines.AppendLine($"{okTs} ALLOW TCP 192.168.10.1 192.168.10.20 50111 80 52 S 1 0 64240 - - - RECEIVE");
        await IngestRawAsync("pfirewall", "APP01-DEMO", fwLines.ToString(), commit: false, ct);

        // Password spraying contra 5 usuarios no DC01-DEMO
        var winLines = new StringBuilder();
        var users = new[] { "ana.souza", "carlos.silva", "mariana.lima", "joao.pereira", "roberto.almeida" };
        for (var i = 0; i < users.Length; i++)
        {
            var evt = new
            {
                host = "DC01-DEMO",
                channel = "Security",
                provider = "Microsoft-Windows-Security-Auditing",
                event_id = 4625,
                record_id = 9000 + i,
                time_created = DateTimeOffset.UtcNow.AddSeconds(-60 + i * 3).ToString("o"),
                level = "Information",
                message = "[SIMULADO] An account failed to log on.",
                data = new
                {
                    TargetUserName = users[i],
                    TargetDomainName = "CORP",
                    IpAddress = "192.168.10.1",
                    LogonType = "3",
                    SubStatus = "0xc000006a"
                }
            };
            winLines.AppendLine(JsonSerializer.Serialize(evt));
        }

        // PowerShell codificado suspeito na estacao CORP1-DEMO
        winLines.AppendLine(JsonSerializer.Serialize(new
        {
            host = "CORP1-DEMO",
            channel = "Microsoft-Windows-PowerShell/Operational",
            provider = "Microsoft-Windows-PowerShell",
            event_id = 4104,
            record_id = 9100,
            time_created = DateTimeOffset.UtcNow.AddSeconds(-20).ToString("o"),
            level = "Warning",
            message = "[SIMULADO] ScriptBlock",
            data = new
            {
                ScriptBlockText = "[SIMULADO] powershell.exe -ExecutionPolicy Bypass -EncodedCommand SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAA=="
            }
        }));
        await IngestRawAsync("winevent", "DC01-DEMO", winLines.ToString(), commit: false, ct);

        // Rajada de IDOR negado no CorpERP
        var appLines = new StringBuilder();
        for (var i = 1; i <= 11; i++)
        {
            appLines.AppendLine(JsonSerializer.Serialize(new
            {
                timestamp = DateTimeOffset.UtcNow.AddSeconds(-30 + i).ToString("o"),
                app = "CorpERP",
                variant = "SIMULADO",
                action = "authz.denied",
                outcome = "denied",
                user = "CORP\\ana.souza",
                sourceIp = "192.168.10.1",
                resource = "financeiro/fatura",
                resourceId = (1000 + i).ToString()
            }));
        }
        await IngestRawAsync("app_audit", "APP01-DEMO", appLines.ToString(), commit: true, ct);
    }
}
