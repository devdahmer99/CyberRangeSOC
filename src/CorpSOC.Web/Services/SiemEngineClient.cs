using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace CorpSOC.Web.Services;

public sealed class SiemEngineOptions
{
    public const string SectionName = "CorpSOC:Engine";
    public string BaseUrl { get; set; } = "http://127.0.0.1:9201";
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
    [property: JsonPropertyName("active_rules")] int ActiveRules,
    [property: JsonPropertyName("registered_agents")] int RegisteredAgents = 0,
    [property: JsonPropertyName("online_agents")] int OnlineAgents = 0,
    [property: JsonPropertyName("open_vulnerabilities")] int OpenVulnerabilities = 0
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
    SiemSearchResultDto? Events,
    JsonElement? Incidents = null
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

            var healthTask = SendAndReadAsync<SiemHealthDto>("/health", ct);
            var statsTask = SendAndReadAsync<SiemStatsDto>($"/api/v1/stats?window_minutes={win}", ct);
            var alertsTask = SendAndReadAsync<SiemSearchResultDto>($"/api/v1/alerts?{string.Join("&", alertQs)}", ct);
            var eventsTask = SendAndReadAsync<SiemSearchResultDto>($"/api/v1/search?{string.Join("&", qs)}", ct);
            var incidentsTask = SendAndReadAsync<JsonElement>($"/api/v1/incidents?window_minutes={win}", ct);

            await Task.WhenAll(healthTask, statsTask, alertsTask, eventsTask, incidentsTask);

            return new SiemOverviewResponse(
                EngineOnline: true,
                EngineUrl: BaseUrl,
                ErrorMessage: null,
                Health: await healthTask,
                Stats: await statsTask,
                Alerts: await alertsTask,
                Events: await eventsTask,
                Incidents: await incidentsTask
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
                Events: null,
                Incidents: null
            );
        }
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string pathAndQuery)
    {
        var req = new HttpRequestMessage(method, $"{BaseUrl}{pathAndQuery}");
        if (!string.IsNullOrWhiteSpace(_options.ApiKey))
            req.Headers.Add("X-Api-Key", _options.ApiKey);
        return req;
    }

    private async Task<T?> SendAndReadAsync<T>(string pathAndQuery, CancellationToken ct)
    {
        using var req = CreateRequest(HttpMethod.Get, pathAndQuery);
        using var resp = await http.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<T>(JsonOpts, ct);
    }

    public async Task<JsonElement> GetJsonAsync(string pathAndQuery, CancellationToken ct = default)
        => await SendAndReadAsync<JsonElement>(pathAndQuery, ct);

    public async Task<(int StatusCode, string JsonBody)> DeleteJsonRawAsync(string pathAndQuery, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Delete, pathAndQuery);
        using var resp = await http.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        return ((int)resp.StatusCode, body);
    }

    public async Task<(int StatusCode, string JsonBody)> PostJsonRawAsync(string pathAndQuery, object payload, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}{pathAndQuery}")
        {
            Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json")
        };
        if (!string.IsNullOrWhiteSpace(_options.ApiKey))
        {
            req.Headers.Add("X-Api-Key", _options.ApiKey);
        }
        using var resp = await http.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        return ((int)resp.StatusCode, body);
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
    /// Injeta um cenario XDR completo claramente rotulado [SIMULADO] (Agentes, FIM Webshell,
    /// SCA CIS Compliance, Vulnerabilidades CVE e Kill-Chain Multi-Estagio) para demonstracao.
    /// </summary>
    public async Task SeedDemoScenarioAsync(CancellationToken ct = default)
    {
        // 1. Heartbeats de 3 Agentes XDR
        var demoAgents = new object[]
        {
            new { host = "DC01-DEMO", ip = "192.168.10.10", os = "Windows Server 2022 Datacenter [SIMULADO]", os_version = "10.0.20348", domain = "corp.local", role = "DomainController", agent_version = "0.2.0-xdr", cpu_percent = 14.2, ram_total_mb = 4096, ram_used_mb = 1820, disk_free_gb = 41.5, active_response_enabled = false },
            new { host = "APP01-DEMO", ip = "192.168.10.20", os = "Windows Server 2022 Standard [SIMULADO]", os_version = "10.0.20348", domain = "corp.local", role = "AppServer", agent_version = "0.2.0-xdr", cpu_percent = 28.7, ram_total_mb = 4096, ram_used_mb = 2310, disk_free_gb = 47.8, active_response_enabled = true },
            new { host = "CORP1-DEMO", ip = "192.168.10.100", os = "Windows 11 Enterprise [SIMULADO]", os_version = "10.0.22631", domain = "corp.local", role = "Workstation", agent_version = "0.2.0-xdr", cpu_percent = 9.5, ram_total_mb = 4096, ram_used_mb = 1950, disk_free_gb = 38.2, active_response_enabled = true }
        };
        foreach (var ag in demoAgents)
        {
            await PostJsonRawAsync("/api/v1/agents/heartbeat", ag, ct);
        }

        // 2. FIM: inicializa baseline limpa e em seguida simula drop de Webshell + chave Run
        await PostJsonRawAsync("/api/v1/fim", new
        {
            host = "APP01-DEMO",
            full_snapshot = true,
            items = new object[]
            {
                new { path = @"C:\Windows\System32\drivers\etc\hosts", item_type = "file", sha256 = "e3b0c44298fc1c149afbf4c8996fb924", size = 824 },
                new { path = @"C:\inetpub\wwwroot\index.html", item_type = "file", sha256 = "11112222333344445555666677778888", size = 1040 }
            }
        }, ct);

        await PostJsonRawAsync("/api/v1/fim", new
        {
            host = "APP01-DEMO",
            full_snapshot = true,
            items = new object[]
            {
                new { path = @"C:\Windows\System32\drivers\etc\hosts", item_type = "file", sha256 = "e3b0c44298fc1c149afbf4c8996fb924", size = 824 },
                new { path = @"C:\inetpub\wwwroot\index.html", item_type = "file", sha256 = "99998888777766665555444433332222", size = 1190 },
                new { path = @"C:\inetpub\wwwroot\shell_simulado.aspx", item_type = "file", sha256 = "deadbeefcafebabe0011223344556677", size = 2480 },
                new { path = @"HKLM:\Software\Microsoft\Windows\CurrentVersion\Run\UpdaterSimulado", item_type = "registry", sha256 = "feedface88776655443322110099aabb", size = 74 }
            }
        }, ct);

        // 3. SCA: Hardening CIS reports
        await PostJsonRawAsync("/api/v1/sca", new
        {
            host = "APP01-DEMO",
            policy = "CorpSec Windows Hardening Baseline v1 [SIMULADO]",
            checks = new object[]
            {
                new { id = "CIS-SMB-01", title = "Protocolo SMBv1 desabilitado", category = "SMB", passed = true, severity = "critical", current_value = "False", expected_value = "False" },
                new { id = "CIS-FW-01", title = "Windows Firewall ativo em todos os perfis", category = "Firewall", passed = true, severity = "critical", current_value = "Todos True", expected_value = "Todos True" },
                new { id = "CIS-PS-01", title = "PowerShell ScriptBlock Logging (4104) ativo", category = "Telemetry", passed = true, severity = "high", current_value = "1", expected_value = "1" },
                new { id = "CIS-SMB-02", title = "SMB Signing obrigatório", category = "SMB", passed = false, severity = "high", current_value = "False", expected_value = "True", remediation = "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force", mitre = "T1557.001" },
                new { id = "CIS-LSA-01", title = "Proteção LSASS (RunAsPPL)", category = "Credentials", passed = false, severity = "high", current_value = "0", expected_value = "1", remediation = "New-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name RunAsPPL -Value 1 -PropertyType DWord -Force", mitre = "T1003.001" }
            }
        }, ct);

        // 4. Syscollector: Inventario com pacotes desatualizados que batem no catalogo CVE offline
        await PostJsonRawAsync("/api/v1/inventory", new
        {
            host = "APP01-DEMO",
            os = "Windows Server 2022 Standard [SIMULADO]",
            os_build = "20348",
            hotfixes = new[] { "KB5034129", "KB5035857" },
            packages = new object[]
            {
                new { name = "Microsoft.AspNetCore.App", version = "8.0.4", vendor = "Microsoft" },
                new { name = "Git version 2.44.0.windows.1", version = "2.44.0", vendor = "Git" },
                new { name = "7-Zip 23.01 (x64)", version = "23.01", vendor = "Igor Pavlov" }
            },
            listening_ports = new object[]
            {
                new { port = 80, protocol = "TCP", address = "0.0.0.0", process = "w3wp" },
                new { port = 443, protocol = "TCP", address = "0.0.0.0", process = "w3wp" },
                new { port = 1433, protocol = "TCP", address = "127.0.0.1", process = "sqlservr" }
            }
        }, ct);

        await PostJsonRawAsync("/api/v1/inventory", new
        {
            host = "CORP1-DEMO",
            os = "Windows 11 Enterprise [SIMULADO]",
            os_build = "22631",
            hotfixes = new[] { "KB5034765" },
            packages = new object[]
            {
                new { name = "WinRAR 6.21 (64-bit)", version = "6.21", vendor = "win.rar GmbH" }
            },
            listening_ports = new object[]
            {
                new { port = 3389, protocol = "TCP", address = "0.0.0.0", process = "svchost" }
            }
        }, ct);

        // 5. Telemetria de Ataque Multi-Estagio (192.168.10.99 -> Recon -> Spray -> Web Exploit -> PowerShell)
        var fwLines = new StringBuilder();
        var ports = new[] { 21, 22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 5985, 5986, 8080, 8443 };
        for (var i = 0; i < ports.Length; i++)
        {
            var ts = DateTime.UtcNow.AddHours(-3).AddSeconds(-90 + i * 2).ToString("yyyy-MM-dd HH:mm:ss");
            fwLines.AppendLine($"{ts} DROP TCP 192.168.10.99 192.168.10.20 {44000 + i} {ports[i]} 52 S 1 0 64240 - - - RECEIVE");
        }
        await IngestRawAsync("pfirewall", "APP01-DEMO", fwLines.ToString(), commit: false, ct);

        var winLines = new StringBuilder();
        var users = new[] { "ana.souza", "carlos.silva", "mariana.lima", "joao.pereira", "roberto.almeida" };
        for (var i = 0; i < users.Length; i++)
        {
            winLines.AppendLine(JsonSerializer.Serialize(new
            {
                host = "DC01-DEMO",
                channel = "Security",
                provider = "Microsoft-Windows-Security-Auditing",
                event_id = 4625,
                record_id = 9000 + i,
                time_created = DateTimeOffset.UtcNow.AddSeconds(-60 + i * 3).ToString("o"),
                level = "Information",
                message = "[SIMULADO] An account failed to log on.",
                data = new { TargetUserName = users[i], TargetDomainName = "CORP", IpAddress = "192.168.10.99", LogonType = "3", SubStatus = "0xc000006a" }
            }));
        }
        winLines.AppendLine(JsonSerializer.Serialize(new
        {
            host = "CORP1-DEMO",
            channel = "Security",
            provider = "Microsoft-Windows-Security-Auditing",
            event_id = 4624,
            record_id = 9101,
            time_created = DateTimeOffset.UtcNow.AddSeconds(-55).ToString("o"),
            level = "Information",
            message = "[SIMULADO] An account was successfully logged on.",
            data = new { TargetUserName = "ana.souza", TargetDomainName = "CORP", IpAddress = "192.168.10.50", LogonType = "3" }
        }));
        winLines.AppendLine(JsonSerializer.Serialize(new
        {
            host = "DC01-DEMO",
            channel = "Security",
            provider = "Microsoft-Windows-Security-Auditing",
            event_id = 4624,
            record_id = 9102,
            time_created = DateTimeOffset.UtcNow.AddSeconds(-15).ToString("o"),
            level = "Information",
            message = "[SIMULADO] An account was successfully logged on.",
            data = new { TargetUserName = "ana.souza", TargetDomainName = "CORP", IpAddress = "10.99.99.1", LogonType = "3" }
        }));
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
            data = new { ScriptBlockText = "[SIMULADO] powershell.exe -ExecutionPolicy Bypass -EncodedCommand SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAA==" }
        }));
        await IngestRawAsync("winevent", "DC01-DEMO", winLines.ToString(), commit: false, ct);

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
                sourceIp = "192.168.10.99",
                resource = "financeiro/fatura",
                resourceId = (1000 + i).ToString()
            }));
        }
        await IngestRawAsync("app_audit", "APP01-DEMO", appLines.ToString(), commit: true, ct);
    }
}
