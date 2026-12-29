using System.Text;
using Microsoft.Extensions.Options;

namespace CorpSOC.Web.Services;

public sealed record FirewallAlert(
    string Id,
    string Severity,
    string Title,
    string MitreTechnique,
    string SourceIp,
    int EventCount,
    int DistinctPorts,
    DateTime LastSeen,
    string Details
);

public sealed record TopIpItem(string Ip, int Total, int Drops, int Allows, int DistinctPorts);
public sealed record TopPortItem(string Port, string Label, int Total, int Drops, int Allows);
public sealed record TimelineBucket(string Label, int Drops, int Allows);

public sealed record FirewallDashboardSnapshot(
    string SourceMode,            // REAL | MISSING | ERROR | SIMULATED
    string SourcePath,
    string? StatusMessage,
    DateTimeOffset GeneratedAt,
    int TotalEvents,
    int DropCount,
    int AllowCount,
    double DropRatePercent,
    int UniqueSourceIps,
    int UniqueDestinationPorts,
    IReadOnlyList<FirewallAlert> Alerts,
    IReadOnlyList<TopIpItem> TopSourceIps,
    IReadOnlyList<TopPortItem> TopDestinationPorts,
    IReadOnlyList<TimelineBucket> Timeline,
    IReadOnlyList<FirewallLogEntry> RecentEvents
);

public sealed record FirewallQueryFilter(
    string? Action = null,
    string? Protocol = null,
    string? SourceIp = null,
    string? DestinationPort = null,
    string? Path = null,
    string? Search = null,
    int Limit = 200,
    bool Simulate = false
);

public sealed class FirewallLogService(IOptions<FirewallLogOptions> options)
{
    private readonly FirewallLogOptions _options = options.Value;

    public FirewallDashboardSnapshot GetSnapshot(FirewallQueryFilter? filter = null)
    {
        filter ??= new FirewallQueryFilter();

        var (entries, mode, message) = LoadEntries(filter.Simulate);
        var filtered = ApplyFilter(entries, filter);

        var total = filtered.Count;
        var drops = filtered.Count(e => e.Action == "DROP");
        var allows = filtered.Count(e => e.Action == "ALLOW");
        var dropRate = total > 0 ? Math.Round(drops * 100.0 / total, 1) : 0.0;

        var uniqueSrc = filtered.Select(e => e.SourceIp).Distinct().Count();
        var uniqueDstPorts = filtered
            .Where(e => e.DestinationPort != "-")
            .Select(e => e.DestinationPort)
            .Distinct()
            .Count();

        var alerts = DetectAlerts(filtered, _options.PortScanDistinctPortsThreshold);

        var topIps = filtered
            .GroupBy(e => e.SourceIp)
            .Select(g => new TopIpItem(
                g.Key,
                g.Count(),
                g.Count(x => x.Action == "DROP"),
                g.Count(x => x.Action == "ALLOW"),
                g.Where(x => x.DestinationPort != "-").Select(x => x.DestinationPort).Distinct().Count()))
            .OrderByDescending(x => x.Drops)
            .ThenByDescending(x => x.Total)
            .Take(8)
            .ToList();

        var topPorts = filtered
            .Where(e => e.DestinationPort != "-")
            .GroupBy(e => e.DestinationPort)
            .Select(g => new TopPortItem(
                g.Key,
                FirewallLogParser.GetPortLabel(g.Key),
                g.Count(),
                g.Count(x => x.Action == "DROP"),
                g.Count(x => x.Action == "ALLOW")))
            .OrderByDescending(x => x.Total)
            .Take(8)
            .ToList();

        var timeline = filtered
            .GroupBy(e => new DateTime(e.Timestamp.Year, e.Timestamp.Month, e.Timestamp.Day, e.Timestamp.Hour, e.Timestamp.Minute, 0))
            .OrderBy(g => g.Key)
            .TakeLast(24)
            .Select(g => new TimelineBucket(
                g.Key.ToString("HH:mm"),
                g.Count(x => x.Action == "DROP"),
                g.Count(x => x.Action == "ALLOW")))
            .ToList();

        var limit = Math.Clamp(filter.Limit, 1, 1000);
        var recent = filtered
            .OrderByDescending(e => e.Timestamp)
            .Take(limit)
            .ToList();

        return new FirewallDashboardSnapshot(
            SourceMode: mode,
            SourcePath: _options.LogFilePath,
            StatusMessage: message,
            GeneratedAt: DateTimeOffset.Now,
            TotalEvents: total,
            DropCount: drops,
            AllowCount: allows,
            DropRatePercent: dropRate,
            UniqueSourceIps: uniqueSrc,
            UniqueDestinationPorts: uniqueDstPorts,
            Alerts: alerts,
            TopSourceIps: topIps,
            TopDestinationPorts: topPorts,
            Timeline: timeline,
            RecentEvents: recent
        );
    }

    public string ExportCsv(FirewallQueryFilter? filter = null)
    {
        filter ??= new FirewallQueryFilter(Limit: 5000);
        var (entries, _, _) = LoadEntries(filter.Simulate);
        var filtered = ApplyFilter(entries, filter).OrderByDescending(e => e.Timestamp);

        var sb = new StringBuilder();
        sb.AppendLine("timestamp,action,protocol,src_ip,dst_ip,src_port,dst_port,size,tcp_flags,path,simulated");
        foreach (var e in filtered)
        {
            sb.AppendLine($"{e.Timestamp:yyyy-MM-dd HH:mm:ss},{e.Action},{e.Protocol},{e.SourceIp},{e.DestinationIp},{e.SourcePort},{e.DestinationPort},{e.Size},{e.TcpFlags},{e.Path},{e.IsSimulated}");
        }
        return sb.ToString();
    }

    public static IReadOnlyList<FirewallAlert> DetectAlerts(IReadOnlyList<FirewallLogEntry> entries, int distinctPortsThreshold)
    {
        var alerts = new List<FirewallAlert>();

        // 1. Deteccao de varredura de portas (T1046)
        var scanSuspects = entries
            .Where(e => e.Action == "DROP" && e.DestinationPort != "-")
            .GroupBy(e => e.SourceIp)
            .Select(g => new
            {
                Ip = g.Key,
                Drops = g.Count(),
                DistinctPorts = g.Select(x => x.DestinationPort).Distinct().ToList(),
                LastSeen = g.Max(x => x.Timestamp)
            })
            .Where(x => x.DistinctPorts.Count >= distinctPortsThreshold)
            .OrderByDescending(x => x.DistinctPorts.Count);

        foreach (var s in scanSuspects)
        {
            var samplePorts = string.Join(", ", s.DistinctPorts.Take(8));
            alerts.Add(new FirewallAlert(
                Id: $"FW-SCAN-{s.Ip.Replace('.', '-').Replace(':', '-')}",
                Severity: s.DistinctPorts.Count >= distinctPortsThreshold * 3 ? "HIGH" : "MEDIUM",
                Title: $"Possível varredura de portas originada de {s.Ip}",
                MitreTechnique: "T1046 - Network Service Discovery",
                SourceIp: s.Ip,
                EventCount: s.Drops,
                DistinctPorts: s.DistinctPorts.Count,
                LastSeen: s.LastSeen,
                Details: $"{s.Drops} pacotes bloqueados em {s.DistinctPorts.Count} portas distintas (ex.: {samplePorts})."
            ));
        }

        // 2. Tentativas bloqueadas em portas administrativas (RDP, SMB, WinRM, SQL)
        var adminPorts = new HashSet<string> { "3389", "445", "5985", "5986", "1433", "22" };
        var adminProbes = entries
            .Where(e => e.Action == "DROP" && adminPorts.Contains(e.DestinationPort))
            .GroupBy(e => e.SourceIp)
            .Select(g => new
            {
                Ip = g.Key,
                Count = g.Count(),
                Ports = g.Select(x => FirewallLogParser.GetPortLabel(x.DestinationPort)).Distinct().ToList(),
                LastSeen = g.Max(x => x.Timestamp)
            })
            .Where(x => x.Count >= 3)
            .OrderByDescending(x => x.Count);

        foreach (var p in adminProbes)
        {
            alerts.Add(new FirewallAlert(
                Id: $"FW-ADMIN-{p.Ip.Replace('.', '-').Replace(':', '-')}",
                Severity: "HIGH",
                Title: $"Tentativas bloqueadas em serviços administrativos a partir de {p.Ip}",
                MitreTechnique: "T1021 - Remote Services",
                SourceIp: p.Ip,
                EventCount: p.Count,
                DistinctPorts: p.Ports.Count,
                LastSeen: p.LastSeen,
                Details: $"Bloqueado {p.Count}x tentando acessar: {string.Join(", ", p.Ports)}."
            ));
        }

        return alerts;
    }

    private (List<FirewallLogEntry> Entries, string Mode, string? Message) LoadEntries(bool simulate)
    {
        if (simulate)
        {
            return (BuildSimulatedEntries(), "SIMULATED",
                "Modo demonstração ativado manualmente. Estes eventos são SIMULADOS (não vêm do pfirewall.log).");
        }

        var path = _options.LogFilePath;
        if (!File.Exists(path))
        {
            return ([], "MISSING",
                $"Arquivo '{path}' não encontrado neste host. Verifique se o logging do Windows Firewall está habilitado ou ajuste CorpSOC:Firewall:LogFilePath.");
        }

        try
        {
            var queue = new Queue<FirewallLogEntry>(Math.Min(_options.MaxEntries, 5000));
            // FileShare.ReadWrite | FileShare.Delete e obrigatorio porque o servico MpsSvc mantem o arquivo aberto
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

            while (reader.ReadLine() is { } line)
            {
                if (FirewallLogParser.TryParseLine(line, out var entry) && entry is not null)
                {
                    if (queue.Count >= _options.MaxEntries)
                        queue.Dequeue();
                    queue.Enqueue(entry);
                }
            }

            return (queue.ToList(), "REAL", $"Lendo eventos reais de {path}");
        }
        catch (UnauthorizedAccessException)
        {
            return ([], "ERROR",
                $"Sem permissão de leitura em '{path}'. Conceda permissão de leitura (Read) à conta do App Pool ou execute como Administrador.");
        }
        catch (Exception ex)
        {
            return ([], "ERROR", $"Erro ao ler '{path}': {ex.Message}");
        }
    }

    private static List<FirewallLogEntry> ApplyFilter(List<FirewallLogEntry> entries, FirewallQueryFilter filter)
    {
        IEnumerable<FirewallLogEntry> q = entries;

        if (!string.IsNullOrWhiteSpace(filter.Action))
            q = q.Where(e => e.Action.Equals(filter.Action.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(filter.Protocol))
            q = q.Where(e => e.Protocol.Equals(filter.Protocol.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(filter.SourceIp))
            q = q.Where(e => e.SourceIp.Contains(filter.SourceIp.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(filter.DestinationPort))
            q = q.Where(e => e.DestinationPort.Equals(filter.DestinationPort.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(filter.Path))
            q = q.Where(e => e.Path.Equals(filter.Path.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(filter.Search))
        {
            var term = filter.Search.Trim();
            q = q.Where(e =>
                e.SourceIp.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.DestinationIp.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.DestinationPort.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.Protocol.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.Action.Contains(term, StringComparison.OrdinalIgnoreCase));
        }

        return q.ToList();
    }

    private static List<FirewallLogEntry> BuildSimulatedEntries()
    {
        var now = DateTime.Now;
        var list = new List<FirewallLogEntry>();
        var scanPorts = new[] { "21", "22", "23", "25", "135", "139", "445", "1433", "3306", "3389", "5985", "5986", "8080", "8443" };

        // Simula varredura vinda de 192.168.10.1 bloqueada pelo firewall
        for (var i = 0; i < scanPorts.Length; i++)
        {
            list.Add(new FirewallLogEntry
            {
                Timestamp = now.AddMinutes(-8).AddSeconds(i * 4),
                Action = "DROP",
                Protocol = "TCP",
                SourceIp = "192.168.10.1",
                DestinationIp = "192.168.10.20",
                SourcePort = (41000 + i).ToString(),
                DestinationPort = scanPorts[i],
                Size = "60",
                TcpFlags = "S",
                Path = "RECEIVE",
                IsSimulated = true
            });
        }

        // Simula tentativas repetidas de RDP e SMB bloqueadas
        foreach (var port in new[] { "3389", "3389", "445", "445", "1433" })
        {
            list.Add(new FirewallLogEntry
            {
                Timestamp = now.AddMinutes(-3),
                Action = "DROP",
                Protocol = "TCP",
                SourceIp = "192.168.10.1",
                DestinationIp = "192.168.10.20",
                SourcePort = "51234",
                DestinationPort = port,
                Size = "52",
                TcpFlags = "S",
                Path = "RECEIVE",
                IsSimulated = true
            });
        }

        // Simula trafego web legitimo permitido (80/443) e admin do DC01
        for (var i = 0; i < 12; i++)
        {
            list.Add(new FirewallLogEntry
            {
                Timestamp = now.AddMinutes(-5 + (i % 5)),
                Action = "ALLOW",
                Protocol = "TCP",
                SourceIp = i % 3 == 0 ? "192.168.10.100" : "192.168.10.1",
                DestinationIp = "192.168.10.20",
                SourcePort = (52000 + i).ToString(),
                DestinationPort = i % 2 == 0 ? "80" : "443",
                Size = "52",
                TcpFlags = "S",
                Path = "RECEIVE",
                IsSimulated = true
            });
        }

        list.Add(new FirewallLogEntry
        {
            Timestamp = now.AddMinutes(-1),
            Action = "ALLOW",
            Protocol = "TCP",
            SourceIp = "192.168.10.10",
            DestinationIp = "192.168.10.20",
            SourcePort = "49812",
            DestinationPort = "5985",
            Size = "52",
            TcpFlags = "S",
            Path = "RECEIVE",
            IsSimulated = true
        });

        return list;
    }
}
