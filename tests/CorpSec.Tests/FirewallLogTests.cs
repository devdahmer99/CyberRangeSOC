using CorpSOC.Web.Services;
using Microsoft.Extensions.Options;

namespace CorpSec.Tests;

public class FirewallLogTests
{
    [Fact]
    public void Parser_reads_valid_pfirewall_lines_and_ignores_comments()
    {
        Assert.False(FirewallLogParser.TryParseLine("#Version: 1.5", out _));
        Assert.False(FirewallLogParser.TryParseLine("", out _));
        Assert.False(FirewallLogParser.TryParseLine("linha-invalida", out _));

        var line = "2026-12-29 14:22:10 DROP TCP 192.168.10.1 192.168.10.20 51234 3389 52 S 12345 0 64240 - - - RECEIVE";
        Assert.True(FirewallLogParser.TryParseLine(line, out var entry));
        Assert.NotNull(entry);
        Assert.Equal("DROP", entry!.Action);
        Assert.Equal("TCP", entry.Protocol);
        Assert.Equal("192.168.10.1", entry.SourceIp);
        Assert.Equal("192.168.10.20", entry.DestinationIp);
        Assert.Equal("3389", entry.DestinationPort);
        Assert.Equal("S", entry.TcpFlags);
        Assert.Equal("RECEIVE", entry.Path);
        Assert.False(entry.IsSimulated);
    }

    [Fact]
    public void Service_reads_real_file_and_detects_port_scan_and_admin_probes()
    {
        var tmpFile = Path.Combine(Path.GetTempPath(), $"pfirewall-{Guid.NewGuid()}.log");
        try
        {
            var lines = new List<string>
            {
                "#Version: 1.5",
                "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path",
                "2026-12-29 14:20:01 ALLOW TCP 192.168.10.100 192.168.10.20 50001 80 52 S 1 0 64240 - - - RECEIVE",
                "2026-12-29 14:20:02 DROP TCP 192.168.10.1 192.168.10.20 50002 3389 52 S 1 0 64240 - - - RECEIVE",
                "2026-12-29 14:20:03 DROP TCP 192.168.10.1 192.168.10.20 50003 445 52 S 1 0 64240 - - - RECEIVE",
                "2026-12-29 14:20:04 DROP TCP 192.168.10.1 192.168.10.20 50004 1433 52 S 1 0 64240 - - - RECEIVE",
                "2026-12-29 14:20:05 DROP TCP 192.168.10.1 192.168.10.20 50005 22 52 S 1 0 64240 - - - RECEIVE",
                "2026-12-29 14:20:06 DROP TCP 192.168.10.1 192.168.10.20 50006 8080 52 S 1 0 64240 - - - RECEIVE"
            };
            File.WriteAllLines(tmpFile, lines);

            var svc = new FirewallLogService(Options.Create(new FirewallLogOptions
            {
                LogFilePath = tmpFile,
                PortScanDistinctPortsThreshold = 5
            }));

            var snap = svc.GetSnapshot();
            Assert.Equal("REAL", snap.SourceMode);
            Assert.Equal(6, snap.TotalEvents);
            Assert.Equal(5, snap.DropCount);
            Assert.Equal(1, snap.AllowCount);
            Assert.Contains(snap.Alerts, a => a.MitreTechnique.StartsWith("T1046"));
            Assert.Contains(snap.Alerts, a => a.MitreTechnique.StartsWith("T1021"));

            var filtered = svc.GetSnapshot(new FirewallQueryFilter(Action: "ALLOW", DestinationPort: "80"));
            Assert.Equal(1, filtered.TotalEvents);

            var csv = svc.ExportCsv(new FirewallQueryFilter(Action: "DROP"));
            Assert.Contains("timestamp,action,protocol", csv);
            Assert.Contains("192.168.10.1", csv);
        }
        finally
        {
            if (File.Exists(tmpFile)) File.Delete(tmpFile);
        }
    }

    [Fact]
    public void Service_reports_missing_file_without_faking_real_data()
    {
        var svc = new FirewallLogService(Options.Create(new FirewallLogOptions
        {
            LogFilePath = Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid()}.log")
        }));

        var snap = svc.GetSnapshot();
        Assert.Equal("MISSING", snap.SourceMode);
        Assert.Equal(0, snap.TotalEvents);

        var sim = svc.GetSnapshot(new FirewallQueryFilter(Simulate: true));
        Assert.Equal("SIMULATED", sim.SourceMode);
        Assert.True(sim.TotalEvents > 0);
        Assert.All(sim.RecentEvents, e => Assert.True(e.IsSimulated));
    }
}
