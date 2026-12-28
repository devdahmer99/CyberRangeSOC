using System.Net;
using System.Text.Json;
using CorpSec.Shared.Auditing;
using CorpSec.Shared.Training;

namespace CorpSec.Tests;

public class TrainingModeTests
{
    [Fact]
    public void Defaults_are_secure()
    {
        var opts = new TrainingModeOptions();
        Assert.False(opts.Enabled);
        Assert.Empty(opts.EnabledScenarios);
        Assert.False(opts.IsScenarioEnabled("ERP-IDOR-01"));
    }

    [Fact]
    public void Scenario_requires_global_flag()
    {
        var opts = new TrainingModeOptions { Enabled = false, EnabledScenarios = ["ERP-IDOR-01"] };
        Assert.False(opts.IsScenarioEnabled("ERP-IDOR-01"));
        opts.Enabled = true;
        Assert.True(opts.IsScenarioEnabled("erp-idor-01"));
        Assert.False(opts.IsScenarioEnabled("ERP-SQLI-01"));
    }

    [Theory]
    [InlineData("192.168.10.55", true)]
    [InlineData("192.168.11.5", false)]
    [InlineData("8.8.8.8", false)]
    [InlineData("127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("::ffff:192.168.10.20", true)]
    public void Network_guard_only_allows_lab_ranges(string ip, bool expected)
    {
        var opts = new TrainingModeOptions();
        Assert.Equal(expected, NetworkGuard.IsAllowed(IPAddress.Parse(ip), opts.AllowedNetworks));
    }

    [Fact]
    public void Network_guard_rejects_null_and_malformed()
    {
        Assert.False(NetworkGuard.IsAllowed(null, ["0.0.0.0/0"]));
        Assert.False(NetworkGuard.InCidr(IPAddress.Parse("10.0.0.1"), "not-an-ip/8"));
        Assert.False(NetworkGuard.InCidr(IPAddress.Parse("10.0.0.1"), "10.0.0.0/99"));
    }
}

public class AuditTests
{
    [Fact]
    public void Audit_event_serializes_as_single_camelcase_line_without_nulls()
    {
        var evt = new AuditEvent { App = "CorpERP", Variant = "Secure", Action = "authz.denied", Outcome = "denied", User = "CORP\\ana.souza" };
        var line = evt.ToJsonLine();
        Assert.DoesNotContain('\n', line);
        using var doc = JsonDocument.Parse(line);
        Assert.Equal("authz.denied", doc.RootElement.GetProperty("action").GetString());
        Assert.False(doc.RootElement.TryGetProperty("scenarioId", out _));
    }

    [Fact]
    public async Task File_sink_appends_daily_jsonl()
    {
        var dir = Path.Combine(Path.GetTempPath(), "corpsec-test-" + Guid.NewGuid());
        using var sink = new JsonFileAuditSink(dir, "CorpERP");
        var ts = new DateTimeOffset(2026, 12, 28, 10, 0, 0, TimeSpan.Zero);
        await sink.WriteAsync(new AuditEvent { Timestamp = ts, App = "CorpERP", Variant = "Secure", Action = "a", Outcome = "success" });
        await sink.WriteAsync(new AuditEvent { Timestamp = ts, App = "CorpERP", Variant = "Secure", Action = "b", Outcome = "success" });
        var lines = await File.ReadAllLinesAsync(Path.Combine(dir, "corperp-audit-20261228.jsonl"));
        Assert.Equal(2, lines.Length);
        Directory.Delete(dir, true);
    }
}
