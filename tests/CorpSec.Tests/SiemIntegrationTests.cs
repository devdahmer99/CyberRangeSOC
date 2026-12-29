using System.Net;
using System.Text;
using CorpSec.Shared.Auditing;
using CorpSOC.Web.Services;
using Microsoft.Extensions.Options;

namespace CorpSec.Tests;

public class SiemIntegrationTests
{
    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }

    [Fact]
    public async Task Http_audit_sink_posts_ndjson_with_api_key()
    {
        string? capturedPath = null;
        string? capturedKey = null;
        string? capturedBody = null;

        var handler = new FakeHandler(req =>
        {
            capturedPath = req.RequestUri!.PathAndQuery;
            capturedKey = req.Headers.TryGetValues("X-Api-Key", out var v) ? v.FirstOrDefault() : null;
            capturedBody = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"accepted_events":1,"generated_alerts":0,"skipped_lines":0}""", Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler) { BaseAddress = new Uri("http://127.0.0.1:9201") };
        var sink = new HttpSiemAuditSink(http, "APP01", "secret-lab-key");

        await sink.WriteAsync(new AuditEvent
        {
            App = "CorpERP",
            Variant = "Secure",
            Action = "record.read",
            Outcome = "success",
            User = "CORP\\carlos.silva"
        });

        Assert.Equal("/api/v1/ingest?source=app_audit&host=APP01", capturedPath);
        Assert.Equal("secret-lab-key", capturedKey);
        Assert.Contains("\"app\":\"CorpERP\"", capturedBody);
    }

    [Fact]
    public async Task Composite_sink_survives_unreachable_siem_and_still_writes_local_file()
    {
        var dir = Path.Combine(Path.GetTempPath(), "corpsec-comp-" + Guid.NewGuid());
        try
        {
            var failingHandler = new FakeHandler(_ => throw new HttpRequestException("engine offline"));
            using var http = new HttpClient(failingHandler) { BaseAddress = new Uri("http://127.0.0.1:9201") };
            using var fileSink = new JsonFileAuditSink(dir, "CorpRH");
            var composite = new CompositeAuditSink([new HttpSiemAuditSink(http, "APP01"), fileSink]);

            await composite.WriteAsync(new AuditEvent
            {
                App = "CorpRH",
                Variant = "Secure",
                Action = "authz.denied",
                Outcome = "denied"
            });

            Assert.Single(Directory.GetFiles(dir, "*.jsonl"));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task SiemEngineClient_returns_graceful_offline_state_when_engine_unreachable()
    {
        var failingHandler = new FakeHandler(_ => throw new HttpRequestException("connection refused"));
        using var http = new HttpClient(failingHandler);
        var client = new SiemEngineClient(http, Options.Create(new SiemEngineOptions
        {
            BaseUrl = "http://127.0.0.1:59999"
        }));

        var res = await client.GetOverviewAsync(null, null, null, null, null, 60, 50);
        Assert.False(res.EngineOnline);
        Assert.NotNull(res.ErrorMessage);
    }
}
