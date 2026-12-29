using System.Net.Http.Headers;
using System.Text;

namespace CorpSec.Shared.Auditing;

/// <summary>
/// Envia eventos de auditoria das aplicacoes .NET diretamente para o CorpSIEM Engine (Rust).
/// Pode ser combinado com <see cref="JsonFileAuditSink"/> via <see cref="CompositeAuditSink"/>.
/// </summary>
public sealed class HttpSiemAuditSink(HttpClient httpClient, string hostName, string? apiKey = null) : IAuditSink
{
    public async Task WriteAsync(AuditEvent evt, CancellationToken ct = default)
    {
        var uri = $"/api/v1/ingest?source=app_audit&host={Uri.EscapeDataString(hostName)}";
        using var req = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(evt.ToJsonLine(), Encoding.UTF8, "application/x-ndjson")
        };
        if (!string.IsNullOrWhiteSpace(apiKey))
        {
            req.Headers.Add("X-Api-Key", apiKey);
        }
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var resp = await httpClient.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
    }
}

/// <summary>
/// Grava simultaneamente em multiplos destinos (ex.: arquivo JSONL local + CorpSIEM Engine em Rust).
/// Falhas em sinks secundarios nao derrubam a requisicao da aplicacao.
/// </summary>
public sealed class CompositeAuditSink(IEnumerable<IAuditSink> sinks) : IAuditSink
{
    private readonly IReadOnlyList<IAuditSink> _sinks = sinks.ToList();

    public async Task WriteAsync(AuditEvent evt, CancellationToken ct = default)
    {
        foreach (var sink in _sinks)
        {
            try
            {
                await sink.WriteAsync(evt, ct);
            }
            catch
            {
                // Resiliencia: falha de rede no SIEM nao interrompe a trilha local
            }
        }
    }
}
