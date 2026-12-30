using System.Text;
using System.Text.Json;

namespace CorpSOC.Web.Services;

/// <summary>
/// Despachante de notificacoes de incidentes para Slack, Microsoft Teams ou Webhook generico.
/// Configuravel via Notifications:WebhookUrl (ou variavel Notifications__WebhookUrl).
/// </summary>
public sealed class NotificationService(
    IConfiguration config,
    IHttpClientFactory httpFactory,
    ILogger<NotificationService> logger)
{
    public async Task NotifyIncidentAsync(string caseNumber, string title, string severity, string host, CancellationToken ct = default)
    {
        var url = config["Notifications:WebhookUrl"];
        if (string.IsNullOrWhiteSpace(url)) return;

        var text = $"[CorpSIEM {severity.ToUpperInvariant()}] {caseNumber} — {title} (host: {host})";
        object payload = url.Contains("slack.com", StringComparison.OrdinalIgnoreCase)
            ? new { text }
            : new { title = $"CorpSIEM {severity}", text, caseNumber, severity, host };

        try
        {
            var client = httpFactory.CreateClient();
            client.Timeout = TimeSpan.FromSeconds(5);
            var json = JsonSerializer.Serialize(payload);
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var resp = await client.PostAsync(url, content, ct);
            if (!resp.IsSuccessStatusCode)
                logger.LogWarning("Webhook de notificação retornou HTTP {Code} para {Case}", (int)resp.StatusCode, caseNumber);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Falha ao enviar webhook de notificação para {Case}", caseNumber);
        }
    }
}
