using System.Text;
using System.Text.Json;

namespace CorpSOC.Web.Services;

/// <summary>
/// Despachante corporativo de alertas e tickets:
/// - Slack / Microsoft Teams / Webhook generico (Notifications:WebhookUrl)
/// - PagerDuty Events API v2 (Notifications:PagerDutyRoutingKey)
/// - Jira / GLPI / ServiceNow via webhook (Notifications:TicketWebhookUrl)
/// </summary>
public sealed class NotificationService(
    IConfiguration config,
    IHttpClientFactory httpFactory,
    ILogger<NotificationService> logger)
{
    public async Task NotifyIncidentAsync(string caseNumber, string title, string severity, string host, CancellationToken ct = default)
    {
        var text = $"[CorpSIEM {severity.ToUpperInvariant()}] {caseNumber} — {title} (host: {host})";

        var webhookUrl = config["Notifications:WebhookUrl"];
        if (!string.IsNullOrWhiteSpace(webhookUrl))
        {
            object payload = webhookUrl.Contains("slack.com", StringComparison.OrdinalIgnoreCase)
                ? new { text }
                : new { title = $"CorpSIEM {severity}", text, caseNumber, severity, host };
            await PostJsonAsync(webhookUrl, payload, caseNumber, "webhook", ct);
        }

        var pdKey = config["Notifications:PagerDutyRoutingKey"];
        if (!string.IsNullOrWhiteSpace(pdKey) && severity is "Critical" or "High")
        {
            var pdPayload = new
            {
                routing_key = pdKey,
                event_action = "trigger",
                payload = new
                {
                    summary = text,
                    source = host,
                    severity = severity == "Critical" ? "critical" : "error",
                    custom_details = new { caseNumber, host }
                }
            };
            await PostJsonAsync("https://events.pagerduty.com/v2/enqueue", pdPayload, caseNumber, "pagerduty", ct);
        }

        var ticketUrl = config["Notifications:TicketWebhookUrl"];
        if (!string.IsNullOrWhiteSpace(ticketUrl))
        {
            await PostJsonAsync(ticketUrl, new { caseNumber, title, severity, host, source = "CorpSIEM" }, caseNumber, "ticket", ct);
        }
    }

    private async Task PostJsonAsync(string url, object payload, string caseNumber, string channel, CancellationToken ct)
    {
        try
        {
            var client = httpFactory.CreateClient();
            client.Timeout = TimeSpan.FromSeconds(5);
            using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var resp = await client.PostAsync(url, content, ct);
            if (!resp.IsSuccessStatusCode)
                logger.LogWarning("Canal {Channel} retornou HTTP {Code} para {Case}", channel, (int)resp.StatusCode, caseNumber);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Falha ao notificar canal {Channel} para {Case}", channel, caseNumber);
        }
    }
}
