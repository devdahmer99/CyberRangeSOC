using System.Text;
using System.Text.Json;

namespace CorpSOC.Web.Services;

/// <summary>
/// Servico de polling continuo de APIs Cloud/SaaS (Entra ID Graph API, feeds JSON CloudTrail/Workspace).
/// Ativado apenas quando CloudPoll:Enabled = true.
/// </summary>
public sealed class CloudPollerService(
    IConfiguration config,
    IServiceScopeFactory scopeFactory,
    IHttpClientFactory httpFactory,
    ILogger<CloudPollerService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!config.GetValue<bool>("CloudPoll:Enabled"))
            return;

        var intervalSec = Math.Max(30, config.GetValue("CloudPoll:IntervalSeconds", 120));
        logger.LogInformation("CloudPollerService ativo (intervalo={Sec}s)", intervalSec);

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(intervalSec));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await PollOnceAsync(stoppingToken);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Erro no ciclo de polling Cloud/SaaS.");
            }
        }
    }

    private async Task PollOnceAsync(CancellationToken ct)
    {
        var feedUrl = config["CloudPoll:FeedUrl"];
        var provider = config["CloudPoll:Provider"] ?? "entra";
        if (string.IsNullOrWhiteSpace(feedUrl)) return;

        var client = httpFactory.CreateClient();
        client.Timeout = TimeSpan.FromSeconds(15);

        var bearer = config["CloudPoll:BearerToken"];
        if (!string.IsNullOrWhiteSpace(bearer))
            client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", bearer);

        using var resp = await client.GetAsync(feedUrl, ct);
        if (!resp.IsSuccessStatusCode)
        {
            logger.LogWarning("CloudPoll ({Provider}) retornou HTTP {Code}", provider, (int)resp.StatusCode);
            return;
        }

        var json = await resp.Content.ReadAsStringAsync(ct);
        using var scope = scopeFactory.CreateScope();
        var siem = scope.ServiceProvider.GetRequiredService<SiemEngineClient>();
        using var doc = JsonDocument.Parse(json);
        var (code, _) = await siem.PostJsonRawAsync($"/api/v1/cloud/ingest?provider={Uri.EscapeDataString(provider)}&commit=true", doc.RootElement, ct);
        logger.LogInformation("CloudPoll ({Provider}) encaminhado ao engine: HTTP {Code}", provider, code);
    }
}
