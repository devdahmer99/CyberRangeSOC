using System.Text.Json;
using System.Text.Json.Serialization;

namespace CorpSec.Shared.Auditing;

/// <summary>
/// Evento de auditoria de aplicação em formato JSON de linha única, pensado para
/// ingestão pelo Wazuh (localfile log_format=json) e pelo CorpSOC.
/// Nunca inclua senhas, tokens ou conteúdo de documentos em <see cref="Details"/>.
/// </summary>
public sealed record AuditEvent
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public required string App { get; init; }
    /// <summary>"Secure" ou "Training".</summary>
    public required string Variant { get; init; }
    /// <summary>Ex.: auth.login.success, authz.denied, record.read, record.update, admin.role.change</summary>
    public required string Action { get; init; }
    public required string Outcome { get; init; }   // success | failure | denied
    public string? User { get; init; }
    public string? SourceIp { get; init; }
    public string? Resource { get; init; }
    public string? ResourceId { get; init; }
    public string? ScenarioId { get; init; }
    public string? CorrelationId { get; init; }
    public IReadOnlyDictionary<string, string>? Details { get; init; }

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public string ToJsonLine() => JsonSerializer.Serialize(this, Json);
}
