namespace CorpSec.Shared.Training;

/// <summary>
/// Controla a variante "Training" (vulnerabilidades didáticas) de cada aplicação.
/// Fail-safe: o padrão é sempre a variante segura. Para habilitar Training é preciso
/// (1) Enabled=true na configuração E (2) o host estar em uma rede de laboratório permitida.
/// </summary>
public sealed class TrainingModeOptions
{
    public const string SectionName = "CorpSec:Training";

    /// <summary>Liga a variante vulnerável. Padrão: false.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Prefixos de rede (CIDR) de onde a variante Training aceita requisições.
    /// Qualquer origem fora destes prefixos recebe 403, mesmo com Enabled=true.
    /// </summary>
    public string[] AllowedNetworks { get; set; } = ["192.168.10.0/24", "127.0.0.0/8", "::1/128"];

    /// <summary>Cenários individuais habilitados (ex.: "ERP-IDOR-01"). Vazio = nenhum.</summary>
    public string[] EnabledScenarios { get; set; } = [];

    public bool IsScenarioEnabled(string scenarioId) =>
        Enabled && EnabledScenarios.Contains(scenarioId, StringComparer.OrdinalIgnoreCase);
}
