namespace CorpSOC.Web.Services;

public sealed class FirewallLogOptions
{
    public const string SectionName = "CorpSOC:Firewall";

    /// <summary>
    /// Caminho do arquivo pfirewall.log do Windows Defender Firewall.
    /// Pode ser sobrescrito via appsettings.json ou variavel de ambiente CorpSOC__Firewall__LogFilePath.
    /// </summary>
    public string LogFilePath { get; set; } = @"C:\Windows\System32\LogFiles\Firewall\pfirewall.log";

    /// <summary>Numero maximo de linhas recentes carregadas em memoria.</summary>
    public int MaxEntries { get; set; } = 5000;

    /// <summary>
    /// Limiar de portas distintas bloqueadas por um mesmo IP para gerar alerta T1046 (Port Scan).
    /// </summary>
    public int PortScanDistinctPortsThreshold { get; set; } = 10;
}
