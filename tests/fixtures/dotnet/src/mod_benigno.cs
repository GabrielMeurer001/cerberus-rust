// Negativo do T-YARA-04: mod comum que consulta atualização, abre a página no navegador e grava
// configuração. Padrão legítimo frequente em mods BepInEx. Também baixa bytes e inicia um
// executável auxiliar do próprio pacote, sem URL, como o XUnity.AutoTranslator (H5).
using System.Diagnostics;
using System.IO;
using System.Net;
public class ModBenigno : BepInEx.BaseUnityPlugin
{
    static void NuncaChamado()
    {
        string versao = new WebClient().DownloadString("https://exemplo.invalid/versao.txt");
        if (versao.Length > 0) Process.Start("https://exemplo.invalid/pagina-do-mod");
        File.WriteAllText(Path.Combine("BepInEx", "config", "exemplo.cfg"), versao);
        byte[] traducao = new WebClient().DownloadData("https://exemplo.invalid/traducao");
        Process.Start(new ProcessStartInfo(Path.Combine("plugins", "Ajudante.exe"), traducao.Length.ToString()));
    }
}
