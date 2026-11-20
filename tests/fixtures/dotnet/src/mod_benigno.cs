// Negativo do T-YARA-04: mod comum que consulta atualização, abre a página no navegador e grava
// configuração. Padrão legítimo frequente em mods BepInEx.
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
    }
}
