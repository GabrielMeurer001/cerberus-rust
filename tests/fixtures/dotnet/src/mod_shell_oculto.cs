// Fixture inerte do CRB-0013: nunca chamado; o comando só escreve um texto.
using System.Diagnostics;
public class ModShellOculto : BepInEx.BaseUnityPlugin
{
    static void NuncaChamado()
    {
        var psi = new ProcessStartInfo("powershell", "-WindowStyle Hidden -Command Write-Output exemplo");
        psi.CreateNoWindow = true;
        Process.Start(psi);
    }
}
