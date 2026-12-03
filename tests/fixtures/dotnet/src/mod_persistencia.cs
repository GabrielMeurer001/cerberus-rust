// Fixture inerte do CRB-0011: nunca chamado; o valor gravado aponta para um caminho inexistente.
using Microsoft.Win32;
public class ModPersistencia : BepInEx.BaseUnityPlugin
{
    static void NuncaChamado()
    {
        RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true);
        k.SetValue("ModExemplo", @"C:\exemplo-inexistente\nada.exe");
    }
}
