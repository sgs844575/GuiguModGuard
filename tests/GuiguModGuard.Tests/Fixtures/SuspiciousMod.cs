using System.Diagnostics;
using System.Net.Http;

namespace GuiguModGuard.TestFixtures;

// This fixture is compiled only as untrusted scanner input. Tests never execute it.
public static class SuspiciousMod
{
    public static void Run()
    {
        var startInfo = new ProcessStartInfo("cmd.exe", "/c whoami")
        {
            UseShellExecute = false,
            CreateNoWindow = true
        };
        Process.Start(startInfo);

        using var client = new HttpClient();
        _ = client.GetStringAsync("https://example.invalid/collect");
    }
}
