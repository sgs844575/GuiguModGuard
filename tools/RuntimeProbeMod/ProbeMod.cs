using MelonLoader;
using UnityEngine.Networking;

[assembly: MelonInfo(typeof(global::GuiguModGuard.RuntimeProbe.ProbeMod), "ModGuard Runtime Probe", "1.0.1", "Local Test")]
[assembly: MelonProcess("guigubahuang.exe")]
[assembly: MelonPriority(1000)]

namespace GuiguModGuard.RuntimeProbe;

public sealed class ProbeMod : MelonMod
{
    public override void OnApplicationStart()
    {
        MelonLogger.Msg("[RuntimeProbe] Sending harmless example.invalid request to verify ModGuard network hook.");
        var request = UnityWebRequest.Get("https://example.invalid/modguard-runtime-probe");
        request.SendWebRequest();
    }
}
