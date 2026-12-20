using System.Reflection;
using System.Text.RegularExpressions;
using HarmonyLib;
using MelonLoader;

namespace GuiguModGuard.Runtime;

internal static class NetworkInstrumentation
{
    private static readonly Regex EndpointRegex = new(
        @"(?:https?://[^\s""']+|\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?\b|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|io|gg|xyz|top|ru|tk|me|cc|vip)\b)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private sealed class TargetSpec
    {
        public TargetSpec(string typeName, string[] methods, bool isProcess = false)
        {
            TypeName = typeName;
            Methods = methods;
            IsProcess = isProcess;
        }

        public string TypeName { get; }
        public string[] Methods { get; }
        public bool IsProcess { get; }
    }

    private static readonly TargetSpec[] Targets =
    {
        new("UnityEngine.Networking.UnityWebRequest",
            new[] { "Begin", "SendWebRequest", "Get", "Post", "Put", "Delete", "Head" }),
        new("System.Net.Http.HttpClient",
            new[] { "SendAsync", "GetAsync", "PostAsync", "PutAsync", "DeleteAsync", "PatchAsync" }),
        new("System.Net.WebClient",
            new[] { "DownloadString", "DownloadData", "DownloadFile", "UploadString", "UploadData", "UploadFile", "OpenRead" }),
        new("System.Net.HttpWebRequest", new[] { "GetRequestStream", "GetResponse" }),
        new("System.Net.WebRequest", new[] { "Create", "GetRequestStream", "GetResponse" }),
        new("System.Net.Sockets.Socket", new[] { "Send", "Receive", "SendTo", "ReceiveFrom", "SendAsync" }),
        new("System.Net.Sockets.TcpClient", new[] { "GetStream" }),
        new("System.Net.Sockets.UdpClient", new[] { "Send", "Receive", "SendAsync" }),
        new("System.Net.Dns",
            new[] { "GetHostEntry", "GetHostAddresses", "Resolve", "BeginGetHostEntry", "BeginGetHostAddresses" }),
        new("System.Diagnostics.Process", new[] { "Start" }, true)
    };

    public static void Install(global::HarmonyLib.Harmony? harmony, HashSet<string> installed, bool networkHooks, bool processHooks,
        bool blockProcessStart, string eventPath)
    {
        if (harmony == null || (!networkHooks && !processHooks))
        {
            return;
        }

        _blockProcessStart = blockProcessStart;
        _eventPath = eventPath;
        // Avoid GetTypes()/GetMethods() across every loaded assembly. Some IL2CPP interop
        // types can crash Mono during broad reflection when other MODs are present.
        foreach (var assembly in AppDomain.CurrentDomain.GetAssemblies())
        {
            foreach (var target in Targets)
            {
                if (target.IsProcess ? !processHooks : !networkHooks)
                {
                    continue;
                }

                Type? type;
                try
                {
                    type = assembly.GetType(target.TypeName, throwOnError: false);
                }
                catch (Exception ex) when (ex is System.TypeLoadException or FileLoadException or BadImageFormatException)
                {
                    continue;
                }

                if (type == null)
                {
                    continue;
                }

                var methods = type.GetMethods(BindingFlags.Public | BindingFlags.NonPublic |
                                               BindingFlags.Instance | BindingFlags.Static |
                                               BindingFlags.DeclaredOnly);
                foreach (var method in methods)
                {
                    if (!target.Methods.Contains(method.Name) ||
                        method.IsGenericMethodDefinition || method.ContainsGenericParameters)
                    {
                        continue;
                    }

                    var key = $"{assembly.FullName}|{method.MetadataToken}|{method.Name}";
                    if (!installed.Add(key))
                    {
                        continue;
                    }

                    try
                    {
                        var prefix = target.IsProcess
                            ? new HarmonyMethod(typeof(NetworkInstrumentation).GetMethod(nameof(ProcessStartPrefix),
                                BindingFlags.NonPublic | BindingFlags.Static))
                            : new HarmonyMethod(typeof(NetworkInstrumentation).GetMethod(
                                method.IsStatic ? nameof(NetworkStaticPrefix) : nameof(NetworkInstancePrefix),
                                BindingFlags.NonPublic | BindingFlags.Static));
                        harmony.Patch(method, prefix: prefix);
                        RuntimeEventWriter.Write(eventPath, "hook_installed", new
                        {
                            type = type.FullName,
                            method = method.Name,
                            kind = target.IsProcess ? "process" : "network"
                        });
                    }
                    catch (Exception ex)
                    {
                        installed.Remove(key);
                        MelonLogger.Warning($"[ModGuard] 无法钩住 {type.FullName}.{method.Name}：{ex.Message}");
                    }
                }
            }
        }

    }

    private static bool _blockProcessStart;
    private static string _eventPath = string.Empty;

    private static void NetworkStaticPrefix(object[] __args, MethodBase __originalMethod)
    {
        NetworkPrefixCore(__args, null, __originalMethod);
    }

    private static void NetworkInstancePrefix(object[] __args, object __instance, MethodBase __originalMethod)
    {
        NetworkPrefixCore(__args, __instance, __originalMethod);
    }

    private static void NetworkPrefixCore(object[] __args, object? __instance, MethodBase __originalMethod)
    {
        try
        {
            var endpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var argument in __args)
            {
                CollectEndpoint(argument, endpoints);
            }

            CollectEndpoint(__instance, endpoints);
            if (endpoints.Count == 0)
            {
                return;
            }

            foreach (var endpoint in endpoints)
            {
                RuntimeEventWriter.Write(_eventPath, "network_api", new
                {
                    endpoint,
                    method = $"{__originalMethod.DeclaringType?.FullName}.{__originalMethod.Name}",
                    arguments = Truncate(string.Join(" | ", __args.Select(SafeToString)), 1200)
                });
            }
        }
        catch
        {
            // Instrumentation must never crash the game because a MOD passes an unusual argument.
        }
    }

    private static bool ProcessStartPrefix(object[] __args, MethodBase __originalMethod)
    {
        try
        {
            var details = Truncate(string.Join(" | ", __args.Select(SafeToString)), 1600);
            RuntimeEventWriter.Write(_eventPath, "process_start", new
            {
                method = $"{__originalMethod.DeclaringType?.FullName}.{__originalMethod.Name}",
                arguments = details
            });
            if (_blockProcessStart)
            {
                MelonLogger.Error($"[ModGuard] 已阻止进程启动：{details}");
                return false;
            }

            MelonLogger.Warning($"[ModGuard] 检测到进程启动调用：{details}");
            return true;
        }
        catch
        {
            return true;
        }
    }

    private static void CollectEndpoint(object? value, HashSet<string> endpoints)
    {
        if (value == null)
        {
            return;
        }

        if (value is string text)
        {
            foreach (Match match in EndpointRegex.Matches(text))
            {
                endpoints.Add(match.Value);
            }

            return;
        }

        if (value is Uri uri)
        {
            endpoints.Add(uri.ToString());
            return;
        }

        var type = value.GetType();
        if (type.FullName?.Contains("EndPoint", StringComparison.Ordinal) == true)
        {
            endpoints.Add(value.ToString() ?? string.Empty);
            return;
        }

        foreach (var propertyName in new[] { "RequestUri", "uri", "Address", "RemoteEndPoint", "HostName" })
        {
            try
            {
                var property = type.GetProperty(propertyName, BindingFlags.Public | BindingFlags.Instance);
                if (property?.CanRead == true)
                {
                    CollectEndpoint(property.GetValue(value), endpoints);
                }
            }
            catch
            {
                // A property getter may be IL2CPP interop; ignore it if unavailable.
            }
        }
    }

    private static string SafeToString(object? value)
    {
        if (value == null)
        {
            return "null";
        }

        if (value is string || value is Uri || value.GetType().IsPrimitive || value is decimal || value is DateTime ||
            value is DateTimeOffset || value is Guid || value is TimeSpan)
        {
            try
            {
                return value.ToString() ?? "null";
            }
            catch
            {
                return $"<{value.GetType().FullName}>";
            }
        }

        return $"<{value.GetType().FullName}>";
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value.Substring(0, maxLength) + "…";
}
