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

    private static readonly HashSet<string> NetworkMethodNames = new(StringComparer.Ordinal)
    {
        "Begin", "SendWebRequest", "Get", "Post", "Put", "Delete", "Head", "SendAsync", "GetAsync", "PostAsync", "PutAsync", "DeleteAsync",
        "PatchAsync", "DownloadString", "DownloadData", "DownloadFile", "UploadString", "UploadData",
        "UploadFile", "OpenRead", "GetResponse", "GetRequestStream", "Create", "GetStream", "Send",
        "Receive", "SendTo", "ReceiveFrom", "GetHostEntry", "GetHostAddresses", "Resolve",
        "BeginGetHostEntry", "BeginGetHostAddresses"
    };

    public static void Install(global::HarmonyLib.Harmony? harmony, HashSet<string> installed, bool networkHooks, bool processHooks,
        bool blockProcessStart, string eventPath)
    {
        if (harmony == null)
        {
            return;
        }

        _blockProcessStart = blockProcessStart;
        _eventPath = eventPath;
        foreach (var assembly in AppDomain.CurrentDomain.GetAssemblies())
        {
            Type[] types;
            try
            {
                types = assembly.GetTypes();
            }
            catch (ReflectionTypeLoadException ex)
            {
                types = ex.Types.Where(type => type != null).Cast<Type>().ToArray();
            }
            catch (Exception ex) when (ex is System.TypeLoadException or FileLoadException or BadImageFormatException)
            {
                continue;
            }

            foreach (var type in types)
            {
                foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.NonPublic |
                                                       BindingFlags.Instance | BindingFlags.Static |
                                                       BindingFlags.DeclaredOnly))
                {
                    if (method.IsGenericMethodDefinition || method.ContainsGenericParameters)
                    {
                        continue;
                    }

                    var isNetwork = networkHooks && IsNetworkMethod(type, method);
                    var isProcess = processHooks && type.FullName?.EndsWith(".Diagnostics.Process", StringComparison.Ordinal) == true &&
                                    method.Name == "Start";
                    if (!isNetwork && !isProcess)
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
                        var prefix = isProcess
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
                            kind = isProcess ? "process" : "network"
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

    private static bool IsNetworkMethod(Type type, MethodInfo method)
    {
        var name = type.FullName ?? string.Empty;
        var networkType = name.Contains("UnityEngine.Networking.UnityWebRequest", StringComparison.Ordinal) ||
                          name.Contains("System.Net.Http.HttpClient", StringComparison.Ordinal) ||
                          name.Contains("System.Net.WebClient", StringComparison.Ordinal) ||
                          name.Contains("System.Net.HttpWebRequest", StringComparison.Ordinal) ||
                          name.Contains("System.Net.WebRequest", StringComparison.Ordinal) ||
                          name.Contains("System.Net.Sockets.Socket", StringComparison.Ordinal) ||
                          name.Contains("System.Net.Sockets.TcpClient", StringComparison.Ordinal) ||
                          name.Contains("System.Net.Sockets.UdpClient", StringComparison.Ordinal) ||
                          name.Contains("System.Net.Dns", StringComparison.Ordinal);
        return networkType && NetworkMethodNames.Contains(method.Name);
    }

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
