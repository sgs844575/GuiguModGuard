using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json;

if (args.Length != 2)
{
    Console.Error.WriteLine("Usage: VerifyRuntimeMetadata <gameRoot> <runtimeDll>");
    return 2;
}

var gameRoot = Path.GetFullPath(args[0]);
var runtimeDll = Path.GetFullPath(args[1]);
var checks = new List<CheckResult>();

CheckAssembly(Path.Combine(gameRoot, "MelonLoader", "MelonLoader.dll"), metadata =>
{
    RequireType(metadata, "MelonLoader", "MelonBase");
    RequireMethods(metadata, "MelonLoader", "MelonBase",
        "OnPreSupportModule", "OnApplicationStart", "OnUpdate", "OnApplicationQuit");
    RequireMethods(metadata, "MelonLoader", "MelonMod", "OnSceneWasInitialized");
    RequireProperty(metadata, "MelonLoader", "MelonBase", "HarmonyInstance");
});

CheckAssembly(Path.Combine(gameRoot, "MelonLoader", "Managed", "UnityEngine.UnityWebRequestModule.dll"), metadata =>
{
    RequireMethods(metadata, "UnityEngine.Networking", "UnityWebRequest", "SendWebRequest", "Get", "Post", "Put");
});

CheckAssembly(Path.Combine(gameRoot, "MelonLoader", "Managed", "Il2CppSystem.dll"), metadata =>
{
    RequireType(metadata, "System.Net.Sockets", "Socket");
    RequireMethods(metadata, "System.Net.Sockets", "Socket", "Connect", "Send", "Receive");
});

CheckAssembly(Path.Combine(gameRoot, "MelonLoader", "Managed", "System.Net.Http.dll"), metadata =>
{
    RequireType(metadata, "System.Net.Http", "HttpClient");
    RequireMethods(metadata, "System.Net.Http", "HttpClient", "SendAsync", "GetAsync", "PostAsync");
});

CheckAssembly(runtimeDll, metadata =>
{
    var type = FindType(metadata, "GuiguModGuard.Runtime", "GuiguModGuardRuntime");
    if (type == null)
    {
        checks.Add(new CheckResult(false, "Runtime type exists", "GuiguModGuard.Runtime.GuiguModGuardRuntime not found"));
        return;
    }

    var definition = metadata.GetTypeDefinition(type.Value);
    var baseName = definition.BaseType.Kind == HandleKind.TypeReference
        ? metadata.GetString(metadata.GetTypeReference((TypeReferenceHandle)definition.BaseType).Name)
        : string.Empty;
    checks.Add(new CheckResult(baseName == "MelonMod", "Runtime inherits MelonMod", $"BaseType={baseName}"));

    var attributes = new List<string>();
    foreach (var handle in metadata.GetAssemblyDefinition().GetCustomAttributes())
    {
        var attribute = metadata.GetCustomAttribute(handle);
        if (attribute.Constructor.Kind == HandleKind.MemberReference)
        {
            var reference = metadata.GetMemberReference((MemberReferenceHandle)attribute.Constructor);
            if (reference.Parent.Kind == HandleKind.TypeReference)
            {
                attributes.Add(metadata.GetString(metadata.GetTypeReference((TypeReferenceHandle)reference.Parent).Name));
            }
        }
    }

    foreach (var required in new[] { "MelonInfoAttribute", "MelonProcessAttribute", "MelonPriorityAttribute" })
    {
        checks.Add(new CheckResult(attributes.Contains(required), $"Assembly attribute {required}",
            string.Join(", ", attributes)));
    }
});

var failed = checks.Where(check => !check.Passed).ToArray();
Console.WriteLine(JsonSerializer.Serialize(new
{
    runtimeDll,
    checks,
    passed = failed.Length == 0
}, new JsonSerializerOptions { WriteIndented = true }));
return failed.Length == 0 ? 0 : 1;

void CheckAssembly(string path, Action<MetadataReader> inspect)
{
    if (!File.Exists(path))
    {
        checks.Add(new CheckResult(false, $"Assembly exists: {path}", "File not found"));
        return;
    }

    try
    {
        using var stream = File.OpenRead(path);
        using var pe = new PEReader(stream);
        if (!pe.HasMetadata)
        {
            checks.Add(new CheckResult(false, $"Metadata exists: {path}", "No CLI metadata"));
            return;
        }

        inspect(pe.GetMetadataReader());
    }
    catch (Exception ex) when (ex is BadImageFormatException or IOException)
    {
        checks.Add(new CheckResult(false, $"Read metadata: {path}", ex.Message));
    }
}

TypeDefinitionHandle? FindType(MetadataReader metadata, string ns, string name)
{
    foreach (var handle in metadata.TypeDefinitions)
    {
        var type = metadata.GetTypeDefinition(handle);
        var typeNamespace = metadata.GetString(type.Namespace);
        if (typeNamespace == ns || typeNamespace.EndsWith(ns, StringComparison.Ordinal))
        {
            if (metadata.GetString(type.Name) == name)
            {
                return handle;
            }
        }
    }

    return null;
}

void RequireType(MetadataReader metadata, string ns, string name)
{
    var found = FindType(metadata, ns, name) != null;
    checks.Add(new CheckResult(found, $"Type {ns}.{name}", found ? "Found" : "Not found"));
}

void RequireMethods(MetadataReader metadata, string ns, string typeName, params string[] requiredMethods)
{
    var handle = FindType(metadata, ns, typeName);
    if (handle == null)
    {
        checks.Add(new CheckResult(false, $"Methods on {ns}.{typeName}", "Type not found"));
        return;
    }

    var type = metadata.GetTypeDefinition(handle.Value);
    var methods = type.GetMethods().Select(methodHandle => metadata.GetString(metadata.GetMethodDefinition(methodHandle).Name))
        .ToHashSet(StringComparer.Ordinal);
    foreach (var required in requiredMethods)
    {
        checks.Add(new CheckResult(methods.Contains(required), $"Method {ns}.{typeName}.{required}",
            methods.Contains(required) ? "Found" : "Not found"));
    }
}

void RequireProperty(MetadataReader metadata, string ns, string typeName, string propertyName)
{
    var handle = FindType(metadata, ns, typeName);
    if (handle == null)
    {
        checks.Add(new CheckResult(false, $"Property {ns}.{typeName}.{propertyName}", "Type not found"));
        return;
    }

    var type = metadata.GetTypeDefinition(handle.Value);
    var found = type.GetProperties().Any(propertyHandle =>
        metadata.GetString(metadata.GetPropertyDefinition(propertyHandle).Name) == propertyName);
    checks.Add(new CheckResult(found, $"Property {ns}.{typeName}.{propertyName}", found ? "Found" : "Not found"));
}

sealed record CheckResult(bool Passed, string Name, string Detail);
