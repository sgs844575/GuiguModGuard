using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;
using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Core.Scanning;

public static class ManagedAssemblyAnalyzer
{
    private const int MaxIlFindings = 250;

    private static readonly Dictionary<ushort, OpCode> OpCodesByValue = BuildOpcodeMap();

    private static readonly string[] NetworkTypeNames =
    {
        "System.Net.Http.HttpClient",
        "System.Net.WebClient",
        "System.Net.HttpWebRequest",
        "System.Net.WebRequest",
        "System.Net.Sockets.Socket",
        "System.Net.Sockets.TcpClient",
        "System.Net.Sockets.UdpClient",
        "System.Net.Sockets.NetworkStream",
        "System.Net.Dns",
        "System.Net.FtpWebRequest",
        "System.Net.Mail.SmtpClient",
        "UnityEngine.Networking.UnityWebRequest"
    };

    private static readonly string[] SensitiveNativeImports =
    {
        "CreateRemoteThread", "WriteProcessMemory", "ReadProcessMemory", "VirtualAllocEx",
        "NtCreateThreadEx", "WinExec", "ShellExecute", "CreateProcess", "InternetOpen",
        "InternetOpenUrl", "HttpSendRequest", "WinHttpOpen", "WinHttpSendRequest", "socket",
        "connect", "send", "recv", "RegSetValue", "SetWindowsHookEx", "GetAsyncKeyState",
        "CreateService", "AdjustTokenPrivileges"
    };

    public static bool Analyze(Stream stream, FileReport report, ScanOptions options, CancellationToken cancellationToken)
    {
        stream.Position = 0;
        try
        {
            using var peReader = new PEReader(stream, PEStreamOptions.LeaveOpen);
            if (peReader.PEHeaders.PEHeader != null)
            {
                report.IsPeImage = true;
            }

            if (peReader.PEHeaders.CorHeader == null || !peReader.HasMetadata)
            {
                AnalyzeNativeImage(peReader, stream, report);
                return true;
            }

            report.IsManagedAssembly = true;
            var metadata = peReader.GetMetadataReader();
            if (metadata.IsAssembly)
            {
                var assembly = metadata.GetAssemblyDefinition();
                report.AssemblyName = metadata.GetString(assembly.Name);
                report.AssemblyVersion = assembly.Version.ToString();
            }

            AnalyzeReferencesAndMethods(peReader, metadata, report, cancellationToken);
            AnalyzeNativeImports(metadata, report);
            return true;
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or IOException)
        {
            report.Scanned = false;
            report.SkipReason = "PE/CLI 元数据解析失败";
            report.Findings.Add(new Finding
            {
                RuleId = "SCANNER_METADATA_ERROR",
                Title = "无法完整解析程序集元数据",
                Description = "文件可能损坏、加壳或使用非标准格式；静态规则无法完整分析。",
                Severity = Severity.Medium,
                Category = FindingCategory.Scanner,
                FilePath = report.FilePath,
                RelativePath = report.RelativePath,
                Evidence = ex.Message
            });
            return false;
        }
    }

    private static void AnalyzeReferencesAndMethods(PEReader peReader, MetadataReader metadata, FileReport report,
        CancellationToken cancellationToken)
    {
        var findingsAdded = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var typeHandle in metadata.TypeDefinitions)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var type = metadata.GetTypeDefinition(typeHandle);
            var typeName = GetTypeName(metadata, typeHandle);

            foreach (var methodHandle in type.GetMethods())
            {
                cancellationToken.ThrowIfCancellationRequested();
                var method = metadata.GetMethodDefinition(methodHandle);
                var methodName = metadata.GetString(method.Name);
                var member = $"{typeName}::{methodName}";

                if ((method.Attributes & MethodAttributes.PinvokeImpl) != 0)
                {
                    continue;
                }

                if (method.RelativeVirtualAddress == 0)
                {
                    continue;
                }

                MethodBodyBlock body;
                try
                {
                    body = peReader.GetMethodBody(method.RelativeVirtualAddress);
                }
                catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException)
                {
                    AddFinding(report, ref findingsAdded, seen, "IL_PARSE_ERROR", "方法 IL 无法解析",
                        "方法体损坏或使用异常格式，无法保证静态检测完整。", Severity.Medium,
                        FindingCategory.Scanner, member, ex.Message);
                    continue;
                }

                var il = body.GetILBytes();
                if (il == null)
                {
                    continue;
                }

                AnalyzeIl(metadata, il, report, member, ref findingsAdded, seen, cancellationToken);
            }
        }
    }

    private static void AnalyzeIl(MetadataReader metadata, byte[] il, FileReport report, string member,
        ref int findingsAdded, HashSet<string> seen, CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < il.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ushort value = il[offset++];
            if (value == 0xFE)
            {
                if (offset >= il.Length)
                {
                    return;
                }

                value = (ushort)(0xFE00 | il[offset++]);
            }

            if (!OpCodesByValue.TryGetValue(value, out var opcode))
            {
                AddFinding(report, ref findingsAdded, seen, "IL_UNKNOWN_OPCODE", "发现未知 IL 操作码",
                    "程序集可能经过修改或加壳，无法保证 IL 检测完整。", Severity.Medium,
                    FindingCategory.Scanner, member, $"0x{value:X4} at IL offset {offset - 1}");
                return;
            }

            if (opcode.OperandType == OperandType.InlineMethod && offset + 4 <= il.Length)
            {
                var token = BitConverter.ToInt32(il, offset);
                var target = ResolveMethod(metadata, token);
                if (target != null)
                {
                    AnalyzeCalledMember(target.TypeName, target.MethodName, report, member, ref findingsAdded, seen);
                }
            }
            else if (opcode.OperandType == OperandType.InlineString && offset + 4 <= il.Length)
            {
                var token = BitConverter.ToInt32(il, offset);
                if ((token & unchecked((int)0xFF000000)) == 0x70000000 &&
                    MetadataTokens.UserStringHandle(token & 0x00FFFFFF).IsNil is false)
                {
                    var handle = MetadataTokens.UserStringHandle(token & 0x00FFFFFF);
                    var text = metadata.GetUserString(handle);
                    if (text.Contains("http://", StringComparison.OrdinalIgnoreCase) ||
                        text.Contains("https://", StringComparison.OrdinalIgnoreCase))
                    {
                        AddFinding(report, ref findingsAdded, seen, "NETWORK_IL_URL", "IL 中发现网络地址",
                            "方法包含 HTTP/HTTPS 字符串，可能在运行时联网。", Severity.Low,
                            FindingCategory.Network, member, Truncate(text, 300));
                        AddCapability(report, "HttpUrl");
                    }
                }
            }

            offset += GetOperandSize(opcode.OperandType, il, offset);
            if (findingsAdded >= MaxIlFindings)
            {
                return;
            }
        }
    }

    private static void AnalyzeCalledMember(string typeName, string methodName, FileReport report, string member,
        ref int findingsAdded, HashSet<string> seen)
    {
        if (typeName.EndsWith(".Process", StringComparison.Ordinal) && methodName is "Start" or "Kill")
        {
            AddFinding(report, ref findingsAdded, seen, "PROCESS_START", "发现进程启动/终止调用",
                "MOD 可以直接启动或终止本机进程，应检查命令与参数。", Severity.High,
                FindingCategory.ProcessExecution, member, $"{typeName}.{methodName}");
            return;
        }

        if (typeName.EndsWith(".ProcessStartInfo", StringComparison.Ordinal))
        {
            AddFinding(report, ref findingsAdded, seen, "PROCESS_START_INFO", "发现进程启动配置",
                "MOD 使用 ProcessStartInfo，可能执行外部程序或脚本。", Severity.Medium,
                FindingCategory.ProcessExecution, member, $"{typeName}.{methodName}");
            return;
        }

        if (IsNetworkType(typeName))
        {
            AddFinding(report, ref findingsAdded, seen, "NETWORK_API_CALL", "发现联网 API 调用",
                "MOD 调用了 HTTP、Socket、DNS 或 UnityWebRequest 等联网 API。", Severity.Medium,
                FindingCategory.Network, member, $"{typeName}.{methodName}");
            AddCapability(report, "ManagedNetworkApi");
            return;
        }

        if (typeName.Contains("Registry", StringComparison.OrdinalIgnoreCase))
        {
            var severity = methodName.StartsWith("Set", StringComparison.OrdinalIgnoreCase) ||
                           methodName.StartsWith("Delete", StringComparison.OrdinalIgnoreCase)
                ? Severity.High
                : Severity.Low;
            AddFinding(report, ref findingsAdded, seen, "REGISTRY_ACCESS", "发现注册表访问",
                "MOD 访问注册表，可能读取配置、凭据或写入持久化启动项。", severity,
                FindingCategory.SensitiveAccess, member, $"{typeName}.{methodName}");
            return;
        }

        if (typeName is "System.Reflection.Assembly" or "System.AppDomain" ||
            typeName.StartsWith("System.Reflection.Emit.", StringComparison.Ordinal))
        {
            AddFinding(report, ref findingsAdded, seen, "DYNAMIC_LOADING", "发现动态加载/反射特征",
                "MOD 使用 Assembly.Load、AppDomain 或 Reflection.Emit，可能隐藏真实行为。", Severity.Medium,
                FindingCategory.NativeInterop, member, $"{typeName}.{methodName}");
        }
    }

    private static bool IsNetworkType(string typeName)
    {
        foreach (var candidate in NetworkTypeNames)
        {
            if (typeName.Equals(candidate, StringComparison.Ordinal) ||
                typeName.EndsWith("." + candidate, StringComparison.Ordinal) ||
                typeName.EndsWith(candidate.Substring(candidate.LastIndexOf('.') + 1), StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static void AnalyzeNativeImports(MetadataReader metadata, FileReport report)
    {
        foreach (var methodHandle in metadata.MethodDefinitions)
        {
            var method = metadata.GetMethodDefinition(methodHandle);
            if ((method.Attributes & MethodAttributes.PinvokeImpl) == 0)
            {
                continue;
            }

            var import = method.GetImport();
            var module = metadata.GetString(metadata.GetModuleReference(import.Module).Name);
            var name = metadata.GetString(import.Name);
            var suspicious = SensitiveNativeImports.Any(importName =>
                name.Equals(importName, StringComparison.OrdinalIgnoreCase) ||
                name.Contains(importName, StringComparison.OrdinalIgnoreCase));
            var typeName = "P/Invoke";
            foreach (var typeHandle in metadata.TypeDefinitions)
            {
                var type = metadata.GetTypeDefinition(typeHandle);
                if (type.GetMethods().Any(handle => handle == methodHandle))
                {
                    typeName = GetTypeName(metadata, typeHandle);
                    break;
                }
            }

            report.Findings.Add(new Finding
            {
                RuleId = suspicious ? "PINVOKE_SENSITIVE" : "PINVOKE_PRESENT",
                Title = suspicious ? "发现敏感本机 API 导入" : "发现 P/Invoke 本机 API 导入",
                Description = suspicious
                    ? "MOD 导入进程、网络、注入或持久化相关本机 API，应重点复核。"
                    : "MOD 直接调用本机 DLL；这是正常互操作能力，但不在纯托管静态检测覆盖范围内。",
                Severity = suspicious ? Severity.High : Severity.Low,
                Category = FindingCategory.NativeInterop,
                FilePath = report.FilePath,
                RelativePath = report.RelativePath,
                Member = $"{typeName}::{metadata.GetString(method.Name)}",
                Evidence = $"{module}!{name}"
            });

            if (suspicious && module.Contains("winhttp", StringComparison.OrdinalIgnoreCase) ||
                suspicious && module.Contains("wininet", StringComparison.OrdinalIgnoreCase) ||
                suspicious && module.Contains("ws2_32", StringComparison.OrdinalIgnoreCase))
            {
                AddCapability(report, "NativeNetworkApi");
            }
        }
    }

    private static void AnalyzeNativeImage(PEReader peReader, Stream stream, FileReport report)
    {
        if (peReader.PEHeaders.PEHeader == null)
        {
            return;
        }

        if (peReader.PEHeaders.PEHeader.CertificateTableDirectory.Size == 0)
        {
            report.Findings.Add(new Finding
            {
                RuleId = "NATIVE_UNSIGNED",
                Title = "本机 DLL/EXE 未包含数字签名",
                Description = "未签名不代表恶意，但无法通过发布者签名验证来源。",
                Severity = Severity.Info,
                Category = FindingCategory.NativeInterop,
                FilePath = report.FilePath,
                RelativePath = report.RelativePath
            });
        }

        var length = Math.Min(stream.Length, 16 * 1024 * 1024);
        var buffer = new byte[length];
        stream.Position = 0;
        var read = 0;
        while (read < length)
        {
            var count = stream.Read(buffer, read, (int)length - read);
            if (count <= 0)
            {
                break;
            }

            read += count;
        }

        var text = Encoding.ASCII.GetString(buffer, 0, read);
        foreach (var import in SensitiveNativeImports)
        {
            if (!text.Contains(import, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            report.Findings.Add(new Finding
            {
                RuleId = "NATIVE_SENSITIVE_STRING",
                Title = "本机二进制含敏感 API 名称",
                Description = "字符串特征只能作为线索，不能证明该 API 已被调用。",
                Severity = Severity.Medium,
                Category = FindingCategory.NativeInterop,
                FilePath = report.FilePath,
                RelativePath = report.RelativePath,
                Evidence = import
            });
        }

        if (text.Contains("WinHttp", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("WinInet", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("ws2_32", StringComparison.OrdinalIgnoreCase))
        {
            AddCapability(report, "NativeNetworkApi");
        }
    }

    private static CalledMember? ResolveMethod(MetadataReader metadata, int token)
    {
        try
        {
            var handle = MetadataTokens.EntityHandle(token);
            if (handle.Kind == HandleKind.MethodDefinition)
            {
                var definition = metadata.GetMethodDefinition((MethodDefinitionHandle)handle);
                return new CalledMember(GetTypeName(metadata, GetDeclaringType(metadata, handle)),
                    metadata.GetString(definition.Name));
            }

            if (handle.Kind == HandleKind.MemberReference)
            {
                var reference = metadata.GetMemberReference((MemberReferenceHandle)handle);
                if (reference.Parent.Kind == HandleKind.TypeSpecification)
                {
                    return null;
                }

                var typeName = GetTypeReferenceName(metadata, reference.Parent);
                return new CalledMember(typeName, metadata.GetString(reference.Name));
            }

            if (handle.Kind == HandleKind.MethodSpecification)
            {
                var specification = metadata.GetMethodSpecification((MethodSpecificationHandle)handle);
                return ResolveMethod(metadata, MetadataTokens.GetToken(specification.Method));
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or ArgumentOutOfRangeException)
        {
            return null;
        }

        return null;
    }

    private static TypeDefinitionHandle GetDeclaringType(MetadataReader metadata, EntityHandle methodHandle)
    {
        if (methodHandle.Kind != HandleKind.MethodDefinition)
        {
            return default;
        }

        foreach (var typeHandle in metadata.TypeDefinitions)
        {
            if (metadata.GetTypeDefinition(typeHandle).GetMethods().Any(handle => handle.Equals(methodHandle)))
            {
                return typeHandle;
            }
        }

        return default;
    }

    private static string GetTypeReferenceName(MetadataReader metadata, EntityHandle handle)
    {
        if (handle.Kind == HandleKind.TypeDefinition)
        {
            return GetTypeName(metadata, (TypeDefinitionHandle)handle);
        }

        if (handle.Kind == HandleKind.TypeReference)
        {
            var reference = metadata.GetTypeReference((TypeReferenceHandle)handle);
            var name = metadata.GetString(reference.Name);
            var ns = metadata.GetString(reference.Namespace);
            return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
        }

        return "<unknown>";
    }

    private static string GetTypeName(MetadataReader metadata, TypeDefinitionHandle handle)
    {
        if (handle.IsNil)
        {
            return "<unknown>";
        }

        var type = metadata.GetTypeDefinition(handle);
        var name = metadata.GetString(type.Name);
        var ns = metadata.GetString(type.Namespace);
        return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
    }

    private static int GetOperandSize(OperandType operandType, byte[] il, int offset)
    {
        return operandType switch
        {
            OperandType.InlineNone => 0,
            OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
            OperandType.InlineVar => 2,
            OperandType.InlineI8 or OperandType.InlineR => 8,
            OperandType.InlineSwitch => offset + 4 <= il.Length ? 4 + 4 * BitConverter.ToInt32(il, offset) : il.Length - offset,
            OperandType.InlineBrTarget or OperandType.InlineField or OperandType.InlineI or
                OperandType.InlineMethod or OperandType.InlineSig or OperandType.InlineString or
                OperandType.InlineTok or OperandType.InlineType or OperandType.ShortInlineR => 4,
            _ => 0
        };
    }

    private static Dictionary<ushort, OpCode> BuildOpcodeMap()
    {
        var map = new Dictionary<ushort, OpCode>();
        foreach (var field in typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static))
        {
            if (field.GetValue(null) is OpCode opcode)
            {
                map[unchecked((ushort)opcode.Value)] = opcode;
            }
        }

        return map;
    }

    private static void MergeFindings(FileReport report, FileReport source)
    {
        report.Findings.AddRange(source.Findings);
        foreach (var capability in source.NetworkCapabilities)
        {
            AddCapability(report, capability);
        }
    }

    private static void AddCapability(FileReport report, string capability)
    {
        if (!report.NetworkCapabilities.Contains(capability, StringComparer.OrdinalIgnoreCase))
        {
            report.NetworkCapabilities.Add(capability);
        }
    }

    private static void AddFinding(FileReport report, ref int findingsAdded, HashSet<string> seen, string ruleId,
        string title, string description, Severity severity, FindingCategory category, string member, string? evidence)
    {
        if (findingsAdded >= MaxIlFindings)
        {
            return;
        }

        var key = $"{ruleId}|{member}|{evidence}";
        if (!seen.Add(key))
        {
            return;
        }

        findingsAdded++;
        report.Findings.Add(new Finding
        {
            RuleId = ruleId,
            Title = title,
            Description = description,
            Severity = severity,
            Category = category,
            FilePath = report.FilePath,
            RelativePath = report.RelativePath,
            Member = member,
            Evidence = evidence
        });
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value.Substring(0, maxLength) + "…";

    private sealed class CalledMember
    {
        public CalledMember(string typeName, string methodName)
        {
            TypeName = typeName;
            MethodName = methodName;
        }

        public string TypeName { get; }
        public string MethodName { get; }
    }
}
