using System.IO;
using System.Text;
using System.Text.Json;
using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Desktop.Services;

public sealed class RuntimeEventDisplay
{
    public DateTimeOffset Timestamp { get; set; }
    public string EventType { get; set; } = string.Empty;
    public string Endpoint { get; set; } = string.Empty;
    public string Method { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
}

public sealed class RuntimeEventTailer : IDisposable
{
    private readonly string _reportDirectory;
    private readonly Timer _timer;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };
    private string? _currentPath;
    private long _position;

    public event Action<RuntimeEventDisplay>? EventReceived;

    public RuntimeEventTailer(string reportDirectory)
    {
        _reportDirectory = reportDirectory;
        _timer = new Timer(Poll, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
    }

    private void Poll(object? state)
    {
        try
        {
            var latest = Directory.Exists(_reportDirectory)
                ? Directory.EnumerateFiles(_reportDirectory, "runtime-events-*.jsonl")
                    .OrderByDescending(File.GetLastWriteTimeUtc)
                    .FirstOrDefault()
                : null;
            if (latest == null)
            {
                return;
            }

            if (!string.Equals(latest, _currentPath, StringComparison.OrdinalIgnoreCase))
            {
                _currentPath = latest;
                _position = 0;
            }

            using var stream = new FileStream(latest, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            stream.Seek(_position, SeekOrigin.Begin);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            while (!reader.EndOfStream)
            {
                var line = reader.ReadLine();
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                _position = stream.Position;
                try
                {
                    var envelope = JsonSerializer.Deserialize<RuntimeEventEnvelope>(line, JsonOptions);
                    if (envelope != null)
                    {
                        EventReceived?.Invoke(Map(envelope));
                    }
                }
                catch (JsonException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static RuntimeEventDisplay Map(RuntimeEventEnvelope envelope)
    {
        var display = new RuntimeEventDisplay
        {
            Timestamp = envelope.TimestampUtc,
            EventType = envelope.EventType,
            Method = envelope.EventType
        };
        if (envelope.Payload == null)
        {
            return display;
        }

        try
        {
            using var document = JsonDocument.Parse(envelope.Payload);
            var root = document.RootElement;
            if (root.TryGetProperty("endpoint", out var endpoint))
            {
                display.Endpoint = endpoint.GetString() ?? string.Empty;
            }

            if (root.TryGetProperty("method", out var method))
            {
                display.Method = method.GetString() ?? display.Method;
            }

            if (root.TryGetProperty("arguments", out var arguments))
            {
                display.Details = arguments.GetString() ?? string.Empty;
            }
            else if (root.TryGetProperty("reportPath", out var reportPath))
            {
                display.Details = reportPath.GetString() ?? string.Empty;
            }
            else if (root.TryGetProperty("error", out var error))
            {
                display.Details = error.GetString() ?? string.Empty;
            }
        }
        catch (JsonException)
        {
            display.Details = envelope.Payload;
        }

        return display;
    }

    public void Dispose() => _timer.Dispose();
}
