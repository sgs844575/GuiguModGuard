using System.Diagnostics;
using System.Text.Json;
using GuiguModGuard.Core.Models;
using GuiguModGuard.Core.Reporting;

namespace GuiguModGuard.Runtime;

internal static class RuntimeEventWriter
{
    private static readonly Queue<RuntimeEventEnvelope> Queue = new();
    private static readonly object Sync = new();
    private static readonly Dictionary<string, string> Paths = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Timer Timer = new(Flush, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));

    public static void Write(string path, string eventType, object? payload)
    {
        var sessionId = Path.GetFileNameWithoutExtension(path);
        var item = new RuntimeEventEnvelope
        {
            SessionId = sessionId,
            EventType = eventType,
            ProcessId = Process.GetCurrentProcess().Id,
            Payload = payload == null ? null : JsonSerializer.Serialize(payload, ReportStore.JsonOptions)
        };

        lock (Sync)
        {
            Paths[sessionId] = path;
            Queue.Enqueue(item);
            if (Queue.Count > 5000)
            {
                FlushLocked();
            }
        }
    }

    public static void FlushNow()
    {
        lock (Sync)
        {
            FlushLocked();
        }
    }

    private static void Flush(object? state)
    {
        lock (Sync)
        {
            FlushLocked();
        }
    }

    private static void FlushLocked()
    {
        while (Queue.Count > 0)
        {
            var item = Queue.Peek();
            if (!Paths.TryGetValue(item.SessionId, out var path))
            {
                Queue.Dequeue();
                continue;
            }

            try
            {
                ReportStore.AppendEvent(path, item);
                Queue.Dequeue();
            }
            catch
            {
                return;
            }
        }
    }
}
