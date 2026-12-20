using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using GuiguModGuard.Core.Models;
using GuiguModGuard.Desktop.Services;
using Xunit;

namespace GuiguModGuard.Tests;

public class ProcessNetworkMonitorTests
{
    [Fact]
    public async Task Monitor_ObservesLocalIpv4TcpConnectionForCurrentProcess()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var observations = new ConcurrentQueue<NetworkObservation>();
        using var monitor = new ProcessNetworkMonitor(observations.Enqueue);
        monitor.Start(Environment.ProcessId);

        try
        {
            var acceptTask = listener.AcceptTcpClientAsync();
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port);
            using var server = await acceptTask.WaitAsync(TimeSpan.FromSeconds(5));

            NetworkObservation? observed = null;
            var deadline = DateTimeOffset.UtcNow.AddSeconds(8);
            while (DateTimeOffset.UtcNow < deadline && observed == null)
            {
                observed = observations.FirstOrDefault(item =>
                    item.Method == "TCP_ESTABLISHED" &&
                    (item.Endpoint?.EndsWith($":{port}", StringComparison.Ordinal) ?? false));
                if (observed == null)
                {
                    await Task.Delay(100);
                }
            }

            Assert.NotNull(observed);
            Assert.Equal(Environment.ProcessId, observed.ProcessId);
            Assert.Contains("127.0.0.1", observed.Details);
        }
        finally
        {
            monitor.Stop();
            listener.Stop();
        }
    }
}
