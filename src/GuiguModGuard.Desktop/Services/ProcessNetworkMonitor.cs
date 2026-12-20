using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Desktop.Services;

public sealed class ProcessNetworkMonitor : IDisposable
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const int ErrorInsufficientBuffer = 122;

    private readonly object _sync = new();
    private readonly Action<NetworkObservation> _onObservation;
    private CancellationTokenSource? _cancellation;
    private Task? _loop;
    private int _processId;
    private HashSet<string> _seen = new(StringComparer.Ordinal);

    public ProcessNetworkMonitor(Action<NetworkObservation> onObservation)
    {
        _onObservation = onObservation;
    }

    public bool IsRunning
    {
        get
        {
            lock (_sync)
            {
                return _loop is { IsCompleted: false };
            }
        }
    }

    public void Start(int processId)
    {
        Stop();
        lock (_sync)
        {
            _processId = processId;
            _seen.Clear();
            _cancellation = new CancellationTokenSource();
            _loop = Task.Run(() => RunLoopAsync(_cancellation.Token));
        }
    }

    public void Stop()
    {
        Task? loop;
        lock (_sync)
        {
            _cancellation?.Cancel();
            loop = _loop;
            _loop = null;
        }

        try
        {
            loop?.Wait(TimeSpan.FromSeconds(2));
        }
        catch (Exception ex) when (ex is AggregateException or TaskCanceledException)
        {
        }
    }

    public void Dispose() => Stop();

    private async Task RunLoopAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(500));
        while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
        {
            try
            {
                PollOnce();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                           System.ComponentModel.Win32Exception or InvalidOperationException)
            {
                try
                {
                    _onObservation(new NetworkObservation
                    {
                        Source = NetworkObservationSource.DesktopProcess,
                        ProcessId = _processId,
                        ProcessName = "guigubahuang",
                        Method = "MONITOR_ERROR",
                        Details = ex.Message
                    });
                }
                catch
                {
                }
            }
        }
    }

    private void PollOnce()
    {
        var current = new HashSet<string>(StringComparer.Ordinal);
        var pid = _processId;
        if (pid <= 0)
        {
            return;
        }

        AddTcp4(current, pid);
        AddTcp6(current, pid);
        AddUdp4(current, pid);
        AddUdp6(current, pid);

        HashSet<string> previous;
        lock (_sync)
        {
            previous = _seen;
            _seen = current;
        }

        foreach (var key in current.Where(key => !previous.Contains(key)))
        {
            var parts = key.Split('|');
            var protocol = parts[0];
            var local = parts[2];
            var remote = parts[3];
            var state = parts[4];
            var processName = SafeProcessName(pid);
            try
            {
                _onObservation(new NetworkObservation
                {
                    Source = NetworkObservationSource.DesktopProcess,
                    ProcessId = pid,
                    ProcessName = processName,
                    Endpoint = remote,
                    Method = $"{protocol}_{state}",
                    Details = $"{local} -> {remote}"
                });
            }
            catch
            {
                // A UI/logging callback must not terminate the monitoring loop.
            }
        }
    }

    private void AddTcp4(HashSet<string> current, int targetPid)
    {
        var rows = ReadTable(AfInet, TcpTableOwnerPidAll, Marshal.SizeOf<TcpRow4>());
        if (rows == null)
        {
            return;
        }

        try
        {
            var count = Marshal.ReadInt32(rows.Value);
            var rowSize = Marshal.SizeOf<TcpRow4>();
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<TcpRow4>(IntPtr.Add(rows.Value, 4 + i * rowSize));
                if (row.OwningPid != targetPid)
                {
                    continue;
                }

                var local = $"{FormatIpv4(row.LocalAddr)}:{FormatPort(row.LocalPort)}";
                var remote = $"{FormatIpv4(row.RemoteAddr)}:{FormatPort(row.RemotePort)}";
                var state = ((TcpState)row.State).ToString().ToUpperInvariant();
                current.Add($"TCP|{targetPid}|{local}|{remote}|{state}");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(rows.Value);
        }
    }

    private void AddTcp6(HashSet<string> current, int targetPid)
    {
        var rows = ReadTable(AfInet6, TcpTableOwnerPidAll, Marshal.SizeOf<TcpRow6>());
        if (rows == null)
        {
            return;
        }

        try
        {
            var count = Marshal.ReadInt32(rows.Value);
            var rowSize = Marshal.SizeOf<TcpRow6>();
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<TcpRow6>(IntPtr.Add(rows.Value, 4 + i * rowSize));
                if (row.OwningPid != targetPid)
                {
                    continue;
                }

                var local = $"{FormatIpv6(row.LocalAddr, row.LocalScopeId)}:{FormatPort(row.LocalPort)}";
                var remote = $"{FormatIpv6(row.RemoteAddr, row.RemoteScopeId)}:{FormatPort(row.RemotePort)}";
                var state = ((TcpState)row.State).ToString().ToUpperInvariant();
                current.Add($"TCP6|{targetPid}|{local}|{remote}|{state}");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(rows.Value);
        }
    }

    private void AddUdp4(HashSet<string> current, int targetPid)
    {
        var rows = ReadTable(AfInet, UdpTableOwnerPid, Marshal.SizeOf<UdpRow4>());
        if (rows == null)
        {
            return;
        }

        try
        {
            var count = Marshal.ReadInt32(rows.Value);
            var rowSize = Marshal.SizeOf<UdpRow4>();
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<UdpRow4>(IntPtr.Add(rows.Value, 4 + i * rowSize));
                if (row.OwningPid != targetPid)
                {
                    continue;
                }

                var local = $"{FormatIpv4(row.LocalAddr)}:{FormatPort(row.LocalPort)}";
                current.Add($"UDP|{targetPid}|{local}|*|BOUND");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(rows.Value);
        }
    }

    private void AddUdp6(HashSet<string> current, int targetPid)
    {
        var rows = ReadTable(AfInet6, UdpTableOwnerPid, Marshal.SizeOf<UdpRow6>());
        if (rows == null)
        {
            return;
        }

        try
        {
            var count = Marshal.ReadInt32(rows.Value);
            var rowSize = Marshal.SizeOf<UdpRow6>();
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<UdpRow6>(IntPtr.Add(rows.Value, 4 + i * rowSize));
                if (row.OwningPid != targetPid)
                {
                    continue;
                }

                var local = $"{FormatIpv6(row.LocalAddr, row.LocalScopeId)}:{FormatPort(row.LocalPort)}";
                current.Add($"UDP6|{targetPid}|{local}|*|BOUND");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(rows.Value);
        }
    }

    private static IntPtr? ReadTable(int family, int tableClass, int rowSize)
    {
        var size = 0;
        var result = GetExtendedTable(IntPtr.Zero, ref size, false, family, tableClass);
        if (result != ErrorInsufficientBuffer && result != 0)
        {
            return null;
        }

        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (size <= 0)
            {
                size = 4096;
            }

            var table = Marshal.AllocHGlobal(size);
            try
            {
                result = GetExtendedTable(table, ref size, false, family, tableClass);
                if (result == 0)
                {
                    return table;
                }

                Marshal.FreeHGlobal(table);
                table = IntPtr.Zero;
                if (result != ErrorInsufficientBuffer)
                {
                    return null;
                }
            }
            catch
            {
                if (table != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(table);
                }

                throw;
            }
        }

        return null;
    }

    private static uint GetExtendedTable(IntPtr table, ref int size, bool order, int family, int tableClass)
    {
        if (tableClass == TcpTableOwnerPidAll)
        {
            return GetExtendedTcpTable(table, ref size, order, family, tableClass, 0);
        }

        return GetExtendedUdpTable(table, ref size, order, family, tableClass, 0);
    }

    private static string FormatIpv4(uint address)
    {
        var bytes = BitConverter.GetBytes(address);
        return new IPAddress(bytes).ToString();
    }

    private static string FormatIpv6(byte[] address, uint scopeId)
    {
        var ip = new IPAddress(address);
        return scopeId != 0 && ip.IsIPv6LinkLocal ? $"{ip}%{scopeId}" : ip.ToString();
    }

    private static string FormatPort(uint port) =>
        unchecked((ushort)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF))).ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static string SafeProcessName(int processId)
    {
        try
        {
            return Process.GetProcessById(processId).ProcessName;
        }
        catch
        {
            return "unknown";
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TcpRow4
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TcpRow6
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] RemoteAddr;
        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UdpRow4
    {
        public uint LocalAddr;
        public uint LocalPort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UdpRow6
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        public uint OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int family, int tableClass,
        uint reserved);
}
