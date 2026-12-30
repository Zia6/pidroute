using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

namespace PidRoute.Core.Transport;

internal readonly record struct UdpFlowKey(uint Pid, long Created, IPEndPoint Local, IPEndPoint Remote,
    uint Interface, uint SubInterface, string RuleId, string ProxyId);

internal enum UdpEnqueueResult { Queued, TooLarge, Busy, AtCapacity, Stopping }

/// <summary>
/// Bounded asynchronous relay. A flow owns both the TCP association and a connected
/// UDP socket. No user payload is sent before a successful ASSOCIATE. Neither a
/// failed negotiation nor an overflowing queue can turn into a direct connection.
/// </summary>
internal sealed class Socks5UdpRelay : IDisposable
{
    private const int MaxFlows = 128;
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(45);
    private readonly object _gate = new();
    private readonly Dictionary<UdpFlowKey, Flow> _flows = [];
    private readonly CancellationTokenSource _stop = new();
    private readonly Action<UdpFlowKey, ReadOnlyMemory<byte>> _reply;
    private bool _disposed;

    internal Socks5UdpRelay(Action<UdpFlowKey, ReadOnlyMemory<byte>> reply) => _reply = reply;

    private sealed class Flow(IPEndPoint remote, ConnectionRecord record)
    {
        internal readonly Socks5Datagram Codec = new(remote);
        internal readonly ConnectionRecord Record = record;
        internal readonly Channel<byte[]> Queue = Channel.CreateBounded<byte[]>(
            new BoundedChannelOptions(8) { SingleReader = true });
        internal Task Worker = Task.CompletedTask;
    }

    internal UdpEnqueueResult Enqueue(UdpFlowKey key, ProxyServerConfig server, ReadOnlySpan<byte> payload,
        Func<ConnectionRecord> startRecord)
    {
        lock (_gate)
        {
            if (_disposed) return UdpEnqueueResult.Stopping;
            if (!_flows.TryGetValue(key, out var flow))
            {
                if (_flows.Count >= MaxFlows) return UdpEnqueueResult.AtCapacity;
                if (payload.Length > new Socks5Datagram(key.Remote).MaxPayload) return UdpEnqueueResult.TooLarge;
                flow = new Flow(key.Remote, startRecord());
                _flows.Add(key, flow);
                flow.Worker = Task.Run(() => RunAsync(key, server, flow, _stop.Token));
            }
            if (payload.Length > flow.Codec.MaxPayload) return UdpEnqueueResult.TooLarge;
            return flow.Queue.Writer.TryWrite(payload.ToArray()) ? UdpEnqueueResult.Queued : UdpEnqueueResult.Busy;
        }
    }

    private async Task RunAsync(UdpFlowKey key, ProxyServerConfig server, Flow flow, CancellationToken stop)
    {
        var record = flow.Record;
        try
        {
            using var control = new TcpClient();
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
            lifetime.CancelAfter(TimeSpan.FromSeconds(5));
            var ct = lifetime.Token;
            var timer = Stopwatch.StartNew();
            if (server.Protocol != ProxyProtocol.Socks5)
                throw new IOException("UDP requires a SOCKS5 proxy.");
            await control.ConnectAsync(server.Host, server.Port, ct).ConfigureAwait(false);
            var address = ((IPEndPoint)control.Client.RemoteEndPoint!).Address;
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            var stream = control.GetStream();
            var relay = await Socks5Connector.AssociateUdpAsync(stream, server, address, ct).ConfigureAwait(false);
            using var socket = new UdpClient(relay.AddressFamily);
            socket.Connect(relay);
            ct.ThrowIfCancellationRequested();
            record.LatencyMs = (int)timer.ElapsedMilliseconds;
            record.Status = "Connected";
            lifetime.CancelAfter(IdleTimeout);

            var send = SendAsync(socket, flow, lifetime);
            var receive = ReceiveAsync(socket, key, flow, lifetime);
            // The server terminates the association by closing this stream (RFC 1928 §6).
            var monitor = stream.ReadAsync(new byte[1], ct).AsTask();
            try
            {
                var completed = await Task.WhenAny(send, receive, monitor).ConfigureAwait(false);
                await completed.ConfigureAwait(false);
            }
            finally
            {
                lifetime.Cancel();
                try { await Task.WhenAll(send, receive, monitor).ConfigureAwait(false); }
                catch (Exception) { /* The first terminating task is observed above. Drain its siblings. */ }
            }
            record.Status = "Closed";
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested && record.Status == "Connecting")
        {
            await FailAsync(flow, "SOCKS5 UDP ASSOCIATE timed out.", stop).ConfigureAwait(false);
        }
        catch (Exception ex) when (stop.IsCancellationRequested || ex is OperationCanceledException)
        {
            record.Status = "Closed";
        }
        catch (Exception ex)
        {
            await FailAsync(flow, ex.Message, stop).ConfigureAwait(false);
        }
        finally
        {
            flow.Queue.Writer.TryComplete();
            lock (_gate) _flows.Remove(key);
        }
    }

    private static async Task FailAsync(Flow flow, string message, CancellationToken stop)
    {
        flow.Queue.Writer.TryComplete();
        flow.Record.ErrorDetail = message;
        flow.Record.Status = "Error";
        // Bound connection attempts against a server that rejects UDP.
        try { await Task.Delay(TimeSpan.FromSeconds(2), stop).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
    }

    private static async Task SendAsync(UdpClient socket, Flow flow, CancellationTokenSource lifetime)
    {
        var ct = lifetime.Token;
        await foreach (var payload in flow.Queue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
        {
            ct.ThrowIfCancellationRequested();
            await socket.SendAsync(flow.Codec.Wrap(payload), ct).ConfigureAwait(false);
            Interlocked.Add(ref flow.Record.BytesSent, payload.Length);
            lifetime.CancelAfter(IdleTimeout);
        }
    }

    private async Task ReceiveAsync(UdpClient socket, UdpFlowKey key, Flow flow, CancellationTokenSource lifetime)
    {
        var ct = lifetime.Token;
        while (true)
        {
            var received = await socket.ReceiveAsync(ct).ConfigureAwait(false);
            if (!flow.Codec.TryUnwrap(received.Buffer, out var payload)) continue;
            ct.ThrowIfCancellationRequested();
            _reply(key, payload);
            Interlocked.Add(ref flow.Record.BytesReceived, payload.Length);
            lifetime.CancelAfter(IdleTimeout);
        }
    }

    public void Dispose()
    {
        Task[] pending;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            pending = _flows.Values.Select(f => f.Worker).ToArray();
        }
        _stop.Cancel();
        Task.WhenAll(pending).GetAwaiter().GetResult();
        _stop.Dispose();
    }
}
