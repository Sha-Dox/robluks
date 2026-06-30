using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Injector.Victim;

/// <summary>
/// Stand-in for an interactive client application. Holds a local "balance"
/// in memory, periodically prints its PID + state, and serves the value
/// over a named pipe so a separate process (the WPF Injector.App) can
/// observe that local memory differs from the authoritative server value
/// after injection.
///
/// Protocol (one command per line, UTF-8, LF terminator):
///   PING           -> PONG
///   GET_LOCAL      -> current local balance
///   GET_SERVER     -> current authoritative server value
///   SET_LOCAL <n>  -> write n to local balance; reply OK local=n
///   RESET          -> restore local balance to 100
/// </summary>
internal static class Program
{
    private const string PipeName = "InjectorResearch.Victim.State";

    private static int _localBalance = 100;
    private static int _serverBalance = 100;

    public static int LocalBalance => _localBalance;
    public static int ServerBalance => _serverBalance;

    private static void Main()
    {
        Console.Title = "Injector.Victim (target process)";
        Console.WriteLine($"[victim] started. PID = {Environment.ProcessId}");
        Console.WriteLine($"[victim] local balance = {_localBalance} (server says {_serverBalance})");
        Console.WriteLine($"[victim] named pipe server: {PipeName}");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        var pipeTask = Task.Run(() => RunPipeServerAsync(cts.Token));
        var heartbeatTask = Task.Run(() => RunHeartbeatAsync(cts.Token));

        try
        {
            Task.WaitAny(new Task[] { pipeTask, heartbeatTask }, cts.Token);
        }
        catch (OperationCanceledException) { }

        Console.WriteLine("[victim] shutting down.");
    }

    private static async Task RunPipeServerAsync(CancellationToken token)
    {
        // Byte-level protocol. We avoid StreamReader/StreamWriter because
        // their buffered behavior with NamedPipe + .NET 8 on this OS
        // combination caused silent deadlocks in earlier testing.
        var readBuf = new byte[1024];
        while (!token.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = new NamedPipeServerStream(
                    PipeName,
                    PipeDirection.InOut,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);

                await server.WaitForConnectionAsync(token).ConfigureAwait(false);

                while (server.IsConnected && !token.IsCancellationRequested)
                {
                    int total = 0;
                    int nlAt = -1;
                    while (nlAt < 0)
                    {
                        int n = await server.ReadAsync(readBuf, total, readBuf.Length - total, token).ConfigureAwait(false);
                        if (n == 0) break;
                        for (int i = total; i < total + n; i++)
                        {
                            if (readBuf[i] == (byte)'\n') { nlAt = i; break; }
                        }
                        total += n;
                        if (nlAt >= 0) break;
                        if (total == readBuf.Length) break;
                    }
                    if (nlAt < 0) break;

                    int cmdLen = nlAt;
                    string command = Encoding.UTF8.GetString(readBuf, 0, cmdLen).Trim();
                    string response = HandleCommand(command);
                    byte[] reply = Encoding.UTF8.GetBytes(response + "\n");
                    await server.WriteAsync(reply, 0, reply.Length, token).ConfigureAwait(false);
                    await server.FlushAsync(token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[victim] pipe error: {ex.GetType().Name}: {ex.Message}");
            }
            finally
            {
                if (server is not null)
                {
                    try { server.Disconnect(); } catch { }
                    server.Dispose();
                }
            }
        }
    }

    private static string HandleCommand(string command)
    {
        if (command.StartsWith("SET_LOCAL", StringComparison.Ordinal))
        {
            var parts = command.Split(' ', 2);
            if (parts.Length == 2 && int.TryParse(parts[1], out var n))
            {
                Interlocked.Exchange(ref _localBalance, n);
                return $"OK local={n}";
            }
            return "ERR bad SET_LOCAL";
        }
        return command switch
        {
            "PING" => "PONG",
            "GET_LOCAL" => _localBalance.ToString(),
            "GET_SERVER" => _serverBalance.ToString(),
            "RESET" => Interlocked.Exchange(ref _localBalance, 100).ToString(),
            _ => "ERR unknown command"
        };
    }

    private static async Task RunHeartbeatAsync(CancellationToken token)
    {
        var i = 0;
        while (!token.IsCancellationRequested)
        {
            i++;
            var local = _localBalance;
            var server = _serverBalance;
            Console.WriteLine($"[victim] tick {i,4}  pid={Environment.ProcessId}  local={local}  server={server}  match={local == server}");
            try { await Task.Delay(TimeSpan.FromSeconds(2), token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }
}
