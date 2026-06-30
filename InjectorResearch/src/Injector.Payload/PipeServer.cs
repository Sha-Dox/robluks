using System;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Injector.Payload;

/// <summary>
/// Named-pipe server embedded in the payload. Listens on
/// \\.\pipe\InjectorResearch.Payload.Script.<PID> for Luau source
/// code sent by the WPF app, compiles+executes it via SchedulerHook,
/// and sends back the result.
///
/// This lets the WPF UI send scripts to the RobloxPlayerBeta process
/// at runtime — the user writes code in the editor, hits Run, and it
/// executes inside the Luau VM.
///
/// Protocol:
///   Client → Server: source code as UTF-8, terminated by \0
///   Server → Client: "OK\0" or "ERR:<message>\0"
/// </summary>
internal static class PipeServer
{
    private const string PipePrefix = "InjectorResearch.Payload.Script";

    private static CancellationTokenSource? _cts;
    private static Task? _serverTask;

    /// <summary>Start the pipe server on a background thread.</summary>
    internal static void Start()
    {
        if (_cts != null) return; // already running

        _cts = new CancellationTokenSource();
        string pipeName = $"{PipePrefix}.{Environment.ProcessId}";
        _serverTask = Task.Run(() => RunServer(pipeName, _cts.Token));
    }

    /// <summary>Signal the server to stop.</summary>
    internal static void Stop()
    {
        _cts?.Cancel();
        _cts = null;
    }

    private static async Task RunServer(string pipeName, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await using var server = new NamedPipeServerStream(
                    pipeName, PipeDirection.InOut, 1, PipeTransferMode.Byte,
                    PipeOptions.Asynchronous);

                // Wait for a connection
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);

                // ── Read the script source ──────────────────────────
                byte[] sourceBytes = await ReadToNullAsync(server, ct).ConfigureAwait(false);
                if (sourceBytes.Length == 0)
                {
                    await WriteResultAsync(server, "ERR:empty request", ct).ConfigureAwait(false);
                    continue;
                }

                string source = Encoding.UTF8.GetString(sourceBytes);

                // ── Execute via SchedulerHook ────────────────────────
                string result;
                try
                {
                    int status = SchedulerHook.Execute(source);
                    result = status == 0 ? "OK" : $"ERR:luau error {status}";
                }
                catch (Exception ex)
                {
                    result = $"ERR:{ex.GetType().Name}: {ex.Message}";
                }

                await WriteResultAsync(server, result, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                // Swallow pipe-level errors; the next accept loop will
                // create a fresh server instance.
            }
        }
    }

    /// <summary>Read bytes from the pipe until a \0 terminator.</summary>
    private static async Task<byte[]> ReadToNullAsync(PipeStream pipe, CancellationToken ct)
    {
        using var buffer = new System.IO.MemoryStream();
        int b;
        while ((b = pipe.ReadByte()) > 0) // \0 = 0, we stop at it
        {
            buffer.WriteByte((byte)b);
        }
        return buffer.ToArray();
    }

    private static async Task WriteResultAsync(PipeStream pipe, string text, CancellationToken ct)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text + "\0");
        await pipe.WriteAsync(bytes, ct).ConfigureAwait(false);
        await pipe.FlushAsync(ct).ConfigureAwait(false);
    }
}
