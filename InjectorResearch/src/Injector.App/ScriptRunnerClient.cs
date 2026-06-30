using System;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Injector.App;

/// <summary>
/// Minimal named-pipe client that sends Luau source code to the
/// injected payload's PipeServer inside RobloxPlayerBeta.exe.
///
/// Pipe name format: InjectorResearch.Payload.Script.<PID>
///
/// Protocol:
///   Client → Server: source code as UTF-8, terminated by \0
///   Server → Client: "OK\0" or "ERR:<message>\0"
/// </summary>
internal static class ScriptRunnerClient
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    public static string PipeNameForPid(int pid) => $"InjectorResearch.Payload.Script.{pid}";

    /// <summary>
    /// Send a Luau script to the payload and get the result.
    /// Returns null on timeout or pipe error.
    /// </summary>
    public static async Task<string?> RunAsync(int pid, string source, CancellationToken ct = default)
    {
        string pipeName = PipeNameForPid(pid);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(Timeout);

        try
        {
            using var client = new NamedPipeClientStream(
                ".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);

            await client.ConnectAsync(cts.Token).ConfigureAwait(false);

            // Send source as null-terminated UTF-8
            byte[] srcBytes = Encoding.UTF8.GetBytes(source + "\0");
            await client.WriteAsync(srcBytes, cts.Token).ConfigureAwait(false);
            await client.FlushAsync(ct).ConfigureAwait(false);

            // Read response until \0
            using var buffer = new System.IO.MemoryStream();
            int b;
            while ((b = client.ReadByte()) > 0)
                buffer.WriteByte((byte)b);

            return Encoding.UTF8.GetString(buffer.ToArray());
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (TimeoutException)
        {
            return null;
        }
    }
}
