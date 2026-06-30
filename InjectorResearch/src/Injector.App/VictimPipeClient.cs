using System;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Injector.App;

/// <summary>
/// Minimal named-pipe client to talk to the bundled victim. Used by the
/// WPF UI to demonstrate the client/server boundary section of the
/// writeup: after injection tampers the victim's local memory, this
/// client asks the victim for both the (tampered) local value and the
/// (untampered) authoritative server value, and shows the mismatch.
///
/// Uses raw byte I/O — same reason as the server side: StreamReader/
/// StreamWriter on a NamedPipeStream with .NET 8 had a buffering issue
/// that caused silent deadlocks during testing.
/// </summary>
internal static class VictimPipeClient
{
    private const string PipeName = "InjectorResearch.Victim.State";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);

    public static async Task<string?> SendAsync(string command, CancellationToken ct = default)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(Timeout, ct).ConfigureAwait(false);

            var cmdBytes = Encoding.UTF8.GetBytes(command + "\n");
            await client.WriteAsync(cmdBytes, ct).ConfigureAwait(false);
            await client.FlushAsync(ct).ConfigureAwait(false);

            // Read until LF or peer closes.
            var buf = new byte[1024];
            int total = 0;
            int nlAt = -1;
            while (nlAt < 0)
            {
                int n = await client.ReadAsync(buf.AsMemory(total), ct).ConfigureAwait(false);
                if (n == 0) break;
                for (int i = total; i < total + n; i++)
                {
                    if (buf[i] == (byte)'\n') { nlAt = i; break; }
                }
                total += n;
            }
            if (nlAt < 0) return null;
            return Encoding.UTF8.GetString(buf, 0, nlAt).Trim();
        }
        catch (TimeoutException)
        {
            return null;
        }
        catch
        {
            return null;
        }
    }
}
