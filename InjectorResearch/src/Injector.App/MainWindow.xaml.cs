using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;

namespace Injector.App;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<StepRow> _steps = new();
    private readonly ObservableCollection<ProcessInfo> _allProcesses = new();
    private readonly ObservableCollection<ProcessInfo> _visibleProcesses = new();
    private readonly ObservableCollection<LogEntry> _log = new();

    private Process? _victim;
    private int? _pickedPid;
    private int? _bundledVictimPid;

    public MainWindow()
    {
        InitializeComponent();
        StepList.ItemsSource = _steps;
        ProcessList.ItemsSource = _visibleProcesses;
        LogItems.ItemsSource = _log;
        ResetSteps();
        LoadPayloadSource();
        LoadBuildInfo();
        AppendLog(LogLevel.Info, "ready. base directory: " + AppContext.BaseDirectory);
        UpdateTargetPill();
    }

    // ----------------- Logging -----------------

    public enum LogLevel { Ok, Info, Warn, Err }

    public record LogEntry(DateTime At, LogLevel Level, string Message)
    {
        public string Timestamp => At.ToString("HH:mm:ss.fff");
        public Brush Foreground => Level switch
        {
            LogLevel.Ok   => (Brush)Application.Current.Resources["Log.Ok"],
            LogLevel.Info => (Brush)Application.Current.Resources["Log.Info"],
            LogLevel.Warn => (Brush)Application.Current.Resources["Log.Warn"],
            LogLevel.Err  => (Brush)Application.Current.Resources["Log.Err"],
            _             => (Brush)Application.Current.Resources["Text.Primary"],
        };
    }

    private void AppendLog(LogLevel level, string message)
    {
        _log.Add(new LogEntry(DateTime.Now, level, message));
        // Keep the last 500 entries so the UI doesn't grow unbounded.
        while (_log.Count > 500) _log.RemoveAt(0);
        LogScroll.ScrollToEnd();
    }

    // ----------------- Steps -----------------

    private void ResetSteps()
    {
        _steps.Clear();
        _steps.Add(new StepRow("Step 1 — Target identification & permission elevation", "pending", "Locate the target PID; obtain a handle with elevated access."));
        _steps.Add(new StepRow("Step 2 — Memory allocation", "pending", "VirtualAllocEx into the target's address space."));
        _steps.Add(new StepRow("Step 3 — Write the payload", "pending", "WriteProcessMemory of the payload DLL path."));
        _steps.Add(new StepRow("Step 4 — Execution trigger", "pending", "CreateRemoteThread at LoadLibraryW."));
        _steps.Add(new StepRow("Step 5 — Payload runs in host", "pending", "Payload DLL's module initializer runs in target process."));
    }

    private void SetStep(int index, string status, string detail)
    {
        if (index < 0 || index >= _steps.Count) return;
        _steps[index] = _steps[index] with { Status = status, Detail = detail };
    }

    // ----------------- Target / picker -----------------

    private int? ResolveTargetPid()
    {
        if (_pickedPid is int picked) return picked;
        if (_bundledVictimPid is int bundled) return bundled;
        return null;
    }

    private void UpdateTargetPill()
    {
        if (_pickedPid is int picked)
        {
            TargetPillText.Text = $"Attached: PID {picked} (picked from process list)";
            TargetDot.Fill = (Brush)Resources["Accent.Cyan"];
        }
        else if (_bundledVictimPid is int bundled)
        {
            TargetPillText.Text = $"Attached: PID {bundled} (bundled victim)";
            TargetDot.Fill = (Brush)Resources["Accent.Cyan"];
        }
        else
        {
            TargetPillText.Text = "No target attached";
            TargetDot.Fill = (Brush)Resources["Text.Muted"];
        }
        UpdateScriptTabState();
    }

    private void UpdateScriptTabState()
    {
        int? pid = ResolveTargetPid();
        RunScriptButton.IsEnabled = pid.HasValue;
        ScriptStatusText.Text = pid.HasValue
            ? $"Target PID {pid.Value} — write Luau and click Run"
            : "Ready. (inject payload first, then write+run scripts)";
    }

    private async void RunScriptButton_Click(object sender, RoutedEventArgs e)
    {
        int? pid = ResolveTargetPid();
        if (pid is null) return;

        string source = ScriptEditor.Text;
        if (string.IsNullOrWhiteSpace(source))
        {
            ScriptOutput.Text = "(empty script)";
            return;
        }

        RunScriptButton.IsEnabled = false;
        ScriptStatusText.Text = "Running...";
        ScriptOutput.Text = "";

        try
        {
            string? result = await ScriptRunnerClient.RunAsync(pid.Value, source);
            ScriptOutput.Text = result ?? "(no response from payload — is the pipe server running?)";
        }
        catch (Exception ex)
        {
            ScriptOutput.Text = $"Error: {ex.Message}";
        }
        finally
        {
            RunScriptButton.IsEnabled = true;
            UpdateScriptTabState();
        }
    }

    private async void StartVictimButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var victimExe = LocateVictimExe();
            AppendLog(LogLevel.Info, $"launching bundled victim: {victimExe}");
            _victim = Process.Start(new ProcessStartInfo
            {
                FileName = victimExe,
                UseShellExecute = false,
            });
            if (_victim is null) throw new InvalidOperationException("Process.Start returned null");
            _bundledVictimPid = _victim.Id;
            PidText.Text = _victim.Id.ToString();
            SetStep(0, "ok", $"Bundled victim PID = {_victim.Id}. Handle obtained via CreateProcessW.");
            InjectButton.IsEnabled = true;
            PollButton.IsEnabled = true;
            UpdateTargetPill();
            AppendLog(LogLevel.Ok, $"bundled victim running at PID {_victim.Id}");

            await Task.Delay(500);
            await PollServerAsync();
        }
        catch (Exception ex)
        {
            AppendLog(LogLevel.Err, "starting victim: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Victim launch failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void InjectButton_Click(object sender, RoutedEventArgs e)
    {
        int? pid = ResolveTargetPid();
        if (pid is null)
        {
            MessageBox.Show(this,
                "No target attached. Either click ① to launch the bundled victim, " +
                "or pick a process from the Target tab (or paste a PID and click 'Attach').",
                "No target", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            var payloadDll = LocatePayloadDll();
            AppendLog(LogLevel.Info, $"injecting payload: {payloadDll} into PID {pid.Value}");

            var result = await Task.Run(() => Win32Injector.InjectInto(pid.Value, payloadDll));

            SetStep(0, "ok", $"Target PID = {pid.Value}. Handle obtained with PROCESS_ALL_ACCESS.");
            SetStep(1, "ok", $"VirtualAllocEx returned remote address 0x{result.RemoteAllocation:X} in PID {result.ProcessId}.");
            SetStep(2, "ok", "WriteProcessMemory wrote the payload DLL path (UTF-16LE) to the remote address.");
            SetStep(3, "ok", "CreateRemoteThread at kernel32!LoadLibraryW(remotePath) — payload DLL is now mapped in the target.");
            SetStep(4, "ok", "Payload module initializer ran. MessageBox shown by .NET targets; C:\\injection_proof.txt written.");

            TamperButton.IsEnabled = true;
            AppendLog(LogLevel.Ok, $"injection complete. remote allocation = 0x{result.RemoteAllocation:X}");

            await Task.Delay(800);
            await PollServerAsync();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("blocklist", StringComparison.OrdinalIgnoreCase))
        {
            AppendLog(LogLevel.Err, "REFUSED: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Injection refused — anti-cheat guardrail",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            AppendLog(LogLevel.Err, "injecting: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Injection failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void TamperButton_Click(object sender, RoutedEventArgs e)
    {
        if (_victim is null) return;
        try
        {
            AppendLog(LogLevel.Info, "tamper step: SET_LOCAL 999999 over the named pipe");
            var response = await VictimPipeClient.SendAsync("SET_LOCAL 999999");
            AppendLog(LogLevel.Ok, "victim replied: " + (response ?? "(no response — is the victim still running?)"));
            await Task.Delay(500);
            await PollServerAsync();
        }
        catch (Exception ex)
        {
            AppendLog(LogLevel.Err, "tampering: " + ex.Message);
        }
    }

    private async void PollButton_Click(object sender, RoutedEventArgs e) => await PollServerAsync();

    private async Task PollServerAsync()
    {
        if (_victim is null) return;
        var local = await VictimPipeClient.SendAsync("GET_LOCAL");
        var server = await VictimPipeClient.SendAsync("GET_SERVER");
        LocalText.Text = local ?? "(no response)";
        ServerText.Text = server ?? "(no response)";
        if (local is null || server is null)
        {
            VerdictText.Text = "victim not reachable on pipe";
        }
        else if (local == server)
        {
            VerdictText.Text = "match (no tamper visible)";
        }
        else
        {
            VerdictText.Text = "MISMATCH — local tampered, server authoritative";
        }
    }

    private void ResetButton_Click(object sender, RoutedEventArgs e)
    {
        try { _victim?.Kill(); } catch { }
        _victim = null;
        _bundledVictimPid = null;
        _pickedPid = null;
        ResetSteps();
        InjectButton.IsEnabled = false;
        TamperButton.IsEnabled = false;
        PollButton.IsEnabled = false;
        DetachButton.IsEnabled = false;
        PidText.Text = "(not started)";
        LocalText.Text = "—";
        ServerText.Text = "—";
        VerdictText.Text = "—";
        UpdateTargetPill();
        AppendLog(LogLevel.Info, "reset — target detached, victim terminated");
    }

    // ----------------- Picker handlers -----------------

    private void RefreshListButton_Click(object sender, RoutedEventArgs e) => RefreshProcessList();

    private void FilterBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void UseManualPidButton_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(ManualPidBox.Text.Trim(), out var pid))
        {
            AppendLog(LogLevel.Warn, "manual PID parse failed — not an integer");
            MessageBox.Show(this, "PID must be a positive integer.", "Bad PID", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        TryPickPid(pid, source: "manual entry");
    }

    private void DetachButton_Click(object sender, RoutedEventArgs e)
    {
        _pickedPid = null;
        UpdateTargetPill();
        DetachButton.IsEnabled = false;
        // The bundled-victim attachment remains; we only detach the
        // explicit list/manual pick.
        if (_bundledVictimPid is null)
        {
            InjectButton.IsEnabled = false;
            PollButton.IsEnabled = false;
        }
        PickerStatus.Text = "Detached. Click ⟳ Refresh to load the process list, or use ① to launch the bundled victim.";
        AppendLog(LogLevel.Info, "target detached (manual/list pick cleared)");
    }

    private void ProcessList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ProcessList.SelectedItem is ProcessInfo pi)
        {
            if (pi.IsBlocked)
            {
                PickerStatus.Text = $"Cannot select {pi.Name} (PID {pi.Pid}) — anti-cheat guardrail.";
                ProcessList.SelectedItem = null;
                return;
            }
            TryPickPid(pi.Pid, source: "list selection");
        }
    }

    private void TryPickPid(int pid, string source)
    {
        try
        {
            Win32Injector.EnforceTargetSafetyPublic(pid);
            _pickedPid = pid;
            PickerStatus.Text = $"Attached: PID {pid} (via {source}). Click ② in the toolbar to inject.";
            AppendLog(LogLevel.Ok, $"target attached: PID {pid} ({source})");
            InjectButton.IsEnabled = true;
            PollButton.IsEnabled = true;
            DetachButton.IsEnabled = true;
            UpdateTargetPill();
        }
        catch (InvalidOperationException ex)
        {
            _pickedPid = null;
            PickerStatus.Text = ex.Message;
            AppendLog(LogLevel.Err, "REFUSED: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Cannot attach to target", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch
        {
            _pickedPid = null;
            PickerStatus.Text = $"PID {pid} is not accessible (insufficient permissions or process exited).";
            AppendLog(LogLevel.Warn, $"PID {pid} not accessible from this user");
        }
    }

    private void RefreshProcessList()
    {
        AppendLog(LogLevel.Info, "refreshing process list…");
        _allProcesses.Clear();
        var snapshot = new List<ProcessInfo>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                string name = p.ProcessName;
                string title = "";
                try { p.Refresh(); title = p.MainWindowTitle ?? ""; } catch { }
                var blockReason = CheckBlocked(p, name);
                snapshot.Add(new ProcessInfo(p.Id, name, title, blockReason));
            }
            catch { }
            finally
            {
                try { p.Dispose(); } catch { }
            }
        }
        foreach (var info in snapshot
                     .OrderByDescending(x => x.IsBlocked)
                     .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
        {
            _allProcesses.Add(info);
        }
        ApplyFilter();
        var blockedCount = snapshot.Count(x => x.IsBlocked);
        AppendLog(LogLevel.Ok, $"loaded {snapshot.Count} processes ({blockedCount} blocked)");
    }

    private void ApplyFilter()
    {
        var filter = FilterBox.Text?.Trim() ?? "";
        _visibleProcesses.Clear();
        IEnumerable<ProcessInfo> source = _allProcesses;
        if (filter.Length > 0)
        {
            source = source.Where(x =>
                x.Name.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                x.Title.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                x.Pid.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase));
        }
        foreach (var p in source) _visibleProcesses.Add(p);
        if (_allProcesses.Count > 0)
        {
            PickerStatus.Text = $"Showing {_visibleProcesses.Count} of {_allProcesses.Count} processes.";
        }
    }

    private static string CheckBlocked(Process p, string name)
    {
        if (Win32Injector.IsBlockedProcessName(name)) return "BLOCKED";
        if (Win32Injector.HasBlockedModulePublic(p.Id)) return "BLOCKED";
        return "ok";
    }

    // ----------------- Payload source view -----------------

    private void LoadPayloadSource()
    {
        try
        {
            // Find the payload source relative to the build output. When the
            // WPF app runs from bin\Debug\net8.0-windows\, the source tree
            // is at ../../../../Injector.Payload/EntryPoint.cs.
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            for (int i = 0; i < 8 && dir is not null; i++, dir = dir.Parent)
            {
                var candidate = Path.Combine(dir.FullName, "src", "Injector.Payload", "EntryPoint.cs");
                if (File.Exists(candidate))
                {
                    PayloadSourceBox.Text = File.ReadAllText(candidate);
                    return;
                }
                // Also try the project layout used at build time.
                candidate = Path.Combine(dir.FullName, "Injector.Payload", "EntryPoint.cs");
                if (File.Exists(candidate))
                {
                    PayloadSourceBox.Text = File.ReadAllText(candidate);
                    return;
                }
            }
            PayloadSourceBox.Text = "// (payload source not found relative to " + AppContext.BaseDirectory + ")";
        }
        catch (Exception ex)
        {
            PayloadSourceBox.Text = "// (failed to load payload source: " + ex.Message + ")";
        }
    }

    private void LoadBuildInfo()
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            BuildInfoText.Text =
                $"Assembly: {asm.Location}\n" +
                $"Runtime:  .NET {Environment.Version}\n" +
                $"OS:       {Environment.OSVersion}\n" +
                $"User:     {Environment.UserName} @ {Environment.MachineName}\n" +
                $"Working:  {Environment.CurrentDirectory}\n" +
                $"Started:  {Process.GetCurrentProcess().StartTime:yyyy-MM-dd HH:mm:ss}";
        }
        catch (Exception ex)
        {
            BuildInfoText.Text = "(build info unavailable: " + ex.Message + ")";
        }
    }

    // ----------------- File locations -----------------

    private static string LocateVictimExe()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 8 && dir is not null; i++, dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "Injector.Victim.exe");
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException("Could not locate Injector.Victim.exe relative to " + AppContext.BaseDirectory);
    }

    private static string LocatePayloadDll()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 8 && dir is not null; i++, dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "Injector.Payload.dll");
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException("Could not locate Injector.Payload.dll relative to " + AppContext.BaseDirectory);
    }
}

public record ProcessInfo(int Pid, string Name, string Title, string Status)
{
    public string StatusText => Status;
    public bool IsBlocked => Status == "BLOCKED";
}

public record StepRow(string Step, string Status, string Detail)
{
    public string StatusText => Status;
}
