namespace Vektor.Cli.Tools;

/// <summary>What <c>vektor tools</c> and <c>vektor doctor</c> need from the outside world; swapped out in tests.</summary>
internal sealed record ToolServices(ToolManifest Manifest, ToolCache Cache, IDownloader Downloader, string Platform);

/// <summary>`vektor tools list|install` and `vektor doctor`.</summary>
internal sealed class ToolsCommand(ToolServices services, IToolLocator locator, IProcessRunner runner, TextWriter stdout, TextWriter stderr)
{
    // Scanner key → (manifest name, executable name). Semgrep is Python and can't be downloaded as a single file.
    internal static readonly (string Key, string Manifest, string Executable)[] Downloadable =
    {
        ("osv", "osv-scanner", "osv-scanner"),
        ("gitleaks", "gitleaks", "gitleaks"),
    };

    public static string? ManifestNameFor(string executable) =>
        Downloadable.Where(d => d.Executable == executable).Select(d => d.Manifest).FirstOrDefault();

    public async Task<int> DoctorAsync(CancellationToken ct)
    {
        stdout.WriteLine($"vektor doctor · platform {services.Platform} · tool cache {services.Cache.Root}");
        stdout.WriteLine();
        var allOk = true;
        foreach (var (key, name) in new[] { ("osv", "OSV-Scanner"), ("gitleaks", "Gitleaks"), ("semgrep", "Semgrep") })
        {
            var exe = key switch { "osv" => "osv-scanner", _ => key };
            var path = locator.Find(exe, null);
            if (path is null)
            {
                allOk = false;
                var how = key == "semgrep" ? "install with: pipx install semgrep" : $"install with: vektor tools install {key}";
                stdout.WriteLine($"  ✗ {name,-12} not found ({how})");
                continue;
            }
            var version = await VersionAsync(path, ct).ConfigureAwait(false);
            stdout.WriteLine($"  ✓ {name,-12} {version} · {path}");
        }
        stdout.WriteLine();
        stdout.WriteLine(allOk ? "Everything is available." : "Missing tools are skipped during a scan; they are not errors.");
        return 0;
    }

    public Task<int> RunAsync(IReadOnlyList<string> args, CancellationToken ct)
    {
        if (args.Count == 0 || args[0] is "list") return Task.FromResult(List());
        if (args[0] is "install") return InstallAsync(args.Skip(1).ToList(), ct);
        stderr.WriteLine($"vektor: unknown tools command '{args[0]}'. Use 'tools list' or 'tools install [osv|gitleaks|all] [--force]'.");
        return Task.FromResult(ExitCodes.Usage);
    }

    private int List()
    {
        stdout.WriteLine($"Pinned downloads for {services.Platform} (cache: {services.Cache.Root})");
        if (services.Manifest.Tools.Count == 0)
            stdout.WriteLine("  none: this build has no pinned releases. Run build/pin-tools.sh, or pass --manifest <file>.");
        foreach (var t in services.Manifest.Tools.Values)
        {
            var has = t.Assets.TryGetValue(services.Platform, out var a);
            var state = !has ? "no build for this platform" : ToolInstaller.IsSha256(a!.Sha256) ? "pinned" : "NOT pinned (no SHA-256)";
            var installed = services.Cache.Find(t.Name, t.Executable) is not null ? "installed" : "not installed";
            stdout.WriteLine($"  {t.Name,-14} {t.Version,-10} {state,-26} {installed}");
        }
        return 0;
    }

    private async Task<int> InstallAsync(List<string> args, CancellationToken ct)
    {
        var force = args.Remove("--force");
        var wanted = args.Count == 0 || args.Contains("all") ? Downloadable.Select(d => d.Key).ToList() : args;
        var failed = false;
        foreach (var key in wanted)
        {
            if (key == "semgrep")
            {
                stdout.WriteLine("semgrep: it is a Python program and can't be downloaded here. Install it with: pipx install semgrep");
                continue;
            }
            var d = Downloadable.FirstOrDefault(x => x.Key == key);
            if (d.Key is null) { stderr.WriteLine($"vektor: unknown tool '{key}'. Choose osv, gitleaks or all."); return ExitCodes.Usage; }
            if (!services.Manifest.Tools.TryGetValue(d.Manifest, out var entry))
            {
                stderr.WriteLine($"vektor: no pinned release of {d.Manifest} in this build. Run build/pin-tools.sh, or pass --manifest <file>.");
                failed = true;
                continue;
            }
            try
            {
                var path = await new ToolInstaller(services.Cache, services.Downloader).InstallAsync(entry, services.Platform, force, ct).ConfigureAwait(false);
                stdout.WriteLine($"  ✓ {d.Manifest} {entry.Version} → {path}");
            }
            catch (Exception e) when (e is InstallException or HttpRequestException or IOException or InvalidDataException or InvalidOperationException)
            {
                stderr.WriteLine($"  ✗ {d.Manifest}: {e.Message}");
                failed = true;
            }
        }
        return failed ? ExitCodes.ToolFailure : 0;
    }

    private async Task<string> VersionAsync(string path, CancellationToken ct)
    {
        try
        {
            var r = await runner.RunAsync(new ProcessSpec(path, new[] { "--version" }, Environment.CurrentDirectory, TimeSpan.FromSeconds(30)), ct).ConfigureAwait(false);
            var line = (r.Stdout + r.Stderr).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault();
            return string.IsNullOrEmpty(line) ? "version unknown" : line;
        }
        catch (Exception e) when (e is TimeoutException or System.ComponentModel.Win32Exception) { return "version unknown"; }
    }
}
