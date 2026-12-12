using System.Text.Json.Nodes;
using Vektor.Cli.Sarif;

namespace Vektor.Cli.Scanners;

/// <summary>
/// Runs <c>dotnet build</c> with Roslyn's SARIF error log switched on for every project, optionally injecting the
/// Vektor analyzer so projects that don't reference the NuGet package are still checked.
/// </summary>
internal sealed class BuildScanner : IScanner
{
    public string Key => "build";
    public string Name => "Roslyn analyzers";

    public async Task<ScannerResult> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var target = FindBuildTarget(ctx.Target);
        if (target is null)
            return ScannerResult.Skipped(Key, Name, "no .sln, .slnx or .csproj found (or more than one in the folder; pass the one to build)");

        var dotnet = ctx.Locator.Find("dotnet", null);
        if (dotnet is null) return ScannerResult.Failed(Key, Name, "dotnet SDK not found on PATH.");

        var logDir = Path.Combine(ctx.WorkDir, "build-logs");
        Directory.CreateDirectory(logDir);
        var props = Path.Combine(ctx.WorkDir, "vektor.props");
        var analyzerDll = Path.Combine(ctx.AnalyzerDirectory, "Vektor.Analyzers.dll");
        var inject = ctx.Options.InjectAnalyzers && File.Exists(analyzerDll);
        await File.WriteAllTextAsync(props, PropsFile(logDir, inject ? analyzerDll : null), ct).ConfigureAwait(false);

        // --no-incremental: an up-to-date project would skip the compiler, and with it the analyzers and the SARIF log.
        var args = new List<string>
        {
            "build", target, "--no-incremental", "-nologo", "-v:q",
            "-p:TreatWarningsAsErrors=false", "-p:NuGetAudit=false",
            $"-p:CustomBeforeDirectoryBuildProps={props}",
        };
        var result = await ctx.Runner.RunAsync(new ProcessSpec(dotnet, args, ctx.Root, TimeSpan.FromMinutes(30)), ct).ConfigureAwait(false);

        var runs = new List<JsonObject>();
        foreach (var file in Directory.EnumerateFiles(logDir, "*.sarif"))
        {
            try { runs.AddRange(SarifIo.Runs(SarifIo.Load(file))); }
            catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException) { /* partial log from a crashed compile */ }
        }

        if (runs.Count == 0)
            return ScannerResult.Failed(Key, Name, $"build produced no SARIF (exit {result.ExitCode}). {FirstError(result)}");

        var note = result.ExitCode == 0 ? null : $"build exited with {result.ExitCode}; findings cover the projects that compiled";
        var note2 = !ctx.Options.InjectAnalyzers || inject ? null : "analyzer DLL not found next to the tool; only projects that reference VektorCS.Analyzers were checked";
        return new ScannerResult(Key, Name, ScanStatus.Ok, runs, note ?? note2);
    }

    internal static string PropsFile(string logDir, string? analyzerDll)
    {
        static string Esc(string s) => System.Security.SecurityElement.Escape(s);
        var analyzer = analyzerDll is null ? "" : $"\n  <ItemGroup><Analyzer Include=\"{Esc(analyzerDll)}\" /></ItemGroup>";
        return $"""
            <Project>
              <PropertyGroup>
                <ErrorLog>{Esc(logDir)}/$(MSBuildProjectName)-$(TargetFramework).sarif,version=2.1</ErrorLog>
              </PropertyGroup>{analyzer}
            </Project>
            """;
    }

    internal static string? FindBuildTarget(string target)
    {
        if (File.Exists(target)) return target;
        if (!Directory.Exists(target)) return null;
        foreach (var pattern in new[] { "*.slnx", "*.sln", "*.csproj" })
        {
            var found = Directory.GetFiles(target, pattern);
            if (found.Length == 1) return found[0];
            if (found.Length > 1) return null;
        }
        return null;
    }

    private static string FirstError(ProcessResult r)
    {
        var line = (r.Stdout + "\n" + r.Stderr).Split('\n').FirstOrDefault(l => l.Contains(" error ", StringComparison.Ordinal));
        return line?.Trim() ?? "";
    }
}
