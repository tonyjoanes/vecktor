using System.Text.Json.Nodes;
using Vektor.Cli.Sarif;

namespace Vektor.Cli.Scanners;

/// <summary>Shared plumbing for tools that already speak SARIF: locate the binary, run it, load the SARIF.</summary>
internal abstract class ExternalScanner : IScanner
{
    public abstract string Key { get; }
    public abstract string Name { get; }
    protected abstract string Executable { get; }
    protected abstract string? OverridePath(ScanOptions options);
    protected abstract string InstallHint { get; }

    /// <summary>Exit codes that mean "ran fine" (many scanners exit non-zero when they find something).</summary>
    protected abstract bool IsSuccess(int exitCode);

    /// <summary>Builds the command line; <paramref name="reportPath"/> is where SARIF should end up if the tool writes a file.</summary>
    protected abstract Task<IReadOnlyList<string>> BuildArgsAsync(ScanContext ctx, string exe, string reportPath, CancellationToken ct);

    /// <summary>True when the SARIF comes on stdout rather than in the report file.</summary>
    protected virtual bool ReportOnStdout => false;

    public async Task<ScannerResult> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var exe = ctx.Locator.Find(Executable, OverridePath(ctx.Options));
        if (exe is null)
            return ScannerResult.Skipped(Key, Name, $"{Executable} not found. {InstallHint}");

        var report = Path.Combine(ctx.WorkDir, Key + ".sarif");
        try
        {
            var args = await BuildArgsAsync(ctx, exe, report, ct).ConfigureAwait(false);
            var result = await ctx.Runner.RunAsync(new ProcessSpec(exe, args, ctx.Root, TimeSpan.FromMinutes(20)), ct).ConfigureAwait(false);

            if (!IsSuccess(result.ExitCode))
                return ScannerResult.Failed(Key, Name, $"{Executable} exited with {result.ExitCode}: {Tail(result.Stderr)}");

            string json;
            if (ReportOnStdout) json = result.Stdout;
            else if (File.Exists(report)) json = await File.ReadAllTextAsync(report, ct).ConfigureAwait(false);
            else return ScannerResult.Ok(Key, Name, "no findings report was written");

            if (string.IsNullOrWhiteSpace(json)) return ScannerResult.Ok(Key, Name, "no output");
            return ParseOutput(json, ctx);
        }
        catch (Exception e) when (e is TimeoutException or InvalidDataException or System.Text.Json.JsonException or IOException)
        {
            return ScannerResult.Failed(Key, Name, e.Message);
        }
    }

    /// <summary>Turns the tool's output into a result. Tools that don't emit SARIF override this.</summary>
    protected virtual ScannerResult ParseOutput(string output, ScanContext ctx) =>
        new(Key, Name, ScanStatus.Ok, SarifIo.Runs(SarifIo.Parse(output)).ToList());

    private static string Tail(string text)
    {
        var line = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault();
        return line ?? "(no error output)";
    }
}
