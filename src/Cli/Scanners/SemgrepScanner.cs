namespace Vektor.Cli.Scanners;

/// <summary>Semgrep: Razor, JavaScript, YAML and anything else the Roslyn rules can't see.</summary>
internal sealed class SemgrepScanner : ExternalScanner
{
    public override string Key => "semgrep";
    public override string Name => "Semgrep";
    protected override string Executable => "semgrep";
    protected override string? OverridePath(ScanOptions o) => o.SemgrepPath;
    protected override string InstallHint => "Install it with 'pip install semgrep' or pass --semgrep-path.";
    protected override bool IsSuccess(int exitCode) => exitCode == 0;

    protected override Task<IReadOnlyList<string>> BuildArgsAsync(ScanContext ctx, string exe, string reportPath, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<string>>(new[]
        {
            "scan", "--sarif", "--output", reportPath, "--config", ctx.Options.SemgrepConfig,
            "--metrics", "off", "--quiet", ctx.Root,
        });
}
