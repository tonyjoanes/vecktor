namespace Vektor.Cli.Scanners;

/// <summary>Gitleaks: committed secrets. Matches are redacted so the SARIF never contains the secret itself.</summary>
internal sealed class GitleaksScanner : ExternalScanner
{
    public override string Key => "gitleaks";
    public override string Name => "Gitleaks";
    protected override string Executable => "gitleaks";
    protected override string? OverridePath(ScanOptions o) => o.GitleaksPath;
    protected override string InstallHint => "Run 'vektor tools install gitleaks', install it from https://github.com/gitleaks/gitleaks, or pass --gitleaks-path.";
    protected override bool IsSuccess(int exitCode) => exitCode == 0;

    protected override Task<IReadOnlyList<string>> BuildArgsAsync(ScanContext ctx, string exe, string reportPath, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<string>>(new[]
        {
            "detect", "--source", ctx.Root, "--no-git", "--redact", "--no-banner",
            "--report-format", "sarif", "--report-path", reportPath, "--exit-code", "0",
        });
}
