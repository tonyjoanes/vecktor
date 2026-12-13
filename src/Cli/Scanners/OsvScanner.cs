namespace Vektor.Cli.Scanners;

/// <summary>OSV-Scanner: known-vulnerable NuGet packages. v2 uses "scan source", v1 takes flags directly.</summary>
internal sealed class OsvScanner : ExternalScanner
{
    public override string Key => "osv";
    public override string Name => "OSV-Scanner";
    protected override string Executable => "osv-scanner";
    protected override string? OverridePath(ScanOptions o) => o.OsvPath;
    protected override string InstallHint => "Install it from https://github.com/google/osv-scanner or pass --osv-path.";
    protected override bool ReportOnStdout => true;

    // 0 = clean, 1 = vulnerabilities found, 128 = nothing to scan.
    protected override bool IsSuccess(int exitCode) => exitCode is 0 or 1 or 128;

    protected override async Task<IReadOnlyList<string>> BuildArgsAsync(ScanContext ctx, string exe, string reportPath, CancellationToken ct)
    {
        var version = await ctx.Runner.RunAsync(new ProcessSpec(exe, new[] { "--version" }, ctx.Root, TimeSpan.FromSeconds(30)), ct).ConfigureAwait(false);
        return MajorVersion(version.Stdout + version.Stderr) >= 2
            ? new[] { "scan", "source", "--format", "sarif", "-r", ctx.Root }
            : new[] { "--format", "sarif", "-r", ctx.Root };
    }

    internal static int MajorVersion(string versionOutput)
    {
        var match = System.Text.RegularExpressions.Regex.Match(versionOutput, @"(\d+)\.\d+\.\d+");
        return match.Success ? int.Parse(match.Groups[1].Value) : 1;
    }
}
