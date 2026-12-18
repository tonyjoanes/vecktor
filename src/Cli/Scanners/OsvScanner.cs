using Vektor.Cli.Sarif;
using Vektor.Reachability;

namespace Vektor.Cli.Scanners;

/// <summary>OSV-Scanner: known-vulnerable NuGet packages. v2 uses "scan source", v1 takes flags directly.</summary>
internal sealed class OsvScanner : ExternalScanner
{
    public override string Key => "osv";
    public override string Name => "OSV-Scanner";
    protected override string Executable => "osv-scanner";
    protected override string? OverridePath(ScanOptions o) => o.OsvPath;
    protected override string InstallHint => "Run 'vektor tools install osv', install it from https://github.com/google/osv-scanner, or pass --osv-path.";
    protected override bool ReportOnStdout => true;

    // 0 = clean, 1 = vulnerabilities found, 128 = nothing to scan.
    protected override bool IsSuccess(int exitCode) => exitCode is 0 or 1 or 128;

    protected override async Task<IReadOnlyList<string>> BuildArgsAsync(ScanContext ctx, string exe, string reportPath, CancellationToken ct)
    {
        var version = await ctx.Runner.RunAsync(new ProcessSpec(exe, new[] { "--version" }, ctx.Root, TimeSpan.FromSeconds(30)), ct).ConfigureAwait(false);
        // Reachability needs package names, versions and vulnerabilities, which OSV's JSON gives directly.
        var format = ctx.Options.Reachability ? "json" : "sarif";
        return MajorVersion(version.Stdout + version.Stderr) >= 2
            ? new[] { "scan", "source", "--format", format, "-r", ctx.Root }
            : new[] { "--format", format, "-r", ctx.Root };
    }

    protected override ScannerResult ParseOutput(string output, ScanContext ctx)
    {
        if (!ctx.Options.Reachability) return base.ParseOutput(output, ctx);

        var packages = OsvJson.Parse(output);
        var runs = packages.Count == 0 ? Array.Empty<System.Text.Json.Nodes.JsonObject>() : new[] { OsvSarif.Build(packages, null) };
        return new ScannerResult(Key, Name, ScanStatus.Ok, runs) { Payload = packages };
    }

    internal static int MajorVersion(string versionOutput)
    {
        var match = System.Text.RegularExpressions.Regex.Match(versionOutput, @"(\d+)\.\d+\.\d+");
        return match.Success ? int.Parse(match.Groups[1].Value) : 1;
    }
}
