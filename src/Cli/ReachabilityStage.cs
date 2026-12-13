using Vektor.Cli.Scanners;
using Vektor.Reachability;

namespace Vektor.Cli;

internal interface IReachabilityAnalyzer
{
    Task<ReachabilityReport> AnalyzeAsync(string target, string root, IReadOnlyList<VulnerablePackage> packages, CancellationToken ct);
}

internal sealed class RoslynReachabilityAnalyzer : IReachabilityAnalyzer
{
    public Task<ReachabilityReport> AnalyzeAsync(string target, string root, IReadOnlyList<VulnerablePackage> packages, CancellationToken ct) =>
        new PackageUsageAnalyzer().AnalyzeAsync(target, root, packages, ct);
}

/// <summary>Runs after the scanners: needs OSV-Scanner's packages and a restored solution to load.</summary>
internal sealed class ReachabilityStage(IReachabilityAnalyzer analyzer)
{
    public async Task<(ReachabilityReport? Report, string? Note)> RunAsync(
        ScanContext ctx, IReadOnlyList<ScannerResult> results, IReadOnlyList<VulnerablePackage> packages, CancellationToken ct)
    {
        var target = BuildScanner.FindBuildTarget(ctx.Target);
        if (target is null)
            return (null, "reachability skipped: no .sln, .slnx or .csproj found (or more than one in the folder), so every CVE is reported as found");

        var restored = results.Any(r => r.Key == "build" && r.Status == ScanStatus.Ok);
        string? restoreNote = null;
        if (!restored)
        {
            var dotnet = ctx.Locator.Find("dotnet", null);
            if (dotnet is null) restoreNote = "dotnet not found, so the solution could not be restored";
            else
            {
                var restore = await ctx.Runner.RunAsync(new ProcessSpec(dotnet, new[] { "restore", target, "-nologo", "-v:q", "-p:NuGetAudit=false", "-p:TreatWarningsAsErrors=false" }, ctx.Root, TimeSpan.FromMinutes(10)), ct).ConfigureAwait(false);
                if (restore.ExitCode != 0) restoreNote = "dotnet restore failed; reachability may be incomplete";
            }
        }

        try
        {
            var report = await analyzer.AnalyzeAsync(target, ctx.Root, packages, ct).ConfigureAwait(false);
            var notes = report.Notes.Take(1).Concat(restoreNote is null ? Array.Empty<string>() : new[] { restoreNote }).ToList();
            var more = report.Notes.Count > 1 ? $" (+{report.Notes.Count - 1} more)" : "";
            return (report, notes.Count == 0 ? null : "reachability: " + string.Join("; ", notes) + more);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return (null, $"reachability analysis failed ({e.GetType().Name}: {e.Message.Split('\n')[0]}); every CVE is reported as found");
        }
    }
}
