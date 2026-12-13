using System.Text.RegularExpressions;
using Vektor.Cli.Reporting;
using Vektor.Cli.Sarif;
using Vektor.Cli.Scanners;
using Vektor.Reachability;

namespace Vektor.Cli;

internal sealed class ScanCommand(
    IProcessRunner runner,
    IToolLocator locator,
    IReadOnlyList<IScanner> scanners,
    TextWriter stdout,
    TextWriter stderr,
    string analyzerDirectory,
    bool colorAllowed,
    IReachabilityAnalyzer? reachabilityAnalyzer = null)
{
    public async Task<int> RunAsync(ScanOptions options, CancellationToken ct)
    {
        var target = Path.GetFullPath(options.Path);
        if (!File.Exists(target) && !Directory.Exists(target))
        {
            stderr.WriteLine($"vektor: path not found: {options.Path}");
            return ExitCodes.Usage;
        }
        var root = Directory.Exists(target) ? target : Path.GetDirectoryName(target)!;
        var workDir = Path.Combine(Path.GetTempPath(), "vektor-" + Guid.NewGuid().ToString("N")[..12]);
        Directory.CreateDirectory(workDir);

        try
        {
            var ctx = new ScanContext(root, target, workDir, options, runner, locator, analyzerDirectory);
            var selected = scanners.Where(s => options.Enabled.Contains(s.Key)).ToList();
            var results = (await Task.WhenAll(selected.Select(s => RunOne(s, ctx, ct))).ConfigureAwait(false)).ToList();

            ReachabilityReport? reachability = null;
            var osv = results.FindIndex(r => r.Key == "osv" && r.Status == ScanStatus.Ok && r.Payload is IReadOnlyList<VulnerablePackage> { Count: > 0 });
            if (options.Reachability && osv >= 0)
            {
                var packages = (IReadOnlyList<VulnerablePackage>)results[osv].Payload!;
                var stage = new ReachabilityStage(reachabilityAnalyzer ?? new RoslynReachabilityAnalyzer());
                var (report, note) = await stage.RunAsync(ctx, results, packages, ct).ConfigureAwait(false);
                reachability = report;
                results[osv] = report is null
                    ? results[osv] with { Message = note }
                    : results[osv] with { Runs = new[] { OsvSarif.Build(packages, report) }, Message = note };
            }

            var normalizer = new SarifNormalizer(root);
            var buildRules = new Regex(options.BuildRules, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
            var runs = new List<System.Text.Json.Nodes.JsonObject>();
            foreach (var r in results)
                foreach (var run in r.Runs)
                    runs.Add(normalizer.Normalize(run, r.Key, r.Key == "build" ? f => buildRules.IsMatch(f.RuleId) : null, dropBuildOutput: r.Key != "osv"));

            var merged = SarifMerger.Merge(runs);
            SarifIo.Save(merged, options.Output);

            var findings = FindingReader.Read(merged).ToList();
            var color = colorAllowed && !options.NoColor;
            new ConsoleSummary(stdout, color).Write(options.Path, results, findings, options.Output, reachability);

            if (results.All(r => r.Status != ScanStatus.Ok)) return ExitCodes.ToolFailure;
            if (options.FailOn != Severity.None && findings.Any(f => ConsoleSummary.Rank(f.Level) >= (int)options.FailOn))
                return ExitCodes.FindingsAtOrAboveThreshold;
            return results.Any(r => r.Status == ScanStatus.Failed) ? ExitCodes.ToolFailure : ExitCodes.Ok;
        }
        finally
        {
            try { Directory.Delete(workDir, recursive: true); }
            catch (IOException) { /* temp cleanup is best effort */ }
        }
    }

    private static async Task<ScannerResult> RunOne(IScanner scanner, ScanContext ctx, CancellationToken ct)
    {
        try { return await scanner.RunAsync(ctx, ct).ConfigureAwait(false); }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return ScannerResult.Failed(scanner.Key, scanner.Name, e.Message);
        }
    }
}

internal static class ExitCodes
{
    public const int Ok = 0;
    public const int FindingsAtOrAboveThreshold = 1;
    public const int ToolFailure = 2;
    public const int Usage = 64;
}
