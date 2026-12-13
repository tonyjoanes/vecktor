using System.Text.Json.Nodes;
using Vektor.Cli;
using Vektor.Cli.Sarif;
using Vektor.Cli.Scanners;
using Vektor.Reachability;
using Xunit;

namespace Vektor.Cli.Tests;

public class ReachabilityFlowTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "vektor-reach-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly StringWriter _out = new(), _err = new();

    public ReachabilityFlowTests()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "App.sln"), "");
    }

    public void Dispose() => Directory.Delete(_dir, true);

    private string Output => Path.Combine(_dir, "results.sarif");

    private static Vulnerability V(string id, double score, string severity) => new(id, new[] { "CVE-2024-0001" }, "summary of " + id, score, severity);

    private static VulnerablePackage Pkg(string name, string version, params Vulnerability[] vulns) =>
        new("NuGet", name, version, new[] { "/repo/packages.lock.json", "/repo/App/bin/Debug/App.deps.json" }, vulns);

    private static PackageVerdict Verdict(VulnerablePackage p, ReachabilityKind kind, bool declared = false, string why = "because", params Evidence[] evidence) =>
        new(p, kind, declared, new[] { "App" }, evidence, evidence.Length, why);

    private sealed class FakeOsv(IReadOnlyList<VulnerablePackage> packages) : IScanner
    {
        public string Key => "osv";
        public string Name => "OSV-Scanner";
        public Task<ScannerResult> RunAsync(ScanContext context, CancellationToken ct) =>
            Task.FromResult(new ScannerResult(Key, Name, ScanStatus.Ok, new[] { OsvSarif.Build(packages, null) }) { Payload = packages });
    }

    private sealed class FakeAnalyzer(Func<ReachabilityReport> result) : IReachabilityAnalyzer
    {
        public string? Target { get; private set; }
        public Task<ReachabilityReport> AnalyzeAsync(string target, string root, IReadOnlyList<VulnerablePackage> packages, CancellationToken ct)
        {
            Target = target;
            return Task.FromResult(result());
        }
    }

    private Task<int> Run(IReachabilityAnalyzer analyzer, FakeRunner runner, string[] args, params IScanner[] scanners) =>
        Entry.RunAsync(new[] { "scan", _dir, "-o", Output, "--no-color" }.Concat(args).ToArray(), _out, _err,
            runner, new FakeLocator("dotnet"), "/none", false, scanners, default, analyzer);

    private static FakeRunner Quiet() => new(_ => new ProcessResult(0, "", ""));

    [Fact]
    public async Task Reachable_vulnerabilities_stay_errors_and_the_rest_become_notes()
    {
        var used = Pkg("Newtonsoft.Json", "12.0.1", V("GHSA-used", 7.5, "high"));
        var declared = Pkg("Polly", "7.2.4", V("GHSA-polly", 9.8, "critical"));
        var transitive = Pkg("SQLitePCLRaw.core", "2.1.6", V("GHSA-sqlite", 7.0, "high"));
        var analyzer = new FakeAnalyzer(() => new ReachabilityReport(new[]
        {
            Verdict(used, ReachabilityKind.Reachable, true, "Application code references it 3 times in Web.", new Evidence("Web", "Web/Api.cs", 12, "JsonConvert.SerializeObject(object)")),
            Verdict(declared, ReachabilityKind.Indirect, true, "Declared in Worker but no code references it; remove it or upgrade."),
            Verdict(transitive, ReachabilityKind.Indirect, false, "Only pulled in transitively."),
        }, Array.Empty<string>()));

        var code = await Run(analyzer, Quiet(), Array.Empty<string>(), new FakeOsv(new[] { used, declared, transitive }));

        Assert.EndsWith("App.sln", analyzer.Target);
        var findings = FindingReader.Read(SarifIo.Load(Output)).ToDictionary(f => f.RuleId);
        Assert.Equal("error", findings["GHSA-used"].Level);
        Assert.Equal("note", findings["GHSA-polly"].Level);   // critical, but nothing calls it
        Assert.Equal("note", findings["GHSA-sqlite"].Level);
        Assert.Equal(1, code); // the one reachable error trips --fail-on error
        var text = _out.ToString();
        Assert.Contains("Reachable — action required (1)", text);
        Assert.Contains("Newtonsoft.Json 12.0.1", text);
        Assert.Contains("Web/Api.cs:12 uses JsonConvert.SerializeObject(object)", text);
        Assert.Contains("Not reachable — reported as notes (2)", text);
        Assert.Contains("declared but no code uses it", text);
        Assert.Contains("transitive only", text);
    }

    [Fact]
    public async Task Sarif_results_carry_the_reachability_verdict_and_the_evidence_locations()
    {
        var used = Pkg("Newtonsoft.Json", "12.0.1", V("GHSA-used", 7.5, "high"));
        var analyzer = new FakeAnalyzer(() => new ReachabilityReport(new[]
        {
            Verdict(used, ReachabilityKind.Reachable, true, "Application code references it.", new Evidence("Web", "Web/Api.cs", 12, "JsonConvert.SerializeObject(object)")),
        }, Array.Empty<string>()));

        await Run(analyzer, Quiet(), Array.Empty<string>(), new FakeOsv(new[] { used }));

        var result = (JsonObject)SarifIo.Runs(SarifIo.Load(Output)).Single()["results"]!.AsArray().Single()!;
        Assert.Equal("reachable", result["properties"]!["reachability"]!.GetValue<string>());
        Assert.Equal("Newtonsoft.Json", result["properties"]!["package"]!.GetValue<string>());
        var related = result["relatedLocations"]![0]!["physicalLocation"]!;
        Assert.Equal("Web/Api.cs", related["artifactLocation"]!["uri"]!.GetValue<string>());
        Assert.Equal(12, related["region"]!["startLine"]!.GetValue<int>());
        // The manifest location is the lock file, not the bin/ copy of the dependency list.
        Assert.Equal("/repo/packages.lock.json", result["locations"]![0]!["physicalLocation"]!["artifactLocation"]!["uri"]!.GetValue<string>());
    }

    [Fact]
    public async Task Without_a_build_scan_the_solution_is_restored_before_it_is_analyzed()
    {
        var pkg = Pkg("Newtonsoft.Json", "12.0.1", V("GHSA-used", 7.5, "high"));
        var runner = Quiet();
        var analyzer = new FakeAnalyzer(() => new ReachabilityReport(new[] { Verdict(pkg, ReachabilityKind.Reachable) }, Array.Empty<string>()));

        await Run(analyzer, runner, Array.Empty<string>(), new FakeOsv(new[] { pkg }));

        var restore = Assert.Single(runner.Calls);
        Assert.Equal("restore", restore.Args[0]);
        Assert.EndsWith("App.sln", restore.Args[1]);
    }

    [Fact]
    public async Task With_a_successful_build_scan_no_second_restore_happens()
    {
        var pkg = Pkg("Newtonsoft.Json", "12.0.1", V("GHSA-used", 7.5, "high"));
        var runner = Quiet();
        var analyzer = new FakeAnalyzer(() => new ReachabilityReport(new[] { Verdict(pkg, ReachabilityKind.Reachable) }, Array.Empty<string>()));

        await Run(analyzer, runner, Array.Empty<string>(), new FakeOsv(new[] { pkg }), new FakeScanner("build", ScanStatus.Ok, Sarifs.Run("Compiler")));

        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task A_failing_analysis_keeps_every_cve_visible_and_says_why()
    {
        var pkg = Pkg("Newtonsoft.Json", "12.0.1", V("GHSA-used", 7.5, "high"));
        var analyzer = new ThrowingAnalyzer();

        var code = await Run(analyzer, Quiet(), Array.Empty<string>(), new FakeOsv(new[] { pkg }));

        var finding = Assert.Single(FindingReader.Read(SarifIo.Load(Output)));
        Assert.Equal("error", finding.Level); // never silently downgraded when we could not check
        Assert.Contains("reachability analysis failed", _out.ToString());
        Assert.Contains("MSBuild exploded", _out.ToString());
        Assert.Equal(1, code);
    }

    [Fact]
    public async Task No_reachability_skips_the_stage_entirely()
    {
        var pkg = Pkg("Newtonsoft.Json", "12.0.1", V("GHSA-used", 7.5, "high"));
        var analyzer = new FakeAnalyzer(() => throw new InvalidOperationException("must not run"));

        await Run(analyzer, Quiet(), new[] { "--no-reachability" }, new FakeOsv(new[] { pkg }));

        Assert.Null(analyzer.Target);
        Assert.DoesNotContain("Vulnerable dependencies", _out.ToString());
    }

    [Fact]
    public async Task Vulnerabilities_in_non_nuget_ecosystems_are_reported_as_found_not_downgraded()
    {
        var npm = new VulnerablePackage("npm", "lodash", "4.17.0", new[] { "/repo/package-lock.json" }, new[] { V("GHSA-lodash", 7.4, "high") });
        var analyzer = new FakeAnalyzer(() => new ReachabilityReport(new[] { Verdict(npm, ReachabilityKind.NotAnalyzed) }, Array.Empty<string>()));

        await Run(analyzer, Quiet(), Array.Empty<string>(), new FakeOsv(new[] { npm }));

        Assert.Equal("error", Assert.Single(FindingReader.Read(SarifIo.Load(Output))).Level);
        Assert.Contains("Not analyzed (1)", _out.ToString());
    }

    [Theory]
    [InlineData("critical", ReachabilityKind.Reachable, "error")]
    [InlineData("high", ReachabilityKind.Reachable, "error")]
    [InlineData("medium", ReachabilityKind.Reachable, "warning")]
    [InlineData("unknown", ReachabilityKind.Reachable, "warning")]
    [InlineData("low", ReachabilityKind.Reachable, "note")]
    [InlineData("critical", ReachabilityKind.TestOnly, "note")]
    [InlineData("critical", ReachabilityKind.NotUsed, "note")]
    [InlineData("critical", ReachabilityKind.NotAnalyzed, "error")]
    public void Levels_follow_severity_and_reachability(string severity, ReachabilityKind kind, string expected)
    {
        var verdict = Verdict(Pkg("p", "1", V("id", 1, severity)), kind);

        Assert.Equal(expected, OsvSarif.LevelFor(severity, verdict));
    }

    [Fact]
    public void Severity_alone_decides_the_level_when_there_is_no_verdict()
    {
        Assert.Equal("error", OsvSarif.LevelFor("high", null));
        Assert.Equal("warning", OsvSarif.LevelFor("medium", null));
    }

    private sealed class ThrowingAnalyzer : IReachabilityAnalyzer
    {
        public Task<ReachabilityReport> AnalyzeAsync(string target, string root, IReadOnlyList<VulnerablePackage> packages, CancellationToken ct) =>
            throw new InvalidOperationException("MSBuild exploded");
    }
}
