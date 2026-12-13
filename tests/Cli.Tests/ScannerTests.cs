using Vektor.Cli;
using Vektor.Cli.Scanners;
using Xunit;

namespace Vektor.Cli.Tests;

public class ScannerTests : IDisposable
{
    private readonly string _work = Path.Combine(Path.GetTempPath(), "vektor-test-" + Guid.NewGuid().ToString("N")[..8]);

    public ScannerTests() => Directory.CreateDirectory(_work);
    public void Dispose() => Directory.Delete(_work, true);

    private ScanContext Context(FakeRunner runner, IToolLocator locator, ScanOptions? options = null) =>
        new("/repo", "/repo", _work, options ?? new ScanOptions(), runner, locator, Path.Combine(_work, "analyzers"));

    [Fact]
    public async Task Missing_tools_are_skipped_with_an_install_hint_not_failed()
    {
        var result = await new GitleaksScanner().RunAsync(Context(new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator()), default);

        Assert.Equal(ScanStatus.Skipped, result.Status);
        Assert.Contains("gitleaks not found", result.Message);
    }

    [Fact]
    public async Task Gitleaks_is_run_redacted_and_its_report_file_is_loaded()
    {
        var runner = new FakeRunner(spec =>
        {
            var report = spec.Args[spec.Args.ToList().IndexOf("--report-path") + 1];
            File.WriteAllText(report, Sarifs.Log(Sarifs.Run("gitleaks", ("aws-key", "a.txt", 7, "error"))));
            return new ProcessResult(0, "", "");
        });

        var result = await new GitleaksScanner().RunAsync(Context(runner, new FakeLocator("gitleaks")), default);

        Assert.Equal(ScanStatus.Ok, result.Status);
        Assert.Single(result.Runs);
        var call = Assert.Single(runner.Calls);
        Assert.Contains("--redact", call.Args); // the SARIF must never carry the secret itself
        Assert.Contains("--no-git", call.Args);
    }

    [Fact]
    public async Task Semgrep_runs_with_metrics_off_and_the_configured_ruleset()
    {
        var runner = new FakeRunner(_ => new ProcessResult(0, "", ""));
        var options = new ScanOptions { SemgrepConfig = "p/csharp" };

        var result = await new SemgrepScanner().RunAsync(Context(runner, new FakeLocator("semgrep"), options), default);

        Assert.Equal(ScanStatus.Ok, result.Status); // no report written = nothing found
        var args = runner.Calls.Single().Args;
        Assert.Equal("p/csharp", args[args.ToList().IndexOf("--config") + 1]);
        Assert.Equal("off", args[args.ToList().IndexOf("--metrics") + 1]);
    }

    [Fact]
    public async Task A_crashing_tool_is_reported_as_failed_with_its_last_error_line()
    {
        var runner = new FakeRunner(_ => new ProcessResult(2, "", "starting\nfatal: bad config\n"));

        var result = await new SemgrepScanner().RunAsync(Context(runner, new FakeLocator("semgrep")), default);

        Assert.Equal(ScanStatus.Failed, result.Status);
        Assert.Contains("fatal: bad config", result.Message);
    }

    [Theory]
    [InlineData("osv-scanner version: 2.1.0", "scan", "source")]
    [InlineData("osv-scanner version: 1.9.0", "--format", "sarif")]
    public async Task Osv_without_reachability_uses_the_sarif_command_line_that_matches_its_version(string version, string first, string second)
    {
        var runner = new FakeRunner(spec => spec.Args.Contains("--version")
            ? new ProcessResult(0, version, "")
            : new ProcessResult(1, Sarifs.Log(Sarifs.Run("osv-scanner", ("GHSA-xxxx", "App/App.csproj", 1, "error"))), "")); // exit 1 = vulnerabilities found

        var result = await new OsvScanner().RunAsync(Context(runner, new FakeLocator("osv-scanner"), new ScanOptions { Reachability = false }), default);

        Assert.Equal(ScanStatus.Ok, result.Status);
        Assert.Single(result.Runs);
        Assert.Null(result.Payload);
        var scan = runner.Calls.Last();
        Assert.Equal(new[] { first, second }, scan.Args.Take(2));
    }

    private const string OsvJson = """
        { "results": [ { "source": { "path": "/repo/App/packages.lock.json" }, "packages": [ {
            "package": { "name": "Newtonsoft.Json", "version": "12.0.1", "ecosystem": "NuGet" },
            "vulnerabilities": [ { "id": "GHSA-5crp-9r3c-p9vr", "aliases": ["CVE-2024-21907"], "summary": "DoS" } ],
            "groups": [ { "ids": ["GHSA-5crp-9r3c-p9vr"], "max_severity": "7.5" } ] } ] } ] }
        """;

    [Theory]
    [InlineData("osv-scanner version: 2.1.0", new[] { "scan", "source", "--format", "json" })]
    [InlineData("osv-scanner version: 1.9.0", new[] { "--format", "json" })]
    public async Task Osv_with_reachability_asks_for_json_and_keeps_the_packages_for_the_next_stage(string version, string[] expectedStart)
    {
        var runner = new FakeRunner(spec => spec.Args.Contains("--version") ? new ProcessResult(0, version, "") : new ProcessResult(1, OsvJson, ""));

        var result = await new OsvScanner().RunAsync(Context(runner, new FakeLocator("osv-scanner")), default);

        Assert.Equal(expectedStart, runner.Calls.Last().Args.Take(expectedStart.Length));
        Assert.Equal(ScanStatus.Ok, result.Status);
        var packages = Assert.IsAssignableFrom<IReadOnlyList<Vektor.Reachability.VulnerablePackage>>(result.Payload);
        Assert.Equal("Newtonsoft.Json", Assert.Single(packages).Name);
        Assert.Single(result.Runs); // a baseline SARIF run exists even if the reachability stage never happens
    }

    [Fact]
    public async Task Osv_exit_128_means_nothing_to_scan_not_a_failure()
    {
        var runner = new FakeRunner(spec => spec.Args.Contains("--version") ? new ProcessResult(0, "2.0.0", "") : new ProcessResult(128, "", "no packages"));

        var result = await new OsvScanner().RunAsync(Context(runner, new FakeLocator("osv-scanner")), default);

        Assert.Equal(ScanStatus.Ok, result.Status);
        Assert.Empty(result.Runs);
    }

    [Fact]
    public async Task Output_that_is_not_sarif_fails_the_scanner_instead_of_crashing_the_scan()
    {
        var runner = new FakeRunner(spec => spec.Args.Contains("--version") ? new ProcessResult(0, "2.0.0", "") : new ProcessResult(0, "<html>proxy error</html>", ""));

        var result = await new OsvScanner().RunAsync(Context(runner, new FakeLocator("osv-scanner")), default);

        Assert.Equal(ScanStatus.Failed, result.Status);
    }

    [Fact]
    public void Build_props_set_a_per_project_error_log_and_inject_the_analyzer_when_asked()
    {
        var with = BuildScanner.PropsFile("/tmp/logs", "/tool/analyzers/Vektor.Analyzers.dll");
        var without = BuildScanner.PropsFile("/tmp/logs", null);

        Assert.Contains("$(MSBuildProjectName)-$(TargetFramework).sarif,version=2.1", with);
        Assert.Contains("<Analyzer Include=\"/tool/analyzers/Vektor.Analyzers.dll\" />", with);
        Assert.DoesNotContain("<Analyzer", without);
    }

    [Fact]
    public void Build_target_discovery_prefers_a_single_solution_and_refuses_ambiguity()
    {
        File.WriteAllText(Path.Combine(_work, "App.csproj"), "<Project/>");
        Assert.EndsWith("App.csproj", BuildScanner.FindBuildTarget(_work));

        File.WriteAllText(Path.Combine(_work, "App.sln"), "");
        Assert.EndsWith("App.sln", BuildScanner.FindBuildTarget(_work));

        File.WriteAllText(Path.Combine(_work, "Other.sln"), "");
        Assert.Null(BuildScanner.FindBuildTarget(_work));
    }

    [Fact]
    public async Task Build_scanner_collects_the_sarif_logs_the_build_wrote()
    {
        File.WriteAllText(Path.Combine(_work, "App.sln"), "");
        var runner = new FakeRunner(spec =>
        {
            var props = spec.Args.Single(a => a.StartsWith("-p:CustomBeforeDirectoryBuildProps=")).Split('=', 2)[1];
            Assert.True(File.Exists(props));
            var logs = Path.Combine(_work, "build-logs");
            File.WriteAllText(Path.Combine(logs, "Web-net10.0.sarif"), Sarifs.Log(Sarifs.Run("Compiler", ("SEC001", "Web/P.cs", 2, "note"))));
            File.WriteAllText(Path.Combine(logs, "Lib-net10.0.sarif"), Sarifs.Log(Sarifs.Run("Compiler", ("SEC005", "Lib/S.cs", 4, "warning"))));
            return new ProcessResult(0, "", "");
        });
        var ctx = new ScanContext(_work, _work, _work, new ScanOptions(), runner, new FakeLocator("dotnet"), Path.Combine(_work, "analyzers"));

        var result = await new BuildScanner().RunAsync(ctx, default);

        Assert.Equal(ScanStatus.Ok, result.Status);
        Assert.Equal(2, result.Runs.Count);
        Assert.Contains("--no-incremental", runner.Calls.Single().Args);
    }

    [Fact]
    public async Task A_build_that_writes_no_sarif_is_a_failure_with_the_first_compiler_error()
    {
        File.WriteAllText(Path.Combine(_work, "App.sln"), "");
        var runner = new FakeRunner(_ => new ProcessResult(1, "Program.cs(3,1): error CS1002: ; expected\n", ""));
        var ctx = new ScanContext(_work, _work, _work, new ScanOptions(), runner, new FakeLocator("dotnet"), Path.Combine(_work, "analyzers"));

        var result = await new BuildScanner().RunAsync(ctx, default);

        Assert.Equal(ScanStatus.Failed, result.Status);
        Assert.Contains("CS1002", result.Message);
    }
}
