using System.Text.Json.Nodes;
using Vektor.Cli;
using Vektor.Cli.Sarif;
using Vektor.Cli.Scanners;
using Xunit;

namespace Vektor.Cli.Tests;

public class ScanCommandTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "vektor-cmd-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly StringWriter _out = new(), _err = new();

    public ScanCommandTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, true);

    private string Output => Path.Combine(_dir, "results.sarif");

    private Task<int> Run(string[] extraArgs, params IScanner[] scanners) =>
        Entry.RunAsync(new[] { "scan", _dir, "-o", Output, "--no-color" }.Concat(extraArgs).ToArray(), _out, _err,
            new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator(), "/none", color: false, scanners);

    private static FakeScanner Build(params (string, string, int, string?)[] results) =>
        new("build", ScanStatus.Ok, Sarifs.Run("Compiler", results));

    [Fact]
    public async Task Merges_every_scanner_into_one_valid_sarif_file_and_prints_a_summary()
    {
        var code = await Run(Array.Empty<string>(),
            Build(("SEC005", Path.Combine(_dir, "Lib", "S.cs"), 4, "warning"), ("CS0168", "Lib/S.cs", 9, "warning")),
            new FakeScanner("gitleaks", ScanStatus.Ok, Sarifs.Run("gitleaks", ("aws-key", "config/prod.txt", 7, "error"))),
            new FakeScanner("osv", ScanStatus.Skipped));

        var log = SarifIo.Load(Output);
        var findings = FindingReader.Read(log).ToList();
        Assert.Equal(1, code); // a gitleaks error with the default --fail-on error
        Assert.Equal(new[] { "SEC005", "aws-key" }, findings.Select(f => f.RuleId).OrderBy(x => x == "aws-key"));
        Assert.DoesNotContain(findings, f => f.RuleId == "CS0168"); // compiler noise is filtered out of the build run
        Assert.Contains("Lib/S.cs", findings.Select(f => f.Uri)); // made repo-relative
        Assert.Contains("BUILD", _out.ToString());
        Assert.Contains("GITLEAKS", _out.ToString());
        Assert.Contains("skipped", _out.ToString());
        Assert.Contains("SARIF written to", _out.ToString());
    }

    [Fact]
    public async Task Fail_on_controls_the_exit_code()
    {
        var warnings = Build(("SEC005", "A.cs", 1, "warning"));

        Assert.Equal(0, await Run(Array.Empty<string>(), warnings));            // default threshold is error
        Assert.Equal(1, await Run(new[] { "--fail-on", "warning" }, warnings));
        Assert.Equal(0, await Run(new[] { "--fail-on", "none" }, Build(("SEC005", "A.cs", 1, "error"))));
    }

    [Fact]
    public async Task Exit_code_is_2_when_nothing_could_run_or_a_scanner_failed()
    {
        Assert.Equal(2, await Run(Array.Empty<string>(), new FakeScanner("build", ScanStatus.Skipped), new FakeScanner("osv", ScanStatus.Skipped)));
        Assert.Equal(2, await Run(Array.Empty<string>(), Build(("SEC005", "A.cs", 1, "warning")), new FakeScanner("osv", ScanStatus.Failed)));
    }

    [Fact]
    public async Task Only_runs_the_requested_scanners()
    {
        var code = await Run(new[] { "--only", "build" }, Build(), new FakeScanner("osv", ScanStatus.Failed));

        Assert.Equal(0, code);
        Assert.DoesNotContain("OSV", _out.ToString());
    }

    [Fact]
    public async Task A_scanner_that_throws_is_reported_not_fatal()
    {
        var code = await Run(Array.Empty<string>(), Build(("SEC005", "A.cs", 1, "warning")), new ThrowingScanner());

        Assert.Equal(2, code);
        Assert.Contains("kaboom", _out.ToString());
        Assert.True(File.Exists(Output)); // the results from the scanners that worked are still written
    }

    [Fact]
    public async Task Usage_errors_exit_64_and_name_the_problem()
    {
        var code = await Entry.RunAsync(new[] { "scan", "--fail-on", "loud" }, _out, _err, new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator(), "/none", false);

        Assert.Equal(64, code);
        Assert.Contains("--fail-on", _err.ToString());
    }

    [Fact]
    public async Task A_path_that_does_not_exist_is_a_usage_error()
    {
        var code = await Entry.RunAsync(new[] { "scan", Path.Combine(_dir, "nope") }, _out, _err, new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator(), "/none", false);

        Assert.Equal(64, code);
    }

    private sealed class ThrowingScanner : IScanner
    {
        public string Key => "semgrep";
        public string Name => "Semgrep";
        public Task<ScannerResult> RunAsync(ScanContext context, CancellationToken ct) => throw new InvalidOperationException("kaboom");
    }
}
