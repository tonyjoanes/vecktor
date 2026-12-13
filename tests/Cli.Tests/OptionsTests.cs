using Vektor.Cli;
using Vektor.Cli.Scanners;
using Xunit;

namespace Vektor.Cli.Tests;

public class OptionsTests
{
    [Fact]
    public void Defaults_run_every_scanner_and_fail_on_errors()
    {
        var o = ScanOptionsParser.Parse(Array.Empty<string>());

        Assert.Equal(ScanOptions.AllScanners.OrderBy(x => x), o.Enabled.OrderBy(x => x));
        Assert.Equal(Severity.Error, o.FailOn);
        Assert.Equal("results.sarif", o.Output);
        Assert.True(o.InjectAnalyzers);
    }

    [Fact]
    public void Parses_path_output_and_selection()
    {
        var o = ScanOptionsParser.Parse(new[] { "src/App.sln", "-o", "out/r.sarif", "--skip", "semgrep,Gitleaks", "--fail-on", "warning", "--no-inject" });

        Assert.Equal("src/App.sln", o.Path);
        Assert.Equal("out/r.sarif", o.Output);
        Assert.Equal(new[] { "build", "osv" }, o.Enabled.OrderBy(x => x));
        Assert.Equal(Severity.Warning, o.FailOn);
        Assert.False(o.InjectAnalyzers);
    }

    [Fact]
    public void Reachability_is_on_unless_switched_off()
    {
        Assert.True(ScanOptionsParser.Parse(Array.Empty<string>()).Reachability);
        Assert.False(ScanOptionsParser.Parse(new[] { "--no-reachability" }).Reachability);
    }

    [Fact]
    public void Only_limits_the_scanners()
    {
        Assert.Equal(new[] { "build" }, ScanOptionsParser.Parse(new[] { "--only", "build" }).Enabled);
    }

    [Theory]
    [InlineData("--nope")]
    [InlineData("--fail-on")]
    [InlineData("--fail-on", "loud")]
    [InlineData("--only", "trivy")]
    [InlineData("--build-rules", "(")]
    public void Rejects_bad_input(params string[] args)
    {
        Assert.Throws<UsageException>(() => ScanOptionsParser.Parse(args));
    }

    [Fact]
    public void Rejects_skipping_everything_and_a_second_path()
    {
        Assert.Throws<UsageException>(() => ScanOptionsParser.Parse(new[] { "--skip", "build,osv,semgrep,gitleaks" }));
        Assert.Throws<UsageException>(() => ScanOptionsParser.Parse(new[] { "a", "b" }));
    }

    [Theory]
    [InlineData("SEC001", true)]
    [InlineData("CA3075", true)]
    [InlineData("CA5350", true)]
    [InlineData("CA2100", true)]
    [InlineData("CS0168", false)]
    [InlineData("CA1062", false)]
    public void Default_build_rules_keep_security_diagnostics_only(string id, bool kept)
    {
        Assert.Equal(kept, System.Text.RegularExpressions.Regex.IsMatch(id, ScanOptions.DefaultBuildRules));
    }

    [Theory]
    [InlineData("osv-scanner version: 2.2.1\nosv-scalibr version: 0.3.5", 2)]
    [InlineData("osv-scanner version: 1.9.2", 1)]
    [InlineData("", 1)]
    public void Reads_the_osv_scanner_major_version(string output, int major)
    {
        Assert.Equal(major, OsvScanner.MajorVersion(output));
    }
}
