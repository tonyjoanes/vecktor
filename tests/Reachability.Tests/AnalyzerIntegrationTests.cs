using System.Diagnostics;
using Vektor.Reachability;
using Xunit;

namespace Vektor.Reachability.Tests;

/// <summary>Builds a real multi-project solution on disk, restores it from NuGet and runs the analyzer through MSBuildWorkspace.</summary>
public sealed class SolutionFixture : IAsyncLifetime
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "vektor-reach-" + Guid.NewGuid().ToString("N")[..8]);
    public string Solution => Path.Combine(Root, "Demo.sln");

    public async Task InitializeAsync()
    {
        // Calls Newtonsoft.Json directly: reachable.
        Project("Web", "Newtonsoft.Json", "12.0.1", """
            namespace Web;
            public class Api { public string Dump(object o) => Newtonsoft.Json.JsonConvert.SerializeObject(o); }
            """);
        // Declares Polly but never touches it: indirect, declared directly.
        Project("Worker", "Polly", "7.2.4", """
            namespace Worker;
            public class Job { public int Run() => 42; }
            """);
        // Uses Microsoft.Data.Sqlite.Core; SQLitePCLRaw.core only arrives transitively.
        Project("Store", "Microsoft.Data.Sqlite.Core", "8.0.0", """
            namespace Store;
            public class Db { public object Open() => new Microsoft.Data.Sqlite.SqliteConnection("Data Source=:memory:"); }
            """);
        // Test project that does use Humanizer.Core: test-only.
        Project("Web.Tests", "Humanizer.Core", "2.14.1", """
            namespace Web.Tests;
            public class T { public string S() => Humanizer.StringExtensions.Humanize("some_value"); }
            """);

        await Dotnet(Root, "new", "sln", "-n", "Demo", "--format", "sln");
        await Dotnet(Root, "sln", "Demo.sln", "add", "Web/Web.csproj", "Worker/Worker.csproj", "Store/Store.csproj", "Web.Tests/Web.Tests.csproj");
        await Dotnet(Root, "restore", "Demo.sln", "-nologo", "-v:q");
    }

    public Task DisposeAsync()
    {
        try { Directory.Delete(Root, true); } catch (IOException) { }
        return Task.CompletedTask;
    }

    private void Project(string name, string package, string version, string code)
    {
        var dir = Path.Combine(Root, name);
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, name + ".csproj"), $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework><ImplicitUsings>disable</ImplicitUsings></PropertyGroup>
              <ItemGroup><PackageReference Include="{package}" Version="{version}" /></ItemGroup>
            </Project>
            """);
        File.WriteAllText(Path.Combine(dir, "Code.cs"), code);
    }

    private static async Task Dotnet(string dir, params string[] args)
    {
        var info = new ProcessStartInfo("dotnet") { WorkingDirectory = dir, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) info.ArgumentList.Add(a);
        info.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
        // Reusable MSBuild worker nodes inherit our redirected pipes and keep them open after the command exits,
        // which would make ReadToEnd wait forever.
        info.Environment["MSBUILDDISABLENODEREUSE"] = "1";
        info.Environment["DOTNET_CLI_USE_MSBUILD_SERVER"] = "0";
        using var p = Process.Start(info)!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var stdout = p.StandardOutput.ReadToEndAsync(timeout.Token);
        var stderr = p.StandardError.ReadToEndAsync(timeout.Token);
        await p.WaitForExitAsync(timeout.Token);
        var output = await stdout + await stderr;
        if (p.ExitCode != 0) throw new InvalidOperationException($"dotnet {string.Join(' ', args)} failed: {output}");
    }
}

[Trait("Category", "Integration")]
public class AnalyzerIntegrationTests(SolutionFixture fx) : IClassFixture<SolutionFixture>
{
    private static VulnerablePackage Pkg(string name, string version, string ecosystem = "NuGet") =>
        new(ecosystem, name, version, new[] { "packages.lock.json" },
            new[] { new Vulnerability("GHSA-test-" + name, new[] { "CVE-0000-0000" }, "test", 7.5, "high") });

    private async Task<ReachabilityReport> Analyze(params VulnerablePackage[] packages) =>
        await new PackageUsageAnalyzer().AnalyzeAsync(fx.Solution, fx.Root, packages);

    private static PackageVerdict Of(ReachabilityReport r, string name) => r.Verdicts.Single(v => v.Package.Name == name);

    [Fact]
    public async Task Classifies_every_kind_of_package_correctly()
    {
        var report = await Analyze(
            Pkg("Newtonsoft.Json", "12.0.1"),
            Pkg("Polly", "7.2.4"),
            Pkg("SQLitePCLRaw.core", "2.1.6"),
            Pkg("Humanizer.Core", "2.14.1"),
            Pkg("Serilog", "3.0.0"),
            Pkg("lodash", "4.17.0", "npm"));

        var reachable = Of(report, "Newtonsoft.Json");
        Assert.Equal(ReachabilityKind.Reachable, reachable.Reachability);
        Assert.Contains(reachable.Evidence, e => e.File == "Web/Code.cs" && e.Line == 2 && e.Symbol.Contains("SerializeObject"));
        Assert.Equal(1, reachable.ReferenceCount); // JsonConvert.SerializeObject is one call site, not two references
        Assert.Equal(new[] { "Web" }, reachable.Projects);
        Assert.True(reachable.DeclaredDirectly);

        var unused = Of(report, "Polly");
        Assert.Equal(ReachabilityKind.Indirect, unused.Reachability);
        Assert.True(unused.DeclaredDirectly);
        Assert.Contains("remove it or upgrade", unused.Explanation);

        var transitive = Of(report, "SQLitePCLRaw.core");
        Assert.Equal(ReachabilityKind.Indirect, transitive.Reachability);
        Assert.False(transitive.DeclaredDirectly);
        Assert.Contains("transitively", transitive.Explanation);

        Assert.Equal(ReachabilityKind.TestOnly, Of(report, "Humanizer.Core").Reachability);
        Assert.Equal(ReachabilityKind.NotUsed, Of(report, "Serilog").Reachability);
        Assert.Equal(ReachabilityKind.NotAnalyzed, Of(report, "lodash").Reachability);
    }

    [Fact]
    public async Task Package_names_match_case_insensitively()
    {
        var report = await Analyze(Pkg("newtonsoft.JSON", "12.0.1"));

        Assert.Equal(ReachabilityKind.Reachable, report.Verdicts.Single().Reachability);
    }

    [Fact]
    public async Task A_single_project_file_can_be_analyzed_on_its_own()
    {
        var report = await new PackageUsageAnalyzer().AnalyzeAsync(Path.Combine(fx.Root, "Web", "Web.csproj"), fx.Root, new[] { Pkg("Newtonsoft.Json", "12.0.1") });

        Assert.Equal(ReachabilityKind.Reachable, report.Verdicts.Single().Reachability);
    }

    [Fact]
    public async Task No_vulnerable_nuget_packages_means_nothing_is_loaded()
    {
        var report = await new PackageUsageAnalyzer().AnalyzeAsync(Path.Combine(fx.Root, "does-not-exist.sln"), fx.Root, new[] { Pkg("lodash", "1.0.0", "npm") });

        Assert.Equal(ReachabilityKind.NotAnalyzed, report.Verdicts.Single().Reachability); // no workspace needed, so the bad path is never opened
    }
}
