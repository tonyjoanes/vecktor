using Vektor.Reachability;
using Xunit;

namespace Vektor.Reachability.Tests;

public class ParserTests
{
    private const string Sample = """
    {
      "results": [
        {
          "source": { "path": "/repo/App/packages.lock.json", "type": "lockfile" },
          "packages": [
            {
              "package": { "name": "Newtonsoft.Json", "version": "12.0.1", "ecosystem": "NuGet" },
              "vulnerabilities": [
                { "id": "GHSA-5crp-9r3c-p9vr", "aliases": ["CVE-2024-21907"], "summary": "Improper handling of exceptional conditions" }
              ],
              "groups": [ { "ids": ["GHSA-5crp-9r3c-p9vr"], "max_severity": "7.5" } ]
            },
            {
              "package": { "name": "lodash", "version": "4.17.0", "ecosystem": "npm" },
              "vulnerabilities": [ { "id": "GHSA-lodash", "database_specific": { "severity": "MODERATE" }, "details": "Prototype pollution\nmore" } ]
            },
            { "package": { "name": "Clean", "version": "1.0.0", "ecosystem": "NuGet" }, "vulnerabilities": [] }
          ]
        },
        {
          "source": { "path": "/repo/App/bin/Debug/App.deps.json", "type": "lockfile" },
          "packages": [
            {
              "package": { "name": "newtonsoft.json", "version": "12.0.1", "ecosystem": "NuGet" },
              "vulnerabilities": [ { "id": "GHSA-5crp-9r3c-p9vr", "aliases": ["CVE-2024-21907"] }, { "id": "GHSA-second", "aliases": [] } ],
              "groups": [ { "ids": ["GHSA-5crp-9r3c-p9vr", "CVE-2024-21907"], "max_severity": "7.5" } ]
            }
          ]
        }
      ]
    }
    """;

    [Fact]
    public void Osv_json_is_grouped_by_package_with_deduplicated_vulnerabilities_and_manifests()
    {
        var packages = OsvJson.Parse(Sample.Replace("\r", ""));

        Assert.Equal(new[] { "Newtonsoft.Json", "lodash" }, packages.Select(p => p.Name)); // 'Clean' has no vulnerabilities
        var json = packages[0];
        Assert.Equal("NuGet", json.Ecosystem);
        Assert.Equal(2, json.ManifestPaths.Count);
        Assert.Equal(new[] { "GHSA-5crp-9r3c-p9vr", "GHSA-second" }, json.Vulnerabilities.Select(v => v.Id));
    }

    [Fact]
    public void Severity_comes_from_the_group_score_then_the_database_label()
    {
        var packages = OsvJson.Parse(Sample.Replace("\r", ""));

        var scored = packages[0].Vulnerabilities[0];
        Assert.Equal(7.5, scored.Score);
        Assert.Equal("high", scored.Severity);
        Assert.Equal("CVE-2024-21907", scored.DisplayId);
        Assert.Equal("medium", packages[1].Vulnerabilities[0].Severity); // MODERATE
        Assert.Equal("Prototype pollution", packages[1].Vulnerabilities[0].Summary);
        Assert.Equal("unknown", packages[0].Vulnerabilities[1].Severity);
    }

    [Theory]
    [InlineData(9.8, "critical")]
    [InlineData(7.0, "high")]
    [InlineData(5.3, "medium")]
    [InlineData(2.0, "low")]
    [InlineData(0.0, "unknown")]
    public void Scores_map_to_cvss_bands(double score, string expected) => Assert.Equal(expected, OsvJson.FromScore(score));

    [Fact]
    public void Output_that_is_not_json_or_not_an_object_is_rejected()
    {
        Assert.ThrowsAny<Exception>(() => OsvJson.Parse("<html>proxy error</html>"));
        Assert.Throws<InvalidDataException>(() => OsvJson.Parse("[]"));
    }

    [Fact]
    public void Empty_results_mean_no_vulnerable_packages() => Assert.Empty(OsvJson.Parse("{\"results\": []}"));

    [Theory]
    [InlineData("/home/u/.nuget/packages/newtonsoft.json/12.0.1/lib/net6.0/Newtonsoft.Json.dll", "newtonsoft.json", "12.0.1")]
    [InlineData(@"C:\Users\u\.nuget\packages\serilog\3.0.0\lib\net8.0\Serilog.dll", "serilog", "3.0.0")]
    [InlineData("/usr/share/dotnet/packs/Microsoft.NETCore.App.Ref/10.0.0/ref/net10.0/System.Runtime.dll", "Microsoft.NETCore.App.Ref", "10.0.0")]
    [InlineData("/home/u/.nuget/packages/foo/1.0.0-beta.1/runtimes/linux-x64/lib/net8.0/Foo.dll", "foo", "1.0.0-beta.1")]
    public void Package_ids_are_read_from_the_nuget_cache_path(string path, string id, string version)
    {
        Assert.Equal((id, version), NuGetPaths.FromAssemblyPath(path));
    }

    [Theory]
    [InlineData("/work/app/bin/Debug/net10.0/App.dll")]
    [InlineData("/work/lib/ref/lib/thing.dll")]
    [InlineData("")]
    [InlineData(null)]
    public void Paths_outside_a_package_folder_are_not_packages(string? path) => Assert.Null(NuGetPaths.FromAssemblyPath(path));

    [Fact]
    public void Assets_file_gives_the_closure_and_the_directly_declared_packages()
    {
        var assets = ProjectAssets.Parse("""
        {
          "libraries": {
            "Newtonsoft.Json/12.0.1": { "type": "package" },
            "SQLitePCLRaw.core/2.1.6": { "type": "package" },
            "Other.Project/1.0.0": { "type": "project" }
          },
          "projectFileDependencyGroups": { "net10.0": [ "Newtonsoft.Json >= 12.0.1" ] }
        }
        """);

        Assert.True(assets.Closure.SetEquals(new[] { "Newtonsoft.Json", "SQLitePCLRaw.core" }));
        Assert.True(assets.Direct.SetEquals(new[] { "newtonsoft.json" }));
    }

    [Theory]
    [InlineData("/s/Thing.Tests/Thing.Tests.csproj", true)]
    [InlineData("/s/Thing.IntegrationTests/Thing.IntegrationTests.csproj", true)]
    [InlineData("/s/Thing/Thing.csproj", false)]
    public void Test_projects_are_recognised_by_name(string file, bool expected)
    {
        Assert.Equal(expected, TestProjects.IsTest("x", file, Array.Empty<string>()));
    }

    [Fact]
    public void Test_projects_are_recognised_by_their_test_framework_reference()
    {
        Assert.True(TestProjects.IsTest("x", "/s/Thing/Thing.csproj", new[] { "System.Runtime", "xunit.core" }));
    }
}
