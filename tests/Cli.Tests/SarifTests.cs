using System.Text.Json.Nodes;
using Vektor.Cli.Sarif;
using Xunit;

namespace Vektor.Cli.Tests;

public class SarifTests
{
    [Fact]
    public void Merge_collapses_runs_of_one_tool_and_drops_duplicates()
    {
        // A multi-targeting or multi-project build repeats the same finding in several logs.
        var a = Sarifs.Run("Compiler", ("SEC005", "Lib/A.cs", 4, "warning"), ("SEC004", "Lib/A.cs", 9, "warning"));
        var b = Sarifs.Run("Compiler", ("SEC005", "Lib/A.cs", 4, "warning"), ("SEC001", "Web/P.cs", 2, "note"));

        var merged = SarifMerger.Merge(new[] { a, b });

        var run = Assert.Single(SarifIo.Runs(merged));
        Assert.Equal(3, ((JsonArray)run["results"]!).Count);
        Assert.Equal(3, ((JsonArray)run["tool"]!["driver"]!["rules"]!).Count);
    }

    [Fact]
    public void Merge_keeps_different_tools_in_separate_runs_and_rebuilds_rule_indexes()
    {
        var merged = SarifMerger.Merge(new[]
        {
            Sarifs.Run("Compiler", ("SEC005", "A.cs", 1, "warning")),
            Sarifs.Run("Semgrep", ("rules.xss", "a.js", 3, "error")),
        });

        var runs = SarifIo.Runs(merged).ToList();
        Assert.Equal(2, runs.Count);
        foreach (var run in runs)
        {
            var result = (JsonObject)((JsonArray)run["results"]!)[0]!;
            var index = result["ruleIndex"]!.GetValue<int>();
            Assert.Equal(result["ruleId"]!.GetValue<string>(), run["tool"]!["driver"]!["rules"]![index]!["id"]!.GetValue<string>());
        }
        Assert.Equal("2.1.0", merged["version"]!.GetValue<string>());
        Assert.NotNull(merged["$schema"]);
    }

    [Fact]
    public void Merge_prunes_rules_nothing_references()
    {
        var run = Sarifs.Run("Compiler", ("SEC005", "A.cs", 1, "warning"));
        ((JsonArray)run["tool"]!["driver"]!["rules"]!).Add(new JsonObject { ["id"] = "CS0168" });

        var merged = SarifMerger.Merge(new[] { run });

        Assert.Single((JsonArray)SarifIo.Runs(merged).Single()["tool"]!["driver"]!["rules"]!);
    }

    [Fact]
    public void Normalize_makes_uris_repo_relative_and_tags_the_source()
    {
        var run = Sarifs.Run("Compiler", ("SEC005", "file:///repo/src/Lib/A.cs", 4, "warning"));

        var result = new SarifNormalizer("/repo").Normalize(run, "build");

        var artifact = result["results"]![0]!["locations"]![0]!["physicalLocation"]!["artifactLocation"]!;
        Assert.Equal("src/Lib/A.cs", artifact["uri"]!.GetValue<string>());
        Assert.Equal("%SRCROOT%", artifact["uriBaseId"]!.GetValue<string>());
        Assert.Equal("build", result["properties"]!["vektorSource"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("/repo/src/Lib/obj/Debug/Gen.cs")]
    [InlineData("src/web/node_modules/x/index.js")]
    [InlineData("bin/Release/thing.cs")]
    public void Normalize_drops_build_output_and_dependencies(string uri)
    {
        var run = Sarifs.Run("Compiler", ("SEC005", uri, 1, "warning"), ("SEC004", "src/Real.cs", 1, "warning"));

        var result = new SarifNormalizer("/repo").Normalize(run, "build");

        Assert.Single((JsonArray)result["results"]!);
    }

    [Fact]
    public void Normalize_fills_in_missing_levels_from_the_rule_then_the_sarif_default()
    {
        var run = Sarifs.Run("Osv", ("GHSA-1", "a.csproj", 1, null), ("GHSA-2", "a.csproj", 2, null));
        ((JsonObject)((JsonArray)run["tool"]!["driver"]!["rules"]!)[0]!)["defaultConfiguration"] = new JsonObject { ["level"] = "error" };

        var results = (JsonArray)new SarifNormalizer("/repo").Normalize(run, "osv")["results"]!;

        Assert.Equal("error", results[0]!["level"]!.GetValue<string>());
        Assert.Equal("warning", results[1]!["level"]!.GetValue<string>());
    }

    [Fact]
    public void Normalize_applies_the_filter_to_normalized_findings()
    {
        var run = Sarifs.Run("Compiler", ("SEC005", "A.cs", 1, "warning"), ("CS0168", "A.cs", 2, "warning"));

        var result = new SarifNormalizer("/repo").Normalize(run, "build", f => f.RuleId.StartsWith("SEC"));

        var kept = Assert.Single((JsonArray)result["results"]!);
        Assert.Equal("SEC005", kept!["ruleId"]!.GetValue<string>());
    }

    [Fact]
    public void Parse_rejects_json_that_is_not_sarif()
    {
        Assert.Throws<InvalidDataException>(() => SarifIo.Parse("{\"hello\": 1}"));
    }

    [Fact]
    public void Findings_report_the_source_tag_when_present()
    {
        var run = new SarifNormalizer("/repo").Normalize(Sarifs.Run("Gitleaks", ("aws-key", "a.txt", 7, "error")), "gitleaks");

        var finding = Assert.Single(FindingReader.Read(SarifIo.NewLog(new[] { run })));

        Assert.Equal(("gitleaks", "Gitleaks", "aws-key", "error", "a.txt", 7), (finding.Source, finding.Tool, finding.RuleId, finding.Level, finding.Uri, finding.Line));
    }
}
