using System.Text.Json.Nodes;

namespace Vektor.Cli.Sarif;

internal sealed record Finding(string Source, string Tool, string RuleId, string Level, string Message, string? Uri, int? Line);

internal static class FindingReader
{
    public static IEnumerable<Finding> Read(JsonObject log) => ReadWithNodes(log).Select(x => x.Finding);

    /// <summary>Each finding together with the SARIF result it came from, so callers can annotate the result.</summary>
    public static IEnumerable<(JsonObject Result, Finding Finding)> ReadWithNodes(JsonObject log)
    {
        foreach (var run in SarifIo.Runs(log))
        {
            var tool = SarifIo.Str(run["tool"]?["driver"]?["name"]) ?? "unknown";
            var source = SarifIo.Str(run["properties"]?["vektorSource"]) ?? tool;
            if (run["results"] is not JsonArray results) continue;
            foreach (var r in results.OfType<JsonObject>())
            {
                var loc = r["locations"] is JsonArray { Count: > 0 } l ? l[0]?["physicalLocation"] : null;
                yield return (r, new Finding(
                    source, tool,
                    SarifIo.Str(r["ruleId"]) ?? "(no rule)",
                    SarifIo.Str(r["level"]) ?? "warning",
                    SarifIo.Str(r["message"]?["text"]) ?? "",
                    SarifIo.Str(loc?["artifactLocation"]?["uri"]),
                    loc?["region"]?["startLine"]?.GetValue<int>()));
            }
        }
    }
}
