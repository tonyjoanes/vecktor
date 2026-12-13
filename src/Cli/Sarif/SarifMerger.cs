using System.Text.Json.Nodes;

namespace Vektor.Cli.Sarif;

/// <summary>
/// Combines runs into one log: runs from the same tool collapse into a single run (a multi-project build writes
/// one SARIF per project), identical results are dropped, and rules nobody references are pruned.
/// </summary>
internal static class SarifMerger
{
    public static JsonObject Merge(IEnumerable<JsonObject> runs)
    {
        var groups = new List<(string Name, List<JsonObject> Runs)>();
        foreach (var run in runs)
        {
            var name = SarifIo.Str(run["tool"]?["driver"]?["name"]) ?? "unknown";
            var group = groups.FindIndex(g => g.Name == name);
            if (group < 0) groups.Add((name, new List<JsonObject> { run }));
            else groups[group].Runs.Add(run);
        }
        return SarifIo.NewLog(groups.Select(g => MergeGroup(g.Runs)));
    }

    private static JsonObject MergeGroup(List<JsonObject> runs)
    {
        var merged = (JsonObject)runs[0].DeepClone();
        var rulesById = new Dictionary<string, JsonObject>();
        var results = new List<JsonObject>();
        var seen = new HashSet<string>();

        foreach (var run in runs)
        {
            var rules = run["tool"]?["driver"]?["rules"] as JsonArray;
            foreach (var rule in rules?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
                if (SarifIo.Str(rule["id"]) is { } id && !rulesById.ContainsKey(id))
                    rulesById[id] = (JsonObject)rule.DeepClone();

            foreach (var result in (run["results"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
            {
                var copy = (JsonObject)result.DeepClone();
                if (copy["ruleId"] is null && copy["ruleIndex"]?.GetValue<int>() is int i && rules is not null && i >= 0 && i < rules.Count)
                    copy["ruleId"] = SarifIo.Str(rules[i]?["id"]);
                copy.Remove("ruleIndex");
                if (seen.Add(Key(copy))) results.Add(copy);
            }
        }

        var used = new List<string>();
        foreach (var r in results)
            if (SarifIo.Str(r["ruleId"]) is { } id && rulesById.ContainsKey(id) && !used.Contains(id)) used.Add(id);

        var driver = merged["tool"]?["driver"] as JsonObject;
        if (driver is not null)
        {
            if (used.Count > 0) driver["rules"] = new JsonArray(used.Select(id => (JsonNode)rulesById[id]).ToArray());
            else driver.Remove("rules");
        }
        foreach (var r in results)
            if (SarifIo.Str(r["ruleId"]) is { } id) { var idx = used.IndexOf(id); if (idx >= 0) r["ruleIndex"] = idx; }

        merged["results"] = new JsonArray(results.Select(r => (JsonNode)r).ToArray());
        merged.Remove("artifacts"); // per-project artifact tables don't survive a merge and nothing here needs them
        merged.Remove("invocations");
        return merged;
    }

    private static string Key(JsonObject result)
    {
        var loc = (result["locations"] as JsonArray)?.FirstOrDefault()?["physicalLocation"];
        var region = loc?["region"];
        return string.Join("|",
            SarifIo.Str(result["ruleId"]),
            SarifIo.Str(loc?["artifactLocation"]?["uri"]),
            region?["startLine"]?.ToJsonString(),
            region?["startColumn"]?.ToJsonString(),
            SarifIo.Str(result["message"]?["text"]));
    }
}
