using System.Text.Json.Nodes;

namespace Vektor.Cli.Sarif;

/// <summary>
/// Makes runs from different tools look alike: repo-relative forward-slash URIs, an explicit level on every
/// result, no results from build output folders, and a <c>vektorSource</c> tag saying which scanner produced the run.
/// </summary>
internal sealed class SarifNormalizer
{
    private static readonly string[] IgnoredSegments = { "/obj/", "/bin/", "/node_modules/" };

    private readonly string _root;
    private readonly StringComparison _comparison;

    public SarifNormalizer(string root)
    {
        _root = root.Replace('\\', '/').TrimEnd('/') + "/";
        _comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    }

    /// <param name="keep">Optional result filter, applied after normalization.</param>
    /// <param name="dropBuildOutput">Drop results under obj/, bin/ and node_modules/. Off for dependency scanners, whose manifests (deps.json) legitimately live in bin/.</param>
    public JsonObject Normalize(JsonObject run, string source, Func<Finding, bool>? keep = null, bool dropBuildOutput = true)
    {
        var copy = (JsonObject)run.DeepClone();
        var rules = copy["tool"]?["driver"]?["rules"] as JsonArray;
        var kept = new JsonArray();

        if (copy["results"] is JsonArray results)
        {
            foreach (var result in results.OfType<JsonObject>().ToList())
            {
                results.Remove(result);
                if (result["ruleId"] is null && result["ruleIndex"]?.GetValue<int>() is int i && rules is not null && i >= 0 && i < rules.Count)
                    result["ruleId"] = SarifIo.Str(rules[i]?["id"]);

                result["level"] ??= DefaultLevel(result, rules);
                NormalizeLocations(result);

                if (dropBuildOutput && IsIgnored(result)) continue;
                if (keep is not null && !keep(ToFinding(result, source))) continue;
                kept.Add(result);
            }
        }

        copy["results"] = kept;
        copy["originalUriBaseIds"] = new JsonObject { ["%SRCROOT%"] = new JsonObject { ["uri"] = new Uri(_root).AbsoluteUri } };
        var props = copy["properties"] as JsonObject ?? new JsonObject();
        props["vektorSource"] = source;
        copy["properties"] = props;
        return copy;
    }

    private static Finding ToFinding(JsonObject result, string source)
    {
        var wrapper = SarifIo.NewLog(new[] { new JsonObject
        {
            ["tool"] = new JsonObject { ["driver"] = new JsonObject { ["name"] = source } },
            ["properties"] = new JsonObject { ["vektorSource"] = source },
            ["results"] = new JsonArray((JsonNode)result.DeepClone()),
        } });
        return FindingReader.Read(wrapper).First();
    }

    private static string DefaultLevel(JsonObject result, JsonArray? rules)
    {
        var id = SarifIo.Str(result["ruleId"]);
        if (id is not null && rules is not null)
        {
            var rule = rules.OfType<JsonObject>().FirstOrDefault(r => SarifIo.Str(r["id"]) == id);
            var level = SarifIo.Str(rule?["defaultConfiguration"]?["level"]);
            if (level is not null) return level;
        }
        return "warning"; // SARIF's own default
    }

    private void NormalizeLocations(JsonObject result)
    {
        if (result["locations"] is not JsonArray locations) return;
        foreach (var location in locations.OfType<JsonObject>())
        {
            if (location["physicalLocation"]?["artifactLocation"] is not JsonObject artifact) continue;
            var uri = SarifIo.Str(artifact["uri"]);
            if (uri is null) continue;
            artifact["uri"] = ToRelative(uri);
            artifact["uriBaseId"] = "%SRCROOT%";
        }
    }

    internal string ToRelative(string uri)
    {
        var path = uri;
        if (uri.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            try { path = new Uri(uri).LocalPath; }
            catch (UriFormatException) { return uri; }
        }
        else
        {
            try { path = Uri.UnescapeDataString(uri); }
            catch (UriFormatException) { /* keep as is */ }
        }

        path = path.Replace('\\', '/');
        if (path.StartsWith(_root, _comparison)) path = path[_root.Length..];
        while (path.StartsWith("./", StringComparison.Ordinal)) path = path[2..];
        return path;
    }

    private bool IsIgnored(JsonObject result)
    {
        var uri = (result["locations"] as JsonArray)?.FirstOrDefault()?["physicalLocation"]?["artifactLocation"]?["uri"];
        var path = "/" + (SarifIo.Str(uri) ?? "");
        return IgnoredSegments.Any(s => path.Contains(s, StringComparison.Ordinal));
    }
}
