using System.Globalization;
using System.Text.Json;

namespace Vektor.Reachability;

/// <summary>Reads OSV-Scanner's <c>--format json</c> output into packages with their vulnerabilities.</summary>
public static class OsvJson
{
    public static IReadOnlyList<VulnerablePackage> Parse(string json)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { AllowTrailingCommas = true });
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("OSV output is not a JSON object.");

        var packages = new Dictionary<(string, string, string), (List<string> Paths, Dictionary<string, Vulnerability> Vulns)>();
        var order = new List<(string, string, string)>();
        var names = new Dictionary<(string, string, string), (string Eco, string Name)>(); // first spelling seen

        foreach (var result in Array(doc.RootElement, "results"))
        {
            var path = Text(result.TryGetProperty("source", out var src) ? src : default, "path") ?? "";
            foreach (var entry in Array(result, "packages"))
            {
                if (!entry.TryGetProperty("package", out var pkg)) continue;
                var name = Text(pkg, "name");
                var version = Text(pkg, "version") ?? "";
                var ecosystem = Text(pkg, "ecosystem") ?? "";
                if (name is null) continue;

                var key = (ecosystem.ToLowerInvariant(), name.ToLowerInvariant(), version);
                if (!packages.TryGetValue(key, out var bucket))
                {
                    bucket = (new List<string>(), new Dictionary<string, Vulnerability>());
                    packages[key] = bucket;
                    order.Add(key);
                    names[key] = (ecosystem, name);
                }
                if (path.Length > 0 && !bucket.Paths.Contains(path)) bucket.Paths.Add(path);

                var groups = Array(entry, "groups").ToList();
                foreach (var v in Array(entry, "vulnerabilities"))
                {
                    var id = Text(v, "id");
                    if (id is null || bucket.Vulns.ContainsKey(id)) continue;
                    bucket.Vulns[id] = ParseVulnerability(v, id, groups);
                }
            }
        }

        return order.Select(k => new VulnerablePackage(names[k].Eco, names[k].Name, k.Item3,
            packages[k].Paths, packages[k].Vulns.Values.ToList())).Where(p => p.Vulnerabilities.Count > 0).ToList();
    }

    private static Vulnerability ParseVulnerability(JsonElement v, string id, List<JsonElement> groups)
    {
        var aliases = Array(v, "aliases").Select(a => a.GetString()).OfType<string>().ToList();
        double? score = null;

        foreach (var g in groups)
        {
            var ids = Array(g, "ids").Select(x => x.GetString()).ToList();
            if (ids.Contains(id) || aliases.Any(ids.Contains))
                if (double.TryParse(Text(g, "max_severity"), NumberStyles.Float, CultureInfo.InvariantCulture, out var s)) { score = s; break; }
        }

        string? label = null;
        if (v.TryGetProperty("database_specific", out var db)) label = Text(db, "severity");

        var severity = score is { } sc ? FromScore(sc) : FromLabel(label);
        return new Vulnerability(id, aliases, Text(v, "summary") ?? FirstLine(Text(v, "details")), score, severity);
    }

    internal static string FromScore(double score) => score switch
    {
        >= 9.0 => "critical",
        >= 7.0 => "high",
        >= 4.0 => "medium",
        > 0 => "low",
        _ => "unknown",
    };

    internal static string FromLabel(string? label) => label?.ToUpperInvariant() switch
    {
        "CRITICAL" => "critical",
        "HIGH" => "high",
        "MODERATE" or "MEDIUM" => "medium",
        "LOW" => "low",
        _ => "unknown",
    };

    private static IEnumerable<JsonElement> Array(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var a) && a.ValueKind == JsonValueKind.Array
            ? a.EnumerateArray().ToList() : Enumerable.Empty<JsonElement>();

    private static string? Text(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

    private static string? FirstLine(string? text) =>
        text?.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
}
