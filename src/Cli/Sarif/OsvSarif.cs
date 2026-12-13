using System.Text.Json.Nodes;
using Vektor.Reachability;

namespace Vektor.Cli.Sarif;

/// <summary>Builds the SARIF run for OSV-Scanner's findings, optionally annotated with reachability verdicts.</summary>
internal static class OsvSarif
{
    public static JsonObject Build(IReadOnlyList<VulnerablePackage> packages, ReachabilityReport? reachability)
    {
        var verdicts = reachability?.Verdicts.ToDictionary(v => (v.Package.Ecosystem, v.Package.Name, v.Package.Version));
        var rules = new Dictionary<string, JsonObject>();
        var results = new JsonArray();

        foreach (var package in packages)
        {
            PackageVerdict? verdict = null;
            verdicts?.TryGetValue((package.Ecosystem, package.Name, package.Version), out verdict);

            foreach (var vulnerability in package.Vulnerabilities)
            {
                rules.TryAdd(vulnerability.Id, new JsonObject
                {
                    ["id"] = vulnerability.Id,
                    ["shortDescription"] = new JsonObject { ["text"] = vulnerability.Summary ?? vulnerability.Id },
                    ["helpUri"] = "https://osv.dev/vulnerability/" + vulnerability.Id,
                });
                results.Add(Result(package, vulnerability, verdict));
            }
        }

        return new JsonObject
        {
            ["tool"] = new JsonObject
            {
                ["driver"] = new JsonObject
                {
                    ["name"] = "OSV-Scanner",
                    ["informationUri"] = "https://github.com/google/osv-scanner",
                    ["rules"] = new JsonArray(rules.Values.Select(r => (JsonNode)r).ToArray()),
                },
            },
            ["results"] = results,
        };
    }

    internal static string LevelFor(string severity, PackageVerdict? verdict)
    {
        if (verdict is { Reachability: ReachabilityKind.Indirect or ReachabilityKind.TestOnly or ReachabilityKind.NotUsed }) return "note";
        return severity switch
        {
            "critical" or "high" => "error",
            "low" => "note",
            _ => "warning",
        };
    }

    internal static string Slug(ReachabilityKind r) => r switch
    {
        ReachabilityKind.Reachable => "reachable",
        ReachabilityKind.Indirect => "indirect",
        ReachabilityKind.TestOnly => "test-only",
        ReachabilityKind.NotUsed => "not-used",
        _ => "not-analyzed",
    };

    private static JsonObject Result(VulnerablePackage package, Vulnerability vulnerability, PackageVerdict? verdict)
    {
        var text = $"{package.Name} {package.Version} is vulnerable to {vulnerability.DisplayId}" +
                   (string.IsNullOrEmpty(vulnerability.Summary) ? "." : $": {vulnerability.Summary}");
        if (verdict is not null) text += $" Reachability: {verdict.Explanation}";

        var properties = new JsonObject
        {
            ["package"] = package.Name,
            ["version"] = package.Version,
            ["ecosystem"] = package.Ecosystem,
            ["severity"] = vulnerability.Severity,
            ["aliases"] = new JsonArray(vulnerability.Aliases.Select(a => (JsonNode)a).ToArray()),
            ["reachability"] = verdict is null ? "unknown" : Slug(verdict.Reachability),
        };
        if (vulnerability.Score is { } score) properties["cvss"] = score;
        if (verdict is not null) properties["declaredDirectly"] = verdict.DeclaredDirectly;

        var result = new JsonObject
        {
            ["ruleId"] = vulnerability.Id,
            ["level"] = LevelFor(vulnerability.Severity, verdict),
            ["message"] = new JsonObject { ["text"] = text },
            ["locations"] = new JsonArray(new JsonObject
            {
                ["physicalLocation"] = new JsonObject
                {
                    ["artifactLocation"] = new JsonObject { ["uri"] = Manifest(package) },
                    ["region"] = new JsonObject { ["startLine"] = 1 },
                },
            }),
            ["properties"] = properties,
        };

        if (verdict is { Reachability: ReachabilityKind.Reachable } && verdict.Evidence.Count > 0)
        {
            result["relatedLocations"] = new JsonArray(verdict.Evidence.Take(5).Select((e, i) => (JsonNode)new JsonObject
            {
                ["id"] = i,
                ["message"] = new JsonObject { ["text"] = "uses " + e.Symbol },
                ["physicalLocation"] = new JsonObject
                {
                    ["artifactLocation"] = new JsonObject { ["uri"] = e.File, ["uriBaseId"] = "%SRCROOT%" },
                    ["region"] = new JsonObject { ["startLine"] = e.Line },
                },
            }).ToArray());
        }
        return result;
    }

    /// <summary>Prefer a real manifest over a build-output copy (bin/…/App.deps.json) of the same dependency list.</summary>
    private static string Manifest(VulnerablePackage package)
    {
        var real = package.ManifestPaths.FirstOrDefault(p =>
        {
            var n = p.Replace('\\', '/');
            return !n.Contains("/bin/") && !n.Contains("/obj/");
        });
        return real ?? package.ManifestPaths.FirstOrDefault() ?? "(unknown manifest)";
    }
}
