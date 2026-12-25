using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vektor.Cli.Baseline;

internal sealed record BaselineEntry(string Fingerprint, string Rule, string File, int? Line);

/// <summary>
/// The accepted findings of a codebase, kept in the repo and reviewed like code. It stores identities and where they were
/// seen, never messages or code, so it cannot leak a secret.
/// </summary>
internal sealed class BaselineFile
{
    public const int CurrentVersion = 1;
    public IReadOnlyList<BaselineEntry> Entries { get; }
    public BaselineFile(IReadOnlyList<BaselineEntry> entries) => Entries = entries;

    public static BaselineFile FromFindings(IEnumerable<FingerprintedFinding> findings) =>
        new(findings.Select(f => new BaselineEntry(f.Fingerprint, f.Finding.RuleId, f.Finding.Uri ?? "", f.Finding.Line))
            .OrderBy(e => e.File, StringComparer.Ordinal).ThenBy(e => e.Rule, StringComparer.Ordinal).ThenBy(e => e.Line ?? 0).ThenBy(e => e.Fingerprint, StringComparer.Ordinal)
            .ToList());

    public void Save(string path, string toolVersion)
    {
        var array = new JsonArray();
        foreach (var e in Entries)
        {
            var o = new JsonObject { ["fingerprint"] = e.Fingerprint, ["rule"] = e.Rule, ["file"] = e.File };
            if (e.Line is { } l) o["line"] = l;
            array.Add(o);
        }
        var doc = new JsonObject { ["version"] = CurrentVersion, ["generatedBy"] = "vektor " + toolVersion, ["findings"] = array };
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(path, doc.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
    }

    public static BaselineFile Load(string path)
    {
        if (!File.Exists(path)) throw new InvalidDataException($"baseline file not found: {path}");
        JsonNode? node;
        try { node = JsonNode.Parse(File.ReadAllText(path)); }
        catch (JsonException e) { throw new InvalidDataException($"baseline file is not valid JSON: {e.Message}"); }

        if (node is not JsonObject doc || doc["findings"] is not JsonArray findings)
            throw new InvalidDataException("baseline file has no 'findings' list.");
        var version = doc["version"] is JsonValue v && v.TryGetValue<int>(out var n) ? n : 0;
        if (version != CurrentVersion)
            throw new InvalidDataException($"baseline file version {version} is not supported (expected {CurrentVersion}); regenerate it with --write-baseline.");

        var entries = new List<BaselineEntry>();
        foreach (var item in findings.OfType<JsonObject>())
        {
            var fp = item["fingerprint"] is JsonValue f && f.TryGetValue<string>(out var s) ? s : null;
            if (string.IsNullOrWhiteSpace(fp)) throw new InvalidDataException("baseline file has an entry without a fingerprint.");
            entries.Add(new BaselineEntry(fp,
                item["rule"] is JsonValue r && r.TryGetValue<string>(out var rule) ? rule : "",
                item["file"] is JsonValue fl && fl.TryGetValue<string>(out var file) ? file : "",
                item["line"] is JsonValue ln && ln.TryGetValue<int>(out var line) ? line : null));
        }
        return new BaselineFile(entries);
    }
}

internal sealed record BaselineOutcome(IReadOnlyList<FingerprintedFinding> New, IReadOnlyList<FingerprintedFinding> Existing, int Fixed);

internal static class BaselineComparer
{
    public static BaselineOutcome Compare(BaselineFile baseline, IReadOnlyList<FingerprintedFinding> current)
    {
        var remaining = new Dictionary<string, int>();
        foreach (var e in baseline.Entries) remaining[e.Fingerprint] = remaining.GetValueOrDefault(e.Fingerprint) + 1;

        var fresh = new List<FingerprintedFinding>();
        var existing = new List<FingerprintedFinding>();
        foreach (var f in current)
        {
            if (remaining.TryGetValue(f.Fingerprint, out var left) && left > 0) { remaining[f.Fingerprint] = left - 1; existing.Add(f); }
            else fresh.Add(f);
        }
        return new BaselineOutcome(fresh, existing, remaining.Values.Sum());
    }

    /// <summary>Marks results in the SARIF: every result gets a stable fingerprint; baseline runs also get a state.</summary>
    public static void Annotate(IReadOnlyList<FingerprintedFinding> all, BaselineOutcome? outcome)
    {
        var existing = outcome is null ? new HashSet<JsonObject>() : outcome.Existing.Select(e => e.Result).ToHashSet();
        foreach (var f in all)
        {
            var fingerprints = f.Result["partialFingerprints"] as JsonObject ?? new JsonObject();
            fingerprints["vektor/v1"] = f.Fingerprint;
            f.Result["partialFingerprints"] = fingerprints;
            if (outcome is null) continue;
            if (existing.Contains(f.Result))
            {
                f.Result["baselineState"] = "unchanged";
                f.Result["suppressions"] = new JsonArray(new JsonObject { ["kind"] = "external", ["status"] = "accepted", ["justification"] = "Present in the baseline file." });
            }
            else f.Result["baselineState"] = "new";
        }
    }
}
