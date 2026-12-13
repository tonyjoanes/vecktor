using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vektor.Cli.Sarif;

/// <summary>Reads and writes SARIF as raw JSON so nothing a tool emits is lost on the way through.</summary>
internal static class SarifIo
{
    public const string SchemaUri = "https://json.schemastore.org/sarif-2.1.0.json";

    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };

    public static JsonObject Parse(string json)
    {
        var node = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true });
        if (node is not JsonObject log || log["runs"] is not JsonArray)
            throw new InvalidDataException("Not a SARIF log: missing 'runs' array.");
        return log;
    }

    public static JsonObject Load(string path) => Parse(File.ReadAllText(path));

    public static IEnumerable<JsonObject> Runs(JsonObject log) =>
        (log["runs"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>();

    public static JsonObject NewLog(IEnumerable<JsonObject> runs)
    {
        var array = new JsonArray();
        foreach (var run in runs) array.Add(run);
        return new JsonObject
        {
            ["$schema"] = SchemaUri,
            ["version"] = "2.1.0",
            ["runs"] = array,
        };
    }

    public static void Save(JsonObject log, string path)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(path, log.ToJsonString(WriteOptions));
    }

    public static string? Str(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
}
