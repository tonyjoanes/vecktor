using System.Text.Json;

namespace Vektor.Cli.Tools;

/// <summary>One downloadable build of a tool for one platform.</summary>
internal sealed record ToolAsset(string Url, string Sha256, string Archive, string? Member);

internal sealed record ToolEntry(string Name, string Executable, string Version, IReadOnlyDictionary<string, ToolAsset> Assets);

/// <summary>
/// The pinned releases Vektor is willing to download. Every asset carries the SHA-256 it must match, so a download is
/// only ever trusted because the hash was reviewed and committed, never because the server says so.
/// </summary>
internal sealed class ToolManifest
{
    public IReadOnlyDictionary<string, ToolEntry> Tools { get; }
    private ToolManifest(IReadOnlyDictionary<string, ToolEntry> tools) => Tools = tools;

    public static ToolManifest Empty { get; } = new(new Dictionary<string, ToolEntry>());

    public static ToolManifest Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var tools = new Dictionary<string, ToolEntry>(StringComparer.OrdinalIgnoreCase);
        if (!doc.RootElement.TryGetProperty("tools", out var toolsElement) || toolsElement.ValueKind != JsonValueKind.Object)
            return new ToolManifest(tools);

        foreach (var tool in toolsElement.EnumerateObject())
        {
            var o = tool.Value;
            var assets = new Dictionary<string, ToolAsset>(StringComparer.OrdinalIgnoreCase);
            if (o.TryGetProperty("assets", out var a) && a.ValueKind == JsonValueKind.Object)
                foreach (var asset in a.EnumerateObject())
                    assets[asset.Name] = new ToolAsset(
                        Str(asset.Value, "url") ?? "", Str(asset.Value, "sha256") ?? "",
                        Str(asset.Value, "archive") ?? "none", Str(asset.Value, "member"));
            tools[tool.Name] = new ToolEntry(tool.Name, Str(o, "executable") ?? tool.Name, Str(o, "version") ?? "unknown", assets);
        }
        return new ToolManifest(tools);
    }

    public static ToolManifest Load(string? path)
    {
        if (path is not null) return Parse(File.ReadAllText(path));
        using var stream = typeof(ToolManifest).Assembly.GetManifestResourceStream("Vektor.Cli.Tools.tools.json");
        if (stream is null) return Empty;
        using var reader = new StreamReader(stream);
        return Parse(reader.ReadToEnd());
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
