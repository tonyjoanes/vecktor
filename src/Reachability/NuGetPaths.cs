using System.Text.Json;
using System.Text.RegularExpressions;

namespace Vektor.Reachability;

internal static partial class NuGetPaths
{
    // .../packages/<id>/<version>/lib/net8.0/Foo.dll  (ids are lower-cased in the global packages folder)
    [GeneratedRegex(@"/([^/]+)/(\d[^/]*)/(?:lib|ref|runtimes|build|buildTransitive|analyzers|tools|contentFiles)/", RegexOptions.CultureInvariant)]
    private static partial Regex PackageFolder();

    public static (string Id, string Version)? FromAssemblyPath(string? path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        var matches = PackageFolder().Matches(path.Replace('\\', '/'));
        if (matches.Count == 0) return null;
        var m = matches[^1]; // the folder closest to the file
        return (m.Groups[1].Value, m.Groups[2].Value);
    }
}

/// <summary>What <c>obj/project.assets.json</c> says about a project's restored packages.</summary>
internal sealed record ProjectAssets(HashSet<string> Closure, HashSet<string> Direct)
{
    public static ProjectAssets? Load(string projectFile)
    {
        var path = Path.Combine(Path.GetDirectoryName(projectFile) ?? ".", "obj", "project.assets.json");
        if (!File.Exists(path)) return null;
        try { return Parse(File.ReadAllText(path)); }
        catch (Exception e) when (e is JsonException or IOException) { return null; }
    }

    public static ProjectAssets Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var closure = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var direct = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (doc.RootElement.TryGetProperty("libraries", out var libs))
            foreach (var lib in libs.EnumerateObject())
                if (lib.Value.TryGetProperty("type", out var t) && t.GetString() == "package")
                    closure.Add(lib.Name.Split('/')[0]);

        if (doc.RootElement.TryGetProperty("projectFileDependencyGroups", out var groups))
            foreach (var group in groups.EnumerateObject())
                foreach (var dep in group.Value.EnumerateArray())
                    if (dep.GetString() is { Length: > 0 } text)
                        direct.Add(text.Split(' ')[0]);

        return new ProjectAssets(closure, direct);
    }
}

internal static class TestProjects
{
    private static readonly string[] FrameworkAssemblies =
        { "xunit.core", "xunit.v3.core", "nunit.framework", "Microsoft.VisualStudio.TestPlatform.TestFramework", "MSTest.TestFramework", "TUnit.Core" };

    public static bool IsTest(string projectName, string projectFile, IEnumerable<string> referencedAssemblyNames)
    {
        if (referencedAssemblyNames.Any(a => FrameworkAssemblies.Contains(a, StringComparer.OrdinalIgnoreCase))) return true;
        var name = Path.GetFileNameWithoutExtension(projectFile);
        if (name.EndsWith(".Tests", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".Test", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".UnitTests", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".IntegrationTests", StringComparison.OrdinalIgnoreCase))
            return true;
        try { return File.ReadAllText(projectFile).Contains("<IsTestProject>true</IsTestProject>", StringComparison.OrdinalIgnoreCase); }
        catch (IOException) { return false; }
    }
}
