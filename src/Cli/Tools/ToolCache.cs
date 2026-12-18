using System.Runtime.InteropServices;

namespace Vektor.Cli.Tools;

/// <summary>Where downloaded tools live: &lt;root&gt;/&lt;tool&gt;/&lt;version&gt;/&lt;executable&gt;.</summary>
internal sealed class ToolCache(string root)
{
    public string Root { get; } = root;

    public static string DefaultRoot()
    {
        var overridden = Environment.GetEnvironmentVariable("VEKTOR_HOME");
        var home = !string.IsNullOrWhiteSpace(overridden)
            ? overridden
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".vektor");
        return Path.Combine(home, "tools");
    }

    public static string ExecutableName(string executable) => OperatingSystem.IsWindows() ? executable + ".exe" : executable;

    public string PathFor(string tool, string version, string executable) =>
        Path.Combine(Root, Safe(tool), Safe(version), ExecutableName(executable));

    /// <summary>The newest installed copy of a tool, or null.</summary>
    public string? Find(string tool, string executable)
    {
        var dir = Path.Combine(Root, Safe(tool));
        if (!Directory.Exists(dir)) return null;
        return Directory.GetDirectories(dir)
            .OrderByDescending(d => Version.TryParse(Path.GetFileName(d).TrimStart('v'), out var v) ? v : new Version(0, 0), Comparer<Version>.Default)
            .ThenByDescending(d => d, StringComparer.Ordinal)
            .Select(d => Path.Combine(d, ExecutableName(executable)))
            .FirstOrDefault(File.Exists);
    }

    /// <summary>Platform id as used in the manifest, e.g. linux-x64 or osx-arm64.</summary>
    public static string CurrentPlatform()
    {
        var os = OperatingSystem.IsWindows() ? "win" : OperatingSystem.IsMacOS() ? "osx" : "linux";
        var arch = RuntimeInformation.OSArchitecture switch
        {
            Architecture.Arm64 => "arm64",
            Architecture.X64 => "x64",
            var other => other.ToString().ToLowerInvariant(),
        };
        return $"{os}-{arch}";
    }

    // Tool and version names come from a manifest file; never let them climb out of the cache.
    private static string Safe(string name)
    {
        if (name.Length == 0 || name.Contains("..") || name.IndexOfAny(new[] { '/', '\\', ':' }) >= 0)
            throw new InvalidDataException($"'{name}' is not a valid tool or version name.");
        return name;
    }
}

/// <summary>An explicit --xxx-path wins, then the PATH, then tools installed by <c>vektor tools install</c>.</summary>
internal sealed class CachedToolLocator(IToolLocator inner, ToolCache cache, Func<string, string?> cacheNameFor) : IToolLocator
{
    public string? Find(string name, string? overridePath)
    {
        var found = inner.Find(name, overridePath);
        if (found is not null || !string.IsNullOrWhiteSpace(overridePath)) return found;
        var tool = cacheNameFor(name);
        return tool is null ? null : cache.Find(tool, name);
    }
}
