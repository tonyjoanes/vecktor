using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Vektor.Cli.Sarif;

namespace Vektor.Cli.Baseline;

/// <summary><paramref name="Path"/> is relative to the repository root, whatever folder was scanned.</summary>
internal sealed record FingerprintedFinding(JsonObject Result, Finding Finding, string Fingerprint, string Path);

/// <summary>
/// Gives every finding an identity that survives unrelated edits. Line numbers are not part of it: for code findings it
/// is the rule, the file and the text of the flagged line with string-literal contents blanked, so inserting code above
/// does not make an old finding look new, and a secret never ends up in a hash that is committed to the repo.
/// </summary>
internal sealed class Fingerprinter(string root)
{
    // Scanners whose findings point at source lines we can safely read back and normalise.
    private static readonly HashSet<string> CodeSources = new(StringComparer.OrdinalIgnoreCase) { "build", "semgrep" };
    private const long MaxFileBytes = 5 * 1024 * 1024;

    private static readonly Regex Verbatim = new(@"@""(?:[^""]|"""")*""", RegexOptions.Compiled);
    private static readonly Regex Quoted = new(@"""(?:[^""\\]|\\.)*""", RegexOptions.Compiled);
    private static readonly Regex Spaces = new(@"\s+", RegexOptions.Compiled);

    private readonly Dictionary<string, string[]?> _files = new();

    // Paths in a baseline are relative to the repository root, so `vektor scan .` and `vektor scan src/App.sln` agree.
    private readonly string _prefix = RepoPrefix(root);

    internal static string RepoPrefix(string scanRoot)
    {
        for (var dir = new DirectoryInfo(Path.GetFullPath(scanRoot)); dir is not null; dir = dir.Parent)
            if (Directory.Exists(Path.Combine(dir.FullName, ".git")) || File.Exists(Path.Combine(dir.FullName, ".git")))
            {
                var relative = Path.GetRelativePath(dir.FullName, Path.GetFullPath(scanRoot)).Replace('\\', '/');
                return relative == "." ? "" : relative.TrimEnd('/') + "/";
            }
        return "";
    }

    public IReadOnlyList<FingerprintedFinding> Compute(JsonObject log)
    {
        var items = FindingReader.ReadWithNodes(log).Select((x, i) => (x.Result, x.Finding, Index: i, Key: BaseKey(x.Finding))).ToList();

        // Two findings with the same rule, file and line text are told apart by their order in the file.
        var result = new FingerprintedFinding[items.Count];
        foreach (var group in items.GroupBy(x => x.Key))
        {
            int ordinal = 0;
            foreach (var item in group.OrderBy(x => x.Finding.Line ?? 0).ThenBy(x => x.Index))
                result[item.Index] = new FingerprintedFinding(item.Result, item.Finding, Hash(item.Key + "\n" + ordinal++), RepoPath(item.Finding));
        }
        return result;
    }

    private string RepoPath(Finding f)
    {
        var uri = (f.Uri ?? "").Replace('\\', '/');
        return uri.Length == 0 ? "" : _prefix + uri;
    }

    internal static string Hash(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant()[..32];

    private string BaseKey(Finding f)
    {
        var uri = (f.Uri ?? "").Replace('\\', '/');
        return string.Join("\n", f.Source, f.RuleId, RepoPath(f), Discriminator(f, uri));
    }

    private string Discriminator(Finding f, string uri)
    {
        if (CodeSources.Contains(f.Source) && f.Line is { } line && LineText(uri, line) is { } text) return Normalize(text);
        // Dependency findings are identified by their message (package, version, advisory); secrets by order only, so
        // that nothing derived from the secret is ever hashed.
        return f.Source.Equals("osv", StringComparison.OrdinalIgnoreCase) || CodeSources.Contains(f.Source) ? f.Message : "";
    }

    internal static string Normalize(string line)
    {
        line = Verbatim.Replace(line, "\"\"");
        line = Quoted.Replace(line, "\"\"");
        return Spaces.Replace(line.Trim(), " ");
    }

    private string? LineText(string uri, int line)
    {
        if (uri.Length == 0) return null;
        if (!_files.TryGetValue(uri, out var lines))
        {
            lines = null;
            try
            {
                var full = Path.GetFullPath(Path.Combine(root, uri));
                var rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
                // A SARIF file from a scanner is not trusted to point outside the scanned folder.
                if (full.StartsWith(rootFull, StringComparison.Ordinal) && File.Exists(full) && new FileInfo(full).Length <= MaxFileBytes)
                    lines = File.ReadAllLines(full);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { }
            _files[uri] = lines;
        }
        return lines is not null && line >= 1 && line <= lines.Length ? lines[line - 1] : null;
    }
}
