namespace Vektor.Cli;

internal enum Severity { None = 0, Note = 1, Warning = 2, Error = 3 }

internal sealed class ScanOptions
{
    public static readonly string[] AllScanners = { "build", "osv", "semgrep", "gitleaks" };

    /// <summary>Build diagnostics worth keeping by default: our SEC rules plus the .NET analyzers' security rules.</summary>
    public const string DefaultBuildRules = @"^(SEC\d+|CA2100|CA3\d{3}|CA5\d{3})$";

    public string Path { get; set; } = ".";
    public string Output { get; set; } = "results.sarif";
    public HashSet<string> Enabled { get; set; } = new(AllScanners);
    public Severity FailOn { get; set; } = Severity.Error;
    public bool InjectAnalyzers { get; set; } = true;
    public string BuildRules { get; set; } = DefaultBuildRules;
    public string? OsvPath { get; set; }
    public string? SemgrepPath { get; set; }
    public string? GitleaksPath { get; set; }
    public string SemgrepConfig { get; set; } = "p/default";
    public bool Reachability { get; set; } = true;
    public string? BaselinePath { get; set; }
    public string? WriteBaselinePath { get; set; }
    public bool NoColor { get; set; }
    public bool Verbose { get; set; }
}

internal sealed class UsageException(string message) : Exception(message);

internal static class ScanOptionsParser
{
    public static ScanOptions Parse(IReadOnlyList<string> args)
    {
        var o = new ScanOptions();
        HashSet<string>? only = null, skip = null;
        bool pathSet = false;

        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            string Value() => i + 1 < args.Count ? args[++i] : throw new UsageException($"{arg} needs a value.");

            switch (arg)
            {
                case "-o": case "--output": o.Output = Value(); break;
                case "--only": only = ParseScanners(Value()); break;
                case "--skip": skip = ParseScanners(Value()); break;
                case "--fail-on": o.FailOn = ParseSeverity(Value()); break;
                case "--no-inject": o.InjectAnalyzers = false; break;
                case "--build-rules": o.BuildRules = Value(); break;
                case "--all-build-diagnostics": o.BuildRules = ".*"; break;
                case "--osv-path": o.OsvPath = Value(); break;
                case "--semgrep-path": o.SemgrepPath = Value(); break;
                case "--gitleaks-path": o.GitleaksPath = Value(); break;
                case "--semgrep-config": o.SemgrepConfig = Value(); break;
                case "--no-reachability": o.Reachability = false; break;
                case "--baseline": o.BaselinePath = Value(); break;
                case "--write-baseline": o.WriteBaselinePath = Value(); break;
                case "--no-color": o.NoColor = true; break;
                case "-v": case "--verbose": o.Verbose = true; break;
                default:
                    if (arg.StartsWith('-')) throw new UsageException($"Unknown option '{arg}'.");
                    if (pathSet) throw new UsageException($"Unexpected argument '{arg}'; only one path can be scanned.");
                    o.Path = arg; pathSet = true; break;
            }
        }

        if (only is not null) o.Enabled = only;
        if (skip is not null) o.Enabled.ExceptWith(skip);
        if (o.Enabled.Count == 0) throw new UsageException("No scanners left to run.");
        try { _ = new System.Text.RegularExpressions.Regex(o.BuildRules); }
        catch (ArgumentException e) { throw new UsageException($"--build-rules is not a valid regex: {e.Message}"); }
        return o;
    }

    private static HashSet<string> ParseScanners(string list)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var key = ScanOptions.AllScanners.FirstOrDefault(s => s.Equals(name, StringComparison.OrdinalIgnoreCase))
                ?? throw new UsageException($"Unknown scanner '{name}'. Choose from: {string.Join(", ", ScanOptions.AllScanners)}.");
            set.Add(key);
        }
        return set;
    }

    private static Severity ParseSeverity(string value) => value.ToLowerInvariant() switch
    {
        "none" => Severity.None,
        "note" or "info" => Severity.Note,
        "warning" => Severity.Warning,
        "error" => Severity.Error,
        _ => throw new UsageException($"--fail-on must be none, note, warning or error (got '{value}')."),
    };
}
