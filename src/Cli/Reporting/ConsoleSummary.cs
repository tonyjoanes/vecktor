using Vektor.Cli.Scanners;
using Vektor.Cli.Sarif;

namespace Vektor.Cli.Reporting;

internal sealed class ConsoleSummary(TextWriter output, bool color)
{
    private const string Reset = "\e[0m", Bold = "\e[1m", Dim = "\e[2m", Red = "\e[31m", Yellow = "\e[33m",
        Blue = "\e[34m", Green = "\e[32m", Gray = "\e[90m";

    private string C(string code, string text) => color ? code + text + Reset : text;

    public void Write(string target, IReadOnlyList<ScannerResult> scanners, IReadOnlyList<Finding> findings, string outputPath, int topRules = 8)
    {
        output.WriteLine();
        output.WriteLine(C(Bold, $"Vektor scan · {target}"));
        output.WriteLine();

        foreach (var s in scanners)
        {
            var mine = findings.Where(f => f.Source == s.Key).ToList();
            var (mark, status) = s.Status switch
            {
                ScanStatus.Ok => (C(Green, "✓"), mine.Count == 0 ? C(Green, "clean") : Counts(mine)),
                ScanStatus.Skipped => (C(Gray, "–"), C(Gray, "skipped")),
                _ => (C(Red, "✗"), C(Red, "failed")),
            };
            output.WriteLine($"  {mark} {s.Name,-18} {status}");
            if (!string.IsNullOrEmpty(s.Message)) output.WriteLine($"      {C(Dim, s.Message)}");
        }

        if (findings.Count == 0)
        {
            output.WriteLine();
            output.WriteLine(C(Green, "No findings."));
        }
        else
        {
            output.WriteLine();
            output.WriteLine(C(Bold, $"Top rules ({findings.Count} findings)"));
            foreach (var group in findings.GroupBy(f => (f.Source, f.RuleId, f.Level))
                         .OrderByDescending(g => Rank(g.Key.Level)).ThenByDescending(g => g.Count()).Take(topRules))
            {
                var first = group.First();
                var where = first.Uri is null ? "" : $"{first.Uri}{(first.Line is { } l ? ":" + l : "")}";
                output.WriteLine($"  {Level(group.Key.Level),-9} {group.Key.RuleId,-18} ×{group.Count(),-4} {C(Gray, where)}");
            }
        }

        output.WriteLine();
        output.WriteLine($"SARIF written to {C(Bold, outputPath)}");
        output.WriteLine();
    }

    private string Counts(List<Finding> findings)
    {
        var parts = new List<string>();
        foreach (var level in new[] { "error", "warning", "note" })
        {
            var n = findings.Count(f => Normalize(f.Level) == level);
            if (n > 0) parts.Add(Level(level, n + " " + level + (n == 1 || level == "note" ? "" : "s")));
        }
        return string.Join(", ", parts);
    }

    private string Level(string level, string? text = null) => Normalize(level) switch
    {
        "error" => C(Red, text ?? "error"),
        "warning" => C(Yellow, text ?? "warning"),
        _ => C(Blue, text ?? "note"),
    };

    internal static string Normalize(string level) => level switch { "error" => "error", "warning" => "warning", _ => "note" };
    internal static int Rank(string level) => Normalize(level) switch { "error" => 3, "warning" => 2, _ => 1 };
}
