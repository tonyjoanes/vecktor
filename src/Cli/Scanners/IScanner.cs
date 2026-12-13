using System.Text.Json.Nodes;

namespace Vektor.Cli.Scanners;

internal enum ScanStatus { Ok, Skipped, Failed }

internal sealed record ScanContext(
    string Root,
    string Target,
    string WorkDir,
    ScanOptions Options,
    IProcessRunner Runner,
    IToolLocator Locator,
    string AnalyzerDirectory);

internal sealed record ScannerResult(string Key, string Name, ScanStatus Status, IReadOnlyList<JsonObject> Runs, string? Message = null)
{
    /// <summary>Structured data a later stage needs (OSV-Scanner's packages, for reachability).</summary>
    public object? Payload { get; init; }

    public static ScannerResult Ok(string key, string name, string note) => new(key, name, ScanStatus.Ok, Array.Empty<JsonObject>(), note);
    public static ScannerResult Skipped(string key, string name, string why) => new(key, name, ScanStatus.Skipped, Array.Empty<JsonObject>(), why);
    public static ScannerResult Failed(string key, string name, string why) => new(key, name, ScanStatus.Failed, Array.Empty<JsonObject>(), why);
}

internal interface IScanner
{
    string Key { get; }
    string Name { get; }
    Task<ScannerResult> RunAsync(ScanContext context, CancellationToken ct);
}
