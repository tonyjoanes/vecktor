using System.Text.Json.Nodes;
using Vektor.Cli;
using Vektor.Cli.Sarif;
using Vektor.Cli.Scanners;

namespace Vektor.Cli.Tests;

internal sealed class FakeRunner(Func<ProcessSpec, ProcessResult> handler) : IProcessRunner
{
    public List<ProcessSpec> Calls { get; } = new();

    public Task<ProcessResult> RunAsync(ProcessSpec spec, CancellationToken ct)
    {
        lock (Calls) Calls.Add(spec);
        return Task.FromResult(handler(spec));
    }
}

internal sealed class FakeLocator(params string[] available) : IToolLocator
{
    public string? Find(string name, string? overridePath) =>
        overridePath ?? (available.Contains(name) ? "/fake/bin/" + name : null);
}

internal sealed class FakeScanner(string key, ScanStatus status, params JsonObject[] runs) : IScanner
{
    public string Key => key;
    public string Name => key.ToUpperInvariant();
    public Task<ScannerResult> RunAsync(ScanContext context, CancellationToken ct) =>
        Task.FromResult(new ScannerResult(key, Name, status, runs));
}

internal static class Sarifs
{
    public static JsonObject Run(string tool, params (string Rule, string Uri, int Line, string? Level)[] results)
    {
        var array = new JsonArray();
        foreach (var (rule, uri, line, level) in results)
        {
            var r = new JsonObject
            {
                ["ruleId"] = rule,
                ["message"] = new JsonObject { ["text"] = rule + " at " + uri },
                ["locations"] = new JsonArray(new JsonObject
                {
                    ["physicalLocation"] = new JsonObject
                    {
                        ["artifactLocation"] = new JsonObject { ["uri"] = uri },
                        ["region"] = new JsonObject { ["startLine"] = line, ["startColumn"] = 1 },
                    },
                }),
            };
            if (level is not null) r["level"] = level;
            array.Add(r);
        }
        var rules = new JsonArray(results.Select(x => x.Rule).Distinct().Select(id =>
            (JsonNode)new JsonObject { ["id"] = id, ["shortDescription"] = new JsonObject { ["text"] = id } }).ToArray());
        return new JsonObject
        {
            ["tool"] = new JsonObject { ["driver"] = new JsonObject { ["name"] = tool, ["rules"] = rules } },
            ["results"] = array,
        };
    }

    public static string Log(params JsonObject[] runs) => SarifIo.NewLog(runs).ToJsonString();
}
