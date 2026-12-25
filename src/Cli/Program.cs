using Vektor.Cli;
using Vektor.Cli.Scanners;
using Vektor.Cli.Tools;

var toolCache = new ToolCache(ToolCache.DefaultRoot());
var toolServices = new ToolServices(ToolManifest.Load(null), toolCache, new HttpDownloader(), ToolCache.CurrentPlatform());
return await Entry.RunAsync(args, Console.Out, Console.Error, new ProcessRunner(),
    new CachedToolLocator(new PathToolLocator(), toolCache, ToolsCommand.ManifestNameFor),
    Path.Combine(AppContext.BaseDirectory, "analyzers"), !Console.IsOutputRedirected && Environment.GetEnvironmentVariable("NO_COLOR") is null,
    tools: toolServices);

namespace Vektor.Cli
{
    internal static class Entry
    {
        private const string Usage = """
            vektor — one SARIF file from Roslyn analyzers, OSV-Scanner, Semgrep and Gitleaks

            Usage:
              vektor scan [path] [options]
              vektor tools list                       pinned tool downloads and what is installed
              vektor tools install [osv|gitleaks|all] [--force] [--manifest <file>]
              vektor doctor                           which scanners were found and where

            Options:
              -o, --output <file>        merged SARIF file (default: results.sarif)
                  --only <list>          run only these scanners: build,osv,semgrep,gitleaks
                  --skip <list>          skip these scanners
                  --fail-on <level>      exit 1 at or above none|note|warning|error (default: error)
                  --no-inject            don't inject Vektor.Analyzers into the build
                  --build-rules <regex>  build diagnostics to keep (default: SEC*, CA2100, CA3xxx, CA5xxx)
                  --all-build-diagnostics  keep every compiler/analyzer diagnostic
                  --osv-path, --semgrep-path, --gitleaks-path <file>   tool locations
                  --semgrep-config <cfg> Semgrep ruleset (default: p/default)
                  --no-reachability      report every CVE OSV-Scanner finds, without checking whether code uses the package
                  --baseline <file>      only new findings count: ones recorded in the baseline are marked unchanged and don't fail the build
                  --write-baseline <file>  record every current finding as accepted (exit code ignores findings)
                  --no-color             plain output
              -v, --verbose

            Exit codes: 0 ok · 1 findings at/above --fail-on · 2 scanner failure · 64 usage error
            """;

        public static async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr, IProcessRunner runner,
            IToolLocator locator, string analyzerDirectory, bool color, IReadOnlyList<IScanner>? scanners = null, CancellationToken ct = default,
            IReachabilityAnalyzer? reachability = null, ToolServices? tools = null)
        {
            if (args.Length == 0 || args[0] is "-h" or "--help" or "help") { stdout.WriteLine(Usage); return args.Length == 0 ? ExitCodes.Usage : 0; }
            if (args[0] is "--version")
            {
                stdout.WriteLine(typeof(Entry).Assembly.GetName().Version?.ToString(3) ?? "0.0.0");
                return 0;
            }
            if (args[0] is "tools" or "doctor")
            {
                var rest = args.Skip(1).ToList();
                var services = tools ?? new ToolServices(ToolManifest.Empty, new ToolCache(ToolCache.DefaultRoot()), new HttpDownloader(), ToolCache.CurrentPlatform());
                var at = rest.IndexOf("--manifest");
                if (at >= 0)
                {
                    if (at + 1 >= rest.Count) { stderr.WriteLine("vektor: --manifest needs a file."); return ExitCodes.Usage; }
                    try { services = services with { Manifest = ToolManifest.Load(rest[at + 1]) }; }
                    catch (Exception e) when (e is IOException or System.Text.Json.JsonException) { stderr.WriteLine($"vektor: cannot read manifest: {e.Message}"); return ExitCodes.Usage; }
                    rest.RemoveRange(at, 2);
                }
                var command = new ToolsCommand(services, locator, runner, stdout, stderr);
                try { return args[0] == "doctor" ? await command.DoctorAsync(ct) : await command.RunAsync(rest, ct); }
                catch (OperationCanceledException) { stderr.WriteLine("vektor: cancelled."); return 130; }
            }
            if (args[0] != "scan") { stderr.WriteLine($"vektor: unknown command '{args[0]}'. Try 'vektor --help'."); return ExitCodes.Usage; }

            ScanOptions options;
            try { options = ScanOptionsParser.Parse(args.Skip(1).ToList()); }
            catch (UsageException e) { stderr.WriteLine($"vektor: {e.Message}"); return ExitCodes.Usage; }

            scanners ??= new IScanner[] { new BuildScanner(), new OsvScanner(), new SemgrepScanner(), new GitleaksScanner() };
            try { return await new ScanCommand(runner, locator, scanners, stdout, stderr, analyzerDirectory, color, reachability).RunAsync(options, ct); }
            catch (OperationCanceledException) { stderr.WriteLine("vektor: cancelled."); return 130; }
        }
    }
}
