using Vektor.Cli;
using Vektor.Cli.Scanners;

return await Entry.RunAsync(args, Console.Out, Console.Error, new ProcessRunner(), new PathToolLocator(),
    Path.Combine(AppContext.BaseDirectory, "analyzers"), !Console.IsOutputRedirected && Environment.GetEnvironmentVariable("NO_COLOR") is null);

namespace Vektor.Cli
{
    internal static class Entry
    {
        private const string Usage = """
            vektor — one SARIF file from Roslyn analyzers, OSV-Scanner, Semgrep and Gitleaks

            Usage:
              vektor scan [path] [options]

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
                  --no-color             plain output
              -v, --verbose

            Exit codes: 0 ok · 1 findings at/above --fail-on · 2 scanner failure · 64 usage error
            """;

        public static async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr, IProcessRunner runner,
            IToolLocator locator, string analyzerDirectory, bool color, IReadOnlyList<IScanner>? scanners = null, CancellationToken ct = default,
            IReachabilityAnalyzer? reachability = null)
        {
            if (args.Length == 0 || args[0] is "-h" or "--help" or "help") { stdout.WriteLine(Usage); return args.Length == 0 ? ExitCodes.Usage : 0; }
            if (args[0] is "--version")
            {
                stdout.WriteLine(typeof(Entry).Assembly.GetName().Version?.ToString(3) ?? "0.0.0");
                return 0;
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
