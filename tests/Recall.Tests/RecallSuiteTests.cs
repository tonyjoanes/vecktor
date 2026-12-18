using System.Collections.Immutable;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Xunit;
using Xunit.Abstractions;

namespace Vektor.Recall.Tests
{
    /// <summary>
    /// Planted-bug recall suite. Each file in benchmarks/recall/cases is compiled in memory together with the stubs in
    /// benchmarks/recall/stubs, analysed with every Vektor analyzer, and its SEC diagnostics are compared with the
    /// markers in the file. See benchmarks/recall/README.md for the marker format.
    /// Markers state what the rule <em>should</em> do, so a missed marker is a false negative and a diagnostic on an
    /// unmarked line is a false positive. Results are compared per (rule, line, Info-or-not).
    /// </summary>
    public class RecallSuiteTests
    {
        private readonly ITestOutputHelper _output;
        public RecallSuiteTests(ITestOutputHelper output) => _output = output;

        public static TheoryData<string> Cases()
        {
            var data = new TheoryData<string>();
            foreach (var f in Suite.CaseFiles()) data.Add(Path.GetFileName(f));
            return data;
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case_matches_its_markers(string file)
        {
            var result = Suite.Evaluate(Path.Combine(Suite.Root, "cases", file));
            _output.WriteLine(result.Describe());
            Assert.True(result.CompileErrors.Count == 0, $"{file} does not compile:\n" + string.Join("\n", result.CompileErrors));
            if (result.KnownGap)
            {
                Assert.False(result.Passed, $"{file} is marked known-gap but now matches its markers; remove '// known-gap: yes'.");
                return;
            }
            Assert.True(result.Passed, result.Describe());
        }

        [Fact]
        public void Every_rule_has_vulnerable_and_safe_cases()
        {
            var results = Suite.EvaluateAll();
            foreach (var rule in Suite.Rules)
            {
                Assert.Contains(results, r => r.Rule == rule && r.Kind == "vulnerable");
                Assert.Contains(results, r => r.Rule == rule && r.Kind == "safe");
            }
        }

        /// <summary>Prints the per-rule table; also writes it to the file named by VEKTOR_RECALL_REPORT, if set.</summary>
        [Fact]
        public void Summary()
        {
            var text = Suite.SummaryMarkdown(Suite.EvaluateAll());
            _output.WriteLine(text);
            var path = Environment.GetEnvironmentVariable("VEKTOR_RECALL_REPORT");
            if (!string.IsNullOrEmpty(path)) File.WriteAllText(path, text);
        }
    }

    internal sealed record Finding(string Rule, int Line, bool Info);

    internal sealed class CaseResult
    {
        public string File = "";
        public string Rule = "";
        public string Kind = "";
        public bool KnownGap;
        public HashSet<Finding> Expected = new();
        public HashSet<Finding> Actual = new();
        public List<string> CompileErrors = new();
        public bool Passed => CompileErrors.Count == 0 && Expected.SetEquals(Actual);
        public int Detected => Expected.Count(e => Actual.Contains(e));
        public int FalseAlarms => Actual.Count(a => !Expected.Contains(a));
        public string Describe() =>
            $"{File} ({Kind}{(KnownGap ? ", known gap" : "")}): expected {Suite.Fmt(Expected)}, reported {Suite.Fmt(Actual)}" +
            (CompileErrors.Count > 0 ? "\n" + string.Join("\n", CompileErrors) : "");
    }

    internal static class Suite
    {
        public static readonly string[] Rules = { "SEC001", "SEC002", "SEC003", "SEC004", "SEC005" };
        public static readonly string Root = Path.Combine(AppContext.BaseDirectory, "recall");

        public static IEnumerable<string> CaseFiles() =>
            Directory.GetFiles(Path.Combine(Root, "cases"), "*.cs").OrderBy(f => f, StringComparer.Ordinal);

        public static string Fmt(IEnumerable<Finding> f) =>
            f.Any() ? string.Join(", ", f.OrderBy(x => x.Line).Select(x => $"{x.Rule}@{x.Line}{(x.Info ? " Info" : "")}")) : "none";

        public static List<CaseResult> EvaluateAll() => CaseFiles().Select(Evaluate).ToList();

        private static readonly Lazy<ImmutableArray<DiagnosticAnalyzer>> Analyzers = new(() =>
            typeof(Vektor.Analyzers.SqlInjectionAnalyzer).Assembly.GetTypes()
                .Where(t => !t.IsAbstract && typeof(DiagnosticAnalyzer).IsAssignableFrom(t))
                .Select(t => (DiagnosticAnalyzer)Activator.CreateInstance(t)!)
                .ToImmutableArray());

        private static readonly Lazy<MetadataReference[]> References = new(() =>
            ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
                .Where(File.Exists)
                // The test host also lists xunit; referencing it would make every case look like a test assembly,
                // which switches SEC001/SEC003/SEC004/SEC005 off. Test-assembly cases add it back explicitly.
                .Where(p => !Path.GetFileName(p).StartsWith("xunit", StringComparison.OrdinalIgnoreCase))
                .Select(p => (MetadataReference)MetadataReference.CreateFromFile(p)).ToArray());

        public static CaseResult Evaluate(string path)
        {
            var result = new CaseResult { File = Path.GetFileName(path) };
            var text = File.ReadAllText(path).Replace("\r", "");
            var lines = text.Split('\n');
            bool testAssembly = false;
            for (int i = 0; i < lines.Length; i++)
            {
                var header = Regex.Match(lines[i], @"^//\s*(rule|kind|known-gap|test-assembly):\s*(\S+)");
                if (header.Success)
                {
                    var v = header.Groups[2].Value;
                    switch (header.Groups[1].Value)
                    {
                        case "rule": result.Rule = v; break;
                        case "kind": result.Kind = v; break;
                        case "known-gap": result.KnownGap = v == "yes"; break;
                        case "test-assembly": testAssembly = v == "true"; break;
                    }
                }
                foreach (Match m in Regex.Matches(lines[i], @"/\*expect(-info)?:(SEC\d{3})\*/"))
                    result.Expected.Add(new Finding(m.Groups[2].Value, i + 1, m.Groups[1].Success));
            }
            if (result.Rule == "" || result.Kind == "")
                result.CompileErrors.Add("missing '// rule:' or '// kind:' header");

            var trees = new List<SyntaxTree> { CSharpSyntaxTree.ParseText(text, path: path) };
            foreach (var stub in Directory.GetFiles(Path.Combine(Root, "stubs"), "*.cs").OrderBy(f => f, StringComparer.Ordinal))
                trees.Add(CSharpSyntaxTree.ParseText(File.ReadAllText(stub), path: stub));

            var refs = References.Value.ToList();
            if (testAssembly) refs.Add(MetadataReference.CreateFromFile(typeof(FactAttribute).Assembly.Location));

            var compilation = CSharpCompilation.Create("Recall", trees, refs,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
            foreach (var d in compilation.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error))
                result.CompileErrors.Add(d.ToString());

            foreach (var d in compilation.WithAnalyzers(Analyzers.Value).GetAnalyzerDiagnosticsAsync().GetAwaiter().GetResult())
            {
                if (!d.Id.StartsWith("SEC", StringComparison.Ordinal)) continue;
                if (d.Location.SourceTree?.FilePath != path) continue;
                // SEC001 is Info by design; only SEC005's localhost downgrade is tracked as Info.
                bool info = d.Severity == DiagnosticSeverity.Info && d.Id != "SEC001";
                result.Actual.Add(new Finding(d.Id, d.Location.GetLineSpan().StartLinePosition.Line + 1, info));
            }
            return result;
        }

        public static string SummaryMarkdown(List<CaseResult> results)
        {
            var sb = new StringBuilder();
            sb.AppendLine("| Rule | Planted bugs | Detected | Missed | Safe/Info trap cases | False alarms | Recall | Trap cases with a false alarm |");
            sb.AppendLine("|---|---|---|---|---|---|---|---|");
            int tb = 0, td = 0, ts = 0, tf = 0, tn = 0;
            foreach (var rule in Rules.Append("All"))
            {
                var mine = rule == "All" ? results : results.Where(r => r.Rule == rule).ToList();
                int bugs = mine.Where(r => r.Kind == "vulnerable").Sum(r => r.Expected.Count);
                int detected = mine.Where(r => r.Kind == "vulnerable").Sum(r => r.Detected);
                int traps = mine.Count(r => r.Kind != "vulnerable");
                int noisy = mine.Count(r => r.Kind != "vulnerable" && r.FalseAlarms > 0);
                int alarms = mine.Sum(r => r.FalseAlarms);
                if (rule != "All") { tb += bugs; td += detected; ts += traps; tf += alarms; tn += noisy; }
                else { bugs = tb; detected = td; traps = ts; alarms = tf; noisy = tn; }
                var name = rule == "All" ? "**All**" : rule;
                sb.AppendLine($"| {name} | {bugs} | {detected} | {bugs - detected} | {traps} | {alarms} | {(bugs == 0 ? "-" : $"{100.0 * detected / bugs:0}%")} | {noisy}/{traps} ({(traps == 0 ? "-" : $"{100.0 * noisy / traps:0}%")}) |");
            }
            sb.AppendLine();
            sb.AppendLine("| Case | Kind | Expected | Reported | Result |");
            sb.AppendLine("|---|---|---|---|---|");
            foreach (var r in results)
                sb.AppendLine($"| `{r.File}` | {r.Kind} | {Fmt(r.Expected)} | {Fmt(r.Actual)} | {(r.Passed ? "ok" : r.KnownGap ? "known gap" : "MISMATCH")} |");
            return sb.ToString();
        }
    }
}
