using System.Text.Json.Nodes;
using Vektor.Cli;
using Vektor.Cli.Baseline;
using Vektor.Cli.Sarif;
using Vektor.Cli.Scanners;
using Xunit;

namespace Vektor.Cli.Tests;

public class BaselineTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "vektor-base-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly StringWriter _out = new(), _err = new();

    public BaselineTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, true);

    private string Output => Path.Combine(_dir, "results.sarif");
    private string BaselinePath => Path.Combine(_dir, "baseline.json");
    private void Write(string name, params string[] lines) => File.WriteAllLines(Path.Combine(_dir, name), lines);

    private Task<int> Run(IScanner scanner, params string[] extra) =>
        Entry.RunAsync(new[] { "scan", _dir, "-o", Output, "--no-color" }.Concat(extra).ToArray(), _out, _err,
            new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator(), "/none", false, new[] { scanner });

    private static FakeScanner Build(params (string, string, int, string?)[] results) => new("build", ScanStatus.Ok, Sarifs.Run("Compiler", results));

    private IReadOnlyList<FingerprintedFinding> Fingerprints(params (string, string, int, string?)[] results)
    {
        var run = new SarifNormalizer(_dir).Normalize(Sarifs.Run("Compiler", results), "build", null);
        return new Fingerprinter(_dir).Compute(SarifMerger.Merge(new[] { run }));
    }

    [Fact]
    public void Fingerprint_survives_lines_being_added_above()
    {
        Write("A.cs", "class A {", "  string pw = \"x\";", "}");
        var before = Fingerprints(("SEC005", "A.cs", 2, "warning")).Single().Fingerprint;

        Write("A.cs", "// new comment", "// another", "class A {", "  string pw = \"x\";", "}");
        var after = Fingerprints(("SEC005", "A.cs", 4, "warning")).Single().Fingerprint;

        Assert.Equal(before, after);
    }

    [Fact]
    public void Fingerprint_changes_with_the_code_rule_or_file()
    {
        Write("A.cs", "int a = 1;", "int b = 2;");
        Write("B.cs", "int a = 1;", "int b = 2;");
        var a1 = Fingerprints(("SEC003", "A.cs", 1, null)).Single().Fingerprint;
        Assert.NotEqual(a1, Fingerprints(("SEC003", "A.cs", 2, null)).Single().Fingerprint);   // different line text
        Assert.NotEqual(a1, Fingerprints(("SEC004", "A.cs", 1, null)).Single().Fingerprint);   // different rule
        Assert.NotEqual(a1, Fingerprints(("SEC003", "B.cs", 1, null)).Single().Fingerprint);   // different file
    }

    [Fact]
    public void Identical_lines_are_told_apart_by_order()
    {
        Write("A.cs", "Run(sql + x);", "other();", "Run(sql + x);");
        var f = Fingerprints(("SEC003", "A.cs", 1, null), ("SEC003", "A.cs", 3, null));
        Assert.NotEqual(f[0].Fingerprint, f[1].Fingerprint);
    }

    [Fact]
    public void A_secret_never_reaches_the_fingerprint_or_the_baseline_file()
    {
        Write("A.cs", "string password = \"hunter2-REAL-secret\";");
        var one = Fingerprints(("SEC005", "A.cs", 1, null)).Single();
        Write("A.cs", "string password = \"a-completely-different-value\";");
        var two = Fingerprints(("SEC005", "A.cs", 1, null)).Single();

        // Same finding even though the value changed (and the value is not what is hashed).
        Assert.Equal(one.Fingerprint, two.Fingerprint);
        Write("A.cs", "string password = \"hunter2-REAL-secret\";");
        BaselineFile.FromFindings(Fingerprints(("SEC005", "A.cs", 1, null))).Save(BaselinePath, "0");
        var text = File.ReadAllText(BaselinePath);
        Assert.DoesNotContain("hunter2", text);
        Assert.DoesNotContain("password", text);
    }

    [Fact]
    public void Normalization_blanks_regular_and_verbatim_strings()
    {
        Assert.Equal("var s = \"\" + \"\";", Fingerprinter.Normalize("  var   s = \"abc\\\"def\" + @\"C:\\x \"\"y\"\"\";  "));
    }

    [Fact]
    public async Task Existing_findings_do_not_fail_the_build_but_new_ones_do()
    {
        Write("A.cs", "int a = 1;", "string pw = \"x\";");
        var existing = Build(("SEC005", "A.cs", 2, "warning"));

        Assert.Equal(0, await Run(existing, "--write-baseline", BaselinePath, "--fail-on", "warning"));   // accepting never fails
        Assert.Equal(0, await Run(existing, "--baseline", BaselinePath, "--fail-on", "warning"));          // nothing new

        Write("A.cs", "int a = 1;", "string pw = \"x\";", "string token = \"y\";");
        var withNew = Build(("SEC005", "A.cs", 2, "warning"), ("SEC005", "A.cs", 3, "warning"));
        Assert.Equal(1, await Run(withNew, "--baseline", BaselinePath, "--fail-on", "warning"));           // the new one fails it
        Assert.Contains("Baseline: 1 new, 1 existing", _out.ToString());
    }

    [Fact]
    public async Task Sarif_marks_each_result_new_or_unchanged_and_always_carries_a_fingerprint()
    {
        Write("A.cs", "string pw = \"x\";", "string token = \"y\";");
        await Run(Build(("SEC005", "A.cs", 1, "warning")), "--write-baseline", BaselinePath);
        await Run(Build(("SEC005", "A.cs", 1, "warning"), ("SEC005", "A.cs", 2, "warning")), "--baseline", BaselinePath);

        var results = SarifIo.Runs(SarifIo.Load(Output)).SelectMany(r => (JsonArray)r["results"]!).OfType<JsonObject>().OrderBy(r => r["locations"]![0]!["physicalLocation"]!["region"]!["startLine"]!.GetValue<int>()).ToList();
        Assert.Equal("unchanged", (string?)results[0]["baselineState"]);
        Assert.Equal("external", (string?)results[0]["suppressions"]![0]!["kind"]);
        Assert.Equal("new", (string?)results[1]["baselineState"]);
        Assert.Null(results[1]["suppressions"]);
        Assert.All(results, r => Assert.Equal(32, ((string?)r["partialFingerprints"]!["vektor/v1"])!.Length));
    }

    [Fact]
    public async Task Findings_fixed_since_the_baseline_are_reported_not_failed()
    {
        Write("A.cs", "string pw = \"x\";");
        await Run(Build(("SEC005", "A.cs", 1, "warning")), "--write-baseline", BaselinePath);
        var code = await Run(Build(), "--baseline", BaselinePath, "--fail-on", "warning");
        Assert.Equal(0, code);
        Assert.Contains("1 fixed", _out.ToString());
    }

    [Fact]
    public async Task Without_a_baseline_every_finding_still_counts()
    {
        Write("A.cs", "string pw = \"x\";");
        Assert.Equal(1, await Run(Build(("SEC005", "A.cs", 1, "warning")), "--fail-on", "warning"));
    }

    [Fact]
    public async Task A_missing_or_broken_baseline_is_a_usage_error_before_any_scan_runs()
    {
        var scanned = false;
        var scanner = new CountingScanner(() => scanned = true);

        Assert.Equal(64, await Run(scanner, "--baseline", Path.Combine(_dir, "nope.json")));
        Assert.Contains("not found", _err.ToString());

        File.WriteAllText(BaselinePath, "{ not json");
        Assert.Equal(64, await Run(scanner, "--baseline", BaselinePath));

        File.WriteAllText(BaselinePath, "{\"version\":99,\"findings\":[]}");
        Assert.Equal(64, await Run(scanner, "--baseline", BaselinePath));
        Assert.Contains("version 99", _err.ToString());
        Assert.False(scanned);
    }

    [Fact]
    public async Task The_baseline_file_is_stable_and_sorted_so_it_diffs_cleanly()
    {
        Write("B.cs", "x1;", "x2;"); Write("A.cs", "y1;");
        var scanner = Build(("SEC005", "B.cs", 2, null), ("SEC003", "A.cs", 1, null), ("SEC005", "B.cs", 1, null));
        await Run(scanner, "--write-baseline", BaselinePath);
        var first = File.ReadAllText(BaselinePath);
        await Run(scanner, "--write-baseline", BaselinePath);
        Assert.Equal(first, File.ReadAllText(BaselinePath));

        var files = BaselineFile.Load(BaselinePath).Entries.Select(e => (e.File, e.Rule, e.Line)).ToList();
        Assert.Equal(new[] { ("A.cs", "SEC003", (int?)1), ("B.cs", "SEC005", 1), ("B.cs", "SEC005", 2) }, files);
    }

    [Fact]
    public void Fingerprints_and_baseline_paths_do_not_depend_on_which_folder_was_scanned()
    {
        // A repository with the project in a subfolder: scanning the repo root and scanning the subfolder must agree.
        Directory.CreateDirectory(Path.Combine(_dir, ".git"));
        Directory.CreateDirectory(Path.Combine(_dir, "src"));
        File.WriteAllLines(Path.Combine(_dir, "src", "A.cs"), new[] { "string pw = \"x\";" });

        FingerprintedFinding One(string scanRoot, string uri) =>
            new Fingerprinter(scanRoot).Compute(SarifMerger.Merge(new[] { new SarifNormalizer(scanRoot).Normalize(Sarifs.Run("Compiler", ("SEC005", uri, 1, "warning")), "build", null) })).Single();

        var fromRepo = One(_dir, "src/A.cs");
        var fromSub = One(Path.Combine(_dir, "src"), "A.cs");

        Assert.Equal(fromRepo.Fingerprint, fromSub.Fingerprint);
        Assert.Equal("src/A.cs", fromRepo.Path);
        Assert.Equal("src/A.cs", fromSub.Path);
    }

    [Fact]
    public async Task A_baseline_written_from_the_repo_root_works_when_scanning_a_subfolder()
    {
        Directory.CreateDirectory(Path.Combine(_dir, ".git"));
        Directory.CreateDirectory(Path.Combine(_dir, "src"));
        File.WriteAllLines(Path.Combine(_dir, "src", "A.cs"), new[] { "string pw = \"x\";" });

        Task<int> Scan(string path, string uri, params string[] extra) => Entry.RunAsync(
            new[] { "scan", path, "-o", Output, "--no-color", "--fail-on", "warning" }.Concat(extra).ToArray(), _out, _err,
            new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator(), "/none", false, new IScanner[] { Build(("SEC005", uri, 1, "warning")) });

        Assert.Equal(0, await Scan(_dir, "src/A.cs", "--write-baseline", BaselinePath));
        Assert.Equal(0, await Scan(Path.Combine(_dir, "src"), "A.cs", "--baseline", BaselinePath));
        Assert.Contains("0 new, 1 existing", _out.ToString());
    }

    [Fact]
    public void Without_a_git_folder_paths_are_relative_to_the_scan_root()
    {
        Assert.Equal("", Fingerprinter.RepoPrefix(_dir));
    }

    private sealed class CountingScanner(Action onRun) : IScanner
    {
        public string Key => "build";
        public string Name => "BUILD";
        public Task<ScannerResult> RunAsync(ScanContext context, CancellationToken ct)
        {
            onRun();
            return Task.FromResult(new ScannerResult("build", Name, ScanStatus.Ok, Array.Empty<JsonObject>()));
        }
    }
}
