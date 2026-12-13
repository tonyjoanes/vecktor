using System.Collections.Concurrent;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.MSBuild;

namespace Vektor.Reachability;

/// <summary>
/// Decides, per vulnerable NuGet package, whether application code in a non-test project actually references it.
/// This is package-level reachability: it looks for symbols that resolve into the package's assemblies. It does not
/// know which functions are vulnerable (NuGet advisories don't say), so "Reachable" means "your code uses this
/// package", not "your code calls the vulnerable function".
/// </summary>
public sealed class PackageUsageAnalyzer
{
    private const int MaxSitesPerPackageAndProject = 10_000;
    private const int MaxEvidenceReported = 25;

    private sealed class ProjectFacts(string name, string file, bool isTest, HashSet<string> closure, HashSet<string> direct)
    {
        public string Name { get; } = name;
        public string File { get; } = file;
        public bool IsTest { get; } = isTest;
        public HashSet<string> Closure { get; } = closure;
        public HashSet<string> Direct { get; } = direct;
    }

    /// <summary>One entry per source line that uses the package (a call like <c>JsonConvert.SerializeObject</c> resolves two names on one line).</summary>
    private sealed class Usage
    {
        public readonly ConcurrentDictionary<(string File, int Line), (Evidence Evidence, bool IsType)> Sites = new();
        public int Count => Sites.Count;
    }

    public async Task<ReachabilityReport> AnalyzeAsync(string solutionOrProject, string root, IReadOnlyList<VulnerablePackage> packages, CancellationToken ct = default)
    {
        var notes = new List<string>();
        var nuget = packages.Where(p => p.IsNuGet).ToList();
        var vulnerableNames = new HashSet<string>(nuget.Select(p => p.Name), StringComparer.OrdinalIgnoreCase);

        var projects = new List<ProjectFacts>();
        var usage = new Dictionary<string, Usage>(StringComparer.OrdinalIgnoreCase);

        if (vulnerableNames.Count > 0)
        {
            // This load is only for analysis: a vulnerable package (the reason we are here) or a warning-as-error
            // setting must not stop the project from loading.
            using var workspace = MSBuildWorkspace.Create(new Dictionary<string, string>
            {
                ["NuGetAudit"] = "false",
                ["TreatWarningsAsErrors"] = "false",
            });
            workspace.RegisterWorkspaceFailedHandler(e =>
            {
                if (e.Diagnostic.Kind == WorkspaceDiagnosticKind.Failure) lock (notes) notes.Add("workspace: " + FirstLine(e.Diagnostic.Message));
            });

            var solution = await OpenAsync(workspace, solutionOrProject, ct).ConfigureAwait(false);
            foreach (var group in solution.Projects.Where(p => p.FilePath is not null && p.Language == LanguageNames.CSharp).GroupBy(p => p.FilePath!))
            {
                ct.ThrowIfCancellationRequested();
                await AnalyzeProjectAsync(group.ToList(), root, vulnerableNames, projects, usage, notes, ct).ConfigureAwait(false);
            }
            if (projects.Count == 0) notes.Add("no C# projects could be loaded; reachability is unknown");
        }

        var verdicts = packages.Select(p => Decide(p, projects, usage)).ToList();
        return new ReachabilityReport(verdicts, notes.Distinct().ToList());
    }

    private static async Task<Solution> OpenAsync(MSBuildWorkspace workspace, string path, CancellationToken ct)
    {
        if (path.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase))
            return (await workspace.OpenProjectAsync(path, cancellationToken: ct).ConfigureAwait(false)).Solution;
        return await workspace.OpenSolutionAsync(path, cancellationToken: ct).ConfigureAwait(false);
    }

    private static async Task AnalyzeProjectAsync(List<Project> targets, string root, HashSet<string> vulnerableNames,
        List<ProjectFacts> projects, Dictionary<string, Usage> usage, List<string> notes, CancellationToken ct)
    {
        var file = targets[0].FilePath!;
        var name = Path.GetFileNameWithoutExtension(file);

        var compilations = new List<Compilation>();
        foreach (var target in targets)
        {
            var compilation = await target.GetCompilationAsync(ct).ConfigureAwait(false);
            if (compilation is not null) compilations.Add(compilation);
        }
        if (compilations.Count == 0) { notes.Add($"{name}: could not be compiled for analysis"); return; }

        var compilePackages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in compilations)
            foreach (var r in c.References.OfType<PortableExecutableReference>())
                if (NuGetPaths.FromAssemblyPath(r.FilePath) is { } p) compilePackages.Add(p.Id);

        var assets = ProjectAssets.Load(file);
        if (assets is null) notes.Add($"{name}: no obj/project.assets.json (not restored?); dependency closure taken from compile references only");

        var isTest = TestProjects.IsTest(name, file, compilations.SelectMany(c => c.ReferencedAssemblyNames.Select(a => a.Name)));
        var facts = new ProjectFacts(name, file, isTest, assets?.Closure ?? compilePackages, assets?.Direct ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        projects.Add(facts);

        if (isTest || !facts.Closure.Overlaps(vulnerableNames) && !compilePackages.Overlaps(vulnerableNames)) return;

        foreach (var compilation in compilations)
            Scan(compilation, facts, root, vulnerableNames, usage);
    }

    private static void Scan(Compilation compilation, ProjectFacts project, string root, HashSet<string> vulnerableNames, Dictionary<string, Usage> usage)
    {
        var packageOfAssembly = new Dictionary<IAssemblySymbol, string>(SymbolEqualityComparer.Default);
        foreach (var reference in compilation.References.OfType<PortableExecutableReference>())
            if (NuGetPaths.FromAssemblyPath(reference.FilePath) is { } p && vulnerableNames.Contains(p.Id) &&
                compilation.GetAssemblyOrModuleSymbol(reference) is IAssemblySymbol assembly)
                packageOfAssembly[assembly] = p.Id;
        if (packageOfAssembly.Count == 0) return;

        var perProject = new ConcurrentDictionary<string, Usage>(StringComparer.OrdinalIgnoreCase);

        Parallel.ForEach(compilation.SyntaxTrees, tree =>
        {
            var model = compilation.GetSemanticModel(tree);
            var file = RelativePath(root, tree.FilePath);

            foreach (var node in tree.GetRoot().DescendantNodes())
            {
                if (node is not SimpleNameSyntax name || IsInDirective(name)) continue;
                var info = model.GetSymbolInfo(name);
                var symbol = info.Symbol ?? info.CandidateSymbols.FirstOrDefault();
                if (symbol is null || symbol.Kind is SymbolKind.Namespace or SymbolKind.Local or SymbolKind.Parameter or SymbolKind.TypeParameter) continue;
                if (symbol.ContainingAssembly is not { } assembly || !packageOfAssembly.TryGetValue(assembly, out var package)) continue;

                var u = perProject.GetOrAdd(package, _ => new Usage());
                var line = tree.GetLineSpan(name.Span).StartLinePosition.Line + 1;
                var isType = symbol.Kind == SymbolKind.NamedType;
                var evidence = new Evidence(project.Name, file, line, symbol.ToDisplayString(SymbolDisplayFormat.CSharpShortErrorMessageFormat));
                if (u.Sites.Count >= MaxSitesPerPackageAndProject && !u.Sites.ContainsKey((file, line))) continue;
                // Keep the most specific symbol on a line: the method or property beats the type that qualifies it.
                u.Sites.AddOrUpdate((file, line), (evidence, isType), (_, old) => old.IsType && !isType ? (evidence, isType) : old);
            }
        });

        lock (usage)
            foreach (var (package, found) in perProject)
            {
                if (!usage.TryGetValue(package, out var total)) usage[package] = total = new Usage();
                foreach (var (site, entry) in found.Sites) total.Sites.TryAdd((entry.Evidence.Project + "|" + site.File, site.Line), entry);
            }
    }

    private static bool IsInDirective(SyntaxNode node)
    {
        for (var n = node.Parent; n is not null; n = n.Parent)
            if (n is UsingDirectiveSyntax or NamespaceDeclarationSyntax or FileScopedNamespaceDeclarationSyntax && !IsInsideBody(n, node))
                return true;
        return false;
    }

    // A name inside a namespace *body* is ordinary code; only the namespace's own name is a declaration.
    private static bool IsInsideBody(SyntaxNode container, SyntaxNode node) => container switch
    {
        BaseNamespaceDeclarationSyntax ns => !ns.Name.Span.Contains(node.Span),
        _ => false,
    };

    private static string RelativePath(string root, string path)
    {
        if (string.IsNullOrEmpty(path)) return "(generated)";
        var relative = Path.GetRelativePath(root, path).Replace('\\', '/');
        return relative.StartsWith("../", StringComparison.Ordinal) ? path.Replace('\\', '/') : relative;
    }

    private static PackageVerdict Decide(VulnerablePackage package, List<ProjectFacts> projects, Dictionary<string, Usage> usage)
    {
        if (!package.IsNuGet)
            return Verdict(package, ReachabilityKind.NotAnalyzed, false, Array.Empty<string>(), null, $"{package.Ecosystem} packages are not correlated with code (NuGet only).");

        var appProjects = projects.Where(p => !p.IsTest && p.Closure.Contains(package.Name)).ToList();
        var testProjects = projects.Where(p => p.IsTest && p.Closure.Contains(package.Name)).ToList();
        var declared = appProjects.Any(p => p.Direct.Contains(package.Name));

        if (usage.TryGetValue(package.Name, out var u) && u.Count > 0)
        {
            var projectsUsing = u.Sites.Values.Select(s => s.Evidence.Project).Distinct(StringComparer.OrdinalIgnoreCase).Order().ToList();
            return Verdict(package, ReachabilityKind.Reachable, declared, projectsUsing, u,
                $"Application code uses it at {u.Count} place{(u.Count == 1 ? "" : "s")} in {string.Join(", ", projectsUsing)}.");
        }
        if (appProjects.Count > 0)
        {
            var names = appProjects.Select(p => p.Name).Order().ToList();
            return Verdict(package, ReachabilityKind.Indirect, declared, names, null, declared
                ? $"Declared in {string.Join(", ", names)} but no code references it; remove it or upgrade."
                : $"Only pulled in transitively by {string.Join(", ", names)}; application code never references it directly.");
        }
        if (testProjects.Count > 0)
            return Verdict(package, ReachabilityKind.TestOnly, false, testProjects.Select(p => p.Name).Order().ToList(), null, "Only used by test projects.");
        return Verdict(package, ReachabilityKind.NotUsed, false, Array.Empty<string>(), null, "Not part of any project in the analyzed solution.");
    }

    private static PackageVerdict Verdict(VulnerablePackage package, ReachabilityKind reachability, bool declared, IReadOnlyList<string> projects, Usage? usage, string explanation)
    {
        var evidence = usage?.Sites.Values.Select(s => s.Evidence)
            .OrderBy(e => e.File, StringComparer.Ordinal).ThenBy(e => e.Line)
            .Take(MaxEvidenceReported).ToList() ?? new List<Evidence>();
        return new PackageVerdict(package, reachability, declared, projects, evidence, usage?.Count ?? 0, explanation);
    }

    private static string FirstLine(string text) => text.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? text;
}
