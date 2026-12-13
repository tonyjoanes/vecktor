namespace Vektor.Reachability;

public sealed record Vulnerability(string Id, IReadOnlyList<string> Aliases, string? Summary, double? Score, string Severity)
{
    /// <summary>CVE alias when there is one (more recognisable than a GHSA id), otherwise the OSV id.</summary>
    public string DisplayId => Aliases.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) ?? Id;
}

public sealed record VulnerablePackage(string Ecosystem, string Name, string Version, IReadOnlyList<string> ManifestPaths, IReadOnlyList<Vulnerability> Vulnerabilities)
{
    public bool IsNuGet => Ecosystem.Equals("NuGet", StringComparison.OrdinalIgnoreCase);
}

public enum ReachabilityKind
{
    /// <summary>Application code in a non-test project references symbols from the package.</summary>
    Reachable,
    /// <summary>In a non-test project's dependency closure, but application code never references it.</summary>
    Indirect,
    /// <summary>Only used by test projects.</summary>
    TestOnly,
    /// <summary>Not part of any project in the analyzed solution.</summary>
    NotUsed,
    /// <summary>Not a NuGet package, so there is no symbol correlation to run.</summary>
    NotAnalyzed,
}

public sealed record Evidence(string Project, string File, int Line, string Symbol);

public sealed record PackageVerdict(
    VulnerablePackage Package,
    ReachabilityKind Reachability,
    bool DeclaredDirectly,
    IReadOnlyList<string> Projects,
    IReadOnlyList<Evidence> Evidence,
    int ReferenceCount,
    string Explanation);

public sealed record ReachabilityReport(IReadOnlyList<PackageVerdict> Verdicts, IReadOnlyList<string> Notes)
{
    public static ReachabilityReport Empty { get; } = new(Array.Empty<PackageVerdict>(), Array.Empty<string>());
}
