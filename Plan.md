Project Name Ideas
Strong open-source developer tools usually have short, punchy names that translate cleanly into a CLI command, a NuGet package prefix, and a GitHub repository.
 * RoslynShield (dotnet shield / RoslynShield.Analyzers) — Direct, immediately signals .NET + security, and reads naturally as a NuGet package.
 * NetVigil (dotnet vigil / NetVigil.Security) — Short, memorable, and evokes continuous automated watchfulness without sounding overly corporate.
 * TriageCS (triagecs / TriageCS.Analyzers) — Emphasizes the core value proposition: cutting through alert noise in C# codebases rather than just dumping more warnings.
 * AegisNet (aegis / AegisNet.Security) — Classic security mythology paired with .NET; clean, sharp, and easy to type in a terminal.
 * SiftSec (siftsec / SiftSec.DotNet) — Highlights the filtering and reachability aspect—sifting real threats out of transitive noise.
 * VektorCS (vektor / VektorCS.Analyzers) — Nod to attack vectors and call-graph path analysis with a crisp, modern tech aesthetic.
 * SentinelSharp (sentinel / SentinelSharp.Security) — Familiar security terminology tailored specifically to C# and the .NET ecosystem.
Complete Project Blueprint & Execution Plan
1. Technical Architecture Overview
The suite is designed as a layered, zero-lock-in security pipeline built around SARIF (Static Analysis Results Interchange Format) so every piece works standalone or together:
 * Layer 1: Roslyn Analyzer & CodeFix NuGet Pack (*.Analyzers)
   * Targets netstandard2.0 (standard requirement for Roslyn analyzers so they run across .NET Framework, .NET 8/9/10, Visual Studio, Rider, and CLI builds).
   * Uses IOperation trees and SymbolFinder for semantic analysis—avoiding brittle syntax-only checks.
   * Ships paired CodeFixProvider classes so developers get Ctrl+. one-click remediations inside their IDE.
 * Layer 2: Orchestrator & Reachability CLI (dotnet tool)
   * Runs dotnet build /p:ErrorLog=roslyn.sarif alongside external open-source CLI binaries (OSV-Scanner for NuGet CVEs, Semgrep for Razor/JS/YAML, Gitleaks for secrets).
   * Reachability Engine: Parses OSV-Scanner CVE results, maps affected NuGet packages to their assembly namespaces/types, and uses Roslyn's compilation semantic model to verify whether application code actually invokes vulnerable entry points.
   * Outputs a single merged, deduplicated SARIF file for GitHub Advanced Security or Azure DevOps, plus a crisp color-coded terminal summary.
 * Layer 3: Community Rule-Authoring Kit
   * Includes a dotnet new item template (dotnet new sec-rule) that scaffolds an analyzer, a code fix, and a CSharpCodeFixVerifier unit test in one command, lowering the bar for open-source contributors.
2. Repository Structure
/
├── src/
│   ├── Analyzers/                  # netstandard2.0 Roslyn rules (DiagnosticAnalyzers)
│   ├── CodeFixes/                  # netstandard2.0 IDE quick-fixes (CodeFixProviders)
│   ├── Cli/                        # .NET global tool (SARIF merger + OSV/Semgrep wrapper)
│   └── Reachability/               # Roslyn symbol/call-graph correlation engine
├── templates/
│   └── SecurityRuleTemplate/       # `dotnet new` template for community contributors
├── tests/
│   ├── Analyzers.Tests/            # Microsoft.CodeAnalysis.Testing verifier suites
│   └── Cli.Tests/                  # SARIF parsing, deduplication & reachability tests
├── build/
│   └── ci-templates/               # Drop-in GitHub Actions & Azure DevOps YAML templates
└── docs/
    └── rules/                      # Auto-generated markdown rule docs (SEC001, SEC002...)

3. Phased Delivery Roadmap
| Phase | Focus Area | Key Tasks & Deliverables | Definition of Done |
|---|---|---|---|
| Phase 1
(Weeks 1–2) | Foundation & First 5 Roslyn Rules | Set up repo, CI build, NuGet packaging, and rule doc generator. Build 5 high-signal rules with CodeFixes:
• SEC001: Missing [Authorize] / .AllowAnonymous() on endpoints
• SEC002: Insecure JSON TypeNameHandling
• SEC003: Raw SQL string interpolation (FromSqlRaw / SqlCommand)
• SEC004: Weak System.Random in security contexts
• SEC005: Hardcoded connection strings or bearer tokens in C# | NuGet package installs cleanly into a sample ASP.NET Core app; all 5 rules fire in IDE with working Ctrl+. fixes and ~0 false positives. |
| Phase 2
(Weeks 3–4) | Orchestrator CLI & SARIF Merger | Build the dotnet tool CLI. Add wrappers to invoke osv-scanner and semgrep (auto-downloading or detecting local binaries), normalize their outputs into SARIF v2.1.0, and merge with dotnet build SARIF logs. | Running dotnet <tool> scan on a multi-project solution produces one clean terminal summary and a valid merged results.sarif file. |
| Phase 3
(Weeks 5–6) | CVE Reachability Correlation | Build the Roslyn compilation loader (MSBuildWorkspace) in the CLI. Cross-reference NuGet packages flagged by OSV-Scanner against actual symbol references in non-test projects. | CLI clearly separates CVEs into Reachable (Action Required) vs. Unreferenced / Transitive Noise, cutting triage noise significantly. |
| Phase 4
(Weeks 7–8) | CI/CD Plug-ins & Public Launch | Publish ready-to-copy GitHub Actions and Azure DevOps YAML templates. Benchmark the suite against 10 popular open-source .NET repositories to gather real performance and noise-reduction metrics. | v0.1 published to NuGet.org; launch post published with real benchmark numbers and a 30-second terminal demo GIF. |
4. Quality Guardrails (How to Ensure Developer Adoption)
 * Strict False-Positive Budget: Every new rule must run against at least 5 open-source .NET solutions (e.g., eShop, OrchardCore, nopCommerce) before release. If a rule triggers noise on idiomatic patterns, refine the IOperation checks or downgrade it to Info severity.
 * Sub-Second Build Impact: Keep Roslyn rules lightweight—avoid expensive full-solution symbol walks inside live IDE analyzers (save heavy call-graph checks for the CLI tool).
 * Explicit Opt-Out Paths: Always provide a clean suppression or explicit attribute path (like [AllowAnonymous] for SEC001) so developers are never forced to use #pragma warning disable hacks.
