# Vektor

Security-focused Roslyn analyzers for .NET, the first layer of the pipeline in [Plan.md](Plan.md).

| Rule | Description |
|---|---|
| [SEC001](docs/rules/SEC001.md) | Missing `[Authorize]` / `[AllowAnonymous]` on controller actions |
| [SEC002](docs/rules/SEC002.md) | Insecure JSON `TypeNameHandling` |
| [SEC003](docs/rules/SEC003.md) | Raw SQL built from interpolation/concatenation |
| [SEC004](docs/rules/SEC004.md) | Weak `System.Random` in security contexts |
| [SEC005](docs/rules/SEC005.md) | Hardcoded secrets / connection strings |

```
dotnet test
dotnet pack src/CodeFixes -c Release
```

Status: analyzers (incl. minimal-API SEC001), code fixes, tests, docs and CI are done, and the package installs and fires in a real ASP.NET Core 10 app. Still open: false-positive runs against 5 open-source solutions.

Code fixes: SEC001 (add `[Authorize]` / `[AllowAnonymous]`, or `.RequireAuthorization()` / `.AllowAnonymous()` on minimal APIs), SEC002 (set `None`), SEC003 (`*Raw` → `*Interpolated` for interpolated strings), SEC004 (`new Random().Next(..)` → `RandomNumberGenerator.GetInt32`), SEC005 (read from environment variable). The package is `VektorCS.Analyzers`.

## CLI (`vektor`)

Phase 2 of the plan: one command that runs the Roslyn analyzers, [OSV-Scanner](https://github.com/google/osv-scanner),
[Semgrep](https://semgrep.dev) and [Gitleaks](https://github.com/gitleaks/gitleaks), and merges everything into one
deduplicated SARIF 2.1.0 file plus a terminal summary.

```
dotnet tool install -g VektorCS.Cli
vektor scan                    # current folder: builds the .sln/.slnx/.csproj, runs every scanner found on PATH
vektor scan src/App.sln -o results.sarif --fail-on warning
vektor scan --only build       # just the Roslyn rules
```

- **Roslyn rules** run through `dotnet build` with SARIF logging switched on for every project. The analyzer is
  injected into the build, so projects don't need to reference the NuGet package (`--no-inject` to turn that off).
  Only security diagnostics are kept (SEC*, CA2100, CA3xxx, CA5xxx); `--all-build-diagnostics` keeps everything.
- **External tools** are detected on `PATH` (or `--osv-path`, `--semgrep-path`, `--gitleaks-path`). A missing tool is
  reported as skipped, never as a failure. Gitleaks runs with `--redact` so the SARIF never contains the secret.
- **Merge**: paths become repo-relative, runs from the same tool collapse into one, duplicates are dropped, and unused rules are pruned.
- **Exit codes**: `0` ok, `1` findings at or above `--fail-on` (default `error`), `2` a scanner failed, `64` usage error.

Not yet done: auto-downloading the external tools.

### CVE reachability

OSV-Scanner reports every vulnerable package in your lock files, whether or not your code touches it. With
reachability on (the default) `vektor` loads the solution with Roslyn (`MSBuildWorkspace`), maps each vulnerable NuGet
package to its assemblies, and checks whether application code in a **non-test** project references any symbol from them:

| Verdict | Meaning | SARIF level |
|---|---|---|
| **Reachable** | application code uses the package (evidence: file, line, symbol) | by severity: critical/high `error`, medium `warning`, low `note` |
| Indirect | in a project's dependency closure, but never referenced; "declared but unused" or "transitive only" | `note` |
| Test-only | only test projects use it | `note` |
| Not used | not in any project of the solution | `note` |
| Not analyzed | not a NuGet package (npm, PyPI, ...); no code correlation is attempted | by severity |

Every result carries `properties.reachability`, and reachable ones list their usage sites as `relatedLocations`.
`--no-reachability` reports every CVE as found.

**What this is not:** it is package-level, not function-level. NuGet advisories don't say which functions are vulnerable, so
"reachable" means "your code uses this package", not "your code calls the vulnerable method". If the analysis can't
run (no solution found, load failure) every CVE is reported as found, never silently downgraded.

## Adopting it on an existing codebase: baselines

On a codebase that already has findings, a scan that fails on all of them gets switched off on day one. A baseline
records what exists today so only **new** findings count:

```
vektor scan --write-baseline vektor-baseline.json      # accept everything found now (exit code ignores findings)
git add vektor-baseline.json                           # review and commit it like code
vektor scan --baseline vektor-baseline.json --fail-on warning    # in CI: fails only on findings not in the baseline
```

- Each finding has a fingerprint made from the rule, the file and the text of the flagged line with string contents blanked,
  not its line number, so adding code above a finding doesn't make it look new. Changing the flagged line itself does.
- The baseline stores fingerprints and locations only, never messages or code, so it can't leak a secret. Secret findings
  (Gitleaks) are fingerprinted by rule, file and order only.
- In the SARIF file every result carries `partialFingerprints["vektor/v1"]`. With `--baseline`, results are marked
  `baselineState` `new` or `unchanged`, and unchanged ones get an `external` suppression. Whether GitHub code scanning hides
  suppressed results on upload has not been verified.
- Findings you have fixed are reported ("N fixed"); re-run `--write-baseline` to drop them from the file.
- **Run it the same way every time.** File paths in the baseline are relative to the folder being scanned (the solution's
  folder, or the path you pass), so `vektor scan .` and `vektor scan src/App.sln` produce different baselines. Pick one command
  and use it both locally and in CI.
- Limits: moving code to another file, or editing the flagged line, makes the finding look new once; a dependency finding
  is identified by its advisory and package version, so upgrading the package to another vulnerable version also looks new.

## Installing the other scanners

```
vektor doctor                    # which scanners were found, with versions and paths
vektor tools list                # pinned downloads for this platform, and what is installed
vektor tools install             # OSV-Scanner and Gitleaks (add --force to reinstall)
vektor tools install osv --manifest my-tools.json
```

A scan looks for each tool in this order: the `--osv-path`-style option, the `PATH`, then `~/.vektor/tools` (override the
location with `VEKTOR_HOME`). `vektor tools install` only downloads **pinned** releases: the manifest
(`src/Cli/Tools/tools.json`) holds a URL and a SHA-256 for each platform, the URL must be an `https://github.com/` release,
and a download whose hash differs is discarded. Semgrep is a Python program and is not downloaded; `doctor` tells you to
`pipx install semgrep`.

**The pin file is empty in this repo.** Fill it on a machine with GitHub access with `build/pin-tools.sh` (it downloads the
latest releases, computes the hashes itself, and writes `tools.json`), review the diff, and commit it. The script has been
run only against a local mock server, not against real GitHub releases, so check its "not pinned" lines and the
`member` names on first use.

## CI templates

Drop-in pipelines live in [`build/ci-templates/`](build/ci-templates):

| File | Platform | Where findings show up |
|---|---|---|
| `github-actions.yml` | GitHub Actions | Security > Code scanning (via `upload-sarif`) |
| `azure-pipelines.yml` | Azure DevOps | `CodeAnalysisLogs` artifact / SARIF SAST Scans Tab extension |

Both install the tool, run `vektor scan -o vektor.sarif --fail-on error`, and publish the SARIF even when the scan fails the
build. They assume `VektorCS.Cli` is on NuGet.org (not yet published); the YAML syntax has been parsed but the pipelines have
not been run on the real platforms.

## License

Apache-2.0. See [LICENSE](LICENSE).
