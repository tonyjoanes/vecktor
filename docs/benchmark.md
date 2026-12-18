# Benchmark: Roslyn rules on open-source .NET repositories

Follow-up on repositories outside this corpus, plus a planted-bug recall suite: [benchmark-unseen.md](benchmark-unseen.md).

This measures the Roslyn analyzers only (`vektor scan --only build`). It does **not** measure CVE reachability,
Semgrep or Gitleaks: OSV-Scanner could not be run in the environment used, so there is no noise-reduction figure for
reachability.

## Setup

| | |
|---|---|
| Vektor | commit `f320c61` (rules SEC001-SEC005 as of that commit) |
| Command | `vektor scan <solution> --only build --fail-on none` |
| SDK | .NET SDK 10.0.116 (Linux, 4 cores, 15 GB RAM) |
| Runs | one run per repo; times include a full `--no-incremental` build and are not averaged |

Targets were chosen as popular .NET web and server repos. Ten were attempted; seven built well enough to measure.

## Results

| Repo | Commit | Time | Build | SEC warnings | SEC001 notes | Other |
|---|---|---|---|---|---|---|
| Ocelot | `d7ca7db` | 47 s | partial (1) | 0 | 0 | 0 |
| btcpayserver | `9768272` | 48 s | ok | 0 | 0 | 0 |
| OrchardCore | `ab45e0c0` | 152 s | ok | 0 | 242 | 1 CA5350 |
| nopCommerce | `ccb4dcc` | 125 s | ok | 1 (SEC003) | 138 | 0 |
| Squidex | `91d2bd1` | 133 s | ok | 0 | 26 | 6 SEC005 notes (localhost) |
| Jellyfin | `645b813` | 124 s | ok | 3 (1 SEC003, 2 SEC005) | 43 | 63 built-in CA diagnostics |
| Bitwarden | `62f0bff` | 166 s | partial (1) | 0 | 8 | 0 |

"Partial" means the build exited 1 and findings cover the projects that compiled:
- **Ocelot:** only the acceptance test project fails (`HttpSysOptions` missing). The main project and the other test projects were analyzed.
- **Bitwarden:** some projects did not compile; which ones was not examined.

Across the seven repos: **4 SEC warnings** and 457 SEC001 notes (SEC001 defaults to Info because anonymous-by-design apps are common).
SEC002 and SEC004 fired nowhere, so those two rules remain untested on real code.

### Not measured

| Repo | Why |
|---|---|
| eShop | needs the `android` and `wasm-tools` workloads, not installed |
| Umbraco-CMS | `global.json` pins SDK 11.0.100, not available |
| abp | `global.json` pins SDK 11.0.100, not available |

## Triage of the remaining warnings

Judged by reading the flagged line and its surroundings; callers were not traced.

| Finding | Verdict |
|---|---|
| Jellyfin `TmdbUtils.ApiKey` (SEC005) | True positive: a real-looking key committed in source (likely intentional) |
| Jellyfin `AudioDbArtistProvider.ApiKey` (SEC005) | True positive, low impact: a short documented public test key |
| Jellyfin migration `CheckColumnExistance` (SEC003) | False positive: parameters of a local function only ever called with string literals |
| nopCommerce `MySqlDataProvider` (SEC003) | Unclear: `databaseName`/`tableName` are interpolated into SQL; their sources were not traced |
| Squidex design-time factories (6, SEC005 Info) | Real hardcoded credentials, but for a localhost development database |

## How the rules changed during the benchmark

The first pass over five repos (OrchardCore, Bitwarden, Jellyfin, nopCommerce, Squidex) produced 17 SEC003/SEC005 warnings,
mostly false positives. Bitwarden's first scan was incomplete because of a setup mistake; once it built fully it added 13
more warnings, 12 of them false positives (feature-flag names, a type-name string, SQL built from `QuoteIdentifier`
output). Fixes made along the way:

- SEC005 ignores placeholder and redacted passwords (`Password=pass`, `[redacted]`, `****`).
- SEC005 reports localhost credentials as Info.
- SEC005 ignores hyphenated lowercase flag names and PascalCase type-name strings.
- SEC003 is skipped in test assemblies, trusts `QuoteIdentifier` output, and no longer treats nested constant concatenation as untrusted.

Each fix has a regression test, and the five repos were rescanned afterwards.

## Caveats

- **The rules were tuned on these same repos.** The drop in warnings shows the fixes work on the cases found here, not
  the false-positive rate on code the rules have not seen.
- There is no recall measurement. Zero findings means no rule matched, not that the code is secure.
- Timings are single cold-ish runs on one machine and mostly measure the build itself; analyzer overhead versus a plain build was not isolated.
- True/false-positive verdicts are one reviewer's reading, not confirmed with the maintainers.
- `Bitwarden` and `Ocelot` results cover only the projects that compiled.
