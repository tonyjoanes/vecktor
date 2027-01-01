# Benchmark: Roslyn rules on open-source .NET repositories

Follow-up on repositories outside this corpus, plus a planted-bug recall suite: [benchmark-unseen.md](benchmark-unseen.md).

This measures the Roslyn analyzers only (`vektor scan --only build`). It does **not** measure CVE reachability,
Semgrep or Gitleaks: OSV-Scanner could not be run in the environment used, so there is no noise-reduction figure for
reachability.

## Setup

| | |
|---|---|
| Vektor | `main` at `e8a77e9` (rules SEC001-SEC005 including the later recall-gap, local-following and quoting-helper changes) |
| Command | `vektor scan <solution> --only build --fail-on none` |
| SDK | .NET SDK 10.0.116 (Linux, 4 cores, 15 GB RAM) |
| Runs | one run per repo; times include a full `--no-incremental` build and are not averaged |

Targets were chosen as popular .NET web and server repos. Ten were attempted; seven built well enough to measure.

## Results

| Repo | Commit | Time | Build | SEC warnings | SEC001 notes | Other |
|---|---|---|---|---|---|---|
| Ocelot | `d7ca7db` | 70 s | partial (1) | 0 | 0 | 0 |
| btcpayserver | `9768272` | 96 s | ok | 0 | 0 | 0 |
| OrchardCore | `ab45e0c0` | 191 s | ok | 0 | 242 | 1 CA5350 |
| nopCommerce | `ccb4dcc` | 130 s | ok | 4 (SEC003) | 138 | 0 |
| Squidex | `91d2bd1` | 172 s | ok | 0 | 26 | 6 SEC005 notes (localhost) |
| Jellyfin | `645b813` | 212 s | ok | 4 (2 SEC003, 2 SEC005) | 43 | 63 built-in CA diagnostics |
| Bitwarden | `62f0bff` | 266 s | partial (1) | 0 | 8 | 0 |

"Partial" means the build exited 1 and findings cover the projects that compiled:
- **Ocelot:** only the acceptance test project fails (`HttpSysOptions` missing). The main project and the other test projects were analyzed.
- **Bitwarden:** some projects did not compile; which ones was not examined.

Across the seven repos: **8 SEC warnings** (6 SEC003, 2 SEC005) and 457 SEC001 notes (SEC001 defaults to Info because anonymous-by-design apps are common).
SEC002 and SEC004 fired nowhere in this corpus, so those two rules remain untested here (SEC002 does fire on the repos in [benchmark-unseen.md](benchmark-unseen.md)).

The first version of this report, at `f320c61`, found 4 warnings. The count went **up** by 5 because SEC003 later learned to
follow a local variable back to the SQL string assigned to it. That change finds more real cases and some false positives,
so the warning count alone is not a quality measure; see the triage below. Times are slower than the first run mainly
because they come from a different session on a shared machine, not because of the rule changes (unverified).

### Not measured

| Repo | Why |
|---|---|
| eShop | needs the `android` and `wasm-tools` workloads, not installed |
| Umbraco-CMS | `global.json` pins SDK 11.0.100, not available |
| abp | `global.json` pins SDK 11.0.100, not available |

## Triage of the warnings

Judged by reading the flagged line and its surroundings; callers were not traced. The nopCommerce, Squidex and Jellyfin
SEC003 verdicts below are carried over from my earlier reading of these same findings; I did not re-read them for this update.

| Finding | Verdict |
|---|---|
| Jellyfin `TmdbUtils.ApiKey` (SEC005) | True positive: a real-looking key committed in source (likely intentional) |
| Jellyfin `AudioDbArtistProvider.ApiKey` (SEC005) | True positive, low impact: a short documented public test key |
| Jellyfin migration `CheckColumnExistance` (SEC003) | False positive: parameters of a local function only ever called with string literals |
| Jellyfin `SqliteDatabaseProvider` (SEC003) | False positive in my reading (`PurgeDatabase`: SQL built from table names read from the database itself) |
| nopCommerce `MsSql`, `MySql` (2), `PostgreSql` data providers (4 SEC003) | True positives, low risk: `CREATE DATABASE` statements with the database name interpolated, in setup code driven by admin-supplied connection settings |
| Squidex `RebuildDedicatedContentTables` (SEC003) | Was a false positive (a `string.Join` over `DelimitIdentifier` calls); gone after SEC003 learned to trust a join of quoting calls |
| Squidex design-time factories (6, SEC005 Info) | Real hardcoded credentials, but for a localhost development database |

Of the 8 warnings, 6 are true positives (the 2 Jellyfin secrets and the 4 low-risk nopCommerce statements) and 2 are false positives (both in Jellyfin).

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

Changes after the first report (all from the follow-up in [benchmark-unseen.md](benchmark-unseen.md) and its review):
SEC003 follows locals to their SQL source and trusts quoting helpers by name (`Quote*`, `Delimit*`, and `Format*`/`Escape*`
with `Literal`, `Identifier` or `Sql`); SEC002 trusts only private or internal settings members; SEC005 checks letters-only
secrets and `PrivateKey` names; SEC001 recognises app-defined `Map*` wrappers and groups secured earlier in the method.
SEC003 also trusts `string.Join` over quoting calls (checked on Squidex only, at the commit after `cc99a9d`; the other six repos were not rescanned for this change). Net effect on this corpus: Bitwarden's 13 false positives stay gone; the quoting-helper change removed Squidex's three
dialect findings; the local-following change added the nopCommerce, Squidex and Jellyfin SEC003 findings listed above.

## Caveats

- **The rules were tuned on these same repos.** The drop in warnings shows the fixes work on the cases found here, not
  the false-positive rate on code the rules have not seen.
- There is no recall measurement. Zero findings means no rule matched, not that the code is secure.
- Timings are single cold-ish runs on one machine and mostly measure the build itself; analyzer overhead versus a plain build was not isolated.
- True/false-positive verdicts are one reviewer's reading, not confirmed with the maintainers.
- `Bitwarden` and `Ocelot` results cover only the projects that compiled.
- Name-based trust in quoting helpers can hide a real finding if a helper with a trusted name does not actually quote.
