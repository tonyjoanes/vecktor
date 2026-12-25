# Benchmark: unseen repositories and planted-bug recall

> The first-corpus numbers in [benchmark.md](benchmark.md) were refreshed at `e8a77e9`; this report's own figures are unchanged.

Follow-up to [benchmark.md](benchmark.md), whose caveat was that the rules were tuned on the same repos it measured and
that no recall was measured. This report adds:

1. the same Roslyn-rule benchmark on **five repositories that were not in the earlier corpus**, with every finding triaged;
2. a **planted-bug recall suite** ([benchmarks/recall](../benchmarks/recall/README.md)) that runs in `dotnet test`.

As before, this measures the Roslyn analyzers only (`vektor scan --only build`), not OSV-Scanner, Semgrep, Gitleaks or
CVE reachability.

## Setup

| | |
|---|---|
| Vektor | `main` at `014ac22` (PR #7 merged: SEC003/SEC005 false-positive fixes, rules SEC001-SEC005) |
| Command | `vektor scan <solution> --only build --fail-on none` |
| SDK | SDKs installed: 6.0.428, 8.0.425, 10.0.404, 11.0.100; each repo builds with the SDK its global.json selects (Linux, 8 cores, 15 GB RAM) |
| Runs | one timed run per repo after an earlier run had restored packages; times include a full `--no-incremental` build |

Findings below are deduplicated by rule, file and line. All five solutions built with exit code 0.

## 1. Unseen repositories

| Repo | Commit | Time | SEC warnings | SEC001 notes |
|---|---|---|---|---|
| MassTransit | `42e28676e3037acdf496b36b35b959bfe6318802` | 40 s | 9 (8 SEC002, 1 SEC005) | 0 |
| Hangfire | `5cbd06e04000442f225d2b211a5a3c3f6abedf27` | 9 s | 20 (SEC002) | 0 |
| CleanArchitecture (jasontaylordev) | `daf46a6d250f85cf27e0489229f05cd3ccdde891` | 7 s | 0 | 0 |
| eShopOnWeb | `4da8212117e87d808d4bbc7da6286fd2147ce606` | 8 s | 1 (SEC005) | 5 |
| SimplCommerce | `3472ba02a6f2d9b6bdca7f7fb84957176aa799dc` | 14 s | 2 (SEC002) | 38 |

Totals: **32 SEC warnings** (30 SEC002, 2 SEC005) and 43 SEC001 notes. SEC003 and SEC004 fired nowhere, so they are
still unexercised on real code; the recall suite covers them instead.

Also tried: GrandNode (`grandnode/grandnode2` `b8b47ba498e004b67559308a8e694e657ff7d170`). Not measured: its
`global.json` pins SDK 10.0.301 with `latestPatch`, which resolves to neither installed 10.0.x SDK, and the build
produced no SARIF.

### Triage of every warning

Judged by reading the flagged line and its surroundings. "Test code" means the finding is in a test project; SEC003,
SEC004 and SEC005 skip test assemblies, but SEC002 does not.

| # | Finding | Verdict |
|---|---|---|
| 1-2 | MassTransit `NewtonsoftXmlJsonMessageSerializer.cs:40,60` (SEC002) | False positive: copies `TypeNameHandling` from `NewtonsoftJsonMessageSerializer.SerializerSettings`/`DeserializerSettings`, which are created with `TypeNameHandling.None`. SEC002 flags any non-constant value. |
| 3-8 | MassTransit `tests/MassTransit.Tests` `PolymorphicProperty_Specs.cs:15`, `TypeNameHandlingAuto_Specs.cs:73`, `SagaTest_Specs.cs:37,43`, `StateMachineSagaTest_Specs.cs:40,46` (SEC002) | Test code |
| 9 | MassTransit `CancellationTokenOverloadMethodAnalyzer.cs:22` (SEC005) | False positive: `CancellationTokenOverloadMethodRuleId = "MCA2016"`, a diagnostic id in a constant whose name contains "token". |
| 10-11 | Hangfire `SerializationHelper.cs:215,237` (SEC002) | True positive, intentional: `TypeNameHandling.Auto` and `.Objects` for Hangfire's internal stored data, with a custom `TypeHelperSerializationBinder` that resolves types through `Type.GetType`. By design, but the pattern SEC002 exists to point at. |
| 12-29 | Hangfire tests: `JobHelperFacts.cs:245,264,294`, `SerializationHelperFacts.cs:114,137,156,175,234,250,312,336,393`, `InvocationDataFacts.cs:331,345,504,922`, `Hangfire.Core.Tests/Utils/SerializerSettingsHelper.cs:10`, `Hangfire.SqlServer.Tests/Utils/SerializerSettingsHelper.cs:10` (SEC002) | Test code |
| 30 | eShopOnWeb `AuthorizationConstants.cs:8` (SEC005) | True positive: `DEFAULT_PASSWORD = "Pass@word1"`, marked "TODO: Don't use this in production". |
| 31-32 | SimplCommerce `ExtendableObjectExtensions.cs:27,65` (SEC002) | True positive, opt-in: `TypeNameHandling.All` when `handleType` is true, to round-trip typed extension data stored in the database. |

| Verdict | Warnings | Share |
|---|---|---|
| True positive (including intentional/opt-in) | 5 | 16% |
| False positive | 3 | 9% |
| Test code | 24 | 75% |

Precision is 5/8 (63%) if test-code findings are left out, and 5/32 (16%) if they count as noise. Either way, 24 of the
32 warnings come from SEC002 running in test projects.

### Triage of SEC001 notes

SEC001 is Info by design, because anonymous-by-design apps are common.

| Repo | Notes | Verdict |
|---|---|---|
| eShopOnWeb | 5 minimal-API endpoints in `src/PublicApi`: `AuthenticateEndpoint` (login) and four catalog list/get endpoints | Intentional anonymous: login and public catalog reads. Correct by the rule's definition (no explicit intent declared). |
| SimplCommerce | 38 controller actions | 37 are storefront actions (home, search, cart, contact, country/state lookups, payment callbacks, reviews, wishlist share) that are public or rely on per-action `[Authorize]` elsewhere in the same controller. 1 is worth a look: `SampleDataController.ResetToSample` (`[HttpPost]`, no authorization attribute on action or controller) resets the database to sample data, and the module is bundled with the host. |

### Misses noticed while triaging (false negatives on real code)

- **eShopOnWeb `AuthorizationConstants.cs`:** `JWT_SECRET_KEY = "SecretKeyOfDoomThatMustBeAMinimumNumberOfBytes"` sits
  next to the flagged `DEFAULT_PASSWORD` but is not reported. SEC005 only treats a value as secret-like if it contains a
  digit or symbol. `AUTH_KEY` on line 5 is letters-only too, and "auth_key" is not a secret name.
- **CleanArchitecture:** reported clean, but its endpoints are mapped through the template's own
  `MapGet(this IEndpointRouteBuilder builder, Delegate handler, string pattern = "")` wrapper in namespace
  `CleanArchitecture.Web.Infrastructure`. SEC001 only matches `Map*` methods declared in
  `Microsoft.AspNetCore.Builder.EndpointRouteBuilderExtensions`, and the wrapper's inner framework call is skipped
  because the wrapper returns an endpoint builder. So SEC001 cannot see these endpoints at all. They are in fact secured
  (`groupBuilder.RequireAuthorization()`), so nothing was missed here, but an unsecured endpoint written this way would
  not be reported either.

## 2. Planted-bug recall suite

38 cases in [benchmarks/recall/cases](../benchmarks/recall/cases): 20 planted bugs that should be reported, and 18 safe
or Info traps (including the SEC003/SEC005 false-positive fixes from PR #7: `QuoteIdentifier`, test assemblies,
placeholders, feature-flag and type-name values, localhost downgrade). `tests/Recall.Tests` compiles each case in memory
with all six analyzers and compares the reported SEC diagnostics with the markers in the file.

| Rule | Planted bugs | Detected | Missed | Safe/Info trap cases | False alarms | Recall | Trap cases with a false alarm |
|---|---|---|---|---|---|---|---|
| SEC001 | 4 | 3 | 1 | 4 | 2 | 75% | 1/4 (25%) |
| SEC002 | 4 | 4 | 0 | 4 | 2 | 100% | 2/4 (50%) |
| SEC003 | 4 | 3 | 1 | 5 | 0 | 75% | 0/5 (0%) |
| SEC004 | 3 | 3 | 0 | 2 | 0 | 100% | 0/2 (0%) |
| SEC005 | 5 | 4 | 1 | 4 | 0 | 80% | 0/4 (0%) |
| **All** | 20 | 17 | 3 | 19 | 4 | 85% | 3/19 (16%) |


"Safe/Info trap cases" counts cases, not lines; the localhost case expects an Info and is counted as a trap.

**Recall: 17/20 (85%). False alarms: 3 of 19 trap cases (16%), 4 diagnostics.**

### Known gaps recorded by the suite (as of PR #8; all six fixed afterwards, see below)

| Case | What happens | Cause |
|---|---|---|
| `SEC001-bad-custom-mapget-wrapper` | missed | App-defined `MapGet(group, handler)` wrapper outside `Microsoft.AspNetCore.Builder`; same blind spot as CleanArchitecture. |
| `SEC001-ok-group-parameter-secured` | 2 false alarms | `RequireAuthorization()` called earlier on a `RouteGroupBuilder` **parameter** is not seen; SEC001 only follows locals and chained receivers. Harmless in CleanArchitecture only because of the wrapper blind spot above. |
| `SEC002-ok-copy-settings` | false alarm | Non-constant `TypeNameHandling` copied from settings that default to `None`; same as MassTransit. |
| `SEC002-noise-test-assembly` | false alarm | SEC002 is not skipped in test assemblies, unlike SEC003-SEC005; same as the 24 Hangfire/MassTransit test findings. |
| `SEC003-bad-commandtext-local` | missed | SQL built into a local (`var sql = "..." + term; cmd.CommandText = sql;`) is not followed; SEC003 only inspects the expression passed directly. |
| `SEC005-bad-letter-only-secret` | missed | Letters-only secret value; same as eShopOnWeb `JWT_SECRET_KEY`. |

### Case results

| Case | Kind | Expected | Reported | Result |
|---|---|---|---|---|
| `SEC001-bad-controller-action.cs` | vulnerable | SEC001@8 | SEC001@8 | ok |
| `SEC001-bad-custom-mapget-wrapper.cs` | vulnerable | SEC001@19 | none | known gap |
| `SEC001-bad-minimal-api.cs` | vulnerable | SEC001@9 | SEC001@9 | ok |
| `SEC001-bad-unsecured-group.cs` | vulnerable | SEC001@10 | SEC001@10 | ok |
| `SEC001-ok-allow-anonymous.cs` | safe | none | none | ok |
| `SEC001-ok-authorize-on-controller.cs` | safe | none | none | ok |
| `SEC001-ok-group-parameter-secured.cs` | safe | none | SEC001@11, SEC001@12 | known gap |
| `SEC001-ok-minimal-chained-auth.cs` | safe | none | none | ok |
| `SEC002-bad-all.cs` | vulnerable | SEC002@7 | SEC002@7 | ok |
| `SEC002-bad-auto-objects.cs` | vulnerable | SEC002@9, SEC002@10 | SEC002@9, SEC002@10 | ok |
| `SEC002-bad-serializer-property.cs` | vulnerable | SEC002@7 | SEC002@7 | ok |
| `SEC002-noise-test-assembly.cs` | safe | none | SEC002@9 | known gap |
| `SEC002-ok-copy-settings.cs` | safe | none | SEC002@9 | known gap |
| `SEC002-ok-none.cs` | safe | none | none | ok |
| `SEC002-ok-unrelated-property.cs` | safe | none | none | ok |
| `SEC003-bad-commandtext-local.cs` | vulnerable | SEC003@11 | none | known gap |
| `SEC003-bad-executesqlraw-concat.cs` | vulnerable | SEC003@7 | SEC003@7 | ok |
| `SEC003-bad-fromsqlraw-interpolated.cs` | vulnerable | SEC003@8 | SEC003@8 | ok |
| `SEC003-bad-sqlcommand-interpolated.cs` | vulnerable | SEC003@7 | SEC003@7 | ok |
| `SEC003-ok-fromsqlinterpolated.cs` | safe | none | none | ok |
| `SEC003-ok-instance-config-and-constants.cs` | safe | none | none | ok |
| `SEC003-ok-parameters.cs` | safe | none | none | ok |
| `SEC003-ok-quoted-identifier.cs` | safe | none | none | ok |
| `SEC003-ok-test-assembly.cs` | safe | none | none | ok |
| `SEC004-bad-otp-type.cs` | vulnerable | SEC004@7 | SEC004@7 | ok |
| `SEC004-bad-salt-variable.cs` | vulnerable | SEC004@9 | SEC004@9 | ok |
| `SEC004-bad-token-method.cs` | vulnerable | SEC004@9 | SEC004@9 | ok |
| `SEC004-ok-crypto-rng.cs` | safe | none | none | ok |
| `SEC004-ok-non-security-random.cs` | safe | none | none | ok |
| `SEC005-bad-api-key.cs` | vulnerable | SEC005@6 | SEC005@6 | ok |
| `SEC005-bad-bearer-token.cs` | vulnerable | SEC005@6 | SEC005@6 | ok |
| `SEC005-bad-connection-string.cs` | vulnerable | SEC005@6 | SEC005@6 | ok |
| `SEC005-bad-default-password.cs` | vulnerable | SEC005@6 | SEC005@6 | ok |
| `SEC005-bad-letter-only-secret.cs` | vulnerable | SEC005@7 | none | known gap |
| `SEC005-info-localhost-dev.cs` | info | SEC005@6 Info | SEC005@6 Info | ok |
| `SEC005-ok-config-keys-and-routes.cs` | safe | none | none | ok |
| `SEC005-ok-feature-flags-and-type-names.cs` | safe | none | none | ok |
| `SEC005-ok-placeholders.cs` | safe | none | none | ok |

## Caveats

- Verdicts are one reviewer's reading, not confirmed with the maintainers.
- Five repositories is a small sample, and three of the warning-level rules (SEC003, SEC004, and SEC005 apart from two
  findings) barely fired, so the unseen-repo numbers say most about SEC002 and SEC001.
- The recall suite is hand-written, so it measures the patterns its author thought of. Its cases were written after
  reading the analyzers and the unseen-repo results, so it is not an independent sample.
- No rule was changed in this PR; the gaps above are listed as follow-ups.
- Timings are single runs on one machine and mostly measure the build.

## After fixing the six gaps

The six gaps above were fixed in a follow-up PR. The tables above are the PR #8 baseline and are left unchanged.

### Recall suite

The `known-gap: yes` markers were removed from all six cases.

| Rule | Planted bugs | Detected | Missed | Safe/Info trap cases | False alarms | Recall | Trap cases with a false alarm |
|---|---|---|---|---|---|---|---|
| SEC001 | 4 | 4 | 0 | 4 | 0 | 100% | 0/4 (0%) |
| SEC002 | 4 | 4 | 0 | 4 | 0 | 100% | 0/4 (0%) |
| SEC003 | 4 | 4 | 0 | 5 | 0 | 100% | 0/5 (0%) |
| SEC004 | 3 | 3 | 0 | 2 | 0 | 100% | 0/2 (0%) |
| SEC005 | 5 | 5 | 0 | 4 | 0 | 100% | 0/4 (0%) |
| **All** | 20 | 20 | 0 | 19 | 0 | 100% | 0/19 (0%) |


**Recall: 20/20 (100%), up from 17/20 (85%). Safe-trap false alarms: 0/19 (0%), down from 3/19 (16%).**

### What changed

- **SEC002** is skipped in test assemblies, like SEC003-SEC005.
- **SEC002** does not flag `TypeNameHandling` copied from another settings object (directly or through a local) when that
  object is created in this compilation with `TypeNameHandling` absent or `None`, including creation in a static
  constructor, and is never assigned again, has no later `TypeNameHandling` assignment, and is not passed as an argument. The settings member must be private or internal; copies from a public or protected
  member are still flagged because another assembly could change it.
- **SEC001** also checks app-defined extension methods named `MapGet`/`MapPost`/`MapPut`/`MapDelete`/`MapPatch`/`MapMethods`
  whose receiver is an `IEndpointRouteBuilder`. The framework call inside such a wrapper is not reported separately.
  Plain `Map`, non-extension methods and methods on other receiver types are not treated as wrappers.
- **SEC001** treats a parameter or local as secured when `RequireAuthorization()` or `AllowAnonymous()` was called on it
  earlier in the same method as an unconditional straight-line statement.
- **SEC003** follows locals: if a local's initializer or an assignment to it in the same method is dynamic SQL, passing
  the local to a sink is flagged.
- **SEC005** flags letters-only values of at least 24 characters that mix upper and lower case, when the symbol name
  clearly denotes a secret (`secret`, `password`, `passwd`, `pwd`, `privatekey`, including `..._SECRET_KEY`), the name is
  not descriptive (`...Name`, `...Policy`, `...Type`, ...), the value is not a placeholder, and the literal is the assigned
  value itself rather than a key passed to an indexer or call.

### Unseen repositories rescanned

Same commits as above, `vektor scan <solution> --only build --fail-on none`.

| Repo | Warnings before | Warnings after | SEC001 notes before → after | Change |
|---|---|---|---|---|
| MassTransit | 9 | 3 | 0 → 0 | 6 SEC002 findings in test projects gone. The 2 SEC002 copies in `NewtonsoftXmlJsonMessageSerializer` are still reported: `SerializerSettings`/`DeserializerSettings` are reassigned by `ConfigureNewtonsoftJsonSerializer` (`SerializerSettings = configure(SerializerSettings)`), so they are not provably `None`. The SEC005 false positive on `CancellationTokenOverloadMethodRuleId` remains. |
| Hangfire | 20 | 2 | 0 → 0 | 18 SEC002 findings in test projects gone; the 2 intentional production findings remain. |
| CleanArchitecture | 0 | 0 | 0 → 0 | Still clean. Its endpoints go through the wrapper and its groups call `RequireAuthorization()`. |
| eShopOnWeb | 1 | 2 | 5 → 5 | `JWT_SECRET_KEY` (line 11) is now reported, next to `DEFAULT_PASSWORD`. |
| SimplCommerce | 2 | 2 | 38 → 38 | No change. |

Totals: **32 → 9 warnings**. Of the 9: 6 true positives (Hangfire 2, eShopOnWeb 2 including the newly found `JWT_SECRET_KEY`,
SimplCommerce 2 opt-in), 2 SEC002 copies in MassTransit whose source can be reconfigured, and 1 SEC005 false positive
(MassTransit `CancellationTokenOverloadMethodRuleId`). No test-code findings remain.

### PR #7 corpus rescanned

These repos were cloned at their current heads, not the commits in [benchmark.md](benchmark.md), so only the difference
between `main` before and after this change, on the same checkout, is meaningful.

| Repo | Before | After | Change |
|---|---|---|---|
| Jellyfin | 18 warnings | 19 warnings | New SEC003 on `SqliteDatabaseProvider.PurgeDatabase`: a local `deleteAllQuery` built by interpolating table names into `DELETE FROM "..."` and passed to `ExecuteSqlRawAsync`. |
| OrchardCore | 2 warnings | 2 warnings | No change. An earlier version of the SEC005 change flagged `NoPassword = settings["NoPasswordForExternalUsers"]`; requiring the literal to be the assigned value removed that. |
| Bitwarden server | 3 warnings | 3 warnings | No change. |
| Ocelot (samples solution) | 0 warnings | 0 warnings | No change. |
| btcpayserver | 0 warnings | 0 warnings | No change. |
| nopCommerce, Squidex | not rescanned | not rescanned | No single solution file at the root of the current head. |
