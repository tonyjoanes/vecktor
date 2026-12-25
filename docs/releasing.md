# Releasing

Packages: `VektorCS.Analyzers` (the Roslyn rules and code fixes) and `VektorCS.Cli` (the `vektor` tool).

## One-time setup (repo owner)

1. Choose a license, commit a `LICENSE` file, and add `<PackageLicenseExpression>` (for example `MIT` or `Apache-2.0`) to
   `Directory.Build.props`. Without it the packages have no license metadata.
2. In **Settings → Environments**, create an environment named `nuget` and add yourself as a required reviewer.
3. On that environment, add the secret `NUGET_API_KEY`: a NuGet.org API key scoped to push only, for just these two package
   ids. Never put the key in the repo or in a workflow file.
4. In **Settings → Code security**, enable *Private vulnerability reporting* (`SECURITY.md` points people there).

## Cutting a release

```
git tag v0.1.0-preview
git push origin v0.1.0-preview
```

The `Release` workflow checks the tag is a version, runs the tests, packs both packages with that version, and then waits
for you to approve the `nuget` environment before pushing to NuGet.org (`--skip-duplicate`, so a re-run is safe).

Check locally first with `dotnet pack src/CodeFixes -c Release -o artifacts` and `dotnet pack src/Cli -c Release -o artifacts`.

## Before the first public release

- `src/Cli/Tools/tools.json` must hold the pinned OSV-Scanner and Gitleaks releases (`build/pin-tools.sh`).
- Run `vektor doctor`, `vektor tools install` and a scan against the real tools at least once; the OSV-Scanner and Gitleaks
  wrappers were developed against fakes.
