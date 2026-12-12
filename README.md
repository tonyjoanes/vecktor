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

Phase 1 status: analyzers (incl. minimal-API SEC001), code fixes, tests, docs and CI are done, and the package installs and fires in a real ASP.NET Core 10 app. Still open: false-positive runs against 5 open-source solutions.

Code fixes: SEC001 (add `[Authorize]` / `[AllowAnonymous]`, or `.RequireAuthorization()` / `.AllowAnonymous()` on minimal APIs), SEC002 (set `None`), SEC003 (`*Raw` → `*Interpolated` for interpolated strings), SEC004 (`new Random().Next(..)` → `RandomNumberGenerator.GetInt32`), SEC005 (read from environment variable). The package is `VektorCS.Analyzers`.
