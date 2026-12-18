# Planted-bug recall suite

Small C# cases that measure whether each Vektor Roslyn rule (SEC001-SEC005) finds realistic bugs (**recall**) and stays
quiet on closely related safe code (**false alarms**). `tests/Recall.Tests` runs every case as part of `dotnet test`.

## Layout

- `cases/*.cs`: one case per file, named `<rule>-<bad|ok|info|noise>-<what>.cs`.
- `stubs/*.cs`: minimal stand-ins for the ASP.NET Core, Newtonsoft.Json, ADO.NET and EF Core APIs the rules look at,
  so the suite needs no NuGet packages and no network.

## Case format

```csharp
// rule: SEC003            the rule the case exercises
// kind: vulnerable        vulnerable | safe | info
// note: ...               what the case is about
// known-gap: yes          optional: current behaviour differs from the markers (see below)
// test-assembly: true     optional: reference xunit.core so the compilation looks like a test assembly
...
new SqlCommand(/*expect:SEC003*/ $"...{name}...");      // a SEC003 warning must be reported on this line
/*expect-info:SEC005*/ "Server=localhost;...Password=..." // a SEC005 Info (localhost downgrade) must be reported
```

Markers say what the rule **should** do, judged from the rule docs, not what it currently does. A missed marker is a
false negative; a SEC diagnostic on an unmarked line (in the case file) is a false alarm. Comparison is per (rule, line).

`known-gap: yes` records a confirmed gap without failing the build. The test still fails if a known-gap case starts
matching its markers, so the marker gets removed when the rule is fixed.

## Running

```
dotnet test tests/Recall.Tests
VEKTOR_RECALL_REPORT=recall.md dotnet test tests/Recall.Tests   # also writes the per-rule table and case list
```

Results are in [docs/benchmark-unseen.md](../../docs/benchmark-unseen.md).
