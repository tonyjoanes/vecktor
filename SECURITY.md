# Security policy

Vektor is a security tool, so a flaw in it matters twice: it can miss real problems, and it runs other programs and
downloads binaries on your behalf.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem in Vektor.

Report it privately through GitHub: **Security → Report a vulnerability** on
<https://github.com/tonyjoanes/vecktor/security/advisories/new>. Include what you found, how to reproduce it, and the
version (`vektor --version`) or commit.

You can expect an acknowledgement, and a fix or a clear decision, but this is a small project without a response-time
guarantee.

## What counts

- Anything that lets a scanned repository, a SARIF file, a tool manifest, or a downloaded archive run code, write files
  outside the intended locations, or read secrets.
- `vektor tools install` accepting a download whose SHA-256 is not the pinned value.
- A way to make a scan report **no findings** for code a rule is documented to flag (a rule bypass). These are fixed as
  normal bugs unless they are exploitable beyond the scan itself, so a public issue is fine for them.

## How Vektor limits its own risk

- Scanner processes are started without a shell; arguments are never re-parsed.
- `vektor tools install` only downloads `https://github.com/` release assets whose SHA-256 is pinned in
  `src/Cli/Tools/tools.json`, extracts only the one named file, and discards anything that does not match.
- Gitleaks runs with `--redact`, so secrets are not copied into the SARIF file.
- Vektor does not send your code or findings anywhere.

## Known limits

The OSV-Scanner and Gitleaks integrations were developed against recorded output and fakes before being checked against
the real tools; see the README for the current status. Zero findings means no rule matched, not that code is secure.
