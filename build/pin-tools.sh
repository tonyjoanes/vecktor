#!/usr/bin/env bash
# Pins the latest OSV-Scanner and Gitleaks releases into src/Cli/Tools/tools.json.
#
# It downloads each release asset itself and computes the SHA-256 locally. Hashes must come from the bytes you
# downloaded, not from a checksum file next to them and never from anyone's memory (human or model).
# Review the diff, then commit it. `vektor tools install` refuses any asset whose hash isn't pinned here.
#
# Needs: bash, curl, python3 (3.8+). Optional: GITHUB_TOKEN to avoid API rate limits.
set -euo pipefail

OUT="${1:-$(dirname "$0")/../src/Cli/Tools/tools.json}"
API="${PIN_API_BASE:-https://api.github.com}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

AUTH=()
[ -n "${GITHUB_TOKEN:-}" ] && AUTH=(-H "Authorization: Bearer $GITHUB_TOKEN")

fetch_release() { curl -fsSL "${AUTH[@]}" -H "Accept: application/vnd.github+json" "$API/repos/$1/releases/latest" -o "$WORK/$2.json"; }

fetch_release google/osv-scanner osv-scanner
fetch_release gitleaks/gitleaks gitleaks

python3 - "$WORK" "$OUT" <<'PY'
import hashlib, json, re, sys, urllib.request, pathlib

work, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])

# platform -> (regex for the asset name, archive kind). Anything that doesn't match is reported, never guessed.
OS = {"linux": "linux", "osx": "(?:darwin|macos)", "win": "windows"}
ARCH = {"x64": "(?:amd64|x64|x86_64)", "arm64": "(?:arm64|aarch64)"}
def pattern(tool, osk, arch):
    base = rf"^{tool}[_-](?:v?[0-9][0-9.]*[_-])?{OS[osk]}[_-]{ARCH[arch]}"
    return base

def kind(name):
    n = name.lower()
    return "tar.gz" if n.endswith(".tar.gz") else "zip" if n.endswith(".zip") else "none"

tools, problems = {}, []
for tool in ("osv-scanner", "gitleaks"):
    rel = json.loads((work / f"{tool}.json").read_text())
    version = rel["tag_name"].lstrip("v")
    assets = {}
    for osk in OS:
        for arch in ARCH:
            plat = f"{osk}-{arch}"
            rx = re.compile(pattern(tool, osk, arch) + r"(?:\.exe|\.tar\.gz|\.zip)?$", re.I)
            hits = [a for a in rel["assets"] if rx.match(a["name"])]
            if len(hits) != 1:
                problems.append(f"{tool} {plat}: {len(hits)} matching assets ({[h['name'] for h in hits]})")
                continue
            a = hits[0]
            url = a["browser_download_url"]
            print(f"downloading {a['name']} ...", flush=True)
            data = urllib.request.urlopen(url, timeout=600).read()
            exe = tool + (".exe" if osk == "win" else "")
            entry = {"url": url, "sha256": hashlib.sha256(data).hexdigest(), "archive": kind(a["name"])}
            if entry["archive"] != "none":
                entry["member"] = exe
            assets[plat] = entry
    tools[tool] = {"executable": tool, "version": version, "assets": assets}

out.write_text(json.dumps({"tools": tools}, indent=2) + "\n")
print(f"\nwrote {out}")
for p in problems:
    print("not pinned:", p)
PY
echo "Review the diff and check each archive's member name before committing."
