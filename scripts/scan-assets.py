#!/usr/bin/env python3
"""Scan release assets (archives, installers, binaries) byte-for-byte against the privacy deny-list.
Usage: scan-assets.py <dir>   (deny-list from $PRIVACY_DENYLIST or $PRIVACY_DENYLIST_FILE)
Archives (.tar.gz/.tgz/.zip) are extracted first. Reports only file names and rule numbers, never the
matched text, so the log itself cannot leak what the rules protect. Exit 1 on any hit, 2 on setup error."""
import io, os, re, sys, tarfile, zipfile

def rules():
    raw = os.environ.get("PRIVACY_DENYLIST")
    if not raw and os.environ.get("PRIVACY_DENYLIST_FILE"):
        raw = open(os.environ["PRIVACY_DENYLIST_FILE"]).read()
    if not raw:
        print("scan-assets: no deny-list provided (set PRIVACY_DENYLIST or PRIVACY_DENYLIST_FILE)"); sys.exit(2)
    out = []
    for line in raw.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(re.compile(line.encode(), re.I))
    # always-on checks for things that never belong in a public build
    out.append(re.compile(rb"\bSUM-\d{3,5}\b"))                          # internal tracker ids
    out.append(re.compile(rb"tail[0-9a-f]{6}\.ts\.net"))                  # tailnet names
    return out

def blobs(path):
    name = os.path.basename(path)
    if name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(path) as t:
            for m in t.getmembers():
                if m.isfile():
                    yield f"{name}!{m.name}", t.extractfile(m).read()
    elif name.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if not n.endswith("/"):
                    yield f"{name}!{n}", z.read(n)
    else:
        yield name, open(path, "rb").read()

def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "."
    if not os.path.exists(d):
        print(f"scan-assets: {d} does not exist"); sys.exit(2)
    rx = rules()
    bad = 0
    paths = [d] if os.path.isfile(d) else [os.path.join(r, f) for r, _, fs in os.walk(d) for f in sorted(fs)]
    if not paths:
        print("scan-assets: nothing to scan"); sys.exit(2)
    for p in paths:
        if True:
            for label, data in blobs(p):
                hits = [str(i + 1) for i, r in enumerate(rx) if r.search(data)]
                if hits:
                    bad += 1
                    print(f"FAIL {label}: rules {', '.join(hits)}")
    if bad:
        print(f"scan-assets: {bad} file(s) contain deny-listed content; the release must not be public."); sys.exit(1)
    print(f"scan-assets: clean ({len(rx)} rules)")

main()
