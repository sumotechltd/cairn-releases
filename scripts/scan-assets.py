#!/usr/bin/env python3
"""Scan release assets (archives, installers, binaries) byte-for-byte against the privacy deny-list.
Usage: scan-assets.py <dir> [--node-dir <dir>]   (deny-list from $PRIVACY_DENYLIST or $PRIVACY_DENYLIST_FILE)
Two narrow exceptions, so real findings are not lost among false alarms:
  * --node-dir holds the official Node.js binaries (linux, win, darwin). A hit inside the agent executable is
    ignored only if the same bytes, with 24 bytes of context on each side, are in that platform's stock Node.
  * scripts/asset-allowances.txt lists SHA-256 hashes of whole tokens that are public by design.
Archives (.tar.gz/.tgz/.zip) are extracted first. Reports only file names and rule numbers, never the
matched text, so the log itself cannot leak what the rules protect. Exit 1 on any hit, 2 on setup error."""
import hashlib, os, re, sys, tarfile, zipfile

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

TOKEN = rb"[A-Za-z0-9_./:@-]"
CTX = 24

def allowances():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "asset-allowances.txt")
    if not os.path.exists(path):
        return set()
    return {l.split()[0] for l in open(path) if l.strip() and not l.startswith("#")}

def token(data, start, end):
    """The whole run of URL/identifier characters around a match."""
    while start > 0 and re.match(TOKEN, data[start - 1:start]): start -= 1
    while end < len(data) and re.match(TOKEN, data[end:end + 1]): end += 1
    return data[start:end].rstrip(b".")   # a full stop ending a sentence is not part of the token

def baseline_for(label, node_dir):
    """Stock Node for this platform, only for the agent executable itself."""
    if not node_dir or label.rsplit("/", 1)[-1] not in ("subk", "subk.exe"):
        return b""
    for plat in ("linux", "darwin", "win"):
        if f"-{plat}-" in label.split("!")[0]:
            return open(os.path.join(node_dir, plat), "rb").read()   # missing baseline is an error, not a pass
    return b""

def finding(rx, data, base, allowed):
    for m in rx.finditer(data):
        if hashlib.sha256(token(data, m.start(), m.end())).hexdigest() in allowed:
            continue
        if base and data[max(0, m.start() - CTX):m.end() + CTX] in base:
            continue
        # Up to 4 bytes of machine code between non-text bytes: neighbouring table entries move when the
        # agent is embedded, so compare a shorter window. Readable text never takes this path.
        near = data[max(0, m.start() - 4):m.start()] + data[m.end():m.end() + 4]
        if base and m.end() - m.start() <= 4 and not any(32 <= b < 127 for b in near) \
                and data[max(0, m.start() - 4):m.end() + 4] in base:
            continue
        return True
    return False

def node_version(paths):
    """The one Node.js version embedded in the agent executables, as vX.Y.Z."""
    found = set()
    for p in paths:
        for label, data in blobs(p):
            if label.rsplit("/", 1)[-1] in ("subk", "subk.exe"):
                found |= set(re.findall(rb"nodejs\.org/download/release/(v\d+\.\d+\.\d+)/", data))
    if len(found) != 1:
        print(f"scan-assets: expected one embedded Node.js version, found {len(found)}", file=sys.stderr); sys.exit(2)
    return found.pop().decode()

def main():
    args = sys.argv[1:]
    if args[:1] == ["--node-version"]:
        print(node_version([os.path.join(r, f) for r, _, fs in os.walk(args[1]) for f in sorted(fs)])); return
    node_dir = None
    if "--node-dir" in args:
        i = args.index("--node-dir"); node_dir = args[i + 1]; del args[i:i + 2]
    d = args[0] if args else "."
    if not os.path.exists(d):
        print(f"scan-assets: {d} does not exist"); sys.exit(2)
    rx, allowed = rules(), allowances()
    bad = 0
    paths = [d] if os.path.isfile(d) else [os.path.join(r, f) for r, _, fs in os.walk(d) for f in sorted(fs)]
    if not paths:
        print("scan-assets: nothing to scan"); sys.exit(2)
    for p in paths:
        for label, data in blobs(p):
            base = baseline_for(label, node_dir)
            hits = [str(i + 1) for i, r in enumerate(rx) if finding(r, data, base, allowed)]
            if hits:
                bad += 1
                print(f"FAIL {label}: rules {', '.join(hits)}")
    if bad:
        print(f"scan-assets: {bad} file(s) contain deny-listed content; the release must not be public."); sys.exit(1)
    print(f"scan-assets: clean ({len(rx)} rules)")

main()
