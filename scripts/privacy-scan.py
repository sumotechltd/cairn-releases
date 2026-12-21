#!/usr/bin/env python3
"""Privacy gate for public Cairn code.

Fails if the working tree, or any commit's author/committer/message, matches a
pattern from the deny-list. The deny-list is supplied at run time (CI secret
PRIVACY_DENYLIST, or a local file outside the repo via PRIVACY_DENYLIST_FILE) so
the sensitive terms themselves are never committed.

Matches are reported as file:line (or commit sha) plus the rule NUMBER only,
never the matched text.
"""
import os, re, subprocess, sys

def load_rules():
    raw = os.environ.get("PRIVACY_DENYLIST", "")
    f = os.environ.get("PRIVACY_DENYLIST_FILE")
    if f and os.path.exists(f):
        raw += "\n" + open(f, encoding="utf-8").read()
    rules = [l.strip() for l in raw.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if not rules:
        print("privacy-scan: no deny-list provided (set PRIVACY_DENYLIST or PRIVACY_DENYLIST_FILE)")
        sys.exit(2)
    return [re.compile(r, re.I) for r in rules]

def git(*a):
    return subprocess.run(["git", *a], capture_output=True, text=True, check=True).stdout

def main():
    rules = load_rules()
    hits = 0
    for path in git("ls-files", "-z").split("\0"):
        if not path or path.startswith("scripts/privacy-scan.py"):
            continue
        for i, r in enumerate(rules, 1):
            if r.search(path):
                print(f"PATH  {path}  rule#{i}"); hits += 1
        try:
            data = open(path, "rb").read()
        except (IsADirectoryError, FileNotFoundError):
            continue
        if b"\0" in data[:8000]:
            continue
        for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            for i, r in enumerate(rules, 1):
                if r.search(line):
                    print(f"FILE  {path}:{n}  rule#{i}"); hits += 1
    log = git("log", "--all", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e")
    for rec in log.split("\x1e"):
        if not rec.strip():
            continue
        sha, *fields = rec.strip().split("\x1f")
        for i, r in enumerate(rules, 1):
            if any(r.search(f) for f in fields):
                print(f"COMMIT {sha[:12]}  rule#{i}"); hits += 1
    if hits:
        print(f"privacy-scan: {hits} finding(s). Nothing identifying a person, customer or internal system may be committed.")
        sys.exit(1)
    print(f"privacy-scan: clean ({len(rules)} rules)")

if __name__ == "__main__":
    main()
