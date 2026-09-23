#!/usr/bin/env python3
"""Text rules that must hold in every tracked file. Fails loudly, never silently."""
import os
import re
import sys

RULES = [
    ("em or en dash", re.compile("[" + chr(0x2013) + chr(0x2014) + "]")),
    ("internal research reference",
     re.compile(r"\bround[s]?\s+\d{1,3}\b", re.I)),
    ("round-number citation", re.compile(r"(?<![\w&=])R\d{2,3}\b")),
    ("sanitization marker", re.compile(r"noqa:\s*sanitize")),
    ("bench or dated proof note", re.compile(r"\bbench unit\b|\bproven on\b|\bbricked a sealed plug\b", re.I)),
]
EXT = (".md", ".py", ".txt", ".json", ".example")

fail = False
for root, dirs, files in os.walk("."):
    dirs[:] = [d for d in dirs
              if not d.startswith(".") and d not in ("__pycache__", "scratch")]
    for name in files:
        if not name.endswith(EXT):
            continue
        path = os.path.join(root, name)
        for n, line in enumerate(open(path, encoding="utf-8", errors="strict"), 1):
            for label, rx in RULES:
                if rx.search(line):
                    print("FAIL [%s] %s:%d" % (label, path, n))
                    fail = True

print("lint: clean" if not fail else "lint: FAILED")
sys.exit(1 if fail else 0)
