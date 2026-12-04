#!/usr/bin/env python3
"""curvefix: find and fix key exchange and signatures that the December 2026
NSA post-quantum advisory flags, starting with the ones you can fix today.

Usage:
  curvefix.py scan [PATH] [--json | --sarif] [--fail-on P0|P1|P2|none] [--openssh X.Y]
  curvefix.py fix  [PATH] [--write] [--rule RULE_ID ...] [--strongest] [--openssh X.Y]

`fix` prints a unified diff by default and changes nothing. With --write it
edits files in place. Only P0 key-exchange findings are ever auto-fixed, and
every fix adds the hybrid while keeping every existing group or algorithm.
SSH KexAlgorithms lists are only changed when --openssh gives the version the
config runs on, because an unknown algorithm name stops sshd.

Standard library only, Python 3.9+.
"""
from __future__ import annotations

import argparse
import difflib
import importlib.util
import json
import os
import sys
from typing import Dict, List

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True  # never leave __pycache__ in the user's repo

from curvefix_core import PRIORITIES, SKIP_DIRS, Finding, Rule, is_test_path  # noqa: E402

VERSION = "0.1.0"
MAX_BYTES = 2_000_000


def load_rules() -> List[Rule]:
    rules: List[Rule] = []
    rdir = os.path.join(HERE, "rules")
    for name in sorted(os.listdir(rdir)):
        if not name.endswith(".py") or name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"curvefix_rules_{name[:-3]}", os.path.join(rdir, name))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        rules.extend(getattr(mod, "RULES", []))
    return rules


def iter_files(root: str):
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        if os.path.isfile(os.path.join(dirpath, "curvefix_core.py")):
            dirnames[:] = []  # curvefix's own scripts, e.g. the skill installed in .claude/skills
            continue
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            yield os.path.join(dirpath, fn)


def read_text(path: str):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\0" in data[:4096]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def scan(root: str, rules: List[Rule], only: List[str] = None) -> List[Finding]:
    import curvefix_core
    curvefix_core.SCAN_ROOT = root if os.path.isdir(root) else os.path.dirname(root) or "."
    findings: List[Finding] = []
    for path in iter_files(root):
        rel = os.path.relpath(path, root) if os.path.isdir(root) else path
        active = [r for r in rules if r.applies_to(rel) and (not only or r.id in only or any(o.startswith(r.id) for o in only))]
        if not active:
            continue
        text = read_text(path)
        if text is None:
            continue
        for r in active:
            for f in r.scan(rel, text):
                if only and not any(f.rule_id.startswith(o) or o.startswith(f.rule_id) for o in only):
                    continue
                f.in_test = is_test_path(rel)
                findings.append(f)
    order = {p: i for i, p in enumerate(PRIORITIES)}
    findings.sort(key=lambda f: (order.get(f.priority, 9), f.path, f.line))
    return findings


def apply_fixes(root: str, findings: List[Finding]) -> Dict[str, tuple]:
    """Return {path: (old_text, new_text)} for every file with fixable findings."""
    by_path: Dict[str, List[Finding]] = {}
    for f in findings:
        if f.fixable and f.span and f.replacement is not None and not f.external:
            by_path.setdefault(f.path, []).append(f)
    out = {}
    for rel, fs in by_path.items():
        full = os.path.join(root, rel) if os.path.isdir(root) else root
        old = read_text(full)
        new = old
        for f in sorted(fs, key=lambda f: f.span[0], reverse=True):
            s, e = f.span
            new = new[:s] + f.replacement + new[e:]
        if new != old:
            out[rel] = (old, new)
    return out


def to_sarif(findings: List[Finding]) -> dict:
    level = {"P0": "error", "P1": "warning", "P2": "note"}
    rules = {}
    results = []
    for f in findings:
        rules.setdefault(f.rule_id, {"id": f.rule_id, "shortDescription": {"text": f.message.split(".")[0]},
                                     "helpUri": "https://github.com/lawrencehui/curvefix/blob/main/skills/curvefix/" + f.reference if f.reference else None})
        results.append({
            "ruleId": f.rule_id, "level": level.get(f.priority, "note"),
            "message": {"text": f"[{f.priority}] {f.message}" + (f" Requires: {f.requires}" if f.requires else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path}, "region": {"startLine": f.line}}}],
            "properties": {"priority": f.priority, "fixable": f.fixable, "external": f.external, "inTest": f.in_test},
        })
    for r in rules.values():
        if r["helpUri"] is None:
            del r["helpUri"]
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "curvefix", "version": VERSION, "informationUri": "https://github.com/lawrencehui/curvefix",
                                          "rules": list(rules.values())}}, "results": results}]}


def print_table(findings: List[Finding]) -> None:
    if not findings:
        print("curvefix: no findings.")
        return
    for f in findings:
        tag = "fixable" if f.fixable else ("external" if f.external else "report")
        if f.in_test:
            tag += ", test path"
        print(f"{f.priority}  {f.path}:{f.line}  [{f.rule_id}] ({tag})")
        print(f"    {f.match}")
        print(f"    {f.message}")
        if f.requires:
            print(f"    requires: {f.requires}")
    counts = {p: sum(1 for f in findings if f.priority == p) for p in PRIORITIES}
    fixable = sum(1 for f in findings if f.fixable)
    print(f"\n{len(findings)} findings: " + ", ".join(f"{p}={n}" for p, n in counts.items()) + f"; {fixable} auto-fixable.")


def openssh_version(value: str):
    """'9.6', '9.6p1' or 'OpenSSH_9.6p1' -> (9, 6)."""
    import re
    m = re.match(r"^(?:OpenSSH_)?(\d+)\.(\d+)", value.strip())
    if not m:
        raise argparse.ArgumentTypeError(f"not an OpenSSH version: {value!r} (expected e.g. 9.6 or OpenSSH_9.6p1)")
    return (int(m.group(1)), int(m.group(2)))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="curvefix", description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version=f"curvefix {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="report findings")
    s.add_argument("path", nargs="?", default=".")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--json", action="store_true")
    g.add_argument("--sarif", action="store_true")
    s.add_argument("--fail-on", default="P0", choices=list(PRIORITIES) + ["none"])
    s.add_argument("--rule", action="append", default=[])
    fx = sub.add_parser("fix", help="show (or --write) fixes for P0 findings")
    fx.add_argument("path", nargs="?", default=".")
    fx.add_argument("--write", action="store_true", help="edit files in place")
    fx.add_argument("--rule", action="append", default=[])
    fx.add_argument("--strongest", action="store_true",
                    help="order TLS group lists strongest first, one tier per security strength "
                         "(classical clients may take an extra round trip and change group)")
    for p in (s, fx):
        p.add_argument("--openssh", type=openssh_version, metavar="X.Y",
                       help="OpenSSH version the SSH configs run on (sshd -V / ssh -V); "
                            "without it SSH findings are reported but not fixed")
    args = ap.parse_args(argv)

    import curvefix_core
    curvefix_core.FIX_MODE = "strongest" if getattr(args, "strongest", False) else "default"
    curvefix_core.OPENSSH_VERSION = args.openssh
    rules = load_rules()
    findings = scan(args.path, rules, args.rule)

    if args.cmd == "scan":
        if args.json:
            print(json.dumps([f.to_dict() for f in findings], indent=2))
        elif args.sarif:
            print(json.dumps(to_sarif(findings), indent=2))
        else:
            print_table(findings)
        if args.fail_on == "none":
            return 0
        cut = PRIORITIES.index(args.fail_on)
        return 1 if any(PRIORITIES.index(f.priority) <= cut for f in findings) else 0

    changes = apply_fixes(args.path, findings)
    if not changes:
        print("curvefix: nothing to fix automatically.", file=sys.stderr)
        return 0
    for rel, (old, new) in sorted(changes.items()):
        if args.write:
            full = os.path.join(args.path, rel) if os.path.isdir(args.path) else args.path
            with open(full, "w", encoding="utf-8", newline="") as fh:
                fh.write(new)
            print(f"fixed {rel}")
        else:
            sys.stdout.writelines(difflib.unified_diff(
                old.splitlines(keepends=True), new.splitlines(keepends=True), f"a/{rel}", f"b/{rel}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
