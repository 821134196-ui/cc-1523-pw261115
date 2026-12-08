"""CLI: ``python -m silence.cli fixtures/maintenance_silence.json``."""

from __future__ import annotations

import argparse
import json
import sys

from .engine import evaluate
from .models import parse_document
from .report import render_json, render_markdown


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("document", help="scenario JSON document")
    ap.add_argument("--json", action="store_true", help="emit the JSON report")
    ap.add_argument("--markdown", action="store_true", help="emit the Markdown audit")
    ap.add_argument("--severity", default=None,
                    help="minimum severity to print (critical|high|medium|low|info)")
    ap.add_argument("--scenario", default=None, help="only print findings for this scenario")
    ap.add_argument("--fail-on", default="critical",
                    help="exit non-zero if a finding at this severity exists (default critical; use 'none' to disable)")
    args = ap.parse_args(argv)

    with open(args.document) as fh:
        raw = json.load(fh)
    doc = parse_document(raw)
    ev = evaluate(doc)

    findings = ev.findings
    if args.severity:
        allowed = ["critical", "high", "medium", "low", "info"]
        lo = allowed.index(args.severity)
        findings = [f for f in findings if allowed.index(f.severity) <= lo]
    if args.scenario:
        findings = [f for f in findings if f.scenario == args.scenario]

    if args.json:
        sys.stdout.write(render_json(ev) + "\n")
    elif args.markdown:
        sys.stdout.write(render_markdown(ev, findings) + "\n")
    else:
        sys.stdout.write(render_markdown(ev, findings) + "\n")

    failed = False
    if args.fail_on != "none":
        allowed = ["critical", "high", "medium", "low", "info"]
        lo = allowed.index(args.fail_on)
        failed = any(allowed.index(f.severity) <= lo for f in ev.findings)
    checks = ev.scenarios
    if checks and not all(c["ok"] for c in checks.values()):
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
