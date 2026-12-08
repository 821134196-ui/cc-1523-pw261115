"""Rendering: a machine-readable JSON report and a human audit trail."""

from __future__ import annotations

import json
from typing import Iterable, Optional

from .engine import Evaluation, Finding, _fmt


def render_json(ev: Evaluation) -> str:
    return json.dumps(ev.as_dict(), indent=2, sort_keys=False)


def _table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    sep = "| " + " | ".join("-" * w for w in widths) + " |"
    out = ["| " + " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers)) + " |", sep]
    for row in rows:
        out.append("| " + " | ".join(str(c).ljust(widths[i]) for i, c in enumerate(row)) + " |")
    return "\n".join(out)


def render_markdown(ev: Evaluation, findings: Optional[Iterable[Finding]] = None) -> str:
    doc = ev.doc
    base = doc.base_time
    findings = list(findings if findings is not None else ev.findings)
    lines: list[str] = []
    add = lines.append

    add("# Silence audit")
    add("")
    add(f"Service: `{doc.service_id or 'n/a'}` · base time: "
        f"{_fmt(base, base)} UTC · maintenance delay: "
        f"{doc.maintenance_delay_ms // 60_000} min")
    add("")

    add("## Monitors")
    add("")
    rows = []
    for mid, c in ev.clocks.items():
        rows.append([
            mid,
            c["label"],
            f"{c['utc_offset_hours']:+.1f} h",
            f"{c['clock_skew_ms'] / 60_000:.0f} min",
            f"{c['heartbeat_interval_ms'] // 1000}s" if c["heartbeat_interval_ms"] else "unknown",
            "yes" if c["renewal_safe"] else "NO",
        ])
    add(_table(["monitor", "label", "UTC offset", "skew", "heartbeat", "pointwise safe"], rows))
    add("")

    add("## Maintenance coverage")
    add("")
    rows = []
    for iid, spans in sorted(ev.spans.items()):
        for s in spans:
            end = "open" if s.open_ended else _fmt(s.end, base)
            rows.append([iid, _fmt(s.start, base), end, "yes" if s.proven else "no",
                         f"{s.end - s.start if not s.open_ended else 0}"])
    add(_table(["instance", "start (UTC)", "end (UTC)", "proven", "span ms"], rows))
    add("")

    add("## Alert suppression")
    add("")
    rows = []
    for r in ev.alerts:
        rule = r.rule.rule_id if r.rule else "—"
        rows.append([
            r.alert.alert_id,
            r.alert.alertname,
            r.alert.instance_id,
            _fmt(r.alert.fired_at, base),
            "SUPPRESSED" if r.suppressed else "not suppressed",
            rule,
            r.rule_monitor or "—",
            r.recovery_status,
            "review" if r.review_required else "",
        ])
    add(_table(["alert", "name", "instance", "fired", "outcome", "rule", "monitor",
                "recovery", "flag"], rows))
    add("")
    for r in ev.alerts:
        if r.notes or r.recovery_evidence:
            add(f"**{r.alert.alert_id}** — {r.reason}")
            for n in r.notes:
                add(f"- {n}")
            for e in r.recovery_evidence:
                add(f"- recovery: {e['event_id']} on {e['monitor_id']} resolved at "
                    f"{_fmt(e['resolved_at'], base)} (delivered {_fmt(e['delivered_utc'], base)}), "
                    f"silence live at resolution: {e['silence_live']}, "
                    f"notification muted: {e['notification_muted']}, "
                    f"maintenance over: {e['maintenance_over']}, rule: {e['rule_id']}")
            add("")

    add("## Renewal comparison")
    add("")
    rows = []
    for c in ev.renewals:
        kind = "group" if c.submission.mode == "group_renewal" else "pointwise"
        rows.append([
            c.submission.submission_id,
            c.submission.monitor_id,
            kind,
            f"{_fmt(c.window['starts_at'], base)}–{_fmt(c.window['ends_at'], base)}",
            ", ".join(c.in_maintenance) or "—",
            ", ".join(c.outside_maintenance) or "—",
            "yes" if c.full_group else "no" if c.submission.mode == "group_renewal" else "—",
            "yes" if c.overlaps_next else "no",
            _fmt(c.residual_end, base) if c.residual_end else "—",
        ])
    add(_table(["submission", "monitor", "mode", "window (UTC)", "in maint.",
                "outside maint.", "full group", "overlaps next", "tail end"], rows))
    add("")

    add("## Deliveries")
    add("")
    rows = []
    for d in ev.deliveries:
        rows.append([
            d["delivery_id"], d["monitor_id"], d["rule_id"], d["action"], d["status"],
            _fmt(d["utc_ts"], base),
            _fmt(d["completed_utc_ts"], base) if d["completed_utc_ts"] else "—",
        ])
    add(_table(["delivery", "monitor", "rule", "action", "status", "sent", "completed"], rows))
    add("")

    add("## Strategy comparison: group renewal vs. pointwise renewal")
    add("")
    st = ev.strategy or {}
    gr = st.get("group_renewal", {})
    pt = st.get("pointwise_renewal", {})
    add("| dimension | group renewal | pointwise renewal |")
    add("| --- | --- | --- |")
    add(f"| renewals considered | {gr.get('renewals', 0)} | {pt.get('renewals', 0)} |")
    gr_tail = gr.get("max_residual_tail_ms") or 0
    pt_longest = pt.get("max_silence_ms") or 0
    add(f"| silence beyond maintenance | "
        f"{gr_tail // 60_000} min | 0 min (period-bounded) |")
    add(f"| longest single silence | n/a (tail {gr_tail // 60_000} min) | "
        f"{pt_longest // 60_000} min |")
    add(f"| full-group windows | {gr.get('full_group_renewals', 0)} | n/a |")
    add(f"| instances renewed | {', '.join(gr.get('instances_in_maintenance', [])) or '—'} | "
        f"{', '.join(pt.get('instances_renewed', [])) or '—'} |")
    add(f"| renewed after maintenance ended | "
        f"{', '.join(gr.get('instances_outside_maintenance', [])) or '—'} | "
        f"{', '.join(pt.get('stale_targets', [])) or '—'} |")
    unc = st.get("uncovered_alerts_in_maintenance", [])
    add(f"| uncovered in-maintenance alerts | "
        f"{', '.join(unc) if unc else '—'} (shared evidence) | same set |")
    add(f"| alerts suppressed by this style | "
        f"{', '.join(st.get('suppressed_by_group_renewal', [])) or '—'} | "
        f"{', '.join(st.get('suppressed_by_pointwise_renewal', [])) or '—'} |")
    add("")
    add("Overlap between successive windows is reported but is **not** counted as "
        "coverage evidence.")
    add("")

    add("## Findings")
    add("")
    rows = []
    for f in findings:
        rows.append([f.severity, f.code, f.scenario, f.message])
    add(_table(["severity", "code", "scenario", "message"], rows))
    add("")

    add("## Scenario checks")
    add("")
    rows = []
    for name, c in sorted(ev.scenarios.items()):
        rows.append([name, c["label"], "PASS" if c["ok"] else "FAIL",
                     "; ".join(c["problems"]) or "—"])
    add(_table(["scenario", "label", "result", "problems"], rows))
    add("")
    return "\n".join(lines)
