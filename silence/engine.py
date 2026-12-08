"""Evaluation engine.

Pipeline (each step consumes the previous step's output, so an alert can only
be explained by evidence that survived every earlier check):

1. ``_clocks``      monitor local time -> control-plane UTC.
2. ``_maintenance`` contiguous maintenance coverage per instance.
3. ``_activity``    observations filtered to *proven* maintenance windows,
                    with delay/clock evidence attached.
4. ``_silences``    match rules to alerts at a fixed point in time.
5. ``_recoveries``  resolve recovery alerts and residual silences.
6. ``_renewals``    compare group renewal with pointwise renewal.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .models import (
    DEFAULT_OFFSET_ANALYSIS_MS,
    AlertEvent,
    Document,
    DerivedAlert,
    Event,
    GROUP_COVERAGE_RATIO,
    MAINTENANCE_GAP_MS,
    MARGIN_MS,
    MIN_ACTIVITY_OVERLAP_MS,
    MaintenanceWindow,
    MonitorMeta,
    POINTWISE_SILENCE_MS,
    SilenceRule,
    Submission,
    utc_day_start_ms,
)

# ---------------------------------------------------------------------------
# Finding codes: stable identifiers consumed by tests and the JSON report.
# ---------------------------------------------------------------------------

F_ALERT_SUPPRESSED = "alert_suppressed"
F_ALERT_NOT_SUPPRESSED = "alert_not_suppressed"
F_ALERT_REVIEW = "alert_review"
F_AVAILABILITY_PROTECTED = "availability_alert_protected"
F_AVAILABILITY_SUPPRESSED = "availability_alert_suppressed"
F_RESIDUAL_SILENCE = "residual_silence"
F_LOST_REVOCATION = "lost_revocation"
F_MISSED_RECOVERY = "missed_recovery_notification"
F_DELIVERY_FAILED = "delivery_failed"
F_DELIVERY_PENDING = "delivery_pending"
F_GROUP_COVERS = "group_renewal_covers_group"
F_GROUP_OVERCOVERS = "group_renewal_overcovers"
F_GROUP_UNCOVERS = "group_renewal_undercovers"
F_POINTWISE_OK = "pointwise_matches_maintenance"
F_POINTWISE_STALE = "pointwise_renewed_outside_maintenance"
F_POINTWISE_GAP = "pointwise_renewal_gap"
F_POINTWISE_UNKNOWN = "pointwise_activity_unknown"
F_MAINTENANCE_DELAY = "maintenance_delay"
F_CLOCK_SKEW = "clock_skew"
F_OFFSET_AMBIGUITY = "clock_offset_ambiguity"
F_MAINTENANCE_GAP = "maintenance_window_gap"
F_BOUNDARY_UNCERTAIN = "boundary_uncertain"
F_OPEN_ENDED = "maintenance_open_ended"
F_OVERLAP_NOT_EVIDENCE = "overlap_is_not_evidence"
F_DUPLICATE_RULE_FAMILY = "duplicate_rule_family"
F_NO_MONITOR_RULE = "no_silence_on_monitor"
F_LONG_SILENCE = "silence_exceeds_short_renewal"
F_FALSE_SILENCE = "alert_suppressed_outside_maintenance"

SEVERITY = {
    F_FALSE_SILENCE: "critical",
    F_AVAILABILITY_SUPPRESSED: "critical",
    F_MISSED_RECOVERY: "critical",
    F_RESIDUAL_SILENCE: "critical",
    F_POINTWISE_STALE: "critical",
    F_LOST_REVOCATION: "high",
    F_AVAILABILITY_PROTECTED: "info",
    F_LONG_SILENCE: "high",
    F_GROUP_OVERCOVERS: "high",
    F_DELIVERY_FAILED: "high",
    F_MAINTENANCE_GAP: "high",
    F_POINTWISE_GAP: "high",
    F_BOUNDARY_UNCERTAIN: "medium",
    F_CLOCK_SKEW: "medium",
    F_OFFSET_AMBIGUITY: "medium",
    F_MAINTENANCE_DELAY: "medium",
    F_POINTWISE_UNKNOWN: "medium",
    F_GROUP_UNCOVERS: "medium",
    F_OVERLAP_NOT_EVIDENCE: "medium",
    F_DELIVERY_PENDING: "low",
    F_DUPLICATE_RULE_FAMILY: "low",
    F_NO_MONITOR_RULE: "medium",
}


@dataclass
class Finding:
    code: str
    scenario: str
    message: str
    detail: dict = field(default_factory=dict)
    severity_override: Optional[str] = None

    @property
    def severity(self) -> str:
        return self.severity_override or SEVERITY.get(self.code, "info")

    def as_dict(self) -> dict:
        return {
            "code": self.code,
            "scenario": self.scenario,
            "severity": self.severity,
            "message": self.message,
            "detail": self.detail,
        }


@dataclass
class MaintenanceSpan:
    """One contiguous stretch of maintenance for an instance.

    ``verified_start``/``verified_end`` are the boundaries the *evidence*
    supports.  ``proven`` is False when the boundaries were inferred from a
    single observation or a still-open window rather than from closed windows.
    """

    instance_id: str
    start: int
    end: int
    windows: list[MaintenanceWindow] = field(default_factory=list)
    proven: bool = True
    open_ended: bool = False
    #: Sub-intervals where the merged span has no maintenance behind it.
    gaps: list[tuple[int, int]] = field(default_factory=list)

    def contains(self, t: int) -> bool:
        return self.start <= t <= self.end

    def in_gap(self, t: int) -> Optional[tuple[int, int]]:
        for g0, g1 in self.gaps:
            if g0 < t < g1:
                return (g0, g1)
        return None


@dataclass
class ActivityRow:
    event_id: str
    instance_id: str
    monitor_id: str
    event_type: str
    utc_ts: int
    delivered_utc: int
    status: str
    in_maintenance: bool
    span_start: Optional[int]
    span_end: Optional[int]
    margin_start: int
    margin_end: int
    issues: list[str] = field(default_factory=list)


@dataclass
class AlertResult:
    alert: DerivedAlert
    suppressed: bool
    rule: Optional[SilenceRule]
    rule_monitor: Optional[str]
    reason: str
    local_window: Optional[dict]
    recovery_evidence: list[dict] = field(default_factory=list)
    recovery_status: str = "not_applicable"
    review_required: bool = False
    availability_risk: bool = False
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "alert_id": self.alert.alert_id,
            "alert_key": self.alert.alert_key,
            "alertname": self.alert.alertname,
            "instance_id": self.alert.instance_id,
            "role": self.alert.role,
            "alert_class": self.alert.alert_class,
            "fired_at": self.alert.fired_at,
            "suppressed": self.suppressed,
            "rule_id": self.rule.rule_id if self.rule else None,
            "rule_monitor": self.rule_monitor,
            "rule_scope": self.rule.scope if self.rule else None,
            "rule_window": (
                {
                    "starts_at": self.rule.starts_at,
                    "ends_at": self.rule.ends_at,
                    "length_ms": self.rule.length,
                }
                if self.rule
                else None
            ),
            "suppression_reason": self.reason,
            "recovery_status": self.recovery_status,
            "recovery_evidence": self.recovery_evidence,
            "review_required": self.review_required,
            "availability_risk": self.availability_risk,
            "notes": self.notes,
        }


@dataclass
class RenewalComparison:
    submission: Submission
    window: dict
    closes_at: int
    targets: list[str]
    in_maintenance: list[str]
    outside_maintenance: list[str]
    covered_alerts: list[str]
    uncovered_alerts: list[str]
    full_group: bool
    overlaps_next: bool
    pointwise_equivalent: bool
    residual_end: Optional[int]
    detail: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "submission_id": self.submission.submission_id,
            "monitor_id": self.submission.monitor_id,
            "rule_id": self.submission.rule_id,
            "mode": self.submission.mode,
            "scope": self.submission.scope,
            "window": self.window,
            "closes_at": self.closes_at,
            "targets": self.targets,
            "in_maintenance": self.in_maintenance,
            "outside_maintenance": self.outside_maintenance,
            "covered_alerts": self.covered_alerts,
            "uncovered_alerts": self.uncovered_alerts,
            "full_group": self.full_group,
            "overlaps_next_window": self.overlaps_next,
            "pointwise_equivalent": self.pointwise_equivalent,
            "residual_silence_end": self.residual_end,
            "detail": self.detail,
        }


@dataclass
class Evaluation:
    doc: Document
    config: dict
    clocks: dict[str, dict]
    spans: dict[str, list[MaintenanceSpan]]
    activity: list[ActivityRow]
    alerts: list[AlertResult]
    deliveries: list[dict]
    renewals: list[RenewalComparison]
    findings: list[Finding]
    scenarios: dict[str, dict]
    strategy: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "base_time": self.doc.base_time,
            "service_id": self.doc.service_id,
            "config": self.config,
            "monitors": self.clocks,
            "maintenance": {
                iid: [
                    {
                        "start": s.start,
                        "end": s.end,
                        "proven": s.proven,
                        "open_ended": s.open_ended,
                        "windows": [
                            {"start": w.start, "end": w.until, "type": w.window_type, "label": w.label}
                            for w in s.windows
                        ],
                    }
                    for s in spans
                ]
                for iid, spans in sorted(self.spans.items())
            },
            "activity": [a.__dict__ for a in self.activity],
            "alerts": [a.as_dict() for a in self.alerts],
            "deliveries": self.deliveries,
            "renewals": [r.as_dict() for r in self.renewals],
            "findings": [f.as_dict() for f in self.findings],
            "scenarios": self.scenarios,
            "strategy": self.strategy,
        }


def _utc_stamp(ms: int) -> str:
    """Absolute UTC stamp for observations that fall outside the document day.

    A base-relative clock reading like ``-06:34`` is ambiguous (it looks like a
    UTC offset); logging an absolute stamp makes clear the monitor's corrected
    reading is not on the same day at all.
    """
    import datetime as _dt

    return _dt.datetime.fromtimestamp(ms / 1000, tz=_dt.timezone.utc).strftime("%Y-%m-%d %H:%MZ")


def _fmt(ms: int, base: int) -> str:
    """UTC clock rendered relative to a midnight epoch for readability.

    Values before the reference midnight keep an explicit ``-1d`` marker so a
    monitor-side timestamp that maps *before* the document horizon reads as
    out-of-range rather than as a plausible clock reading.
    """
    minutes = (ms - base) // 60_000
    sign = "-" if minutes < 0 else ""
    minutes = abs(minutes)
    days = minutes // 1440
    prefix = f"{sign}{days}d " if days else sign
    return f"{prefix}{minutes % 1440 // 60:02d}:{minutes % 60:02d}"


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class SilenceEngine:
    def __init__(self, doc: Document, config: Optional[dict] = None):
        self.doc = doc
        cfg = {
            "maintenance_gap_ms": MAINTENANCE_GAP_MS,
            "pointwise_silence_ms": POINTWISE_SILENCE_MS,
            "margin_ms": MARGIN_MS,
            "offset_analysis_ms": DEFAULT_OFFSET_ANALYSIS_MS,
            "group_coverage_ratio": GROUP_COVERAGE_RATIO,
            "min_activity_overlap_ms": MIN_ACTIVITY_OVERLAP_MS,
            "renewal_slack_ms": 0,
        }
        cfg.update(config or {})
        self.cfg = cfg
        self.findings: list[Finding] = []
        self._scenario_of: dict[tuple[str, str], str] = {}
        self._build_scenario_index()

    # -- scenario attribution ------------------------------------------------

    def _build_scenario_index(self) -> None:
        for name, sc in self.doc.scenarios.items():
            for a in sc.alerts:
                self._scenario_of[("alert", a)] = name
            for s in sc.submissions:
                self._scenario_of[("submission", s)] = name
            for i in sc.instances:
                self._scenario_of[("instance", i)] = name
            for r in sc.rules:
                self._scenario_of[("rule", r)] = name

    def _scenario_for(self, kind: str, key: str, fallback: Optional[str] = None) -> str:
        """Resolve a finding's scenario, inheriting via the entity map.

        Rule and submission keys fall back to the instance scope they touch so
        clock/delay findings declared against an instance still land in that
        scenario.
        """
        direct = self._scenario_of.get((kind, key))
        if direct:
            return direct
        if fallback:
            return fallback
        if kind == "rule":
            rule = next((r for r in self.doc.silences if r.rule_id == key), None)
            if rule is not None:
                for t in self._rule_targets(rule):
                    sc = self._scenario_of.get(("instance", t))
                    if sc:
                        return sc
        if kind == "submission":
            sub = next((x for x in self.doc.submissions if x.submission_id == key), None)
            if sub is not None:
                for t in sub.targets:
                    sc = self._scenario_of.get(("instance", t))
                    if sc:
                        return sc
        return "global"

    def _add(
        self,
        code: str,
        message: str,
        scenario: Optional[str] = None,
        severity: Optional[str] = None,
        **detail,
    ) -> Finding:
        f = Finding(
            code=code,
            scenario=scenario or "global",
            message=message,
            detail=detail,
            severity_override=severity,
        )
        self.findings.append(f)
        return f

    # -- clocks --------------------------------------------------------------

    def _clocks(self) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for mid, m in self.doc.monitors.items():
            hb_s = m.heartbeat_interval_s
            hb_ms = m.heartbeat_interval_observed_ms
            effective = hb_ms if hb_ms is not None else (hb_s * 1000 if hb_s else None)
            window = self.cfg["pointwise_silence_ms"]
            renewal_safe = effective is not None and effective < window
            out[mid] = {
                "monitor_id": mid,
                "label": m.label,
                "utc_offset_ms": m.utc_offset_ms,
                "utc_offset_hours": m.utc_offset_ms / 3_600_000,
                "clock_skew_ms": m.clock_skew_ms,
                "misconfiguration_ms": m.misconfiguration_ms(),
                "heartbeat_interval_ms": effective,
                "heartbeat_interval_s": hb_s,
                "renewal_safe": renewal_safe,
                "pointwise_silence_ms": window,
                "notes": m.notes,
            }
            if not renewal_safe:
                self._add(
                    F_POINTWISE_UNKNOWN,
                    f"monitor {mid}: {m.label} has no heartbeat interval below the "
                    f"{window // 60_000} min silence period; pointwise renewal cannot "
                    "be shown to be continuous",
                    monitor_id=mid,
                )
            # A declared UTC offset is normal and is applied; only an extra
            # skew (or a skew against a peer monitor) is a defect.  Offsets that
            # *matter* surface later as F_OFFSET_AMBIGUITY if they misplace an
            # observation outside proven maintenance.
            if m.clock_skew_ms:
                sc = next(
                    (
                        self._scenario_of[("instance", iid)]
                        for iid in sorted(self.doc.instances)
                        if mid in self.doc.instances[iid].monitors
                        and ("instance", iid) in self._scenario_of
                    ),
                    None,
                )
                self._add(
                    F_CLOCK_SKEW,
                    f"monitor {mid}: {m.label} clock adds "
                    f"{m.clock_skew_ms // 60_000} min of skew on top of its declared "
                    f"{m.utc_offset_ms / 3_600_000:+.1f} h offset",
                    sc,
                    monitor_id=mid,
                    offset_ms=m.utc_offset_ms,
                    skew_ms=m.clock_skew_ms,
                )
        return out

    # -- maintenance ---------------------------------------------------------

    def _maintenance(self) -> dict[str, list[MaintenanceSpan]]:
        gap = self.cfg["maintenance_gap_ms"]
        out: dict[str, list[MaintenanceSpan]] = {}
        for iid, windows in self.doc.maintenance.items():
            ws = sorted(windows, key=lambda w: w.start)
            spans: list[MaintenanceSpan] = []
            for w in ws:
                if w.until == w.start:
                    sc = self._scenario_for("instance", iid)
                    self._add(
                        F_BOUNDARY_UNCERTAIN,
                        f"{iid}: maintenance window {w.window_type} is empty; its "
                        "boundary cannot be used as evidence",
                        sc, instance_id=iid, window_start=w.start,
                    )
                    continue
                if spans and w.start - spans[-1].end <= gap:
                    prev = spans[-1]
                    if w.start - prev.end > 0:
                        prev.gaps.append((prev.end, w.start))
                        self._add(
                            F_MAINTENANCE_GAP,
                            f"{iid}: gap of {(w.start - prev.end) // 60_000} min inside "
                            "maintenance; group renewal across this gap over-silences",
                            self._scenario_for("instance", iid),
                            instance_id=iid, gap_start=prev.end, gap_end=w.start,
                        )
                    prev.windows.append(w)
                    if w.until is None:
                        prev.open_ended = True
                        prev.proven = False
                    else:
                        prev.end = w.until
                    continue
                span = MaintenanceSpan(
                    instance_id=iid,
                    start=w.start,
                    end=w.until if w.until is not None else 10**18,
                    windows=[w],
                    proven=w.until is not None,
                    open_ended=w.until is None,
                )
                spans.append(span)
            for s in spans:
                if s.open_ended:
                    # The open span itself makes the end boundary unknown; this
                    # is emitted alongside F_OPEN_ENDED and must survive the
                    # scenario re-homing pass below.
                    self._add(
                        F_BOUNDARY_UNCERTAIN,
                        f"{iid}: open-ended maintenance leaves the end boundary unknown",
                        self._scenario_for("instance", iid),
                        instance_id=iid,
                    )
                    sc = self._scenario_for("instance", iid)
                    self._add(
                        F_OPEN_ENDED,
                        f"{iid}: maintenance has not closed; any renewal beyond the "
                        "last verified boundary is unproven",
                        sc, instance_id=iid, span_start=s.start,
                    )
            out[iid] = spans
        return out

    def _instance_scope_scenario(self, instance_id: str, monitor_hint: Optional[str] = None) -> Optional[str]:
        sc = self._scenario_of.get(("instance", instance_id))
        if sc:
            return sc
        if monitor_hint:
            for iid in sorted(self.doc.instances):
                if monitor_hint in self.doc.instances[iid].monitors:
                    sc = self._scenario_of.get(("instance", iid))
                    if sc:
                        return sc
        return None

    @staticmethod
    def _span_at(spans: list[MaintenanceSpan], utc: int) -> Optional[MaintenanceSpan]:
        for s in spans:
            if s.start <= utc <= s.end:
                return s
        return None

    @staticmethod
    def _span_ending_before(spans: list[MaintenanceSpan], utc: int) -> Optional[MaintenanceSpan]:
        best = None
        for s in spans:
            if s.end <= utc and (best is None or s.end > best.end):
                best = s
        return best

    # -- activity ------------------------------------------------------------

    def _activity(self, spans: dict[str, list[MaintenanceSpan]]) -> list[ActivityRow]:
        rows: list[ActivityRow] = []
        margin = self.cfg["margin_ms"]
        delay = self.doc.maintenance_delay_ms
        for ev in self.doc.events:
            if ev.event_type not in ("maintenance_progress", "progress", "visit"):
                continue
            meta = self.doc.monitors.get(ev.monitor_id)
            if meta is None:
                raise ValueError(f"event {ev.event_id}: unknown monitor {ev.monitor_id!r}")
            if ev.utc_ts is not None:
                utc = ev.utc_ts
            else:
                utc = ev.to_utc(meta)
            delivered = utc + delay
            inst_spans = spans.get(ev.instance_id or "", [])
            span = self._span_at(inst_spans, utc)
            sc = self._scenario_for("instance", ev.instance_id or "",
                                    self._scenario_for("event", ev.event_id))
            issues: list[str] = []
            if span is None:
                # An observation outside proven maintenance is not evidence that
                # the instance is NOT in maintenance (clocks may be wrong); it is
                # simply unusable.
                issues.append("outside_proven_maintenance")
                if meta.misconfiguration_ms():
                    issues.append("clock_correction_required")
                self._add(
                    F_OFFSET_AMBIGUITY,
                    f"{ev.event_id}: progress observation on {ev.monitor_id} maps to "
                    f"{_utc_stamp(utc)}, outside any proven maintenance "
                    "window; offset cannot be trusted as UTC",
                    sc,
                    event_id=ev.event_id,
                    monitor_id=ev.monitor_id,
                    utc_ts=utc,
                    instance_id=ev.instance_id,
                )
            if span is not None and not span.proven:
                issues.append("span_unproven")
            if span is not None and span.open_ended:
                issues.append("maintenance_open_ended")
            if delay:
                issues.append("maintenance_delay")
                self._add(
                    F_MAINTENANCE_DELAY,
                    f"progress for {ev.event_id} reached the control plane "
                    f"{delay // 60_000} min after it happened; a silence that starts "
                    "at receipt begins late",
                    sc,
                    event_id=ev.event_id,
                    delay_ms=delay,
                )
            start = span.start if span is not None else utc
            end = span.end if span is not None else utc
            rows.append(
                ActivityRow(
                    event_id=ev.event_id,
                    instance_id=ev.instance_id or "",
                    monitor_id=ev.monitor_id,
                    event_type=ev.event_type,
                    utc_ts=utc,
                    delivered_utc=delivered,
                    status="in_maintenance" if span is not None else "not_in_maintenance",
                    in_maintenance=span is not None,
                    span_start=start,
                    span_end=end,
                    margin_start=start - margin,
                    margin_end=end + margin,
                    issues=issues,
                )
            )
        return rows

    # -- silences ------------------------------------------------------------

    def _rule_targets(self, rule: SilenceRule) -> list[str]:
        """Instances a rule actually covers, derived from its scope fields.

        Rule coverage is read from the declared scope, never from the desired
        group list: a zone/service rule that was meant to cover ten instances
        but names five must not claim ten.
        """
        if rule.scope == "instance":
            return [rule.instance_id] if rule.instance_id else []
        if rule.scope == "service":
            svc = rule.service_id or self.doc.service_id
            return [
                iid
                for iid in sorted(self.doc.instances)
                if self.doc.instances[iid].service_id == svc
            ]
        if rule.scope == "zone":
            return [
                iid
                for iid in sorted(self.doc.instances)
                if self.doc.instances[iid].zone == rule.zone
            ]
        return []

    def _long_silence_findings(self) -> None:
        """A silence longer than a pointwise period is not a short renewal.

        The requirement is *short-term, renewable* silences.  A rule whose
        total length exceeds the renewal period is either a full-group silence
        pretending to be a pointwise one, or a pointwise rule that was extended
        in place (the classic drift).  Report it at rule level, independent of
        whether any alert happens to fall in the tail.
        """
        limit = self.cfg["pointwise_silence_ms"]
        for rule in self.doc.silences:
            if not rule.suppression or rule.length <= limit:
                continue
            sc = self._scenario_for("rule", rule.rule_id)
            self._add(
                F_LONG_SILENCE,
                f"rule {rule.rule_id} on {rule.monitor_id} lives "
                f"{rule.length // 60_000} min, exceeding the short renewal period of "
                f"{limit // 60_000} min; this is not a short-term renewal",
                sc,
                rule_id=rule.rule_id,
                monitor_id=rule.monitor_id,
                length_ms=rule.length,
                scope=rule.scope,
            )

    def _silences(self, spans: dict[str, list[MaintenanceSpan]]) -> list[AlertResult]:
        results: list[AlertResult] = []
        for alert in self.doc.alerts:
            results.append(self._match_alert(alert, spans))
        return results

    # -- matching ------------------------------------------------------------

    AVAILABILITY_HINTS = ("availability", "up", "uptime", "slo", "probe", "endpoint")

    def _is_availability(self, alert: DerivedAlert) -> bool:
        if alert.alert_class == "availability":
            return True
        name = alert.alertname.lower()
        return any(h in name for h in self.AVAILABILITY_HINTS) and alert.role == "primary"

    def _rule_matches_alert(self, rule: SilenceRule, alert: DerivedAlert) -> bool:
        if not rule.suppression:
            return False
        targets = self._rule_targets(rule)
        if alert.instance_id not in targets:
            return False
        if alert.monitor_id:
            if rule.monitor_id != alert.monitor_id:
                return False
        elif self._monitors_observing(alert.instance_id) and rule.monitor_id not in self._monitors_observing(alert.instance_id):
            return False
        if rule.names:
            if alert.alertname not in rule.names and not any(n in ("*", ".*") for n in rule.names):
                return False
            if alert.rule_ids:
                declared = rule.match.get("rule_ids")
                if declared and not set(alert.rule_ids) & set(declared):
                    return False
        elif not rule.match.get("all"):
            return False
        if "alertname" in rule.match and rule.match["alertname"] != alert.alertname:
            return False
        if "class" in rule.match and rule.match["class"] != alert.alert_class:
            return False
        return True

    def _scope_rank(self, rule: SilenceRule) -> int:
        return {"instance": 3, "zone": 2, "service": 1}.get(rule.scope, 0)

    def _match_alert(self, alert: DerivedAlert, spans: dict[str, list[MaintenanceSpan]]) -> AlertResult:
        sc = self._scenario_for("alert", alert.alert_id)
        protected = self._is_availability(alert)
        matching: list[SilenceRule] = []
        rejected: list[tuple[SilenceRule, str]] = []
        for rule in self.doc.silences:
            if not self._rule_matches_alert(rule, alert):
                continue
            if protected:
                rejected.append((rule, "availability_protection"))
                continue
            if alert.fired_at < rule.start or alert.fired_at >= rule.end:
                continue
            matching.append(rule)

        # A firing inside a gap between maintenance windows is not covered by
        # a rule that happens to span the gap: the group rule bridges evidence
        # that was never observed to be continuous.
        gap_hit = None
        inst_spans_for_gap = spans.get(alert.instance_id, [])
        for span in inst_spans_for_gap:
            gap = span.in_gap(alert.fired_at)
            if gap is not None:
                gap_hit = gap
                break
        eligible: list[SilenceRule] = []
        for rule in matching:
            if gap_hit is not None and rule.scope in ("zone", "service"):
                self._add(
                    F_MAINTENANCE_GAP,
                    f"alert {alert.alert_id} fired inside maintenance gap "
                    f"{_fmt(gap_hit[0], self.doc.base_time)}-{_fmt(gap_hit[1], self.doc.base_time)}; "
                    f"group rule {rule.rule_id} does not cover it",
                    sc,
                    alert_id=alert.alert_id,
                    rule_id=rule.rule_id,
                    gap_start=gap_hit[0],
                    gap_end=gap_hit[1],
                )
                continue
            eligible.append(rule)
        matching = eligible
        # Precedence: an instance rule (most specific) before zone before
        # service; among equals, the rule that started most recently (the
        # active renewal), not the longest one, which is usually the stale one.
        matching.sort(key=lambda r: (-self._scope_rank(r), -r.starts_at, -r.length))
        chosen = matching[0] if matching else None
        reason = "no_applicable_rule"
        review = False
        notes: list[str] = []
        recovery: list[dict] = []
        avail_risk = protected

        for rule, why in rejected:
            if why == "availability_protection":
                # The rule *would* have matched, but availability alerts are
                # excluded from silencing by policy.  This is an informational
                # protection event, not a suppression.
                self._add(
                    F_AVAILABILITY_PROTECTED,
                    f"rule {rule.rule_id} on {rule.monitor_id} matches availability "
                    f"alert {alert.alert_id} ({alert.alertname}) but is barred from "
                    "suppressing it; alert is preserved",
                    sc,
                    alert_id=alert.alert_id,
                    rule_id=rule.rule_id,
                    monitor_id=rule.monitor_id,
                )

        if chosen is not None:
            reason = "rule_window_contains_alert"
            if len(matching) > 1:
                notes.append(
                    "also matched: "
                    + ", ".join(f"{r.rule_id}@{r.monitor_id}" for r in matching[1:])
                )
            # What is the maintenance picture at the alert's firing time?
            inst_spans = spans.get(alert.instance_id, [])
            span = self._span_at(inst_spans, alert.fired_at)
            if span is None:
                near = self._span_ending_before(inst_spans, alert.fired_at)
                if near is not None:
                    notes.append(
                        f"maintenance span ended at {_fmt(near.end, self.doc.base_time)} "
                        f"before alert fired; residual silence suspected"
                    )
                review = True
            else:
                if not span.proven:
                    notes.append("maintenance span boundary is not proven")
                    review = True
                if span.open_ended:
                    notes.append("maintenance open-ended at alert time")
        elif protected:
            reason = "availability_alert_kept"
        else:
            reason = "no_rule_window_contains_alert"
            inst_spans = spans.get(alert.instance_id, [])
            span = self._span_at(inst_spans, alert.fired_at)
            if span is not None and not span.proven:
                review = True
                notes.append("maintenance is open-ended; absence of rule is unverified")

        if chosen is not None and chosen.monitor_id not in self._monitors_observing(alert.instance_id):
            notes.append(
                f"rule lives on {chosen.monitor_id}, which does not observe "
                f"{alert.instance_id}"
            )
            review = True

        return AlertResult(
            alert=alert,
            suppressed=chosen is not None,
            rule=chosen,
            rule_monitor=chosen.monitor_id if chosen else None,
            reason=reason,
            local_window=(
                None
                if chosen is None
                else {
                    "utc": [_fmt(chosen.starts_at, self.doc.base_time), _fmt(chosen.ends_at, self.doc.base_time)],
                    "monitor_clock": [_fmt(chosen.starts_at + self._offset(chosen.monitor_id), self.doc.base_time),
                                      _fmt(chosen.ends_at + self._offset(chosen.monitor_id), self.doc.base_time)],
                }
            ),
            recovery_evidence=recovery,
            review_required=review,
            availability_risk=avail_risk,
            notes=notes,
        )

    def _offset(self, monitor_id: str) -> int:
        m = self.doc.monitors.get(monitor_id)
        return m.misconfiguration_ms() if m else 0

    def _monitors_observing(self, instance_id: str) -> list[str]:
        """Monitors whose alert pipeline carries alerts for this instance."""
        inst = self.doc.instances.get(instance_id)
        if inst is None:
            return []
        if inst.monitors:
            return list(inst.monitors)
        return [
            mid
            for mid, m in self.doc.monitors.items()
            if instance_id in inst.observes_instances
        ]


    # -- recovery ---------------------------------------------------------------------

    def _recoveries(
        self, results: list[AlertResult], spans: dict[str, list[MaintenanceSpan]]
    ) -> list[AlertResult]:
        """Attach recovery evidence and flag silences that outlive maintenance.

        A recovery notification is *evidence* only when a monitor emitted a
        resolved event and its delivery lands on the control plane outside the
        silence that muted the original firing.  A resolved event delivered
        while the silence is still live is muted by the same rule and teaches
        nobody anything; that is the classic "silence swallowed the recovery"
        defect, and it is reported rather than accepted as recovery evidence.
        """
        events_by_alert: dict[str, list[AlertEvent]] = {}
        for ev in self.doc.alert_events:
            events_by_alert.setdefault(ev.alert_id, []).append(ev)

        delay = self.doc.maintenance_delay_ms
        for r in results:
            alert = r.alert
            meta = self.doc.monitors.get(alert.monitor_id or "")
            resolved_events = [
                ev for ev in events_by_alert.get(alert.alert_id, []) if ev.kind in ("resolved", "recovery")
            ]
            if alert.resolved_at is not None and not resolved_events:
                # ``resolved_at`` is already on the control-plane clock; it
                # must not be run through the monitor's local offset again.
                resolved_events = [
                    AlertEvent(
                        event_id=f"{alert.alert_id}-resolved",
                        alert_id=alert.alert_id,
                        monitor_id=alert.monitor_id or "",
                        kind="resolved",
                        local_ts=alert.resolved_at,
                        utc_ts=alert.resolved_at,
                    )
                ]
            if not resolved_events:
                r.recovery_status = "no_resolution_event"
                continue

            statuses = []
            for ev in resolved_events:
                if ev.utc_ts is not None:
                    resolved_utc = ev.utc_ts
                elif meta is not None:
                    resolved_utc = meta.to_utc(ev.local_ts)
                else:
                    resolved_utc = ev.local_ts
                delivered = resolved_utc + delay
                muted = r.rule is not None and delivered < r.rule.ends_at
                # Was maintenance actually over when the notification was generated?
                span = self._span_at(spans.get(alert.instance_id, []), resolved_utc)
                maintenance_over = span is None and (r.rule is None or resolved_utc >= r.rule.start)
                evidence = {
                    "event_id": ev.event_id,
                    "monitor_id": ev.monitor_id,
                    "local_ts": ev.local_ts,
                    "resolved_at": resolved_utc,
                    "delivered_utc": delivered,
                    "silence_live": r.rule is not None and resolved_utc < r.rule.ends_at,
                    "notification_muted": muted,
                    "rule_id": r.rule.rule_id if r.rule else None,
                    "maintenance_over": maintenance_over,
                }
                r.recovery_evidence.append(evidence)
                if muted:
                    statuses.append("muted")
                    if maintenance_over:
                        sc = self._scenario_for("alert", alert.alert_id)
                        self._add(
                            F_MISSED_RECOVERY,
                            f"alert {alert.alert_id} resolved at "
                            f"{_fmt(resolved_utc, self.doc.base_time)} after maintenance "
                            f"ended, but its resolved notification was muted by live rule "
                            f"{r.rule.rule_id} until {_fmt(r.rule.ends_at, self.doc.base_time)}",
                            sc,
                            alert_id=alert.alert_id,
                            rule_id=r.rule.rule_id,
                            resolved_at=resolved_utc,
                            delivered_utc=delivered,
                        )
                else:
                    statuses.append("visible")

            if "visible" in statuses:
                r.recovery_status = "recovery_visible_outside_silence"
            elif "muted" in statuses:
                r.recovery_status = "recovery_muted_by_silence"
            else:
                r.recovery_status = "no_resolution_event"

        # Residual silences: a rule that remains live past a span that has
        # fully ended.  This is what a lost revoke, a late maintenance end, or
        # a pointwise rule created beyond the end all look like.
        for rule in self.doc.silences:
            if not rule.suppression:
                continue
            targets = self._rule_targets(rule)
            if not targets:
                continue
            proven_spans = []
            for target in targets:
                span = self._span_ending_before(spans.get(target, []), rule.ends_at)
                if span is not None and span.proven:
                    proven_spans.append((target, span))
            if not proven_spans:
                continue
            last_end = max(span.end for _, span in proven_spans)
            if rule.ends_at <= last_end + self.cfg["margin_ms"]:
                continue
            # Attribute to the target whose maintenance ended first: that is
            # where the rule's tail is longest and most likely to mute a real
            # recovered notification.
            target, span = min(proven_spans, key=lambda ts: ts[1].end)
            for target, span in proven_spans:
                sc = self._scenario_for("rule", rule.rule_id, self._scenario_for("instance", target))
                self._add(
                    F_RESIDUAL_SILENCE,
                    f"rule {rule.rule_id} on {rule.monitor_id} stays live until "
                    f"{_fmt(rule.ends_at, self.doc.base_time)}, "
                    f"{(rule.ends_at - span.end) // 60_000} min past the end of maintenance "
                    f"for {target}; residual silence",
                    sc,
                    rule_id=rule.rule_id,
                    monitor_id=rule.monitor_id,
                    target=target,
                    maintenance_end=span.end,
                    silence_end=rule.ends_at,
                )
                others = [
                    o
                    for o in self.doc.silences
                    if o.rule_id != rule.rule_id and o.monitor_id == rule.monitor_id
                    and o.suppression and target in self._rule_targets(o)
                    and (o.scope == "instance") == (rule.scope == "instance")
                    and o.start < rule.ends_at and rule.start < o.end
                ]
                if others:
                    self._add(
                        F_DUPLICATE_RULE_FAMILY,
                        f"rule {rule.rule_id} overlaps {len(others)} other rule(s) for "
                        f"{target} on {rule.monitor_id}; the longer rule masks the short renewal",
                        sc,
                        rule_id=rule.rule_id,
                        overlaps=[o.rule_id for o in others],
                    )
                if rule.scope in ("zone", "service"):
                    self._add(
                        F_GROUP_OVERCOVERS,
                        f"rule {rule.rule_id} is a {rule.scope} rule lasting "
                        f"{rule.length // 60_000} min; it silences instances whose "
                        "maintenance already ended",
                        sc,
                        rule_id=rule.rule_id,
                    )
                break
        return results

    # -- renewals --------------------------------------------------------------------

    def _renewals(
        self, spans: dict[str, list[MaintenanceSpan]], results: list[AlertResult]
    ) -> list[RenewalComparison]:
        """Simulate each renewal decision and compare the two strategies.

        A group renewal is judged structurally (coverage of the whole group at
        a fixed point) and temporally (how long its last window outlives
        maintenance).  A pointwise renewal is judged per instance and against
        the heartbeat cadence that has to make the chain continuous.

        Neither is judged by how much its windows *overlap* the other's: a 4 h
        window that overlaps a 3 h one does not prove the 3 h window's alerts
        were covered.
        """
        delay = self.doc.maintenance_delay_ms
        out: list[RenewalComparison] = []
        for sub in self.doc.submissions:
            comp = self._simulate(sub, spans, delay)
            out.append(comp)

        # Pairwise adjacency for overlap reporting.
        by_rule: dict[str, list[RenewalComparison]] = {}
        for c in out:
            by_rule.setdefault(f"{c.submission.monitor_id}/{c.submission.rule_id}", []).append(c)
        for key, group in by_rule.items():
            group.sort(key=lambda c: c.window["starts_at"])
            for i, c in enumerate(group[:-1]):
                nxt = group[i + 1]
                gap = nxt.window["starts_at"] - c.window["ends_at"]
                c.detail["next_window"] = dict(nxt.window)
                c.detail["gap_to_next_ms"] = gap
                c.overlaps_next = gap < 0

        for c in out:
            self._judge_renewal(c)
        return out

    def _simulate(
        self, sub: Submission, spans: dict[str, list[MaintenanceSpan]], delay: int
    ) -> RenewalComparison:
        meta = self.doc.monitors.get(sub.monitor_id)
        if meta is None:
            raise ValueError(f"submission {sub.submission_id}: unknown monitor {sub.monitor_id!r}")
        received = meta.to_utc(sub.local_ts) + delay
        targets = [t for t in sub.targets if t in self.doc.instances]
        if not targets and sub.mode == "group_renewal":
            targets = self._scope_instances(sub)
        start, end = self._window_for(sub, received, spans)
        in_m = [t for t in targets if self._span_at(spans.get(t, []), received)]
        out_m = [t for t in targets if t not in in_m]
        expected = [
            a
            for a in self.doc.alerts
            if a.instance_id in targets and not self._is_availability(a)
        ]
        covered = [a.alert_id for a in expected if start <= a.fired_at < end]
        uncovered = [
            a.alert_id
            for a in expected
            if a.alert_id not in covered and self._span_contains(spans.get(a.instance_id, []), a.fired_at)
        ]
        full_group = bool(expected) and len(covered) == len(expected)
        residual_end = None
        for t in targets:
            span = self._span_ending_before(spans.get(t, []), end)
            if span is not None and end > span.end:
                # Latest maintenance end among the targets: any window time
                # after that is silence with no maintenance behind it.
                residual_end = span.end if residual_end is None else max(residual_end, span.end)
        detail: dict = {}
        period_too_long = []
        if sub.mode == "instance_pointwise":
            # A renewal chain is continuous only when the next renewal arrives
            # before the current silence expires.  Delivery latency is bounded
            # by the heartbeat, so a heartbeat interval at or beyond the
            # silence period permits a visible hole between renewals.
            for t in targets:
                for mid in self._monitors_observing(t):
                    hb = self._monitor_heartbeat(mid)["heartbeat_interval_ms"]
                    if hb is None or hb >= sub.period_ms:
                        period_too_long.append(mid)
            detail["period_too_long"] = sorted(set(period_too_long))
        return RenewalComparison(
            submission=sub,
            window={"starts_at": start, "ends_at": end},
            closes_at=end,
            targets=targets,
            in_maintenance=in_m,
            outside_maintenance=out_m,
            covered_alerts=covered,
            uncovered_alerts=uncovered,
            full_group=full_group,
            overlaps_next=False,
            pointwise_equivalent=sub.mode == "instance_pointwise",
            residual_end=residual_end,
            detail=detail,
        )

    @staticmethod
    def _span_contains(spans: list[MaintenanceSpan], t: int) -> bool:
        return any(s.start <= t <= s.end for s in spans)

    def _window_for(
        self, sub: Submission, received: int, spans: dict[str, list[MaintenanceSpan]]
    ) -> tuple[int, int]:
        """The window the submission actually creates.

        The window starts when the control plane receives the renewal (not
        when the monitor stamped it locally).  It ends at the declared period
        boundary, clipped forward only when a still-running maintenance window
        began after receipt — there is no justification to begin a silence for
        an instance before its maintenance does.
        """
        start = received
        for t in sub.targets:
            span = self._span_at(spans.get(t, []), received)
            if span is not None and start < span.start:
                start = span.start
        return start, start + sub.period_ms

    def _scope_instances(self, sub: Submission) -> list[str]:
        if sub.scope == "zone":
            zone = sub.zone or sub.rule_id
            return [i for i in sorted(self.doc.instances) if self.doc.instances[i].zone == zone]
        if sub.scope == "service":
            svc = sub.service_id or self.doc.service_id
            return [
                i for i in sorted(self.doc.instances)
                if self.doc.instances[i].service_id == svc
            ]
        return []

    def _monitor_heartbeat(self, mid: str) -> dict:
        m = self.doc.monitors[mid]
        hb = m.heartbeat_interval_observed_ms
        if hb is None and m.heartbeat_interval_s is not None:
            hb = m.heartbeat_interval_s * 1000
        return {"heartbeat_interval_ms": hb}

    def _judge_renewal(self, c: RenewalComparison) -> None:
        """Emit findings for one simulated renewal. Called after adjacency."""
        sc = self._scenario_for("submission", c.submission.submission_id)
        sub = c.submission
        if sub.mode == "instance_pointwise":
            if c.outside_maintenance:
                self._add(
                    F_POINTWISE_STALE,
                    f"pointwise renewal {sub.submission_id} for {c.outside_maintenance} "
                    "is outside maintenance; it renews a silence for an instance that is "
                    "no longer being maintained",
                    sc,
                    submission_id=sub.submission_id,
                    targets=c.outside_maintenance,
                    received_at=c.window["starts_at"],
                )
            if c.detail.get("period_too_long"):
                self._add(
                    F_POINTWISE_GAP,
                    f"pointwise renewal {sub.submission_id} period of "
                    f"{sub.period_ms // 60_000} min is not shorter than the heartbeat "
                    "cadence on " + ", ".join(c.detail["period_too_long"])
                    + "; the chain can lapse between renewals",
                    sc,
                    submission_id=sub.submission_id,
                    monitors=c.detail["period_too_long"],
                    period_ms=sub.period_ms,
                )
            if not c.outside_maintenance and not c.detail.get("period_too_long") and c.targets:
                self._add(
                    F_POINTWISE_OK,
                    f"pointwise renewal {sub.submission_id} renews only for "
                    f"{c.targets} while those instances are in maintenance, with a "
                    "period shorter than the heartbeat cadence",
                    sc,
                    submission_id=sub.submission_id,
                    targets=c.targets,
                )
            return

        # group renewal
        if c.full_group and not c.uncovered_alerts:
            self._add(
                F_GROUP_COVERS,
                f"group renewal {sub.submission_id} covers all {len(c.targets)} target "
                f"instance(s) with one rule ending {_fmt(c.window['ends_at'], self.doc.base_time)}",
                sc,
                submission_id=sub.submission_id,
                targets=c.targets,
            )
        else:
            self._add(
                F_GROUP_UNCOVERS,
                f"group renewal {sub.submission_id} covers {len(c.covered_alerts)} of "
                f"{len(c.covered_alerts) + len(c.uncovered_alerts)} in-maintenance alerts; "
                f"uncovered: {c.uncovered_alerts}",
                sc,
                submission_id=sub.submission_id,
                covered=c.covered_alerts,
                uncovered=c.uncovered_alerts,
            )
        if c.outside_maintenance:
            self._add(
                F_GROUP_UNCOVERS,
                f"group renewal {sub.submission_id} also targets "
                f"{c.outside_maintenance}, which are not in maintenance",
                sc,
                submission_id=sub.submission_id,
                outside=c.outside_maintenance,
            )
        if c.residual_end is not None:
            self._add(
                F_GROUP_OVERCOVERS,
                f"group renewal {sub.submission_id} closes at "
                f"{_fmt(c.window['ends_at'], self.doc.base_time)}, "
                f"{(c.window['ends_at'] - c.residual_end) // 60_000} min past the last "
                "maintenance end; that tail is silence with no maintenance behind it",
                sc,
                submission_id=sub.submission_id,
                residual_end=c.residual_end,
            )
        if c.overlaps_next:
            next_start = c.detail["next_window"]["starts_at"]
            self._add(
                F_OVERLAP_NOT_EVIDENCE,
                f"group renewal {sub.submission_id} overlaps the next submission by "
                f"{(c.window['ends_at'] - next_start) // 60_000} min; overlap is not "
                "evidence that the earlier window's alerts were covered",
                sc,
                submission_id=sub.submission_id,
                overlap_ms=c.window["ends_at"] - next_start,
            )
        elif c.detail.get("gap_to_next_ms", 0) > 0:
            self._add(
                F_POINTWISE_GAP,
                f"group renewal {sub.submission_id} is not adjacent to the next "
                f"submission (gap {c.detail['gap_to_next_ms'] // 60_000} min)",
                sc,
                submission_id=sub.submission_id,
                gap_ms=c.detail["gap_to_next_ms"],
            )

    # -- deliveries ------------------------------------------------------------------

    def _deliveries(self) -> list[dict]:
        """Summarise how each rule change reached (or failed to reach) each monitor.

        A rule whose ``delete`` never completes stays live on that monitor and
        is a direct source of residual silence, even if the control plane
        considers it revoked.
        """
        rows = []
        for d in self.doc.deliveries:
            meta = self.doc.monitors[d.monitor_id]
            rule = next((r for r in self.doc.silences if r.rule_id == d.rule_id), None)
            utc = d.utc(meta)
            completed = d.utc_completed(meta)
            rows.append(
                {
                    "delivery_id": d.delivery_id,
                    "monitor_id": d.monitor_id,
                    "rule_id": d.rule_id,
                    "action": d.action,
                    "status": d.status,
                    "local_ts": d.local_ts,
                    "utc_ts": utc,
                    "completed_utc_ts": completed,
                    "rule_present": rule is not None,
                }
            )
            sc = self._scenario_for("rule", d.rule_id)
            if sc == "global":
                sc = self._instance_scope_scenario("", d.monitor_id) or "global"
            if d.action == "delete" and not d.done:
                self._add(
                    F_LOST_REVOCATION,
                    f"revocation of {d.rule_id} on {d.monitor_id} is {d.status}, not delivered; "
                    "the silence remains live on that monitor",
                    sc,
                    delivery_id=d.delivery_id,
                    monitor_id=d.monitor_id,
                    status=d.status,
                    action=d.action,
                )
            elif d.status == "failed":
                self._add(
                    F_DELIVERY_FAILED,
                    f"{d.action} of {d.rule_id} to {d.monitor_id} failed",
                    sc,
                    delivery_id=d.delivery_id,
                    monitor_id=d.monitor_id,
                )
            elif d.status == "pending":
                self._add(
                    F_DELIVERY_PENDING,
                    f"{d.action} of {d.rule_id} to {d.monitor_id} is still pending",
                    sc,
                    delivery_id=d.delivery_id,
                    monitor_id=d.monitor_id,
                )
        return rows

    # -- top level -------------------------------------------------------------------

    def evaluate(self) -> Evaluation:
        clocks = self._clocks()
        self._clocks_cache = clocks
        spans = self._maintenance()
        self._attribute_span_findings(spans)
        activity = self._activity(spans)
        results = self._silences(spans)
        for r in results:
            sc = self._scenario_for("alert", r.alert.alert_id)
            observed_by = self._monitors_observing(r.alert.instance_id)
            if observed_by and r.suppressed and r.rule is not None and r.rule.monitor_id not in observed_by:
                self._add(
                    F_NO_MONITOR_RULE,
                    f"alert {r.alert.alert_id} is suppressed by a rule on "
                    f"{r.rule.monitor_id}, which does not carry alerts for "
                    f"{r.alert.instance_id}; the peer may be uncovered",
                    sc,
                    alert_id=r.alert.alert_id,
                    rule_monitor=r.rule.monitor_id,
                    observers=observed_by,
                )
            if r.suppressed:
                self._add(
                    F_ALERT_SUPPRESSED,
                    f"alert {r.alert.alert_id} ({r.alert.alertname}) fired at "
                    f"{_fmt(r.alert.fired_at, self.doc.base_time)} is suppressed by "
                    f"{r.rule.rule_id} on {r.rule_monitor}",
                    sc,
                    alert_id=r.alert.alert_id,
                    rule_id=r.rule.rule_id,
                    monitor_id=r.rule_monitor,
                )
                if r.availability_risk:
                    # Reached only if policy banning is bypassed; the protection
                    # path above guarantees this cannot happen for a normal
                    # availability alert, so emit the critical code, not a note.
                    self._add(
                        F_AVAILABILITY_SUPPRESSED,
                        f"availability alert {r.alert.alert_id} is suppressed by "
                        f"{r.rule.rule_id}; this contradicts the protection requirement",
                        sc,
                        alert_id=r.alert.alert_id,
                        rule_id=r.rule.rule_id,
                    )
            else:
                self._add(
                    F_ALERT_NOT_SUPPRESSED,
                    f"alert {r.alert.alert_id} ({r.alert.alertname}) fired at "
                    f"{_fmt(r.alert.fired_at, self.doc.base_time)} is not suppressed",
                    sc,
                    alert_id=r.alert.alert_id,
                )
            if r.review_required:
                self._add(
                    F_ALERT_REVIEW,
                    f"alert {r.alert.alert_id}: suppression verdict needs review",
                    sc,
                    alert_id=r.alert.alert_id,
                    notes=r.notes,
                )

        for r in results:
            if not r.suppressed or self._is_availability(r.alert):
                continue
            inst_spans = spans.get(r.alert.instance_id, [])
            span = self._span_at(inst_spans, r.alert.fired_at)
            if span is not None and span.proven and not span.open_ended:
                continue
            sc = self._scenario_for("alert", r.alert.alert_id)
            if span is None:
                proven_end = self._span_ending_before(inst_spans, r.alert.fired_at)
                kind = "proven" if proven_end is not None else "unproven"
                detail = dict(
                    alert_id=r.alert.alert_id,
                    rule_id=r.rule.rule_id,
                    monitor_id=r.rule_monitor,
                    fired_at=r.alert.fired_at,
                    maintenance_end=proven_end.end if proven_end is not None else None,
                    evidence=kind,
                )
                message = (
                    f"alert {r.alert.alert_id} fired at "
                    f"{_fmt(r.alert.fired_at, self.doc.base_time)} after proven "
                    f"maintenance ended but is muted by {r.rule.rule_id} on "
                    f"{r.rule_monitor}; this is a false silence"
                    if proven_end is not None
                    else
                    f"alert {r.alert.alert_id} fired at "
                    f"{_fmt(r.alert.fired_at, self.doc.base_time)} outside any proven "
                    f"maintenance window and is muted by {r.rule.rule_id} on "
                    f"{r.rule_monitor}; suppression cannot be justified"
                )
            else:
                # Span exists but is open-ended: maintenance may still be a real
                # context, but there is no verified end, so this is not a
                # proven false silence.
                kind = "open_ended"
                detail = dict(
                    alert_id=r.alert.alert_id,
                    rule_id=r.rule.rule_id,
                    monitor_id=r.rule_monitor,
                    fired_at=r.alert.fired_at,
                    maintenance_end=None,
                    evidence=kind,
                )
                message = (
                    f"alert {r.alert.alert_id} fired at "
                    f"{_fmt(r.alert.fired_at, self.doc.base_time)} is muted by "
                    f"{r.rule.rule_id} on {r.rule_monitor} while maintenance is still "
                    "open-ended; suppression is unverified"
                )
            self._add(
                F_FALSE_SILENCE,
                message,
                sc,
                severity="critical" if kind == "proven" else "high",
                **detail,
            )

        results = self._recoveries(results, spans)
        renewals = self._renewals(spans, results)
        deliveries = self._deliveries()
        self._long_silence_findings()
        self._attribute_span_findings(spans)
        strategy = self._strategy(results, renewals, spans)

        findings = sorted(
            self.findings,
            key=lambda f: (["critical", "high", "medium", "low", "info"].index(f.severity), f.code),
        )
        scenarios = self._check_scenarios(results, renewals)
        return Evaluation(
            doc=self.doc,
            config=self.cfg,
            clocks=clocks,
            spans=spans,
            activity=activity,
            alerts=results,
            deliveries=deliveries,
            renewals=renewals,
            findings=findings,
            scenarios=scenarios,
            strategy=strategy,
        )

    def _strategy(self, results, renewals, spans) -> dict:
        """Compare group renewal with pointwise renewal on the same evidence.

        Computed from the same simulated windows and maintenance spans as the
        per-alert verdicts, so the summary cannot disagree with the tables.
        """
        group = [c for c in renewals if c.submission.mode == "group_renewal"]
        point = [c for c in renewals if c.submission.mode == "instance_pointwise"]
        maintained = [iid for iid, sp in spans.items() if any(s.proven and not s.open_ended for s in sp)]
        active_derived = [r for r in results if not self._is_availability(r.alert)]

        g = {
            "renewals": len(group),
            "full_group_renewals": sum(1 for c in group if c.full_group),
            "alerts_covered": len({a for c in group for a in c.covered_alerts}),
            "alerts_uncovered": len({a for c in group for a in c.uncovered_alerts}),
            "instances_in_maintenance": sorted({t for c in group for t in c.in_maintenance}),
            "instances_outside_maintenance": sorted({t for c in group for t in c.outside_maintenance}),
            "max_residual_tail_ms": max(
                [(c.window["ends_at"] - c.residual_end) for c in group if c.residual_end] or [0]
            ),
            "overlapping_windows": sum(1 for c in group if c.overlaps_next),
        }
        p = {
            "renewals": len(point),
            "instances_renewed": sorted({t for c in point for t in c.targets}),
            "stale_targets": sorted({t for c in point for t in c.outside_maintenance}),
            "period_too_long_monitors": sorted({m for c in point for m in c.detail.get("period_too_long", [])}),
            "max_silence_ms": max([c.submission.period_ms for c in point] or [0]),
        }
        group_suppressed = [
            r.alert.alert_id for r in active_derived
            if r.suppressed and r.rule is not None and r.rule.scope in ("zone", "service")
        ]
        point_suppressed = [
            r.alert.alert_id for r in active_derived
            if r.suppressed and r.rule is not None and r.rule.scope == "instance"
        ]
        suppressed_alerts = [r.alert.alert_id for r in active_derived if r.suppressed]
        uncovered_active = [
            r.alert.alert_id for r in active_derived
            if not r.suppressed
            and self._span_contains(spans.get(r.alert.instance_id, []), r.alert.fired_at)
        ]
        residual = [f for f in self.findings if f.code == F_RESIDUAL_SILENCE]
        return {
            "maintained_instances": maintained,
            "group_renewal": g,
            "pointwise_renewal": p,
            "suppressed_alerts": suppressed_alerts,
            "suppressed_by_group_renewal": group_suppressed,
            "suppressed_by_pointwise_renewal": point_suppressed,
            "uncovered_alerts_in_maintenance": uncovered_active,
            "residual_silences": [
                {"rule_id": f.detail.get("rule_id"), "monitor_id": f.detail.get("monitor_id"),
                 "target": f.detail.get("target"), "maintenance_end": f.detail.get("maintenance_end"),
                 "silence_end": f.detail.get("silence_end")}
                for f in residual
            ],
            "clock_shifted_monitors": sorted(
                mid for mid, c in getattr(self, "_clocks_cache", {}).items()
                if c["utc_offset_ms"] or c["clock_skew_ms"]
            ),
            "strategies": {
                "group_renewal": {
                    "summary": "one window must cover every derived rule of every "
                               "maintained instance; it is only valid while it ends with "
                               "maintenance",
                    "full_group_renewals": g["full_group_renewals"],
                    "residual_tail_ms": g["max_residual_tail_ms"],
                    "silences_outside_maintenance": [
                        r.alert.alert_id for r in active_derived
                        if r.suppressed and r.rule is not None
                        and r.rule.scope in ("zone", "service")
                        and not self._span_contains(spans.get(r.alert.instance_id, []), r.alert.fired_at)
                    ],
                    "uncovered_alerts": uncovered_active,
                },
                "pointwise": {
                    "summary": "renew per instance only while that instance is in "
                               "maintenance, with a period shorter than the heartbeat",
                    "max_silence_ms": p["max_silence_ms"],
                    "stale_targets": p["stale_targets"],
                    "period_too_long_monitors": p["period_too_long_monitors"],
                    "residual_silences": [
                        {"rule_id": f.detail.get("rule_id"), "target": f.detail.get("target")}
                        for f in residual
                        if f.detail.get("target") is not None
                    ],
                },
            },
        }

    def _attribute_span_findings(self, spans) -> None:
        """Re-home span-level findings once instance/scenario maps are known."""
        for f in self.findings:
            if f.scenario != "global" or f.code not in (
                F_OPEN_ENDED,
                F_BOUNDARY_UNCERTAIN,
                F_MAINTENANCE_GAP,
            ):
                continue
            iid = f.detail.get("instance_id")
            if iid:
                sc = self._instance_scope_scenario(iid)
                if sc:
                    f.scenario = sc

    def _check_scenarios(self, results, renewals) -> dict[str, dict]:
        checks: dict[str, dict] = {}
        alert_by_id = {r.alert.alert_id: r for r in results}
        findings_by_scen: dict[str, list[str]] = {}
        for f in self.findings:
            findings_by_scen.setdefault(f.scenario, []).append(f.code)
        for name, sc in self.doc.scenarios.items():
            problems: list[str] = []
            outcomes_actual: dict[str, str] = {}
            for aid, expected in sc.expected_outcomes.items():
                r = alert_by_id.get(aid)
                if r is None:
                    problems.append(f"alert {aid} not present in document")
                    outcomes_actual[aid] = "missing"
                    continue
                if r.suppressed:
                    actual = "suppressed"
                    rule_id = r.rule.rule_id if r.rule else None
                    outcomes_actual[aid] = f"suppressed:{rule_id}"
                else:
                    actual = "not_suppressed"
                    outcomes_actual[aid] = "not_suppressed"
                normalized = "suppressed" if expected in ("suppressed", "suppress", "silenced") else "not_suppressed"
                if actual != normalized:
                    problems.append(
                        f"alert {aid}: expected {normalized}, got {outcomes_actual[aid]} "
                        f"({r.reason})"
                    )
            lengths = []
            for rule_id in sc.rules:
                rule = next((x for x in self.doc.silences if x.rule_id == rule_id), None)
                if rule is None:
                    problems.append(f"rule {rule_id}: not present in document")
                    continue
                lengths.append(rule.length)
                if rule.length in sc.forbidden_rule_length_ms:
                    problems.append(
                        f"rule {rule_id}: forbidden length {rule.length} "
                        f"(forbidden: {sc.forbidden_rule_length_ms})"
                    )
            if sc.expected_rule_length_ms is not None:
                # Applies per rule *family*, so a scenario that names both a
                # pointwise renewal and its successor does not have to repeat
                # the same length: every named rule must share the expected
                # short period.
                bad = [l for l in lengths if l != sc.expected_rule_length_ms]
                if bad:
                    problems.append(
                        f"{len(bad)} named rule(s) do not use the expected "
                        f"{sc.expected_rule_length_ms} ms period: {bad}"
                    )
            present = findings_by_scen.get(name, [])
            for code in sc.expected_findings:
                if code not in present:
                    problems.append(f"missing finding {code}")
            for code in sc.forbidden_findings:
                if code in present:
                    problems.append(f"forbidden finding present: {code}")
            checks[name] = {
                "label": sc.label,
                "ok": not problems,
                "problems": problems,
                "findings": sorted(set(present)),
                "outcomes": outcomes_actual,
            }
        return checks


def evaluate(doc: Document, config: Optional[dict] = None) -> Evaluation:
    return SilenceEngine(doc, config).evaluate()
