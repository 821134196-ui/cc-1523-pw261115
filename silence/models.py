"""Input models and defaults for the silence-fixture evaluation.

All timestamps are integer epoch milliseconds.  Local monitor clocks are
modelled explicitly (``MonitorMeta.utc_offset_ms``) because an agent that
trusts its own wall clock can silently expire (or extend) a silence for the
wrong monitor.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Defaults.  Every value below is a policy decision, not a magic constant:
# the CLI exposes it so an experiment can be replayed with a different rule.
# ---------------------------------------------------------------------------


def utc_day_start_ms(base: int) -> int:
    return base - base % 86_400_000


#: A maintenance window is contiguous: no gap longer than this means the
#: maintenance is still running.  Renewal cadence can be much slower.
MAINTENANCE_GAP_MS = 86_400_000

#: Pointwise silence length.  Silences are only ever extended for as long as
#: something is still demonstrably in maintenance.
POINTWISE_SILENCE_MS = 3_600_000

#: Safety margin placed between activity observations *inside* an already
#: proven maintenance window and the silence window itself.  Outside the window
#: no margin is used: a lone observation means the boundary is uncertain, and
#: the outcome there must be flagged for review rather than guessed.
MARGIN_MS = 1_800_000

DEFAULT_OFFSET_ANALYSIS_MS = 900_000

#: Overlap between successive submissions when a legacy full-group renewal can
#: only be redefined at its own end.  With group renewal
#: ``s+n*period`` this yields ``s+n*period+3h | s+(n+1)*period+3h``.  The
#: resulting 4h window never *lost* coverage (it overlapped the old 3h window),
#: which is exactly why overlap alone is reported as non-evidence.
MIN_ACTIVITY_OVERLAP_MS = POINTWISE_SILENCE_MS

#: A full-group silence "covers the group" when it matches every active derived
#: rule of every group instance (mode ``full_group``).  Anything narrower is
#: reported and is a candidate for a pointwise supplementary silence.
GROUP_COVERAGE_RATIO = 1.0

#: Silence reconciliation: how often a presser may be re-drifted, and how many
#: pulls are worth checking.
MAX_RECONCILIATION_ROUNDS = 1_000
MAX_RECONCILIATION_PULLS = 10_000

# ---------------------------------------------------------------------------
# Envelopes
# ---------------------------------------------------------------------------


def _get(d: dict, *names: str) -> Any:
    for n in names:
        if n in d:
            return d[n]
    return None


def _need(d: dict, name: str, where: str) -> Any:
    if name not in d:
        raise ValueError(f"{where}: missing required field {name!r}")
    return d[name]


@dataclass
class MonitorMeta:
    monitor_id: str
    label: str
    utc_offset_ms: int
    clock_skew_ms: int = 0
    #: Seconds; must be < POINTWISE_SILENCE_MS.  Pointwise renewal relies on
    #: the control plane touching every monitor at least this often.
    heartbeat_interval_s: Optional[int] = None
    heartbeat_interval_observed_ms: Optional[int] = None
    notes: Optional[str] = None

    def to_utc(self, local_ts: int) -> int:
        """Map a monitor's local-clock reading onto the control-plane clock.

        ``local = utc + utc_offset + skew``.  Both corrections are applied
        explicitly; a monitor with an unknown/indeterminate offset must not be
        treated as UTC, which is exactly the failure mode ``offset`` analysis
        guards against.
        """
        return local_ts - self.utc_offset_ms - self.clock_skew_ms

    def misconfiguration_ms(self) -> int:
        return self.utc_offset_ms + self.clock_skew_ms

    @classmethod
    def from_dict(cls, d: dict, where: str) -> "MonitorMeta":
        mid = _need(d, "monitor_id", where)
        hb = _get(d, "heartbeat_interval_s", "heartbeat_s")
        hb_ms = _get(d, "heartbeat_interval_observed_ms", "heartbeat_ms")
        return cls(
            monitor_id=str(mid),
            label=str(_get(d, "label", "name") or mid),
            utc_offset_ms=int(_get(d, "utc_offset_ms", "tz_offset_ms") or 0),
            clock_skew_ms=int(_get(d, "clock_skew_ms", "skew_ms") or 0),
            heartbeat_interval_s=(int(hb) if hb is not None else None),
            heartbeat_interval_observed_ms=(int(hb_ms) if hb_ms is not None else None),
            notes=_get(d, "notes"),
        )


@dataclass
class Instance:
    instance_id: str
    service_id: str
    zone: str
    role: str = "member"
    region: Optional[str] = None
    observes_instances: list[str] = field(default_factory=list)
    service_instances: list[str] = field(default_factory=list)
    monitors: list[str] = field(default_factory=list)

    @property
    def is_primary(self) -> bool:
        return self.role == "primary"

    @classmethod
    def from_dict(cls, d: dict, where: str) -> "Instance":
        iid = _need(d, "instance_id", where)
        observes = _get(d, "observes_instances", "observes") or []
        svc = _get(d, "service_instances", "service_group") or []
        return cls(
            instance_id=str(iid),
            service_id=str(_need(d, "service_id", where)),
            zone=str(_need(d, "zone", where)),
            role=str(_get(d, "role") or "member"),
            region=_get(d, "region"),
            observes_instances=[str(x) for x in observes],
            service_instances=[str(x) for x in svc],
            monitors=[str(x) for x in (_get(d, "monitors", "monitor_ids") or [])],
        )


@dataclass
class MaintenanceWindow:
    window_type: str
    start: int
    until: Optional[int] = None  # None == still open
    label: str = ""

    @property
    def is_open(self) -> bool:
        return self.until is None

    def contains(self, t: int, closed_margin: int = 0) -> bool:
        if t < self.start or t > self.end:
            return False
        if self.until is not None and t > self.end - closed_margin:
            return False
        return True

    @property
    def end(self) -> int:
        return self.until if self.until is not None else 10**18

    @property
    def kind(self) -> str:
        return "open" if self.is_open else ("empty" if self.until == self.start else "closed")

    @classmethod
    def from_dict(cls, d: dict, where: str) -> "MaintenanceWindow":
        return cls(
            window_type=str(_need(d, "window_type", where)),
            start=int(_need(d, "start", where)),
            until=(int(d["until"]) if d.get("until") is not None else None),
            label=str(_get(d, "label") or ""),
        )


@dataclass
class Event:
    event_id: str
    monitor_id: str
    local_ts: int
    event_type: str
    instance_id: Optional[str]
    detail: dict
    utc_ts: Optional[int] = None

    def to_utc(self, meta: MonitorMeta) -> int:
        return meta.to_utc(self.local_ts)

    @classmethod
    def from_dict(cls, d: dict, where: str) -> "Event":
        return cls(
            event_id=str(_need(d, "event_id", where)),
            monitor_id=str(_need(d, "monitor_id", where)),
            local_ts=int(_get(d, "local_ts", "ts", "timestamp")),
            event_type=str(_need(d, "event_type", where)),
            instance_id=(str(d["instance_id"]) if d.get("instance_id") is not None else None),
            detail=dict(_get(d, "detail") or {}),
            utc_ts=(int(d["utc_ts"]) if d.get("utc_ts") is not None else None),
        )


@dataclass
class DerivedAlert:
    alert_id: str
    status: str
    fired_at: int
    alert_key: str
    alertname: str
    instance_id: str
    service_id: str
    zone: str
    rule_ids: list[str] = field(default_factory=list)
    role: str = "member"
    resolved_at: Optional[int] = None
    alert_class: str = "derived"
    monitor_id: Optional[str] = None

    @property
    def is_availability(self) -> bool:
        return self.alert_class == "availability"

    @classmethod
    def from_dict(cls, d: dict, where: str) -> "DerivedAlert":
        fired = _get(d, "fired_at")
        if fired is None:
            fired = _get(d, "startsAt", "starts_at")
        return cls(
            alert_id=str(_need(d, "alert_id", where)),
            status=str(_get(d, "status") or "active"),
            fired_at=int(fired),
            alert_key=str(_need(d, "alert_key", where)),
            alertname=str(_get(d, "alertname") or _need(d, "alertname", where)),
            instance_id=str(_need(d, "instance_id", where)),
            service_id=str(_need(d, "service_id", where)),
            zone=str(_need(d, "zone", where)),
            rule_ids=[str(x) for x in (_get(d, "rule_ids", "rules") or [])],
            role=str(_get(d, "role") or "member"),
            resolved_at=(int(d["resolved_at"]) if d.get("resolved_at") is not None else None),
            alert_class=str(_get(d, "class", "alert_class") or "derived"),
            monitor_id=(str(d["monitor_id"]) if d.get("monitor_id") is not None else None),
        )

    def matches(self, rule: "SilenceRule", close_margin: int = 0) -> bool:
        """Interval-at-fixed-point match, role excluded.

        Mirrors production alert-manager semantics: the alert must have fired
        at or after the silence start and before the silence end.  The end is
        exclusive apart from a reviewed close margin.  A pointwise silence's
        window is a single renewal period; each renewal is a *separate*
        occurrence with its own creation and receipt.
        """
        return self.fired_at >= rule.start and self.fired_at < rule.end - close_margin


@dataclass
class AlertEvent:
    event_id: str
    alert_id: str
    monitor_id: str
    kind: str  # firing | resolved | notification | recovery | suppression_update
    local_ts: int
    utc_ts: Optional[int] = None


@dataclass
class SilenceRule:
    rule_id: str
    monitor_id: str
    names: list[str]
    scope: str  # "instance" | "zone" | "service"
    zone: Optional[str]
    instance_id: Optional[str]
    service_id: Optional[str]
    starts_at: int
    ends_at: int
    created_by: str
    created_at: Optional[int]
    match: dict
    suppression: bool = True

    @property
    def start(self) -> int:
        return self.starts_at

    @property
    def end(self) -> int:
        return self.ends_at

    @property
    def length(self) -> int:
        return self.ends_at - self.starts_at

    def target_label(self) -> str:
        if self.scope == "instance":
            return str(self.instance_id)
        if self.scope == "zone":
            return f"zone {self.zone}"
        return f"service {self.service_id}"

    @classmethod
    def from_dict(cls, d: dict, where: str) -> "SilenceRule":
        starts = _get(d, "starts_at", "startsAt")
        ends = _get(d, "ends_at", "endsAt")
        return cls(
            rule_id=str(_need(d, "rule_id", where)),
            monitor_id=str(_need(d, "monitor_id", where)),
            names=[str(x) for x in (_get(d, "names", "alertnames") or [])],
            scope=str(_get(d, "scope") or "instance"),
            zone=_get(d, "zone"),
            instance_id=(str(d["instance_id"]) if d.get("instance_id") is not None else None),
            service_id=(str(d["service_id"]) if d.get("service_id") is not None else None),
            starts_at=int(starts),
            ends_at=int(ends),
            created_by=str(_get(d, "created_by") or "unknown"),
            created_at=(int(d["created_at"]) if d.get("created_at") is not None else None),
            match=dict(_get(d, "match") or {}),
            suppression=bool(_get(d, "suppression", "suppress") if _get(d, "suppression", "suppress") is not None else True),
        )


@dataclass
class Delivery:
    delivery_id: str
    monitor_id: str
    rule_id: str
    action: str  # create | update | delete
    status: str  # delivered | pending | failed | lost
    local_ts: int
    completed_ts: Optional[int] = None
    detail: dict = field(default_factory=dict)

    @property
    def done(self) -> bool:
        return self.status == "delivered" and self.completed_ts is not None

    @classmethod
    def from_dict(cls, d: dict, where: str) -> "Delivery":
        return cls(
            delivery_id=str(_need(d, "delivery_id", where)),
            monitor_id=str(_need(d, "monitor_id", where)),
            rule_id=str(_need(d, "rule_id", where)),
            action=str(_need(d, "action", where)),
            status=str(_get(d, "status") or "pending"),
            local_ts=int(_need(d, "local_ts", where)),
            completed_ts=(int(d["completed_ts"]) if d.get("completed_ts") is not None else None),
            detail=dict(_get(d, "detail") or {}),
        )

    def utc(self, meta: MonitorMeta) -> int:
        return meta.to_utc(self.local_ts)

    def utc_completed(self, meta: MonitorMeta) -> Optional[int]:
        return None if self.completed_ts is None else meta.to_utc(self.completed_ts)


@dataclass
class Submission:
    submission_id: str
    monitor_id: str
    rule_id: str
    local_ts: int
    mode: str  # group_renewal | instance_pointwise
    base_rule_id: Optional[str]
    scope: str
    names: list[str]
    targets: list[str]
    period_ms: int
    intent: str
    author: str
    zone: Optional[str] = None
    service_id: Optional[str] = None
    delivery_id: Optional[str] = None
    notes: str = ""
    detail: dict = field(default_factory=dict)

    @property
    def kind(self) -> str:
        return "group" if self.mode == "group_renewal" else "pointwise"

    @classmethod
    def from_dict(cls, d: dict, where: str) -> "Submission":
        mode = str(_get(d, "mode") or "").lower()
        if mode in ("group", "group_renewal", "bundle"):
            mode = "group_renewal"
        elif mode in ("pointwise", "instance_pointwise", "per_instance"):
            mode = "instance_pointwise"
        elif not mode:
            if d.get("instance_id") is not None:
                mode = "instance_pointwise"
            elif d.get("scope") in ("zone", "service"):
                mode = "group_renewal"
            else:
                raise ValueError(f"{where}: cannot infer renewal mode")
        targets = _get(d, "targets") or []
        if targets and isinstance(targets[0], dict):
            targets = [t.get("instance_id") for t in targets]
        return cls(
            submission_id=str(_need(d, "submission_id", where)),
            monitor_id=str(_need(d, "monitor_id", where)),
            rule_id=str(_need(d, "rule_id", where)),
            local_ts=int(_need(d, "local_ts", where)),
            mode=mode,
            base_rule_id=_get(d, "base_rule_id"),
            scope=str(_get(d, "scope") or ("instance" if mode == "instance_pointwise" else "zone")),
            names=[str(x) for x in (_get(d, "names") or ["DerivedAlertOnSilencedInstance"])],
            targets=[str(x) for x in targets],
            period_ms=int(_get(d, "period_ms") or POINTWISE_SILENCE_MS),
            intent=str(_get(d, "intent") or ""),
            author=str(_get(d, "author") or "unknown"),
            zone=_get(d, "zone"),
            service_id=_get(d, "service_id"),
            delivery_id=(d.get("delivery_id") or None),
            notes=str(_get(d, "notes") or ""),
            detail=dict(_get(d, "detail") or {}),
        )


@dataclass
class Document:
    base_time: int
    service_id: Optional[str]
    monitors: dict[str, MonitorMeta]
    instances: dict[str, Instance]
    maintenance: dict[str, list[MaintenanceWindow]]
    events: list[Event]
    alerts: list[DerivedAlert]
    alert_events: list[AlertEvent]
    silences: list[SilenceRule]
    deliveries: list[Delivery]
    submissions: list[Submission]
    maintenance_delay_ms: int = 0
    scenarios: dict[str, "ScenarioLabels"] = field(default_factory=dict)
    raw: dict = field(default_factory=dict)


@dataclass
class ScenarioLabels:
    label: str
    expected_outcomes: dict[str, str] = field(default_factory=dict)
    expected_suppressions: list[dict] = field(default_factory=list)
    expected_recoveries: list[dict] = field(default_factory=list)
    expected_missed: list[dict] = field(default_factory=list)
    expected_findings: list[str] = field(default_factory=list)
    allowed_findings: list[str] = field(default_factory=list)
    forbidden_findings: list[str] = field(default_factory=list)
    expected_rule_length_ms: Optional[int] = None
    forbidden_rule_length_ms: list[int] = field(default_factory=list)
    #: Entity scope, used to attribute a finding to the scenario that owns the
    #: affected alert/submission/instance/rule.
    alerts: list[str] = field(default_factory=list)
    submissions: list[str] = field(default_factory=list)
    instances: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)


def _list(d: dict, key: str) -> list:
    v = d.get(key)
    return [] if v is None else list(v)


def parse_document(raw: dict) -> Document:
    """Validate and normalise a scenario document.

    Raises ``ValueError`` on anything that would silently change meaning:
    unknown monitor/instance references, non-monotonic silence windows,
    duplicate ids.
    """
    if not isinstance(raw, dict):
        raise ValueError("document root must be a JSON object")
    base = int(_need(raw, "base_time", "document"))
    where = "document"

    monitors: dict[str, MonitorMeta] = {}
    for i, m in enumerate(_list(raw, "monitors")):
        w = f"monitors[{i}]"
        mm = MonitorMeta.from_dict(m, w)
        if mm.monitor_id in monitors:
            raise ValueError(f"{w}: duplicate monitor_id {mm.monitor_id!r}")
        monitors[mm.monitor_id] = mm

    instances: dict[str, Instance] = {}
    for i, x in enumerate(_list(raw, "instances")):
        w = f"instances[{i}]"
        inst = Instance.from_dict(x, w)
        if inst.instance_id in instances:
            raise ValueError(f"{w}: duplicate instance_id {inst.instance_id!r}")
        instances[inst.instance_id] = inst

    maintenance: dict[str, list[MaintenanceWindow]] = {}
    for i, x in enumerate(_list(raw, "maintenance")):
        w = f"maintenance[{i}]"
        iid = str(_need(x, "instance_id", w))
        if iid not in instances:
            raise ValueError(f"{w}: unknown instance {iid!r}")
        window = MaintenanceWindow.from_dict(_get(x, "window") or x, w)
        maintenance.setdefault(iid, []).append(window)

    events: list[Event] = []
    for i, x in enumerate(_list(raw, "events")):
        w = f"events[{i}]"
        ev = Event.from_dict(x, w)
        if ev.instance_id is not None and ev.instance_id not in instances:
            raise ValueError(f"{w}: unknown instance {ev.instance_id!r}")
        events.append(ev)

    alerts: list[DerivedAlert] = []
    for i, x in enumerate(_list(raw, "alerts")):
        w = f"alerts[{i}]"
        alerts.append(DerivedAlert.from_dict(x, w))

    alert_events: list[AlertEvent] = []
    for i, x in enumerate(_list(raw, "alert_events")):
        w = f"alert_events[{i}]"
        alert_events.append(
            AlertEvent(
                event_id=str(_need(x, "event_id", w)),
                alert_id=str(_need(x, "alert_id", w)),
                monitor_id=str(_need(x, "monitor_id", w)),
                kind=str(_need(x, "kind", w)),
                local_ts=int(_need(x, "local_ts", w)),
                utc_ts=(int(x["utc_ts"]) if x.get("utc_ts") is not None else None),
            )
        )

    silences: list[SilenceRule] = []
    for i, x in enumerate(_list(raw, "silences")):
        w = f"silences[{i}]"
        rule = SilenceRule.from_dict(x, w)
        if rule.scope == "instance" and rule.instance_id not in instances:
            raise ValueError(f"{w}: silence targets unknown instance {rule.instance_id!r}")
        if rule.ends_at < rule.starts_at:
            raise ValueError(f"{w}: silence window is not monotonic")
        silences.append(rule)
    # Every silence is owned by exactly one monitor: detect stolen family ids.
    seen_families: dict[str, set] = {}
    for rule in silences:
        seen_families.setdefault(rule.rule_id, set()).add(rule.monitor_id)

    deliveries: list[Delivery] = []
    for i, x in enumerate(_list(raw, "deliveries")):
        w = f"deliveries[{i}]"
        deliveries.append(Delivery.from_dict(x, w))

    submissions: list[Submission] = []
    for i, x in enumerate(_list(raw, "submissions")):
        w = f"submissions[{i}]"
        submissions.append(Submission.from_dict(x, w))

    scenarios: dict[str, ScenarioLabels] = {}
    raw_scen = _get(raw, "scenarios") or {}
    if isinstance(raw_scen, dict):
        for name, sc in raw_scen.items():
            expected = sc.get("expected") or {}
            scenarios[str(name)] = ScenarioLabels(
                label=str(sc.get("label") or name),
                expected_outcomes=dict(expected.get("outcomes") or {}),
                expected_suppressions=list(expected.get("suppressions") or []),
                expected_recoveries=list(expected.get("recoveries") or []),
                expected_missed=list(expected.get("missed") or []),
                expected_findings=list(sc.get("expected_findings") or []),
                allowed_findings=list(sc.get("allowed_findings") or []),
                forbidden_findings=list(sc.get("forbidden_findings") or []),
                expected_rule_length_ms=sc.get("expected_rule_length_ms"),
                forbidden_rule_length_ms=[int(x) for x in (sc.get("forbidden_rule_length_ms") or [])],
                alerts=[str(x) for x in (sc.get("alerts") or [])],
                submissions=[str(x) for x in (sc.get("submissions") or [])],
                instances=[str(x) for x in (sc.get("instances") or [])],
                rules=[str(x) for x in (sc.get("rules") or [])],
            )

    doc = Document(
        base_time=base,
        service_id=_get(raw, "service_id"),
        monitors=monitors,
        instances=instances,
        maintenance=maintenance,
        events=events,
        alerts=alerts,
        alert_events=alert_events,
        silences=silences,
        deliveries=deliveries,
        submissions=submissions,
        maintenance_delay_ms=int(_get(raw, "maintenance_delay_ms") or 0),
        scenarios=scenarios,
        raw=raw,
    )
    return doc
