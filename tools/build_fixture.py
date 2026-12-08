"""Build fixtures/scenario.json deterministically (no wall-clock input)."""

import json

BASE = 1796688000000            # 2026-12-08 00:00:00Z, reference midnight
M = 60_000
H = 3_600_000


def t(h, m=0):
    return BASE + h * H + m * M


mon = lambda mid, label, off, skew, hb, notes: dict(
    monitor_id=mid, label=label, utc_offset_ms=off, clock_skew_ms=skew,
    heartbeat_interval_s=hb, notes=notes
)

inst = lambda iid, zone, role, monitors, svc="svc-checkout": dict(
    instance_id=iid, service_id=svc, zone=zone, role=role, monitors=monitors
)

win = lambda iid, start, until, label: dict(
    instance_id=iid, window=dict(window_type="maintenance", start=start,
                                 until=until, label=label)
)

ev = lambda eid, mid, local, iid, step: dict(
    event_id=eid, monitor_id=mid, local_ts=local,
    event_type="maintenance_progress", instance_id=iid, detail=dict(step=step)
)

alert = lambda **kw: dict(kw)

rule = lambda rid, mid, scope, start, end, **kw: dict(
    rule_id=rid, monitor_id=mid,
    names=kw.pop("names", ["DerivedAlertOnSilencedInstance"]),
    scope=scope, zone=kw.pop("zone", None),
    instance_id=kw.pop("instance_id", None), service_id=kw.pop("service_id", None),
    starts_at=start, ends_at=end, created_by=kw.pop("created_by", "maint-bot"),
    created_at=kw.pop("created_at", None), match=kw.pop("match", {"rule_ids": ["derived-on-silenced"]}),
    **kw
)

sub = lambda sid, mid, rid, local, mode, **kw: dict(
    submission_id=sid, monitor_id=mid, rule_id=rid, local_ts=local, mode=mode,
    **kw
)

doc = dict(
    base_time=BASE,
    service_id="svc-checkout",
    maintenance_delay_ms=10 * M,
    monitors=[
        mon("mon-eu", "EU monitor", 0, 0, 60, "primary/backup pair; UTC; 60s heartbeat"),
        mon("mon-apac", "APAC monitor", 8 * H, 4 * M, 90,
            "local clock is UTC+8 plus 4 min drift; 90s heartbeat"),
    ],
    instances=[
        inst("i-01", "eu-west", "member", ["mon-eu", "mon-apac"]),
        inst("i-02", "eu-west", "member", ["mon-eu", "mon-apac"]),
        inst("i-03", "eu-west", "member", ["mon-eu", "mon-apac"]),
        inst("i-04", "eu-west", "member", ["mon-eu", "mon-apac"]),
        inst("i-05", "eu-west", "member", ["mon-eu", "mon-apac"]),
        inst("svc-main-01", "eu-west", "primary", ["mon-eu", "mon-apac"]),
        inst("svc-main-02", "eu-west", "replica", ["mon-eu", "mon-apac"]),
    ],
    maintenance=[
        win("i-01", t(0), t(3), "group maintenance"),
        win("i-02", t(0), t(3), "group maintenance"),
        win("i-03", t(0), t(1, 50), "part 1"),
        win("i-03", t(2, 10), t(3), "part 2 (20 min gap)"),
        win("i-04", t(0), t(3), "group maintenance"),
        win("i-05", t(0), None, "still reported as running"),
    ],
    events=[
        ev("ev-01", "mon-eu", t(0, 40), "i-01", "pods drained"),
        ev("ev-02", "mon-apac", t(8, 46), "i-02", "pods drained"),
        ev("ev-03", "mon-eu", t(2, 20), "i-04", "smoke test"),
        ev("ev-04", "mon-apac", t(10, 5), "i-05", "still running"),
        ev("ev-05", "mon-apac", t(1, 30), "i-03", "verify"),
        ev("ev-06", "mon-eu", t(1, 56), "i-03", "window split"),
    ],
    alerts=[
        alert(alert_id="a-der-01", alert_key="derived/i-01",
              alertname="DerivedAlertOnSilencedInstance", **{"class": "derived"},
              status="active", fired_at=t(0, 30), instance_id="i-01",
              service_id="svc-checkout", zone="eu-west",
              rule_ids=["derived-on-silenced"], monitor_id="mon-eu", resolved_at=t(0, 45)),
        alert(alert_id="a-der-02", alert_key="derived/i-02",
              alertname="DerivedAlertOnSilencedInstance", **{"class": "derived"},
              status="active", fired_at=t(1, 10), instance_id="i-02",
              service_id="svc-checkout", zone="eu-west",
              rule_ids=["derived-on-silenced"], monitor_id="mon-apac", resolved_at=t(1, 25)),
        alert(alert_id="a-der-03", alert_key="derived/i-04",
              alertname="DerivedAlertOnSilencedInstance", **{"class": "derived"},
              status="active", fired_at=t(2, 40), instance_id="i-04",
              service_id="svc-checkout", zone="eu-west",
              rule_ids=["derived-on-silenced"], monitor_id="mon-eu", resolved_at=t(2, 50)),
        alert(alert_id="a-gap-03", alert_key="derived/i-03",
              alertname="DerivedAlertOnSilencedInstance", **{"class": "derived"},
              status="active", fired_at=t(1, 59), instance_id="i-03",
              service_id="svc-checkout", zone="eu-west",
              rule_ids=["derived-on-silenced"], monitor_id="mon-eu"),
        alert(alert_id="a-avail-01", alert_key="avail/svc-main-01",
              alertname="ServiceAvailabilityDown", **{"class": "availability"},
              status="active", fired_at=t(1, 20), instance_id="svc-main-01",
              service_id="svc-checkout", zone="eu-west", role="primary",
              rule_ids=["availability"], monitor_id="mon-eu", resolved_at=t(1, 35)),
        alert(alert_id="a-avail-02", alert_key="avail/svc-main-02",
              alertname="ServiceAvailabilityDegraded", **{"class": "availability"},
              status="active", fired_at=t(2, 30), instance_id="svc-main-02",
              service_id="svc-checkout", zone="eu-west", role="replica",
              rule_ids=["availability"], monitor_id="mon-apac"),
        alert(alert_id="a-residual-02", alert_key="derived/i-02-late",
              alertname="DerivedAlertOnSilencedInstance", **{"class": "derived"},
              status="active", fired_at=t(4, 0), instance_id="i-02",
              service_id="svc-checkout", zone="eu-west",
              rule_ids=["derived-on-silenced"], monitor_id="mon-apac"),
        alert(alert_id="a-open-05", alert_key="derived/i-05",
              alertname="DerivedAlertOnSilencedInstance", **{"class": "derived"},
              status="active", fired_at=t(2, 5), instance_id="i-05",
              service_id="svc-checkout", zone="eu-west",
              rule_ids=["derived-on-silenced"], monitor_id="mon-eu"),
    ],
    silences=[
        rule("group-eu-1", "mon-eu", "zone", t(0, 10), t(5, 10), zone="eu-west", created_at=t(0, 5)),
        rule("group-apac-1", "mon-apac", "zone", t(0, 6), t(5, 6), zone="eu-west", created_at=t(0, 5)),
        rule("pt-i01-1", "mon-eu", "instance", t(0, 15), t(1, 0), instance_id="i-01", created_at=t(0, 15)),
        rule("pt-i01-2", "mon-eu", "instance", t(1, 0), t(2, 0), instance_id="i-01", created_at=t(0, 59)),
        rule("pt-i05-1", "mon-eu", "instance", t(3, 0), t(4, 0), instance_id="i-05", created_at=t(2, 59)),
        rule("pt-i05-2", "mon-eu", "instance", t(4, 0), t(5, 0), instance_id="i-05", created_at=t(3, 59)),
        rule("pt-i05-tail", "mon-eu", "instance", t(5, 0), t(6, 0), instance_id="i-05", created_at=t(4, 59)),
        rule("pt-i02-apac", "mon-apac", "instance", t(0, 16), t(4, 30), instance_id="i-02",
             created_at=t(8, 18), match=dict(rule_ids=["derived-on-silenced"], note="orphaned by lost revoke")),
        rule("bad-avail-silence", "mon-eu", "zone", t(1, 0), t(3, 0), zone="eu-west",
             names=["ServiceAvailabilityDown", "ServiceAvailabilityDegraded"],
             created_at=t(0, 58), match=dict(**{"class": "availability"})),
    ],
    deliveries=[
        dict(delivery_id="d-1", monitor_id="mon-eu", rule_id="group-eu-1", action="create",
             status="delivered", local_ts=t(0, 10), completed_ts=t(0, 11)),
        dict(delivery_id="d-2", monitor_id="mon-apac", rule_id="group-apac-1", action="create",
             status="delivered", local_ts=t(8, 10), completed_ts=t(8, 12)),
        dict(delivery_id="d-3", monitor_id="mon-apac", rule_id="pt-i02-apac", action="delete",
             status="lost", local_ts=t(11, 0), completed_ts=None,
             detail=dict(reason="connection reset")),
        dict(delivery_id="d-4", monitor_id="mon-apac", rule_id="pt-i02-apac", action="create",
             status="delivered", local_ts=t(8, 20), completed_ts=t(8, 25)),
        dict(delivery_id="d-5", monitor_id="mon-eu", rule_id="pt-i01-2", action="create",
             status="delivered", local_ts=t(1, 0), completed_ts=t(1, 1)),
        dict(delivery_id="d-6", monitor_id="mon-eu", rule_id="pt-i01-1", action="delete",
             status="delivered", local_ts=t(1, 0), completed_ts=t(1, 1)),
        dict(delivery_id="d-7", monitor_id="mon-eu", rule_id="pt-i05-tail", action="create",
             status="pending", local_ts=t(5, 0), completed_ts=None),
    ],
    submissions=[
        sub("sub-group-1", "mon-eu", "group-eu-1", t(0, 10), "group_renewal",
            scope="zone", zone="eu-west", names=["DerivedAlertOnSilencedInstance"],
            targets=["i-01", "i-02", "i-03", "i-04"], period_ms=5 * H,
            intent="cover the whole group in one window", author="maint-bot",
            delivery_id="d-1", notes="renewed every 5 h without rechecking membership"),
        sub("sub-group-apac", "mon-apac", "group-apac-1", t(8, 10), "group_renewal",
            scope="zone", zone="eu-west", names=["DerivedAlertOnSilencedInstance"],
            targets=["i-01", "i-02", "i-03", "i-04"], period_ms=5 * H,
            intent="mirror the group window on the APAC monitor", author="maint-bot",
            delivery_id="d-2"),
        sub("sub-pt-ok", "mon-eu", "pt-i01-1", t(0, 15), "instance_pointwise",
            scope="instance", targets=["i-01"], period_ms=1 * H,
            intent="renew only i-01 while it is in maintenance", author="maint-bot"),
        sub("sub-pt-open", "mon-eu", "pt-i05-1", t(3, 0), "instance_pointwise",
            scope="instance", targets=["i-05"], period_ms=1 * H,
            intent="renew i-05 while progress keeps arriving", author="maint-bot"),
        sub("sub-pt-stale", "mon-eu", "pt-i04-stale", t(3, 30), "instance_pointwise",
            scope="instance", targets=["i-04"], period_ms=1 * H,
            intent="renew i-04 although its maintenance already ended", author="maint-bot"),
        sub("sub-pt-gap", "mon-apac", "pt-i02-long", t(10, 0), "instance_pointwise",
            scope="instance", targets=["i-02"], period_ms=2 * H,
            intent="use a 2 h renewal period", author="maint-bot"),
    ],
    scenarios={
        "group_renewal": {
            "label": "全组续签：长窗口覆盖整组",
            "alerts": ["a-der-03", "a-gap-03", "a-der-01"],
            "submissions": ["sub-group-1", "sub-group-apac"],
            "rules": ["group-eu-1", "group-apac-1"],
            "expected": {
                "outcomes": {"a-der-03": "suppressed", "a-gap-03": "not_suppressed"},
                "suppressions": [{"alert_id": "a-der-03", "rule_id": "group-eu-1"}],
                "missed": [{"alert_id": "a-gap-03", "reason": "fired inside a maintenance gap"}],
            },
            "expected_rule_length_ms": 18_000_000,
            "expected_findings": ["maintenance_window_gap", "group_renewal_overcovers",
                                  "silence_exceeds_short_renewal", "alert_not_suppressed"],
            "forbidden_findings": ["availability_alert_suppressed", "pointwise_matches_maintenance"],
        },
        "pointwise_renewal": {
            "label": "按仍在维护的实例续签：短窗口按实例续签",
            "alerts": ["a-der-01", "a-residual-02", "a-open-05"],
            "submissions": ["sub-pt-ok", "sub-pt-open", "sub-pt-stale"],
            "rules": ["pt-i01-2", "pt-i05-1", "pt-i05-2"],
            "expected": {
                "outcomes": {"a-der-01": "suppressed"},
                "suppressions": [{"alert_id": "a-der-01", "rule_id": "pt-i01-1"}],
            },
            "expected_rule_length_ms": 3_600_000,
            "forbidden_rule_length_ms": [18_000_000, 21_600_000],
            "expected_findings": ["pointwise_matches_maintenance",
                                  "pointwise_renewed_outside_maintenance",
                                  "alert_suppressed_outside_maintenance"],
            "forbidden_findings": ["group_renewal_covers_group", "availability_alert_suppressed"],
        },
        "main_service_protected": {
            "label": "主服务可用性告警必须保留",
            "alerts": ["a-avail-01", "a-avail-02"],
            "rules": ["bad-avail-silence"],
            "expected": {"outcomes": {"a-avail-01": "not_suppressed",
                                      "a-avail-02": "not_suppressed"}},
            "expected_findings": ["availability_alert_protected"],
            "forbidden_findings": ["availability_alert_suppressed",
                                   "alert_suppressed_outside_maintenance"],
        },
        "clock_and_delay": {
            "label": "维护延时与主从监控时钟不同步",
            "submissions": ["sub-pt-gap"],
            "instances": ["i-02", "i-03", "i-05"],
            "expected_findings": ["maintenance_delay", "clock_skew", "clock_offset_ambiguity",
                                  "maintenance_open_ended", "boundary_uncertain"],
            "forbidden_findings": ["availability_alert_suppressed"],
        },
        "lost_revocation": {
            "label": "撤销未送达同一端点",
            "rules": ["pt-i02-apac"],
            "expected_findings": ["lost_revocation", "residual_silence"],
            "forbidden_findings": [],
        },
    },
)

with open("/workspace/fixtures/scenario.json", "w") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
print("ok")
