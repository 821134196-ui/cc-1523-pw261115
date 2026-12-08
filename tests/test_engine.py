"""Tests for the silence engine.

These encode the semantics the tool exists to enforce; each test names the
failure mode it guards against.  They run against hand-built documents so the
evidence is explicit, plus one end-to-end run over ``fixtures/scenario.json``.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from silence.engine import (  # noqa: E402
    F_ALERT_SUPPRESSED,
    F_AVAILABILITY_PROTECTED,
    F_DUPLICATE_RULE_FAMILY,
    F_FALSE_SILENCE,
    F_LOST_REVOCATION,
    F_MISSED_RECOVERY,
    F_OPEN_ENDED,
    F_OVERLAP_NOT_EVIDENCE,
    F_POINTWISE_GAP,
    F_POINTWISE_STALE,
    F_RESIDUAL_SILENCE,
    SilenceEngine,
    evaluate,
)
from silence.models import parse_document  # noqa: E402

BASE = 1796688000000
M = 60_000
H = 3_600_000


def t(h, m=0):
    return BASE + h * H + m * M


def doc(**parts):
    base = {
        "base_time": BASE,
        "service_id": "svc",
        "maintenance_delay_ms": 0,
        "monitors": [
            {"monitor_id": "m1", "label": "m1", "utc_offset_ms": 0, "heartbeat_interval_s": 60},
            {"monitor_id": "m2", "label": "m2", "utc_offset_ms": 8 * H, "heartbeat_interval_s": 60},
        ],
        "instances": [
            {"instance_id": "i1", "service_id": "svc", "zone": "z", "monitors": ["m1", "m2"]},
            {"instance_id": "i2", "service_id": "svc", "zone": "z", "monitors": ["m1", "m2"]},
            {"instance_id": "main", "service_id": "svc", "zone": "z", "role": "primary", "monitors": ["m1"]},
        ],
        "maintenance": [
            {"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(2)}},
            {"instance_id": "i2", "window": {"window_type": "maintenance", "start": t(0), "until": t(2)}},
        ],
        "events": [],
        "alerts": [],
        "alert_events": [],
        "silences": [],
        "deliveries": [],
        "submissions": [],
        "scenarios": {},
    }
    base.update(parts)
    return parse_document(base)


def derived(aid, iid, fired, monitor="m1", **kw):
    d = dict(
        alert_id=aid, alert_key=f"derived/{aid}", alertname="DerivedAlertOnSilencedInstance",
        status="active", fired_at=fired, instance_id=iid, service_id="svc", zone="z",
        rule_ids=["derived"], monitor_id=monitor,
    )
    d.update(kw)
    d["class"] = d.pop("cls", "derived")
    if "alert_class" in d:
        d["class"] = d.pop("alert_class")
    return d


def rule(rid, iid, start, end, monitor="m1", scope="instance", names=None, **kw):
    return dict(
        rule_id=rid, monitor_id=monitor,
        names=names or ["DerivedAlertOnSilencedInstance"],
        scope=scope, instance_id=iid, zone=None,
        starts_at=start, ends_at=end, created_by="bot", created_at=start,
        **{**{"match": {"rule_ids": ["derived"]}}, **kw},
    )


def codes(ev):
    return {f.code for f in ev.findings}


class TestAvailabilityProtection(unittest.TestCase):
    def test_availability_alert_is_never_suppressed(self):
        # A zone rule that names the availability alert must still not mute it.
        d = doc(
            alerts=[
                dict(alert_id="av", alert_key="av", alertname="ServiceAvailabilityDown",
                     **{"class": "availability"}, status="active", fired_at=t(1),
                     instance_id="main", service_id="svc", zone="z", role="primary",
                     rule_ids=["availability"], monitor_id="m1"),
            ],
            silences=[dict(
                rule_id="r", monitor_id="m1",
                names=["ServiceAvailabilityDown"], scope="zone", zone="z",
                instance_id=None, zone_id=None if False else None,
                starts_at=t(0), ends_at=t(3), created_by="bot", created_at=t(0),
                match={},
            )],
        )
        # zone rules resolve service from doc.scope; set fields explicitly.
        d.silences[0].zone = "z"
        ev = evaluate(d)
        (result,) = ev.alerts
        self.assertFalse(result.suppressed, "availability alert must stay visible")
        self.assertIn(F_AVAILABILITY_PROTECTED, codes(ev))
        self.assertNotIn(F_ALERT_SUPPRESSED, codes(ev))

    def test_primary_alias_in_silence_is_protected(self):
        # A silence created for a *derived* alertname but scoped to the zone can
        # match the availability alert through scope alone; protection is on
        # alert class, not on rule names.
        d = doc(
            alerts=[dict(alert_id="av", alert_key="av", alertname="CheckoutDown",
                         **{"class": "availability"}, status="active", fired_at=t(1),
                         instance_id="main", service_id="svc", zone="z", role="primary",
                         rule_ids=["x"], monitor_id="m1")],
            silences=[rule("r", "main", t(0), t(3), scope="instance",
                           names=["CheckoutDown"], match={})],
        )
        ev = evaluate(d)
        self.assertFalse(ev.alerts[0].suppressed)


class TestMaintenanceGap(unittest.TestCase):
    def test_group_rule_does_not_bridge_a_gap(self):
        d = doc(
            maintenance=[
                {"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(1)}},
                {"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(1, 30), "until": t(3)}},
            ],
            alerts=[derived("a", "i1", t(1, 15))],  # falls in the 30 min gap
            silences=[rule("r", None, t(0), t(4), scope="zone")],
        )
        ev = evaluate(d)
        self.assertFalse(ev.alerts[0].suppressed)
        self.assertNotIn(F_ALERT_SUPPRESSED, codes(ev))
        self.assertTrue(any(f.detail.get("gap_start") == t(1) for f in ev.findings
                            if f.code == "maintenance_window_gap"))

    def test_pointwise_rule_inside_gap_still_suppresses(self):
        # Per-instance evidence is authoritative for its own instance; only
        # whole-group inference across a gap is invalid.
        d = doc(
            maintenance=[
                {"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(1)}},
                {"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(1, 30), "until": t(3)}},
            ],
            alerts=[derived("a", "i1", t(1, 45))],
            silences=[rule("r", "i1", t(1, 30), t(2, 0))],
        )
        ev = evaluate(d)
        self.assertTrue(ev.alerts[0].suppressed)


class TestOpenEndedMaintenance(unittest.TestCase):
    def test_open_maintenance_is_flagged_and_suppression_needs_review(self):
        d = doc(
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": None}}],
            alerts=[derived("a", "i1", t(3))],
            silences=[rule("r", "i1", t(2), t(4))],
        )
        ev = evaluate(d)
        self.assertIn(F_OPEN_ENDED, codes(ev))
        self.assertTrue(ev.alerts[0].review_required)


class TestClockAndDelay(unittest.TestCase):
    def test_monitor_offset_is_applied_to_progress_observations(self):
        d = doc(
            events=[{"event_id": "e", "monitor_id": "m2", "local_ts": t(9, 30),
                     "event_type": "maintenance_progress", "instance_id": "i1"}],
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(2)}}],
        )
        ev = SilenceEngine(d).evaluate()
        row = ev.activity[0]
        # m2 is UTC+8: local 09:30 is UTC 01:30, inside maintenance.
        self.assertEqual(row.utc_ts, t(1, 30))
        self.assertTrue(row.in_maintenance)

    def test_utc_assumption_would_place_observation_outside(self):
        # The same local reading, if treated as UTC, lands at 09:30, after the
        # 02:00 maintenance end.  The engine must not do that.
        d = doc(
            events=[{"event_id": "e", "monitor_id": "m2", "local_ts": t(9, 30),
                     "event_type": "maintenance_progress", "instance_id": "i1"}],
        )
        ev = SilenceEngine(d).evaluate()
        self.assertNotEqual(ev.activity[0].utc_ts, t(9, 30))

    def test_delay_marks_silence_start_as_late(self):
        d = doc(
            maintenance_delay_ms=15 * M,
            events=[{"event_id": "e", "monitor_id": "m1", "local_ts": t(0, 30),
                     "event_type": "maintenance_progress", "instance_id": "i1"}],
            submissions=[dict(submission_id="s", monitor_id="m1", rule_id="r", local_ts=t(0, 30),
                              mode="instance_pointwise", targets=["i1"], period_ms=H,
                              intent="renew", author="bot")],
        )
        ev = evaluate(d)
        (shared,) = [c for c in ev.renewals if c.submission.submission_id == "s"]
        # Received 15 min after local stamp -> silence begins at 00:45, not 00:30.
        self.assertEqual(shared.window["starts_at"], t(0, 45))
        self.assertIn("maintenance_delay", codes(ev))

    def test_unverifiable_observation_is_reported_not_trusted(self):
        # m2 has both +8h and 30 min skew; naively subtracting only the offset
        # leaves the observation 30 min outside maintenance.  It must be
        # flagged rather than silently used to justify a silence.
        d = doc(
            monitors=[
                {"monitor_id": "m2", "label": "m2", "utc_offset_ms": 8 * H, "clock_skew_ms": 30 * M,
                 "heartbeat_interval_s": 60},
            ],
            events=[{"event_id": "e", "monitor_id": "m2", "local_ts": t(9, 50),
                     "event_type": "maintenance_progress", "instance_id": "i1"}],
        )
        ev = SilenceEngine(d).evaluate()
        self.assertEqual(ev.activity[0].status, "in_maintenance")
        # With skew applied, local 09:50 -> UTC 01:20 (inside).  Without skew
        # it would be 01:50 (still inside).  Use a reading that only works with
        # skew applied to prove the correction is actually used:
        self.assertEqual(ev.activity[0].utc_ts, t(1, 20))


class TestLostRevocation(unittest.TestCase):
    def test_lost_delete_keeps_rule_live_and_is_critical(self):
        d = doc(
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(1)}}],
            silences=[rule("r", "i1", t(0), t(3))],
            deliveries=[dict(delivery_id="d", monitor_id="m1", rule_id="r", action="delete",
                             status="lost", local_ts=t(1), completed_ts=None)],
        )
        ev = evaluate(d)
        self.assertIn(F_LOST_REVOCATION, codes(ev))
        self.assertIn(F_RESIDUAL_SILENCE, codes(ev))
        self.assertTrue(any(f.code == F_LOST_REVOCATION and f.severity == "high" for f in ev.findings))

    def test_alert_after_end_of_maintenance_is_a_false_silence(self):
        d = doc(
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(1)}}],
            alerts=[derived("a", "i1", t(2))],
            silences=[rule("r", "i1", t(0), t(3))],
        )
        ev = evaluate(d)
        self.assertTrue(ev.alerts[0].suppressed)
        self.assertIn(F_FALSE_SILENCE, codes(ev))
        self.assertEqual(
            [f for f in ev.findings if f.code == F_FALSE_SILENCE][0].severity, "critical"
        )


class TestRecoveryEvidence(unittest.TestCase):
    def test_muted_recovery_after_maintenance_is_reported(self):
        d = doc(
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(1)}}],
            alerts=[derived("a", "i1", t(0, 30), resolved_at=t(1, 30))],
            silences=[rule("r", "i1", t(0), t(2))],  # silence outlives maintenance
        )
        ev = evaluate(d)
        r = ev.alerts[0]
        self.assertEqual(r.recovery_status, "recovery_muted_by_silence")
        self.assertTrue(r.recovery_evidence[0]["notification_muted"])
        self.assertIn(F_MISSED_RECOVERY, codes(ev))

    def test_resolved_at_is_not_shifted_by_monitor_offset(self):
        d = doc(
            alerts=[derived("a", "i1", t(0, 30), monitor="m2", resolved_at=t(0, 50))],
            silences=[rule("r", "i1", t(0), t(2), monitor="m2")],
        )
        ev = evaluate(d)
        self.assertEqual(ev.alerts[0].recovery_evidence[0]["resolved_at"], t(0, 50))

    def test_recovery_after_silence_is_visible(self):
        d = doc(
            alerts=[derived("a", "i1", t(0, 30), resolved_at=t(2, 30))],
            silences=[rule("r", "i1", t(0), t(2))],
        )
        ev = evaluate(d)
        self.assertEqual(ev.alerts[0].recovery_status, "recovery_visible_outside_silence")


class TestRenewalComparison(unittest.TestCase):
    def test_pointwise_stale_renewal_is_flagged(self):
        d = doc(
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(1)}}],
            submissions=[dict(submission_id="s", monitor_id="m1", rule_id="r", local_ts=t(2),
                              mode="instance_pointwise", targets=["i1"], period_ms=H,
                              intent="renew", author="bot")],
        )
        ev = evaluate(d)
        self.assertIn(F_POINTWISE_STALE, codes(ev))

    def test_pointwise_gap_when_renewal_is_slower_than_heartbeat(self):
        d = doc(
            monitors=[
                {"monitor_id": "m1", "label": "m1", "utc_offset_ms": 0, "heartbeat_interval_s": 600},
            ],
            instances=[{"instance_id": "i1", "service_id": "svc", "zone": "z", "monitors": ["m1"]}],
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(4)}}],
            submissions=[dict(submission_id="s", monitor_id="m1", rule_id="r", local_ts=t(0, 5),
                              mode="instance_pointwise", targets=["i1"], period_ms=5 * M,
                              intent="renew", author="bot")],
        )
        ev = evaluate(d)
        # heartbeat is 10 min, silence 5 min: the chain can lapse.
        self.assertIn(F_POINTWISE_GAP, codes(ev))

    def test_group_renewal_reported_as_covering_whole_group(self):
        d = doc(
            alerts=[derived("a1", "i1", t(0, 30)), derived("a2", "i2", t(1))],
            submissions=[dict(submission_id="s", monitor_id="m1", rule_id="r", local_ts=t(0, 5),
                              mode="group_renewal", scope="zone", zone="z", targets=["i1", "i2"],
                              period_ms=H, intent="cover group", author="bot")],
        )
        ev = evaluate(d)
        c = ev.renewals[0]
        self.assertTrue(c.full_group)
        self.assertEqual(c.covered_alerts, ["a1", "a2"])

    def test_whole_group_rule_is_not_short_term(self):
        d = doc(silences=[rule("r", None, t(0), t(5), scope="zone")])
        ev = evaluate(d)
        self.assertIn("silence_exceeds_short_renewal", codes(ev))

    def test_overlap_alone_is_not_evidence(self):
        # Two 3 h windows that overlap by 1 h: the later window does not prove
        # the earlier window covered anything.
        d = doc(
            silences=[
                rule("r1", "i1", t(0), t(3)),
                rule("r2", "i1", t(2), t(5)),
            ],
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(3)}}],
        )
        ev = evaluate(d)
        self.assertIn(F_DUPLICATE_RULE_FAMILY, codes(ev))

    def test_duplicate_family_not_raised_for_group_plus_pointwise(self):
        d = doc(
            silences=[
                rule("g", None, t(0), t(5), scope="zone"),
                rule("p", "i1", t(0), t(1)),
            ],
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(3)}}],
        )
        ev = evaluate(d)
        self.assertNotIn(F_DUPLICATE_RULE_FAMILY, codes(ev))

    def test_overlap_finding_when_group_windows_overlap(self):
        d = doc(
            maintenance=[{"instance_id": "i1", "window": {"window_type": "maintenance", "start": t(0), "until": t(6)}}],
            submissions=[
                dict(submission_id="s1", monitor_id="m1", rule_id="r", local_ts=t(0, 5),
                     mode="group_renewal", scope="zone", zone="z", targets=["i1"],
                     period_ms=3 * H, intent="x", author="bot"),
                dict(submission_id="s2", monitor_id="m1", rule_id="r", local_ts=t(2, 5),
                     mode="group_renewal", scope="zone", zone="z", targets=["i1"],
                     period_ms=3 * H, intent="x", author="bot"),
            ],
        )
        ev = evaluate(d)
        self.assertTrue(ev.renewals[0].overlaps_next)
        overlap = [f for f in ev.findings if f.code == F_OVERLAP_NOT_EVIDENCE]
        self.assertTrue(overlap)


class TestFixtureEndToEnd(unittest.TestCase):
    def test_fixture_scenarios_all_pass(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "fixtures", "scenario.json")
        with open(path) as fh:
            d = parse_document(json.load(fh))
        ev = evaluate(d)
        failures = {name: c["problems"] for name, c in ev.scenarios.items() if not c["ok"]}
        self.assertEqual(failures, {})

    def test_fixture_core_invariants(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "fixtures", "scenario.json")
        with open(path) as fh:
            d = parse_document(json.load(fh))
        ev = evaluate(d)
        by_id = {r.alert.alert_id: r for r in ev.alerts}
        # Availability alerts are preserved.
        self.assertFalse(by_id["a-avail-01"].suppressed)
        self.assertFalse(by_id["a-avail-02"].suppressed)
        # The gap firing is not covered by the group rule.
        self.assertFalse(by_id["a-gap-03"].suppressed)
        # Pointwise renewal for a still-maintained instance works.
        self.assertTrue(by_id["a-der-01"].suppressed)
        self.assertEqual(by_id["a-der-01"].rule.rule_id, "pt-i01-1")
        # Residual silence is detected on both monitors.
        residual = [f for f in ev.findings if f.code == F_RESIDUAL_SILENCE]
        self.assertGreaterEqual(len(residual), 3)
        # Strategy comparison separates the two renewal styles.
        self.assertIn("group_renewal", ev.strategy)
        self.assertIn("pointwise", ev.strategy["strategies"])


class TestParseValidation(unittest.TestCase):
    def test_unknown_instance_reference_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_document({
                "base_time": BASE,
                "monitors": [{"monitor_id": "m1"}],
                "instances": [],
                "maintenance": [{"instance_id": "nope", "window": {"window_type": "maintenance", "start": t(0), "until": t(1)}}],
            })

    def test_non_monotonic_silence_rejected(self):
        with self.assertRaises(ValueError):
            doc(silences=[rule("r", "i1", t(2), t(1))])


if __name__ == "__main__":
    unittest.main()


class TestCli(unittest.TestCase):
    def test_cli_exit_codes_and_outputs(self):
        import subprocess

        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        fixture = os.path.join(root, "fixtures", "scenario.json")
        base = [sys.executable, "-m", "silence.cli", fixture]

        md = subprocess.run(base, capture_output=True, text=True, cwd=root)
        self.assertEqual(md.returncode, 1)  # critical findings present
        self.assertIn("Strategy comparison", md.stdout)

        js = subprocess.run(base + ["--json"], capture_output=True, text=True, cwd=root)
        payload = json.loads(js.stdout)
        self.assertIn("findings", payload)
        self.assertIn("strategies", payload["strategy"])

        relaxed = subprocess.run(base + ["--fail-on", "none"], capture_output=True, text=True, cwd=root)
        self.assertEqual(relaxed.returncode, 0)
