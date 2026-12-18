# Copyright (c) 2026 Ahmed Almutairi. All rights reserved.
# Licensed for limited evaluation only; see LICENSE.
import copy
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import detectionruleaudit as dh

NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def ago(**kw):
    return (NOW - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


def sample():
    return {
        "meta": {"alert_history_start": ago(days=200)},
        "rules": [
            {"id": "ok", "name": "Healthy", "logic": "a=1", "language": "spl", "created_at": ago(days=300),
             "source_ids": ["winsec"], "required_fields": ["user.name"]},
            {"id": "silent", "name": "Silent", "logic": "b=2", "language": "spl", "created_at": ago(days=300),
             "source_ids": ["winsec"], "required_fields": ["user.name"]},
            {"id": "new", "name": "New", "logic": "n=1", "language": "spl", "created_at": ago(days=5),
             "source_ids": ["winsec"], "required_fields": ["user.name"]},
            {"id": "failing", "name": "Failing", "logic": "c=3", "language": "spl", "created_at": ago(days=300),
             "source_ids": ["winsec"], "required_fields": ["user.name"]},
            {"id": "flaky", "name": "Flaky", "logic": "f=1", "language": "spl", "created_at": ago(days=300),
             "source_ids": ["winsec"], "required_fields": ["user.name"]},
            {"id": "dup1", "name": "Dup A", "logic": "x  =  9\n", "language": "spl", "created_at": ago(days=300),
             "source_ids": ["winsec"], "required_fields": ["user.name"]},
            {"id": "dup2", "name": "Dup B", "logic": "x = 9", "language": "spl", "created_at": ago(days=300),
             "source_ids": ["winsec"], "required_fields": ["user.name"]},
            {"id": "samelogic_otherlang", "name": "Other lang", "logic": "x = 9", "language": "kql",
             "created_at": ago(days=300), "source_ids": ["winsec"], "required_fields": ["user.name"]},
            {"id": "fieldgone", "name": "Field gone", "logic": "g=1", "language": "spl", "created_at": ago(days=300),
             "source_ids": ["winsec"], "required_fields": ["process.name", "user.name"]},
            {"id": "ondeadsrc", "name": "On dead source", "logic": "d=1", "language": "spl",
             "created_at": ago(days=300), "source_ids": ["fw"], "required_fields": ["src.ip"]},
            {"id": "disabled", "name": "Disabled", "logic": "z=1", "language": "spl", "enabled": False,
             "created_at": ago(days=300), "source_ids": ["winsec"], "required_fields": ["user.name"]},
        ],
        "alerts": [{"rule_id": rid, "timestamp": ago(days=3)} for rid in
                   ["ok", "new", "failing", "flaky", "dup1", "dup2", "samelogic_otherlang", "fieldgone"]],
        "executions": (
            [{"rule_id": "ok", "timestamp": ago(hours=h), "status": "success"} for h in (1, 25)]
            + [{"rule_id": "failing", "timestamp": ago(hours=1), "status": "failed", "message": "index missing"}]
            + [{"rule_id": "flaky", "timestamp": ago(hours=1), "status": "success"},
               {"rule_id": "flaky", "timestamp": ago(hours=30), "status": "failed"}]
        ),
        "sources": [
            {"id": "winsec", "last_event_at": ago(minutes=5)},
            {"id": "fw", "last_event_at": ago(hours=60)},
            {"id": "linux", "last_event_at": ago(hours=60), "expected_max_gap_hours": 24,
             "maintenance": [{"start": ago(hours=70), "end": ago(hours=50)}]},
            {"id": "rare", "last_event_at": ago(hours=60), "expected_max_gap_hours": 168},
        ],
        "fields": [
            {"source_id": "winsec", "field": "user.name", "last_seen_at": ago(minutes=5)},
            {"source_id": "winsec", "field": "process.name", "last_seen_at": ago(days=20)},
            {"source_id": "fw", "field": "src.ip", "last_seen_at": ago(days=20)},
        ],
    }


def by(rep, check, subject=None):
    return [f for f in rep["findings"] if f["check"] == check and (subject is None or f["subject_id"] == subject)]


class Checks(unittest.TestCase):
    def setUp(self):
        self.rep = dh.run(sample(), NOW)

    # 1 silent
    def test_silent_rule_is_review_not_failure(self):
        f = by(self.rep, "silent_rule", "silent")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["status"], "review")

    def test_healthy_and_disabled_rules_not_flagged_silent(self):
        self.assertEqual(by(self.rep, "silent_rule", "ok"), [])
        self.assertEqual(by(self.rep, "silent_rule", "disabled"), [])

    def test_new_rule_is_unknown_not_silent(self):
        # 'new' has a recent alert so is fine; make it alert-free to test
        d = sample()
        d["alerts"] = [a for a in d["alerts"] if a["rule_id"] != "new"]
        f = by(dh.run(d, NOW), "silent_rule", "new")
        self.assertEqual(f[0]["status"], "unknown")
        self.assertEqual(f[0]["kind"], "too_new")

    def test_short_alert_history_gives_unknown(self):
        d = sample()
        d["meta"]["alert_history_start"] = ago(days=30)
        f = by(dh.run(d, NOW), "silent_rule", "silent")
        self.assertEqual(f[0]["status"], "unknown")
        self.assertEqual(f[0]["kind"], "alert_history_too_short")

    def test_no_history_declared_gives_unknown(self):
        d = sample()
        d["meta"] = {}
        self.assertEqual(by(dh.run(d, NOW), "silent_rule", "silent")[0]["kind"], "no_alert_history")

    def test_explicit_last_alert_at_does_not_need_history(self):
        d = sample()
        d["meta"] = {}
        for r in d["rules"]:
            if r["id"] == "silent":
                r["last_alert_at"] = ago(days=120)
        self.assertEqual(by(dh.run(d, NOW), "silent_rule", "silent")[0]["status"], "review")

    def test_window_is_configurable(self):
        d = sample()
        rep = dh.run(d, NOW, silent_days=2)   # 'ok' alerted 3 days ago -> now silent for a 2-day window
        self.assertEqual(by(rep, "silent_rule", "ok")[0]["status"], "review")

    # 2 execution
    def test_failing_rule(self):
        f = by(self.rep, "execution", "failing")
        self.assertEqual(f[0]["status"], "finding")
        self.assertEqual(f[0]["evidence"]["last_error"], "index missing")

    def test_intermittent_failure_is_review(self):
        self.assertEqual(by(self.rep, "execution", "flaky")[0]["status"], "review")

    def test_skipped_runs_flagged(self):
        d = sample()
        d["executions"].append({"rule_id": "ok", "timestamp": ago(hours=2), "status": "skipped"})
        self.assertEqual(by(dh.run(d, NOW), "execution", "ok")[0]["kind"], "skipped_runs")

    def test_absent_executions_are_unknown(self):
        d = sample()
        del d["executions"]
        self.assertEqual([f["status"] for f in by(dh.run(d, NOW), "execution")], ["unknown"] * 10)

    def test_rule_without_runs_is_unknown(self):
        self.assertEqual(by(self.rep, "execution", "dup1")[0]["status"], "unknown")

    # 3 sources
    def test_stalled_source(self):
        f = by(self.rep, "source_stalled", "fw")
        self.assertEqual(f[0]["status"], "finding")
        self.assertIn("ondeadsrc", f[0]["evidence"]["affected_rules"])

    def test_expired_maintenance_does_not_hide_outage(self):
        self.assertEqual(by(self.rep, "source_stalled", "linux")[0]["status"], "finding")

    def test_low_frequency_source_respects_its_own_threshold(self):
        self.assertEqual(by(self.rep, "source_stalled", "rare"), [])

    def test_healthy_source_not_flagged(self):
        self.assertEqual(by(self.rep, "source_stalled", "winsec"), [])

    # 4 fields
    def test_disappeared_field(self):
        f = [x for x in by(self.rep, "missing_field", "fieldgone") if x["kind"] == "disappeared"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["evidence"]["field"], "process.name")

    def test_present_field_not_flagged(self):
        self.assertEqual(by(self.rep, "missing_field", "ok"), [])

    def test_never_observed_field(self):
        d = sample()
        d["rules"][0]["required_fields"] = ["nonexistent.field"]
        self.assertEqual(by(dh.run(d, NOW), "missing_field", "ok")[0]["kind"], "never_observed")

    def test_stalled_source_is_blamed_not_the_field(self):
        f = by(self.rep, "missing_field", "ondeadsrc")
        self.assertEqual([x["kind"] for x in f], ["source_down_field_state_undetermined"])

    def test_no_inventory_is_unknown(self):
        d = sample()
        d["fields"] = [x for x in d["fields"] if x["source_id"] != "winsec"]
        self.assertEqual(by(dh.run(d, NOW), "missing_field", "ok")[0]["kind"], "no_field_inventory")

    # 5 duplicates
    def test_whitespace_only_difference_is_duplicate(self):
        f = by(self.rep, "duplicate_rule")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["evidence"]["rule_ids"], ["dup1", "dup2"])

    def test_same_text_different_language_not_duplicate(self):
        self.assertNotIn("samelogic_otherlang", by(self.rep, "duplicate_rule")[0]["evidence"]["rule_ids"])

    def test_case_difference_not_duplicate_by_default(self):
        d = sample()
        d["rules"][0]["logic"] = "A=1"
        d["rules"][1]["logic"] = "a=1"
        self.assertEqual(len(by(dh.run(d, NOW), "duplicate_rule")), 1)  # only dup1/dup2
        self.assertEqual(len(by(dh.run(d, NOW, ignore_case=True), "duplicate_rule")), 2)

    # cross-reference and input validation
    def test_silent_rule_shows_other_problems(self):
        d = sample()
        d["alerts"] = [a for a in d["alerts"] if a["rule_id"] != "failing"]
        f = by(dh.run(d, NOW), "silent_rule", "failing")[0]
        self.assertIn("execution:failing", f["evidence"]["also_flagged"])

    def test_bad_input_raises_clear_errors(self):
        with self.assertRaises(dh.InputError):
            dh.run({"rules": []}, NOW)
        with self.assertRaises(dh.InputError):
            dh.run({"rules": [{"name": "no id"}]}, NOW)
        d = sample()
        d["rules"].append(copy.deepcopy(d["rules"][0]))
        with self.assertRaises(dh.InputError):
            dh.run(d, NOW)
        d = sample()
        d["sources"][0]["last_event_at"] = "not-a-date"
        with self.assertRaises(dh.InputError):
            dh.run(d, NOW)

    def test_deterministic_with_fixed_now(self):
        self.assertEqual(json.dumps(dh.run(sample(), NOW), sort_keys=True),
                         json.dumps(dh.run(sample(), NOW), sort_keys=True))


class Cli(unittest.TestCase):
    def test_cli_roundtrip_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "in.json")
            with open(p, "w") as fh:
                json.dump(sample(), fh)
            out = os.path.join(t, "r.json")
            rc = dh.main([p, "--format", "json", "--output", out, "--now", NOW.isoformat(), "--fail-on-findings"])
            self.assertEqual(rc, 1)
            with open(out) as stream: self.assertTrue(json.load(stream)["findings"])
            self.assertEqual(dh.main([os.path.join(t, "missing.json")]), 2)
            bad = os.path.join(t, "bad.json")
            with open(bad, "w") as stream: stream.write("{not json")
            self.assertEqual(dh.main([bad]), 2)


if __name__ == "__main__":
    unittest.main()
