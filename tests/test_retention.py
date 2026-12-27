"""Unit tests for the pure synthetic-metadata retention evaluator."""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

from retention import evaluate


NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)


def iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def fixture(item_id="item", app="local-agent", **overrides):
    value = {
        "app": app,
        "id": item_id,
        "parent_id": None,
        "last_activity": iso(NOW - timedelta(days=100)),
        "observed_at": iso(NOW),
        "state": "inactive",
        "pinned": False,
        "pending": False,
        "open_pr": False,
        "dirty": False,
        "remote": False,
        "sync": False,
        "unknown": False,
    }
    value.update(overrides)
    return value


class RetentionTest(unittest.TestCase):
    def eval(self, records, days=30, now=NOW):
        result = evaluate(records, days, now)
        self.assertEqual(len(result), len(records))
        self.assertEqual([r["index"] for r in result], list(range(len(records))))
        self.assertTrue(all(r["space_freed_bytes"] == 0 for r in result))
        return result

    def test_default_disabled(self):
        self.assertEqual(evaluate([fixture()])[0]["decision"], "disabled")
        self.assertEqual(evaluate([{}])[0]["reasons"], ["retention_disabled"])

    def test_explicit_disabled_even_without_clock(self):
        self.assertEqual(evaluate([fixture()], 0, None)[0]["decision"], "disabled")

    def test_enabled_supported_intervals_exact_cutoffs(self):
        for days in (30, 60, 90):
            with self.subTest(days=days):
                cutoff = NOW - timedelta(days=days)
                records = [
                    fixture("old", last_activity=iso(cutoff - timedelta(microseconds=1))),
                    fixture("equal", last_activity=iso(cutoff)),
                    fixture("young", last_activity=iso(cutoff + timedelta(microseconds=1))),
                ]
                rows = self.eval(records, days)
                self.assertEqual([r["decision"] for r in rows],
                                 ["candidate", "candidate", "protected"])
                self.assertEqual(rows[1]["age_days"], days)
                self.assertEqual(rows[1]["cutoff"], iso(cutoff))
                self.assertIn("age_below_threshold", rows[2]["reasons"])

    def test_invalid_days_protected(self):
        for days in (True, False, None, "30", 30.0, 1, -1, 31, 999999):
            with self.subTest(days=days):
                row = self.eval([fixture()], days)[0]
                self.assertEqual(row["decision"], "protected")
                self.assertIn("invalid_retention_days", row["reasons"])

    def test_invalid_now_protected(self):
        for clock in (None, NOW.replace(tzinfo=None), iso(NOW), datetime.min.replace(tzinfo=timezone.utc)):
            with self.subTest(clock=clock):
                row = self.eval([fixture()], now=clock)[0]
                self.assertEqual(row["decision"], "protected")
                self.assertIn("invalid_now", row["reasons"])

    def test_empty_snapshot_and_nonlist(self):
        self.assertEqual(evaluate([], 30, NOW), [])
        for value in ({}, None, "not-a-list", (fixture(),)):
            with self.assertRaises(TypeError):
                evaluate(value, 30, NOW)

    def test_timezone_elapsed_utc_not_calendar_dates(self):
        cutoff = NOW - timedelta(days=30)
        clock = NOW.astimezone(timezone(timedelta(hours=7)))
        activity = cutoff.astimezone(timezone(timedelta(hours=-5)))
        observed = NOW.astimezone(timezone(timedelta(hours=5, minutes=30)))
        row = self.eval([fixture(last_activity=iso(activity), observed_at=iso(observed))],
                        now=clock)[0]
        self.assertEqual(row["decision"], "candidate")
        self.assertEqual(row["last_activity"], iso(cutoff))
        self.assertEqual(row["cutoff"], iso(cutoff))

    def test_stale_observation_exact_24h(self):
        fresh = NOW - timedelta(hours=24)
        rows = self.eval([
            fixture("boundary", observed_at=iso(fresh)),
            fixture("stale", observed_at=iso(fresh - timedelta(microseconds=1))),
        ])
        self.assertEqual([r["decision"] for r in rows], ["candidate", "protected"])
        self.assertIn("stale_metadata", rows[1]["reasons"])

    def test_activity_future_observation_future(self):
        future = iso(NOW + timedelta(microseconds=1))
        rows = self.eval([
            fixture("future-activity", last_activity=future),
            fixture("future-observation", observed_at=future),
        ])
        self.assertIn("future_last_activity", rows[0]["reasons"])
        self.assertIsNone(rows[0]["age_days"])
        self.assertIn("future_observed_at", rows[1]["reasons"])
        self.assertTrue(all(r["decision"] == "protected" for r in rows))

    def test_activity_cannot_be_after_observation(self):
        row = self.eval([fixture(
            last_activity=iso(NOW - timedelta(hours=1)),
            observed_at=iso(NOW - timedelta(hours=2)),
        )])[0]
        self.assertIn("activity_after_observation", row["reasons"])
        self.assertEqual(row["decision"], "protected")

    def test_malformed_datetime_strings(self):
        invalid = (
            None, 12345, NOW, "2026-02-30T01:02:03Z", "2026-01-01",
            "2026-01-01T01:02:03", "2026-01-01 01:02:03Z",
            "2026-01-01T01:02:03+00:60", "2026-01-01T01:02:03+24:00",
            "2026-01-01T01:02:03-00:00", "2026-01-01T01:02:60Z",
            "2026-01-01T01:02:03.1234567Z", "2026-01-01T01:02:03Z ",
        )
        for value in invalid:
            for field, reason in (("last_activity", "invalid_last_activity"),
                                  ("observed_at", "invalid_observed_at")):
                with self.subTest(value=value, field=field):
                    row = self.eval([fixture(**{field: value})])[0]
                    self.assertEqual(row["decision"], "protected")
                    self.assertIn(reason, row["reasons"])

    def test_every_hazard_flag_and_nonboolean(self):
        flags = ("pinned", "pending", "open_pr", "dirty", "remote", "sync", "unknown")
        for flag in flags:
            with self.subTest(flag=flag):
                row = self.eval([fixture(**{flag: True})])[0]
                self.assertIn("flag:" + flag, row["reasons"])
                self.assertEqual(row["decision"], "protected")
            for val in (0, 1, None, "", "false", []):
                with self.subTest(flag=flag, val=val):
                    row = self.eval([fixture(**{flag: val})])[0]
                    self.assertIn("invalid_flag:" + flag, row["reasons"])
                    self.assertEqual(row["decision"], "protected")

    def test_invalid_states_and_active(self):
        for state in ("active", "unknown", "ACTIVE", "done", None, True, []):
            with self.subTest(state=state):
                row = self.eval([fixture(state=state)])[0]
                self.assertEqual(row["decision"], "protected")

    def test_archived_never_freed(self):
        for activity in (iso(NOW), iso(NOW - timedelta(days=100))):
            row = self.eval([fixture(state="archived", last_activity=activity)])[0]
            self.assertEqual(row["decision"], "archived")
            self.assertEqual(row["space_freed_bytes"], 0)
            self.assertIn("archive_does_not_establish_freed_space", row["reasons"])
        self.assertEqual(self.eval([fixture(state="archived", dirty=True)])[0]["decision"], "protected")

    def test_missing_each_required_field(self):
        for key in fixture():
            with self.subTest(key=key):
                row = fixture()
                del row[key]
                out = self.eval([row])[0]
                self.assertEqual(out["decision"], "protected")
                self.assertIn("missing_field:" + key, out["reasons"])

    def test_extra_field_value_not_accessed_or_echoed(self):
        class NeverRead:
            def __repr__(self):
                raise AssertionError("Unexpected field value must not be inspected")
            def __bool__(self):
                raise AssertionError("Unexpected field value must not be inspected")
        row = self.eval([fixture(extra=NeverRead())])[0]
        self.assertEqual(row["decision"], "protected")
        self.assertIn("unexpected_fields", row["reasons"])
        self.assertNotIn("extra", row)

    def test_unscopable_identity_blocks_inventory(self):
        for malformed in (None, [], 1, {}, fixture(app=" invalid "), fixture(app="")):
            with self.subTest(record_type=type(malformed)):
                rows = self.eval([fixture("otherwise-safe", app="separate"), malformed])
                self.assertTrue(all(r["decision"] == "protected" for r in rows))
                self.assertIn("inventory_identity_incomplete", rows[0]["reasons"])

    def test_invalid_id_scoped_app_not_other_apps(self):
        rows = self.eval([
            fixture("good", app="A"),
            fixture(" bad ", app="A"),
            fixture("good", app="B"),
        ])
        self.assertEqual([r["decision"] for r in rows],
                         ["protected", "protected", "candidate"])
        self.assertIsNone(rows[1]["id"])

    def test_duplicates_same_app_protect_each_and_lineage(self):
        rows = self.eval([
            fixture("root", app="A"),
            fixture("dup", app="A", parent_id="root"),
            fixture("dup", app="A", parent_id=None),
            fixture("child", app="A", parent_id="dup"),
            fixture("dup", app="B"),
        ])
        self.assertEqual([r["decision"] for r in rows],
                         ["protected", "protected", "protected", "protected", "candidate"])
        self.assertIn("duplicate_id", rows[1]["reasons"])
        self.assertIn("duplicate_id", rows[2]["reasons"])
        self.assertIn("related:duplicate_id", rows[0]["reasons"])
        self.assertIn("related:duplicate_id", rows[3]["reasons"])

    def test_same_identifier_across_apps_is_valid(self):
        rows = self.eval([fixture("same", app="A"), fixture("same", app="B")])
        self.assertEqual([r["decision"] for r in rows], ["candidate", "candidate"])

    def test_orphan_protects_app_even_if_id_exists_elsewhere(self):
        rows = self.eval([
            fixture("child", app="A", parent_id="missing"),
            fixture("independent", app="A"),
            fixture("missing", app="B"),
        ])
        self.assertEqual([r["decision"] for r in rows], ["protected", "protected", "candidate"])
        self.assertIn("orphan_parent", rows[0]["reasons"])
        self.assertIn("app_graph_incomplete", rows[1]["reasons"])

    def test_invalid_parent_protects_app(self):
        for val in ("", 0, False, [], "a/b"):
            with self.subTest(value=val):
                rows = self.eval([
                    fixture("badparent", app="A", parent_id=val),
                    fixture("otherwise-safe", app="A"), fixture("safe", app="B"),
                ])
                self.assertEqual([r["decision"] for r in rows],
                                 ["protected", "protected", "candidate"])

    def test_self_cycle(self):
        rows = self.eval([fixture("self", parent_id="self")])
        self.assertIn("cycle", rows[0]["reasons"])
        self.assertEqual(rows[0]["decision"], "protected")

    def test_multi_node_cycle(self):
        rows = self.eval([
            fixture("A", parent_id="B"), fixture("B", parent_id="C"),
            fixture("C", parent_id="A"), fixture("child", parent_id="A"),
            fixture("free", app="other"),
        ])
        self.assertTrue(all(r["decision"] == "protected" for r in rows[:4]))
        self.assertTrue(all("cycle" in r["reasons"] for r in rows[:3]))
        self.assertIn("related:cycle", rows[3]["reasons"])
        self.assertEqual(rows[4]["decision"], "candidate")

    def test_ancestor_descendant_and_siblings_protected(self):
        for hazard in ({"state": "active"}, {"pinned": True}, {"pending": True},
                       {"open_pr": True}, {"dirty": True}, {"remote": True},
                       {"sync": True}, {"unknown": True}, {"state": "bad"},
                       {"observed_at": None},
                       {"last_activity": iso(NOW - timedelta(days=3))},
                       {"state": "archived"}):
            with self.subTest(hazard=hazard):
                rows = self.eval([
                    fixture("root"),
                    fixture("branch", parent_id="root", **hazard),
                    fixture("leaf", parent_id="branch"),
                    fixture("sibling", parent_id="root"),
                    fixture("isolated"),
                ])
                self.assertEqual(rows[-1]["decision"], "candidate")
                self.assertTrue(all(r["decision"] != "candidate" for r in rows[:4]))
                self.assertTrue(any(r.startswith("related:") for r in rows[0]["reasons"]))
                self.assertTrue(any(r.startswith("related:") for r in rows[2]["reasons"]))

    def test_all_safe_lineage_can_be_candidate_for_review(self):
        rows = self.eval([fixture("root"), fixture("child", parent_id="root")])
        self.assertTrue(all(r["decision"] == "candidate" for r in rows))
        self.assertTrue(all("advisory_only" in r["reasons"] for r in rows))

    def test_graph_iterative_large_chain(self):
        records = [fixture("n0", pending=True)]
        records.extend(fixture(f"n{i}", parent_id=f"n{i-1}") for i in range(1, 2300))
        rows = self.eval(records)
        self.assertTrue(all(r["decision"] == "protected" for r in rows))
        self.assertIn("related:flag:pending", rows[-1]["reasons"])

    def test_input_unchanged_order_and_deterministic(self):
        records = [fixture("a", dirty=True), fixture("b"), fixture("c", parent_id="a")]
        before = copy.deepcopy(records)
        first = self.eval(records)
        second = self.eval(records)
        self.assertEqual(records, before)
        self.assertEqual(first, second)
        self.assertEqual([r["id"] for r in first], ["a", "b", "c"])

    def test_evaluator_never_opens_files_or_network_or_subprocesses(self):
        with patch("builtins.open", side_effect=AssertionError("no file access")), \
             patch("pathlib.Path.open", side_effect=AssertionError("no path access")), \
             patch("socket.socket", side_effect=AssertionError("no socket")), \
             patch("subprocess.Popen", side_effect=AssertionError("no subprocess")):
            row = self.eval([fixture()])[0]
        self.assertEqual(row["decision"], "candidate")


if __name__ == "__main__":
    unittest.main()
