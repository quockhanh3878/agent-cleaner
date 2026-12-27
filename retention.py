"""Advisory retention evaluator for synthetic, caller-provided metadata only.

The evaluator does not scan, connect, open files, read transcripts or invoke an
application. It never deletes, archives, frees space, schedules or claims to
have observed a real state. A candidate is merely an item for human review.

Metadata schema (all keys required, no extra keys):
    app, id: opaque ASCII identifiers (1..128 chars; [A-Za-z0-9._:-]).
    parent_id: same-app opaque id or None for root (no cross-app graph links).
    last_activity, observed_at: aware RFC3339 timestamp strings. observed_at
        must be the timestamp when all supplied metadata was observed, not
        when a local file was scanned. Must be no older than 24 elapsed hours.
    state: "active", "inactive" or "archived".
    pinned, pending, open_pr, dirty, remote, sync, unknown: strict booleans.
        Unknown/missing values cannot be substituted by False.

days=0 is disabled by default; enabled values are exactly 30/60/90.
now must be supplied as an aware datetime for enabled evaluation. Age is
elapsed UTC time, not calendar dates or timezone-dependent days. Activity at
the cutoff is eligible to review, never automatically acted on.

One result per input, preserving order and using app/id/index identity. An
archived record is never a candidate and archive implies zero space freed.
Known graph relatives (ancestor/descendant/sibling via shared lineage) are
all protected when any member is unsafe, recent or archived. Corrupt/missing
links block the whole affected app; unscopable identities block the inventory.
This conservative rule accounts for potentially hidden dependencies. No
cross-app protection based on id alone. Output reasons are bounded static
codes (never raw input values). Unknown extra fields invalidate metadata
without inspecting their values. A snapshot cannot establish unseen
relationships or prove actual app state; even candidates require revalidation
and separate user confirmation outside this pure advisory function.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Any

RETENTION_DAYS = frozenset((30, 60, 90))
MAX_METADATA_AGE = timedelta(hours=24)
_FLAGS = ("pinned", "pending", "open_pr", "dirty", "remote", "sync", "unknown")
_REQUIRED_KEYS = frozenset(
    ("app", "id", "parent_id", "last_activity", "observed_at", "state", *_FLAGS)
)
_STATES = frozenset(("active", "inactive", "archived"))
_OPAQUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def _opaque(value: Any) -> str | None:
    if type(value) is str and _OPAQUE.fullmatch(value):
        return value
    return None


def _utc(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    try:
        if value.tzinfo is None or value.utcoffset() is None:
            return None
        return value.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError):
        return None


def _parse_timestamp(value: Any) -> datetime | None:
    # "-00:00" is an unknown offset per RFC3339; do not infer UTC.
    if type(value) is not str or not _TIMESTAMP.fullmatch(value) or value.endswith("-00:00"):
        return None
    try:
        return _utc(datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value))
    except (ValueError, TypeError, OverflowError):
        return None


def _iso(value: datetime | None) -> str | None:
    return value.isoformat().replace("+00:00", "Z") if value is not None else None


def _identity(record: Any) -> tuple[str | None, str | None]:
    if type(record) is not dict:
        return None, None
    return _opaque(record.get("app")), _opaque(record.get("id"))


def _result(
    record: Any, index: int, decision: str, reasons: list[str],
    activity: datetime | None = None, age_days: int | None = None,
    cutoff: datetime | None = None,
) -> dict:
    app, item_id = _identity(record)
    return {
        "app": app,
        "id": item_id,
        "index": index,
        "decision": decision,
        "reasons": reasons,
        "last_activity": _iso(activity),
        "age_days": age_days,
        "cutoff": _iso(cutoff),
        "space_freed_bytes": 0,
    }


def evaluate(
    records: list[dict], days: int = 0, now: datetime | None = None
) -> list[dict]:
    """Evaluate a synthetic metadata snapshot without any side effects.

    Invalid settings/now produce protected rows rather than candidates.
    A non-list input raises TypeError (there are no records to recommend).
    The result is advisory only; no operation is performed.
    """
    if type(records) is not list:
        raise TypeError("records must be a list")
    if type(days) is int and days == 0:
        return [_result(record, i, "disabled", ["retention_disabled"])
                for i, record in enumerate(records)]
    if type(days) is not int or days not in RETENTION_DAYS:
        return [_result(record, i, "protected", ["invalid_retention_days"])
                for i, record in enumerate(records)]
    clock = _utc(now)
    try:
        cutoff = clock - timedelta(days=days) if clock is not None else None
    except (ValueError, OverflowError):
        cutoff = None
    if clock is None or cutoff is None:
        return [_result(record, i, "protected", ["invalid_now"])
                for i, record in enumerate(records)]

    count = len(records)
    reasons: list[set[str]] = [set() for _ in records]
    activities: list[datetime | None] = [None] * count
    ages: list[int | None] = [None] * count
    states: list[str | None] = [None] * count
    identities = [_identity(record) for record in records]
    parents: list[str | None] = [None] * count
    graph: list[set[int]] = [set() for _ in records]
    by_key: dict[tuple[str, str], list[int]] = {}
    incomplete_apps: set[str] = set()
    unscopable = False

    for i, record in enumerate(records):
        why = reasons[i]
        app, item_id = identities[i]
        if app is None:
            unscopable = True
            why.add("invalid_app")
        if item_id is None:
            why.add("invalid_id")
            if app is not None:
                incomplete_apps.add(app)
        if app is not None and item_id is not None:
            by_key.setdefault((app, item_id), []).append(i)
        if type(record) is not dict:
            why.add("invalid_record")
            continue
        # Inspect field names only for unknown keys; never touch extra values.
        for key in _REQUIRED_KEYS.difference(record.keys()):
            why.add("missing_field:" + key)
        if not set(record.keys()).issubset(_REQUIRED_KEYS):
            why.add("unexpected_fields")

        if "parent_id" not in record:
            if app is not None:
                incomplete_apps.add(app)
        elif record["parent_id"] is not None:
            parent_id = _opaque(record["parent_id"])
            if parent_id is None:
                why.add("invalid_parent_id")
                if app is not None:
                    incomplete_apps.add(app)
            else:
                parents[i] = parent_id

        state = record.get("state")
        if type(state) is not str or state not in _STATES:
            why.add("invalid_state")
        else:
            states[i] = state
            if state == "active":
                why.add("state_active")
            elif state == "archived":
                why.add("state_archived")
        for flag in _FLAGS:
            value = record.get(flag)
            if type(value) is not bool:
                why.add("invalid_flag:" + flag)
            elif value:
                why.add("flag:" + flag)

        activity = _parse_timestamp(record.get("last_activity"))
        observed = _parse_timestamp(record.get("observed_at"))
        if activity is None:
            why.add("invalid_last_activity")
        else:
            activities[i] = activity
            if activity > clock:
                why.add("future_last_activity")
            else:
                ages[i] = (clock - activity).days
                if activity > cutoff:
                    why.add("age_below_threshold")
        if observed is None:
            why.add("invalid_observed_at")
        elif observed > clock:
            why.add("future_observed_at")
        elif clock - observed > MAX_METADATA_AGE:
            why.add("stale_metadata")
        if activity is not None and observed is not None and activity > observed:
            why.add("activity_after_observation")

    def connect(left: int, right: int) -> None:
        graph[left].add(right)
        graph[right].add(left)

    # Duplicate key = corrupt in that application only. Link duplicates to
    # each other and all known relations without quadratic edge growth.
    for group in by_key.values():
        if len(group) > 1:
            incomplete_apps.add(identities[group[0]][0])
            for i in group:
                reasons[i].add("duplicate_id")
                connect(group[0], i)

    parent_indices: dict[int, int] = {}
    for i, parent_id in enumerate(parents):
        app, _ = identities[i]
        if app is None or parent_id is None:
            continue
        parent_group = by_key.get((app, parent_id))
        if not parent_group:
            reasons[i].add("orphan_parent")
            incomplete_apps.add(app)
        else:
            p = parent_group[0]
            parent_indices[i] = p
            connect(i, p)

    # Identify cycles iteratively. Parent edges are functional (one edge
    # per row); duplicate-key ambiguity already protects connected nodes.
    visited: set[int] = set()
    for start in range(count):
        if start in visited:
            continue
        path: list[int] = []
        position: dict[int, int] = {}
        current: int | None = start
        while current is not None and current not in visited and current not in position:
            position[current] = len(path)
            path.append(current)
            current = parent_indices.get(current)
        if current is not None and current in position:
            for i in path[position[current]:]:
                reasons[i].add("cycle")
                app = identities[i][0]
                if app is not None:
                    incomplete_apps.add(app)
        visited.update(path)

    # Unscopable identity can hide a dependency anywhere; an incomplete
    # graph with a known app can hide dependencies only within that app.
    for i, (app, _) in enumerate(identities):
        if unscopable:
            reasons[i].add("inventory_identity_incomplete")
        if app in incomplete_apps:
            reasons[i].add("app_graph_incomplete")

    # Protect the whole connected lineage. A young inactive child or an
    # archived member is not safe to treat as independent of its ancestors.
    handled: set[int] = set()
    for start in range(count):
        if start in handled:
            continue
        component: list[int] = []
        pending = [start]
        handled.add(start)
        while pending:
            node = pending.pop()
            component.append(node)
            for adjacent in graph[node]:
                if adjacent not in handled:
                    handled.add(adjacent)
                    pending.append(adjacent)
        combined: set[str] = set()
        for i in component:
            combined.update(reasons[i])
        if not combined or len(component) == 1:
            continue
        for i in component:
            # Give context for every other blocking condition, but keep
            # reason tokens bounded by static schema, not user IDs or data.
            inherited = combined.difference(reasons[i])
            reasons[i].update("related:" + why for why in inherited)

    results: list[dict] = []
    for i, record in enumerate(records):
        why = reasons[i]
        if not why and states[i] == "inactive":
            decision = "candidate"
            reason_list = ["inactive_at_or_before_cutoff", "advisory_only"]
        elif states[i] == "archived" and why <= {"state_archived", "age_below_threshold"}:
            decision = "archived"
            reason_list = ["state_archived", "archive_does_not_establish_freed_space"]
        else:
            decision = "protected"
            reason_list = sorted(why or {"unknown_state"})
            if states[i] == "archived":
                reason_list.append("archive_does_not_establish_freed_space")
        results.append(_result(record, i, decision, reason_list, activities[i], ages[i], cutoff))
    return results
