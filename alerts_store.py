"""Persistent storage for email alert subscriptions and sent-alert deduplication.

Uses Turso (libSQL) over HTTPS (/v2/pipeline) when TURSO_DATABASE_URL and
TURSO_AUTH_TOKEN are configured — ideal for Render Free's ephemeral disk with
zero extra Python dependencies beyond httpx. Falls back to local SQLite
(ALERTS_SQLITE_PATH, default ./alerts.db) for local dev and self-hosted volumes.
"""

from datetime import datetime, timedelta, timezone
import json
import logging
import os
import secrets
import sqlite3
from typing import Any, Optional
import uuid

import httpx

logger = logging.getLogger("custom_access")

TURSO_DATABASE_URL = os.environ.get("TURSO_DATABASE_URL", "").strip()
TURSO_AUTH_TOKEN = os.environ.get("TURSO_AUTH_TOKEN", "").strip()
ALERTS_SQLITE_PATH = os.environ.get("ALERTS_SQLITE_PATH", "alerts.db").strip() or "alerts.db"

USE_TURSO = bool(TURSO_DATABASE_URL and TURSO_AUTH_TOKEN)

VALID_FREQUENCIES = ("daily", "weekly", "monthly")
DEFAULT_FREQUENCY = "weekly"


def normalize_frequency(val: Optional[str]) -> str:
    cleaned = (val or "").strip().lower()
    return cleaned if cleaned in VALID_FREQUENCIES else DEFAULT_FREQUENCY


SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS subscribers (
        id TEXT PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        items_json TEXT NOT NULL,
        thresholds_json TEXT NOT NULL,
        frequency TEXT NOT NULL DEFAULT 'weekly',
        verified INTEGER NOT NULL DEFAULT 0,
        verify_token TEXT,
        manage_token TEXT UNIQUE NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sent_alerts (
        subscriber_id TEXT NOT NULL,
        product TEXT NOT NULL,
        version TEXT NOT NULL,
        threshold_days INTEGER NOT NULL,
        target_date TEXT NOT NULL,
        sent_at TEXT NOT NULL,
        PRIMARY KEY (subscriber_id, product, version, threshold_days, target_date)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS webhook_subscriptions (
        id TEXT PRIMARY KEY,
        channel_type TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        webhook_url TEXT UNIQUE NOT NULL,
        items_json TEXT NOT NULL,
        thresholds_json TEXT NOT NULL,
        frequency TEXT NOT NULL DEFAULT 'weekly',
        manage_token TEXT UNIQUE NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sent_webhook_alerts (
        webhook_id TEXT NOT NULL,
        product TEXT NOT NULL,
        version TEXT NOT NULL,
        threshold_days INTEGER NOT NULL,
        target_date TEXT NOT NULL,
        sent_at TEXT NOT NULL,
        PRIMARY KEY (webhook_id, product, version, threshold_days, target_date)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS admin_magic_tokens (
        token_hash TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS admin_email_log (
        id TEXT PRIMARY KEY,
        recipients_json TEXT NOT NULL,
        recipient_count INTEGER NOT NULL,
        sent_count INTEGER NOT NULL,
        failed_count INTEGER NOT NULL,
        subject TEXT NOT NULL,
        body_preview TEXT NOT NULL,
        target_mode TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_subscribers_verify_token ON subscribers (verify_token)",
    "CREATE INDEX IF NOT EXISTS idx_subscribers_manage_token ON subscribers (manage_token)",
    "CREATE INDEX IF NOT EXISTS idx_webhooks_manage_token ON webhook_subscriptions (manage_token)",
    "CREATE INDEX IF NOT EXISTS idx_admin_magic_expires ON admin_magic_tokens (expires_at)",
]

_schema_initialized = False


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _turso_http_url() -> str:
    url = TURSO_DATABASE_URL
    if url.startswith("libsql://"):
        url = "https://" + url[len("libsql://"):]
    elif not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    return url.rstrip("/") + "/v2/pipeline"


def _encode_turso_arg(value: Any) -> dict:
    if value is None:
        return {"type": "null"}
    if isinstance(value, bool):
        return {"type": "integer", "value": "1" if value else "0"}
    if isinstance(value, int):
        return {"type": "integer", "value": str(value)}
    if isinstance(value, float):
        return {"type": "float", "value": value}
    return {"type": "text", "value": str(value)}


def _decode_turso_cell(cell: dict) -> Any:
    ctype = cell.get("type")
    if ctype == "null":
        return None
    val = cell.get("value")
    if ctype == "integer":
        return int(val) if val is not None else None
    if ctype == "float":
        return float(val) if val is not None else None
    return val


async def _turso_pipeline(statements: list[tuple[str, list[Any]]]) -> list[list[dict]]:
    requests_body: list[dict] = []
    for sql, args in statements:
        stmt: dict[str, Any] = {"sql": sql}
        if args:
            stmt["args"] = [_encode_turso_arg(a) for a in args]
        requests_body.append({"type": "execute", "stmt": stmt})
    requests_body.append({"type": "close"})

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            _turso_http_url(),
            headers={
                "Authorization": f"Bearer {TURSO_AUTH_TOKEN}",
                "Content-Type": "application/json",
            },
            json={"requests": requests_body},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"Turso HTTP {resp.status_code}: {resp.text[:250]}")
        data = resp.json()

    outputs: list[list[dict]] = []
    for idx, res in enumerate(data.get("results", [])[: len(statements)]):
        if res.get("type") == "error":
            err = res.get("error", {}).get("message", "unknown error")
            raise RuntimeError(f"Turso SQL error on statement {idx}: {err}")
        result = res.get("response", {}).get("result", {})
        cols = [c.get("name", f"col_{i}") for i, c in enumerate(result.get("cols", []))]
        rows = []
        for raw_row in result.get("rows", []):
            rows.append({cols[i]: _decode_turso_cell(cell) for i, cell in enumerate(raw_row)})
        outputs.append(rows)
    return outputs


def _sqlite_pipeline(statements: list[tuple[str, list[Any]]]) -> list[list[dict]]:
    parent = os.path.dirname(ALERTS_SQLITE_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(ALERTS_SQLITE_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        outputs: list[list[dict]] = []
        with conn:
            for sql, args in statements:
                cur = conn.execute(sql, args)
                if cur.description:
                    outputs.append([dict(row) for row in cur.fetchall()])
                else:
                    outputs.append([])
        return outputs
    finally:
        conn.close()


async def _run_statements(statements: list[tuple[str, list[Any]]]) -> list[list[dict]]:
    if USE_TURSO:
        return await _turso_pipeline(statements)
    return _sqlite_pipeline(statements)


async def ensure_schema() -> None:
    global _schema_initialized
    if _schema_initialized:
        return
    await _run_statements([(sql.strip(), []) for sql in SCHEMA_STATEMENTS])

    # Safe additive migration for databases created before the `frequency` column existed
    pragma_results = await _run_statements(
        [
            ("PRAGMA table_info(subscribers)", []),
            ("PRAGMA table_info(webhook_subscriptions)", []),
        ]
    )
    migrations: list[tuple[str, list[Any]]] = []
    sub_cols = {r.get("name") for r in pragma_results[0]}
    if "frequency" not in sub_cols:
        migrations.append(
            ("ALTER TABLE subscribers ADD COLUMN frequency TEXT NOT NULL DEFAULT 'weekly'", [])
        )
    wh_cols = {r.get("name") for r in pragma_results[1]}
    if "frequency" not in wh_cols:
        migrations.append(
            ("ALTER TABLE webhook_subscriptions ADD COLUMN frequency TEXT NOT NULL DEFAULT 'weekly'", [])
        )
    if migrations:
        await _run_statements(migrations)
        logger.info(f"Migrated alerts schema ({len(migrations)} column(s) added)")

    _schema_initialized = True
    backend = "Turso" if USE_TURSO else f"SQLite ({ALERTS_SQLITE_PATH})"
    logger.info(f"Alerts store initialized using {backend}")


def store_backend_name() -> str:
    return "turso" if USE_TURSO else "sqlite"


def _row_to_subscriber(row: dict) -> dict:
    try:
        items = json.loads(row.get("items_json") or "[]")
    except json.JSONDecodeError:
        items = []
    try:
        thresholds = json.loads(row.get("thresholds_json") or "[120, 90, 60, 30]")
    except json.JSONDecodeError:
        thresholds = [120, 90, 60, 30]
    return {
        "id": row["id"],
        "email": row["email"],
        "items": items,
        "thresholds": thresholds,
        "frequency": normalize_frequency(row.get("frequency")),
        "verified": bool(row.get("verified")),
        "verify_token": row.get("verify_token"),
        "manage_token": row["manage_token"],
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


async def upsert_subscription(
    email: str,
    items: list[dict],
    thresholds: list[int],
    frequency: str = DEFAULT_FREQUENCY,
) -> tuple[dict, bool]:
    """Create or update a subscription for `email`.

    Returns `(subscriber_dict, needs_verification)`. If the email is already
    verified, we preserve verified=1 and return `needs_verification=False` so
    unauthenticated callers cannot silently overwrite preferences.
    """
    await ensure_schema()
    norm_email = email.strip().lower()
    items_json = json.dumps(items, separators=(",", ":"))
    clean_thresholds = sorted(set(int(t) for t in thresholds), reverse=True)
    thresholds_json = json.dumps(clean_thresholds)
    clean_freq = normalize_frequency(frequency)
    now = _now_iso()

    existing_rows = (
        await _run_statements([("SELECT * FROM subscribers WHERE email = ?", [norm_email])])
    )[0]

    if existing_rows:
        existing = _row_to_subscriber(existing_rows[0])
        if existing["verified"]:
            return existing, False

        verify_token = secrets.token_urlsafe(24)
        await _run_statements(
            [
                (
                    """
                    UPDATE subscribers
                    SET items_json = ?, thresholds_json = ?, frequency = ?, verify_token = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    [items_json, thresholds_json, clean_freq, verify_token, now, existing["id"]],
                )
            ]
        )
        existing["items"] = items
        existing["thresholds"] = clean_thresholds
        existing["frequency"] = clean_freq
        existing["verify_token"] = verify_token
        existing["updated_at"] = now
        return existing, True

    sub_id = str(uuid.uuid4())
    verify_token = secrets.token_urlsafe(24)
    manage_token = secrets.token_urlsafe(24)
    await _run_statements(
        [
            (
                """
                INSERT INTO subscribers (
                    id, email, items_json, thresholds_json, frequency,
                    verified, verify_token, manage_token, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                """,
                [
                    sub_id,
                    norm_email,
                    items_json,
                    thresholds_json,
                    clean_freq,
                    verify_token,
                    manage_token,
                    now,
                    now,
                ],
            )
        ]
    )
    return (
        {
            "id": sub_id,
            "email": norm_email,
            "items": items,
            "thresholds": clean_thresholds,
            "frequency": clean_freq,
            "verified": False,
            "verify_token": verify_token,
            "manage_token": manage_token,
            "created_at": now,
            "updated_at": now,
        },
        True,
    )


async def verify_subscription(token: str) -> Optional[dict]:
    await ensure_schema()
    if not token:
        return None
    rows = (
        await _run_statements([("SELECT * FROM subscribers WHERE verify_token = ?", [token])])
    )[0]
    if not rows:
        return None
    sub = _row_to_subscriber(rows[0])
    now = _now_iso()
    await _run_statements(
        [
            (
                "UPDATE subscribers SET verified = 1, verify_token = NULL, updated_at = ? WHERE id = ?",
                [now, sub["id"]],
            )
        ]
    )
    sub["verified"] = True
    sub["verify_token"] = None
    sub["updated_at"] = now
    return sub


async def get_by_manage_token(token: str) -> Optional[dict]:
    await ensure_schema()
    if not token:
        return None
    rows = (
        await _run_statements([("SELECT * FROM subscribers WHERE manage_token = ?", [token])])
    )[0]
    return _row_to_subscriber(rows[0]) if rows else None


async def update_by_manage_token(
    token: str,
    items: list[dict],
    thresholds: list[int],
    frequency: Optional[str] = None,
) -> Optional[dict]:
    await ensure_schema()
    sub = await get_by_manage_token(token)
    if not sub:
        return None
    items_json = json.dumps(items, separators=(",", ":"))
    clean_thresholds = sorted(set(int(t) for t in thresholds), reverse=True)
    thresholds_json = json.dumps(clean_thresholds)
    clean_freq = normalize_frequency(frequency if frequency is not None else sub.get("frequency"))
    now = _now_iso()
    await _run_statements(
        [
            (
                "UPDATE subscribers SET items_json = ?, thresholds_json = ?, frequency = ?, updated_at = ? WHERE id = ?",
                [items_json, thresholds_json, clean_freq, now, sub["id"]],
            )
        ]
    )
    sub["items"] = items
    sub["thresholds"] = clean_thresholds
    sub["frequency"] = clean_freq
    sub["updated_at"] = now
    return sub


async def delete_by_manage_token(token: str) -> bool:
    await ensure_schema()
    sub = await get_by_manage_token(token)
    if not sub:
        return False
    await _run_statements(
        [
            ("DELETE FROM sent_alerts WHERE subscriber_id = ?", [sub["id"]]),
            ("DELETE FROM subscribers WHERE id = ?", [sub["id"]]),
        ]
    )
    return True


async def list_verified_subscribers() -> list[dict]:
    await ensure_schema()
    rows = (
        await _run_statements([("SELECT * FROM subscribers WHERE verified = 1", [])])
    )[0]
    return [_row_to_subscriber(r) for r in rows]


async def get_sent_alert_keys(subscriber_id: str) -> set[tuple[str, str, int, str]]:
    await ensure_schema()
    rows = (
        await _run_statements(
            [
                (
                    "SELECT product, version, threshold_days, target_date FROM sent_alerts WHERE subscriber_id = ?",
                    [subscriber_id],
                )
            ]
        )
    )[0]
    return {
        (r["product"], r["version"], int(r["threshold_days"]), r["target_date"])
        for r in rows
    }


async def record_sent_alerts(
    subscriber_id: str, alerts: list[tuple[str, str, int, str]]
) -> None:
    if not alerts:
        return
    await ensure_schema()
    now = _now_iso()
    stmts = [
        (
            """
            INSERT OR IGNORE INTO sent_alerts
                (subscriber_id, product, version, threshold_days, target_date, sent_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [subscriber_id, product, version, int(threshold_days), target_date, now],
        )
        for product, version, threshold_days, target_date in alerts
    ]
    await _run_statements(stmts)


def _row_to_webhook(row: dict) -> dict:
    try:
        items = json.loads(row.get("items_json") or "[]")
    except json.JSONDecodeError:
        items = []
    try:
        thresholds = json.loads(row.get("thresholds_json") or "[120, 90, 60, 30]")
    except json.JSONDecodeError:
        thresholds = [120, 90, 60, 30]
    return {
        "id": row["id"],
        "channel_type": row["channel_type"],
        "label": row.get("label") or "",
        "webhook_url": row["webhook_url"],
        "items": items,
        "thresholds": thresholds,
        "frequency": normalize_frequency(row.get("frequency")),
        "manage_token": row["manage_token"],
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


async def upsert_webhook_subscription(
    channel_type: str,
    webhook_url: str,
    items: list[dict],
    thresholds: list[int],
    label: str = "",
    frequency: str = DEFAULT_FREQUENCY,
) -> tuple[dict, bool]:
    """Create or update a webhook subscription. Returns `(webhook_dict, created)`."""
    await ensure_schema()
    clean_url = webhook_url.strip()
    clean_label = (label or "").strip()[:80]
    items_json = json.dumps(items, separators=(",", ":"))
    clean_thresholds = sorted(set(int(t) for t in thresholds), reverse=True)
    thresholds_json = json.dumps(clean_thresholds)
    clean_freq = normalize_frequency(frequency)
    now = _now_iso()

    existing_rows = (
        await _run_statements(
            [("SELECT * FROM webhook_subscriptions WHERE webhook_url = ?", [clean_url])]
        )
    )[0]
    if existing_rows:
        existing = _row_to_webhook(existing_rows[0])
        await _run_statements(
            [
                (
                    """
                    UPDATE webhook_subscriptions
                    SET channel_type = ?, label = ?, items_json = ?, thresholds_json = ?, frequency = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    [channel_type, clean_label or existing["label"], items_json, thresholds_json, clean_freq, now, existing["id"]],
                )
            ]
        )
        existing["channel_type"] = channel_type
        existing["label"] = clean_label or existing["label"]
        existing["items"] = items
        existing["thresholds"] = clean_thresholds
        existing["frequency"] = clean_freq
        existing["updated_at"] = now
        return existing, False

    sub_id = str(uuid.uuid4())
    manage_token = secrets.token_urlsafe(24)
    await _run_statements(
        [
            (
                """
                INSERT INTO webhook_subscriptions (
                    id, channel_type, label, webhook_url, items_json,
                    thresholds_json, frequency, manage_token, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    sub_id,
                    channel_type,
                    clean_label,
                    clean_url,
                    items_json,
                    thresholds_json,
                    clean_freq,
                    manage_token,
                    now,
                    now,
                ],
            )
        ]
    )
    return (
        {
            "id": sub_id,
            "channel_type": channel_type,
            "label": clean_label,
            "webhook_url": clean_url,
            "items": items,
            "thresholds": clean_thresholds,
            "frequency": clean_freq,
            "manage_token": manage_token,
            "created_at": now,
            "updated_at": now,
        },
        True,
    )


async def get_webhook_by_manage_token(token: str) -> Optional[dict]:
    await ensure_schema()
    if not token:
        return None
    rows = (
        await _run_statements(
            [("SELECT * FROM webhook_subscriptions WHERE manage_token = ?", [token])]
        )
    )[0]
    return _row_to_webhook(rows[0]) if rows else None


async def update_webhook_by_manage_token(
    token: str,
    items: list[dict],
    thresholds: list[int],
    frequency: Optional[str] = None,
) -> Optional[dict]:
    await ensure_schema()
    sub = await get_webhook_by_manage_token(token)
    if not sub:
        return None
    items_json = json.dumps(items, separators=(",", ":"))
    clean_thresholds = sorted(set(int(t) for t in thresholds), reverse=True)
    thresholds_json = json.dumps(clean_thresholds)
    clean_freq = normalize_frequency(frequency if frequency is not None else sub.get("frequency"))
    now = _now_iso()
    await _run_statements(
        [
            (
                "UPDATE webhook_subscriptions SET items_json = ?, thresholds_json = ?, frequency = ?, updated_at = ? WHERE id = ?",
                [items_json, thresholds_json, clean_freq, now, sub["id"]],
            )
        ]
    )
    sub["items"] = items
    sub["thresholds"] = clean_thresholds
    sub["frequency"] = clean_freq
    sub["updated_at"] = now
    return sub


async def delete_webhook_by_manage_token(token: str) -> bool:
    await ensure_schema()
    sub = await get_webhook_by_manage_token(token)
    if not sub:
        return False
    await _run_statements(
        [
            ("DELETE FROM sent_webhook_alerts WHERE webhook_id = ?", [sub["id"]]),
            ("DELETE FROM webhook_subscriptions WHERE id = ?", [sub["id"]]),
        ]
    )
    return True


async def list_webhook_subscriptions() -> list[dict]:
    await ensure_schema()
    rows = (
        await _run_statements([("SELECT * FROM webhook_subscriptions", [])])
    )[0]
    return [_row_to_webhook(r) for r in rows]


async def get_sent_webhook_alert_keys(webhook_id: str) -> set[tuple[str, str, int, str]]:
    await ensure_schema()
    rows = (
        await _run_statements(
            [
                (
                    "SELECT product, version, threshold_days, target_date FROM sent_webhook_alerts WHERE webhook_id = ?",
                    [webhook_id],
                )
            ]
        )
    )[0]
    return {
        (r["product"], r["version"], int(r["threshold_days"]), r["target_date"])
        for r in rows
    }


async def record_sent_webhook_alerts(
    webhook_id: str, alerts: list[tuple[str, str, int, str]]
) -> None:
    if not alerts:
        return
    await ensure_schema()
    now = _now_iso()
    stmts = [
        (
            """
            INSERT OR IGNORE INTO sent_webhook_alerts
                (webhook_id, product, version, threshold_days, target_date, sent_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [webhook_id, product, version, int(threshold_days), target_date, now],
        )
        for product, version, threshold_days, target_date in alerts
    ]
    await _run_statements(stmts)


# ---------------------------------------------------------------------------
# Admin helpers (subscribers, webhooks, alert history, magic links, audit log)
# ---------------------------------------------------------------------------


async def list_all_subscribers() -> list[dict]:
    await ensure_schema()
    rows = (
        await _run_statements(
            [("SELECT * FROM subscribers ORDER BY created_at DESC", [])]
        )
    )[0]
    return [_row_to_subscriber(r) for r in rows]


async def get_subscriber_by_id(sub_id: str) -> Optional[dict]:
    await ensure_schema()
    rows = (
        await _run_statements([("SELECT * FROM subscribers WHERE id = ?", [sub_id])])
    )[0]
    return _row_to_subscriber(rows[0]) if rows else None


async def count_sent_alerts_by_subscriber() -> dict[str, dict[str, int]]:
    await ensure_schema()
    rows = (
        await _run_statements(
            [
                (
                    """
                    SELECT subscriber_id,
                           COUNT(DISTINCT sent_at) AS emails,
                           COUNT(*) AS milestones
                    FROM sent_alerts
                    GROUP BY subscriber_id
                    """,
                    [],
                )
            ]
        )
    )[0]
    return {
        r["subscriber_id"]: {
            "emails": int(r.get("emails") or 0),
            "milestones": int(r.get("milestones") or 0),
        }
        for r in rows
    }


async def count_sent_alerts_by_webhook() -> dict[str, dict[str, int]]:
    await ensure_schema()
    rows = (
        await _run_statements(
            [
                (
                    """
                    SELECT webhook_id,
                           COUNT(DISTINCT sent_at) AS deliveries,
                           COUNT(*) AS milestones
                    FROM sent_webhook_alerts
                    GROUP BY webhook_id
                    """,
                    [],
                )
            ]
        )
    )[0]
    return {
        r["webhook_id"]: {
            "deliveries": int(r.get("deliveries") or 0),
            "milestones": int(r.get("milestones") or 0),
        }
        for r in rows
    }


async def admin_create_subscriber(
    email: str,
    items: list[dict],
    thresholds: list[int],
    frequency: str = DEFAULT_FREQUENCY,
    verified: bool = True,
) -> tuple[dict, bool]:
    """Create or update a subscriber from the admin panel (can pre-verify directly)."""
    await ensure_schema()
    clean_email = email.strip().lower()
    items_json = json.dumps(items, separators=(",", ":"))
    clean_thresholds = sorted(set(int(t) for t in thresholds), reverse=True)
    thresholds_json = json.dumps(clean_thresholds)
    clean_freq = normalize_frequency(frequency)
    verified_int = 1 if verified else 0
    now = _now_iso()

    existing_rows = (
        await _run_statements([("SELECT * FROM subscribers WHERE email = ?", [clean_email])])
    )[0]
    if existing_rows:
        existing = _row_to_subscriber(existing_rows[0])
        verify_token = None if verified else (existing.get("verify_token") or secrets.token_urlsafe(24))
        await _run_statements(
            [
                (
                    """
                    UPDATE subscribers
                    SET items_json = ?, thresholds_json = ?, frequency = ?, verified = ?, verify_token = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    [items_json, thresholds_json, clean_freq, verified_int, verify_token, now, existing["id"]],
                )
            ]
        )
        existing["items"] = items
        existing["thresholds"] = clean_thresholds
        existing["frequency"] = clean_freq
        existing["verified"] = bool(verified)
        existing["verify_token"] = verify_token
        existing["updated_at"] = now
        return existing, False

    sub_id = str(uuid.uuid4())
    verify_token = None if verified else secrets.token_urlsafe(24)
    manage_token = secrets.token_urlsafe(24)
    await _run_statements(
        [
            (
                """
                INSERT INTO subscribers (
                    id, email, items_json, thresholds_json, frequency, verified,
                    verify_token, manage_token, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    sub_id,
                    clean_email,
                    items_json,
                    thresholds_json,
                    clean_freq,
                    verified_int,
                    verify_token,
                    manage_token,
                    now,
                    now,
                ],
            )
        ]
    )
    return (
        {
            "id": sub_id,
            "email": clean_email,
            "items": items,
            "thresholds": clean_thresholds,
            "frequency": clean_freq,
            "verified": bool(verified),
            "verify_token": verify_token,
            "manage_token": manage_token,
            "created_at": now,
            "updated_at": now,
        },
        True,
    )


async def admin_update_subscriber(
    sub_id: str,
    *,
    items: Optional[list[dict]] = None,
    thresholds: Optional[list[int]] = None,
    frequency: Optional[str] = None,
    verified: Optional[bool] = None,
) -> Optional[dict]:
    await ensure_schema()
    sub = await get_subscriber_by_id(sub_id)
    if not sub:
        return None
    new_items = sub["items"] if items is None else items
    new_thresholds = (
        sub["thresholds"]
        if thresholds is None
        else sorted(set(int(t) for t in thresholds), reverse=True)
    )
    new_freq = normalize_frequency(sub["frequency"] if frequency is None else frequency)
    new_verified = sub["verified"] if verified is None else bool(verified)
    verify_token = None if new_verified else (sub.get("verify_token") or secrets.token_urlsafe(24))
    now = _now_iso()
    await _run_statements(
        [
            (
                """
                UPDATE subscribers
                SET items_json = ?, thresholds_json = ?, frequency = ?, verified = ?, verify_token = ?, updated_at = ?
                WHERE id = ?
                """,
                [
                    json.dumps(new_items, separators=(",", ":")),
                    json.dumps(new_thresholds),
                    new_freq,
                    1 if new_verified else 0,
                    verify_token,
                    now,
                    sub_id,
                ],
            )
        ]
    )
    sub["items"] = new_items
    sub["thresholds"] = new_thresholds
    sub["frequency"] = new_freq
    sub["verified"] = new_verified
    sub["verify_token"] = verify_token
    sub["updated_at"] = now
    return sub


async def admin_delete_subscriber(sub_id: str) -> bool:
    await ensure_schema()
    sub = await get_subscriber_by_id(sub_id)
    if not sub:
        return False
    await _run_statements(
        [
            ("DELETE FROM sent_alerts WHERE subscriber_id = ?", [sub_id]),
            ("DELETE FROM subscribers WHERE id = ?", [sub_id]),
        ]
    )
    return True


async def clear_sent_alerts_for_subscriber(sub_id: str) -> int:
    await ensure_schema()
    rows = (
        await _run_statements(
            [("SELECT COUNT(*) AS cnt FROM sent_alerts WHERE subscriber_id = ?", [sub_id])]
        )
    )[0]
    count = int(rows[0]["cnt"] or 0) if rows else 0
    await _run_statements([("DELETE FROM sent_alerts WHERE subscriber_id = ?", [sub_id])])
    return count


async def get_webhook_by_id(wh_id: str) -> Optional[dict]:
    await ensure_schema()
    rows = (
        await _run_statements([("SELECT * FROM webhook_subscriptions WHERE id = ?", [wh_id])])
    )[0]
    return _row_to_webhook(rows[0]) if rows else None


async def admin_update_webhook(
    wh_id: str,
    *,
    label: Optional[str] = None,
    items: Optional[list[dict]] = None,
    thresholds: Optional[list[int]] = None,
    frequency: Optional[str] = None,
) -> Optional[dict]:
    await ensure_schema()
    wh = await get_webhook_by_id(wh_id)
    if not wh:
        return None
    new_label = wh["label"] if label is None else (label or "").strip()[:80]
    new_items = wh["items"] if items is None else items
    new_thresholds = (
        wh["thresholds"]
        if thresholds is None
        else sorted(set(int(t) for t in thresholds), reverse=True)
    )
    new_freq = normalize_frequency(wh["frequency"] if frequency is None else frequency)
    now = _now_iso()
    await _run_statements(
        [
            (
                """
                UPDATE webhook_subscriptions
                SET label = ?, items_json = ?, thresholds_json = ?, frequency = ?, updated_at = ?
                WHERE id = ?
                """,
                [
                    new_label,
                    json.dumps(new_items, separators=(",", ":")),
                    json.dumps(new_thresholds),
                    new_freq,
                    now,
                    wh_id,
                ],
            )
        ]
    )
    wh["label"] = new_label
    wh["items"] = new_items
    wh["thresholds"] = new_thresholds
    wh["frequency"] = new_freq
    wh["updated_at"] = now
    return wh


async def admin_delete_webhook(wh_id: str) -> bool:
    await ensure_schema()
    wh = await get_webhook_by_id(wh_id)
    if not wh:
        return False
    await _run_statements(
        [
            ("DELETE FROM sent_webhook_alerts WHERE webhook_id = ?", [wh_id]),
            ("DELETE FROM webhook_subscriptions WHERE id = ?", [wh_id]),
        ]
    )
    return True


async def clear_sent_webhook_alerts(wh_id: str) -> int:
    await ensure_schema()
    rows = (
        await _run_statements(
            [("SELECT COUNT(*) AS cnt FROM sent_webhook_alerts WHERE webhook_id = ?", [wh_id])]
        )
    )[0]
    count = int(rows[0]["cnt"] or 0) if rows else 0
    await _run_statements([("DELETE FROM sent_webhook_alerts WHERE webhook_id = ?", [wh_id])])
    return count


async def list_recent_sent_alerts(limit: int = 200) -> list[dict]:
    await ensure_schema()
    safe_limit = max(1, min(int(limit), 500))
    rows = (
        await _run_statements(
            [
                (
                    """
                    SELECT sa.subscriber_id, COALESCE(s.email, '(deleted)') AS email,
                           sa.product, sa.version, sa.threshold_days, sa.target_date, sa.sent_at
                    FROM sent_alerts sa
                    LEFT JOIN subscribers s ON s.id = sa.subscriber_id
                    ORDER BY sa.sent_at DESC
                    LIMIT ?
                    """,
                    [safe_limit],
                )
            ]
        )
    )[0]
    return [
        {
            "subscriber_id": r["subscriber_id"],
            "email": r["email"],
            "product": r["product"],
            "version": r["version"],
            "threshold_days": int(r["threshold_days"]),
            "target_date": r["target_date"],
            "sent_at": r["sent_at"],
        }
        for r in rows
    ]


async def delete_sent_alert_row(
    subscriber_id: str, product: str, version: str, threshold_days: int, target_date: str
) -> None:
    await ensure_schema()
    await _run_statements(
        [
            (
                """
                DELETE FROM sent_alerts
                WHERE subscriber_id = ? AND product = ? AND version = ? AND threshold_days = ? AND target_date = ?
                """,
                [subscriber_id, product, version, int(threshold_days), target_date],
            )
        ]
    )


async def list_recent_sent_webhook_alerts(limit: int = 200) -> list[dict]:
    await ensure_schema()
    safe_limit = max(1, min(int(limit), 500))
    rows = (
        await _run_statements(
            [
                (
                    """
                    SELECT swa.webhook_id, COALESCE(w.channel_type, 'unknown') AS channel_type,
                           COALESCE(w.label, '') AS label,
                           swa.product, swa.version, swa.threshold_days, swa.target_date, swa.sent_at
                    FROM sent_webhook_alerts swa
                    LEFT JOIN webhook_subscriptions w ON w.id = swa.webhook_id
                    ORDER BY swa.sent_at DESC
                    LIMIT ?
                    """,
                    [safe_limit],
                )
            ]
        )
    )[0]
    return [
        {
            "webhook_id": r["webhook_id"],
            "channel_type": r["channel_type"],
            "label": r["label"],
            "product": r["product"],
            "version": r["version"],
            "threshold_days": int(r["threshold_days"]),
            "target_date": r["target_date"],
            "sent_at": r["sent_at"],
        }
        for r in rows
    ]


async def delete_sent_webhook_alert_row(
    webhook_id: str, product: str, version: str, threshold_days: int, target_date: str
) -> None:
    await ensure_schema()
    await _run_statements(
        [
            (
                """
                DELETE FROM sent_webhook_alerts
                WHERE webhook_id = ? AND product = ? AND version = ? AND threshold_days = ? AND target_date = ?
                """,
                [webhook_id, product, version, int(threshold_days), target_date],
            )
        ]
    )


async def create_admin_magic_token(token_hash: str, email: str, expires_at: str) -> None:
    await ensure_schema()
    now = _now_iso()
    await _run_statements(
        [
            ("DELETE FROM admin_magic_tokens WHERE expires_at < ? OR used = 1", [now]),
            (
                """
                INSERT INTO admin_magic_tokens (token_hash, email, expires_at, used, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                [token_hash, email.strip().lower(), expires_at, now],
            ),
        ]
    )


async def consume_admin_magic_token(token_hash: str) -> Optional[dict]:
    await ensure_schema()
    now = _now_iso()
    rows = (
        await _run_statements(
            [
                (
                    "SELECT * FROM admin_magic_tokens WHERE token_hash = ? AND used = 0 AND expires_at >= ?",
                    [token_hash, now],
                )
            ]
        )
    )[0]
    if not rows:
        return None
    row = rows[0]
    await _run_statements(
        [("UPDATE admin_magic_tokens SET used = 1 WHERE token_hash = ?", [token_hash])]
    )
    return {
        "email": row["email"],
        "expires_at": row["expires_at"],
        "created_at": row["created_at"],
    }


async def record_admin_email_log(
    *,
    recipients: list[str],
    sent_count: int,
    failed_count: int,
    subject: str,
    body_preview: str,
    target_mode: str,
) -> dict:
    await ensure_schema()
    log_id = str(uuid.uuid4())
    now = _now_iso()
    preview = (body_preview or "").strip()[:400]
    await _run_statements(
        [
            (
                """
                INSERT INTO admin_email_log (
                    id, recipients_json, recipient_count, sent_count, failed_count,
                    subject, body_preview, target_mode, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    log_id,
                    json.dumps(recipients[:500], separators=(",", ":")),
                    len(recipients),
                    int(sent_count),
                    int(failed_count),
                    subject[:200],
                    preview,
                    target_mode[:40],
                    now,
                ],
            )
        ]
    )
    return {
        "id": log_id,
        "recipients": recipients[:500],
        "recipient_count": len(recipients),
        "sent_count": int(sent_count),
        "failed_count": int(failed_count),
        "subject": subject[:200],
        "body_preview": preview,
        "target_mode": target_mode[:40],
        "created_at": now,
    }


async def list_admin_email_logs(limit: int = 100) -> list[dict]:
    await ensure_schema()
    safe_limit = max(1, min(int(limit), 300))
    rows = (
        await _run_statements(
            [("SELECT * FROM admin_email_log ORDER BY created_at DESC LIMIT ?", [safe_limit])]
        )
    )[0]
    out: list[dict] = []
    for r in rows:
        try:
            recips = json.loads(r.get("recipients_json") or "[]")
        except json.JSONDecodeError:
            recips = []
        out.append(
            {
                "id": r["id"],
                "recipients": recips,
                "recipient_count": int(r.get("recipient_count") or len(recips)),
                "sent_count": int(r.get("sent_count") or 0),
                "failed_count": int(r.get("failed_count") or 0),
                "subject": r.get("subject") or "",
                "body_preview": r.get("body_preview") or "",
                "target_mode": r.get("target_mode") or "direct",
                "created_at": r.get("created_at") or "",
            }
        )
    return out


async def get_admin_stats() -> dict:
    await ensure_schema()
    now_dt = datetime.now(timezone.utc)
    since_7d = (now_dt - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    since_30d = (now_dt - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")

    results = await _run_statements(
        [
            ("SELECT verified, frequency, COUNT(*) AS cnt FROM subscribers GROUP BY verified, frequency", []),
            ("SELECT channel_type, frequency, COUNT(*) AS cnt FROM webhook_subscriptions GROUP BY channel_type, frequency", []),
            ("SELECT COUNT(DISTINCT subscriber_id || '|' || sent_at) AS digests, COUNT(*) AS milestones FROM sent_alerts", []),
            ("SELECT COUNT(DISTINCT subscriber_id || '|' || sent_at) AS digests FROM sent_alerts WHERE sent_at >= ?", [since_7d]),
            ("SELECT COUNT(DISTINCT subscriber_id || '|' || sent_at) AS digests FROM sent_alerts WHERE sent_at >= ?", [since_30d]),
            ("SELECT COUNT(DISTINCT webhook_id || '|' || sent_at) AS digests, COUNT(*) AS milestones FROM sent_webhook_alerts", []),
            ("SELECT COUNT(DISTINCT webhook_id || '|' || sent_at) AS digests FROM sent_webhook_alerts WHERE sent_at >= ?", [since_7d]),
            ("SELECT COUNT(*) AS cnt FROM admin_email_log", []),
        ]
    )

    total_subs = 0
    verified_subs = 0
    unverified_subs = 0
    cadence_counts = {"daily": 0, "weekly": 0, "monthly": 0}
    for r in results[0]:
        cnt = int(r.get("cnt") or 0)
        total_subs += cnt
        freq = normalize_frequency(r.get("frequency"))
        if bool(r.get("verified")):
            verified_subs += cnt
            cadence_counts[freq] = cadence_counts.get(freq, 0) + cnt
        else:
            unverified_subs += cnt

    total_webhooks = 0
    webhook_by_type = {"slack": 0, "teams": 0, "discord": 0}
    for r in results[1]:
        cnt = int(r.get("cnt") or 0)
        total_webhooks += cnt
        ct = (r.get("channel_type") or "").lower()
        if ct in webhook_by_type:
            webhook_by_type[ct] += cnt

    return {
        "subscribers": {
            "total": total_subs,
            "verified": verified_subs,
            "unverified": unverified_subs,
            "by_frequency": cadence_counts,
        },
        "webhooks": {
            "total": total_webhooks,
            "by_type": webhook_by_type,
        },
        "sent_alerts": {
            "email_total": int(results[2][0]["digests"] or 0) if results[2] else 0,
            "email_milestones": int(results[2][0]["milestones"] or 0) if results[2] else 0,
            "email_7d": int(results[3][0]["digests"] or 0) if results[3] else 0,
            "email_30d": int(results[4][0]["digests"] or 0) if results[4] else 0,
            "webhook_total": int(results[5][0]["digests"] or 0) if results[5] else 0,
            "webhook_milestones": int(results[5][0]["milestones"] or 0) if results[5] else 0,
            "webhook_7d": int(results[6][0]["digests"] or 0) if results[6] else 0,
        },
        "admin_emails_sent_batches": int(results[7][0]["cnt"] or 0) if results[7] else 0,
    }


