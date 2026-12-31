"""Admin console router for Red Hat Product Lifecycle Dashboard.

Provides authenticated management at /admin and /api/admin/*:
- Authentication: ADMIN_PASSWORD sign-in and/or one-time Resend magic link to ADMIN_EMAIL
  with stateless HMAC-SHA256 signed HttpOnly cookies (survives Render restarts).
- Overview & System Health (DB stats, cache status, manual Red Hat data refresh).
- Subscriber CRUD, manual verify / resend verification, test digest preview, CSV export.
- Direct & filtered broadcast email composer with HTML preview and Turso audit log.
- Dispatch dry-run simulator (today, next Monday, 1st of month, or force), live dispatch
  trigger, and sent-alert history management.
- Slack / Microsoft Teams / Discord webhook management & test delivery.

Completely disabled if neither ADMIN_PASSWORD nor (ADMIN_EMAIL + RESEND_API_KEY) is set.
"""

import asyncio
import base64
import csv
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import time
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel

import alerts_store
from email_sender import (
    EMAIL_CONFIGURED,
    EMAIL_FROM,
    EMAIL_REPLY_TO,
    render_custom_email_html,
    send_admin_custom_email,
    send_admin_magic_link_email,
    send_alert_digest_email,
    send_verification_email,
)
from webhook_sender import mask_webhook_url, send_webhook_welcome

logger = logging.getLogger("custom_access")

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "").strip()
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()
ADMIN_SESSION_SECRET = os.environ.get("ADMIN_SESSION_SECRET", "").strip()
try:
    ADMIN_SESSION_TTL_HOURS = max(1, min(168, int(os.environ.get("ADMIN_SESSION_TTL_HOURS", "24"))))
except ValueError:
    ADMIN_SESSION_TTL_HOURS = 24

SESSION_COOKIE_NAME = "rh_admin_session"
MAGIC_LINK_TTL_MINUTES = 15
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")

# In-memory sliding-window rate limiters keyed by client IP
_LOGIN_ATTEMPTS: dict[str, list[float]] = {}
_MAGIC_ATTEMPTS: dict[str, list[float]] = {}
_RATE_WINDOW_SECONDS = 900.0  # 15 minutes
_MAX_LOGIN_FAILURES = 8
_MAX_MAGIC_REQUESTS = 3


def admin_password_enabled() -> bool:
    return bool(ADMIN_PASSWORD)


def admin_magic_link_enabled() -> bool:
    return bool(ADMIN_EMAIL and EMAIL_CONFIGURED)


def admin_is_configured() -> bool:
    return admin_password_enabled() or admin_magic_link_enabled()


def _signing_key() -> bytes:
    """Return a stable HMAC signing key that survives Render cold starts."""
    if ADMIN_SESSION_SECRET:
        return ADMIN_SESSION_SECRET.encode("utf-8")
    material = "|".join(
        [
            "rh-lifecycle-admin-v1",
            ADMIN_PASSWORD,
            ADMIN_EMAIL,
            os.environ.get("ALERT_DISPATCH_SECRET", ""),
            os.environ.get("TURSO_AUTH_TOKEN", ""),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).digest()


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "").strip()
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _is_rate_limited(bucket: dict[str, list[float]], key: str, limit: int) -> bool:
    now = time.monotonic()
    hits = [t for t in bucket.get(key, []) if (now - t) < _RATE_WINDOW_SECONDS]
    bucket[key] = hits
    return len(hits) >= limit


def _record_rate_hit(bucket: dict[str, list[float]], key: str) -> None:
    now = time.monotonic()
    hits = [t for t in bucket.get(key, []) if (now - t) < _RATE_WINDOW_SECONDS]
    hits.append(now)
    bucket[key] = hits


def _clear_rate_hits(bucket: dict[str, list[float]], key: str) -> None:
    bucket.pop(key, None)


def _is_https_request(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if proto:
        return proto == "https"
    return request.url.scheme == "https"


def create_session_token(auth_method: str, subject: str = "admin") -> str:
    now = int(time.time())
    payload = {
        "sub": subject,
        "method": auth_method,
        "iat": now,
        "exp": now + ADMIN_SESSION_TTL_HOURS * 3600,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_signing_key(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_session_token(token: Optional[str]) -> Optional[dict]:
    if not token or "." not in token or not admin_is_configured():
        return None
    b64, sig = token.rsplit(".", 1)
    expected = hmac.new(_signing_key(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        padding = "=" * ((4 - len(b64) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64 + padding).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=ADMIN_SESSION_TTL_HOURS * 3600,
        httponly=True,
        secure=_is_https_request(request),
        samesite="lax",
        path="/",
    )


def _clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=_is_https_request(request),
        samesite="lax",
    )


def _get_session(request: Request) -> Optional[dict]:
    return verify_session_token(request.cookies.get(SESSION_COOKIE_NAME))


def _check_csrf(request: Request) -> bool:
    """Protect state-changing API calls against cross-site request forgery."""
    if request.headers.get("x-requested-with", "").lower() == "fetch":
        return True
    origin = request.headers.get("origin") or request.headers.get("referer") or ""
    if not origin:
        return False
    req_host = (request.headers.get("host") or request.url.netloc or "").lower()
    origin_host = (urlparse(origin).netloc or "").lower()
    return bool(req_host and origin_host and req_host == origin_host)


def _csv_safe(value: Any) -> str:
    """Escape values to prevent spreadsheet formula injection on CSV export."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _hash_magic_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _format_items_text(items: list[dict]) -> str:
    if not items:
        return "All products"
    parts = []
    for it in items:
        p = it.get("product", "")
        v = it.get("version", "*")
        if p:
            parts.append(p if v == "*" else f"{p} {v}")
    return ", ".join(parts) if parts else "All products"


@dataclass
class AdminContext:
    templates: Any
    products_config: dict
    get_all_lifecycle_data: Callable[..., Any]
    get_cache_status: Callable[[], dict]
    get_llm_status: Callable[[], dict]
    determine_version_status_and_expiry: Callable[[dict, str], tuple[str, Optional[str], Optional[int]]]
    collect_due_alerts: Callable[..., tuple[list[dict], list[tuple[str, str, int, str]]]]
    matches_watch_items: Callable[[str, str, list[dict]], bool]
    is_cadence_due_today: Callable[[Optional[str], date], bool]
    normalize_watch_items: Callable[[list], list[dict]]
    parse_thresholds: Callable[..., list[int]]
    request_base_url: Callable[[Request], str]
    execute_dispatch: Callable[..., Any]
    alert_dispatch_configured: bool


# --- Pydantic request bodies ---


class AdminLoginRequest(BaseModel):
    password: str


class AdminMagicLinkRequest(BaseModel):
    email: str


class AdminSubscriberCreateRequest(BaseModel):
    email: str
    items: list[dict] = []
    thresholds: list[int] = [120, 90, 60, 30]
    frequency: str = alerts_store.DEFAULT_FREQUENCY
    verified: bool = True
    send_verification: bool = False


class AdminSubscriberUpdateRequest(BaseModel):
    items: Optional[list[dict]] = None
    thresholds: Optional[list[int]] = None
    frequency: Optional[str] = None
    verified: Optional[bool] = None


class AdminWebhookUpdateRequest(BaseModel):
    label: Optional[str] = None
    items: Optional[list[dict]] = None
    thresholds: Optional[list[int]] = None
    frequency: Optional[str] = None


class AdminEmailPreviewRequest(BaseModel):
    subject: str = ""
    body: str = ""
    cta_label: str = ""
    cta_url: str = ""
    eol_items: list[dict] = []
    include_eol_expired: bool = False


class AdminEmailSendRequest(BaseModel):
    mode: str  # direct | selected | all_verified | product | test_self
    subject: str
    body: str = ""
    cta_label: str = ""
    cta_url: str = ""
    eol_items: list[dict] = []
    include_eol_expired: bool = False
    direct_emails: str = ""
    subscriber_ids: list[str] = []
    product_filter: str = ""
    test_email: str = ""


class AdminDeleteAlertHistoryRequest(BaseModel):
    target_id: str  # subscriber_id or webhook_id
    product: str
    version: str
    threshold_days: int
    target_date: str


def create_admin_router(ctx: AdminContext) -> APIRouter:
    router = APIRouter()

    def _require_admin(request: Request, *, check_csrf: bool = False) -> Optional[JSONResponse]:
        if not admin_is_configured():
            return JSONResponse(
                status_code=503,
                content={"error": "Admin panel is disabled. Set ADMIN_PASSWORD or ADMIN_EMAIL + RESEND_API_KEY."},
            )
        if not _get_session(request):
            return JSONResponse(status_code=401, content={"error": "Authentication required."})
        if check_csrf and not _check_csrf(request):
            return JSONResponse(status_code=403, content={"error": "Invalid request origin."})
        return None

    # ------------------------------------------------------------------
    # Admin UI page & Authentication endpoints
    # ------------------------------------------------------------------

    @router.get("/admin", response_class=HTMLResponse)
    async def admin_page(request: Request, error: Optional[str] = None):
        session = _get_session(request) if admin_is_configured() else None
        return ctx.templates.TemplateResponse(
            request=request,
            name="admin.html",
            context={
                "admin_configured": admin_is_configured(),
                "password_enabled": admin_password_enabled(),
                "magic_link_enabled": admin_magic_link_enabled(),
                "authenticated": bool(session),
                "session_method": session.get("method", "") if session else "",
                "admin_email_configured": bool(ADMIN_EMAIL),
                "admin_email_hint": ADMIN_EMAIL if session else "",
                "email_configured": EMAIL_CONFIGURED,
                "email_from": EMAIL_FROM,
                "auth_error": error or "",
            },
        )

    @router.post("/api/admin/login")
    async def admin_login(req: AdminLoginRequest, request: Request):
        if not admin_password_enabled():
            return JSONResponse(status_code=503, content={"error": "Password login is not configured."})
        if not _check_csrf(request):
            return JSONResponse(status_code=403, content={"error": "Invalid request origin."})

        ip = _client_ip(request)
        if _is_rate_limited(_LOGIN_ATTEMPTS, ip, _MAX_LOGIN_FAILURES):
            return JSONResponse(
                status_code=429,
                content={"error": "Too many failed sign-in attempts. Please wait 15 minutes and try again."},
            )

        if not hmac.compare_digest(req.password or "", ADMIN_PASSWORD):
            _record_rate_hit(_LOGIN_ATTEMPTS, ip)
            logger.warning(f"[admin] failed password login from {ip}")
            return JSONResponse(status_code=401, content={"error": "Invalid admin password."})

        _clear_rate_hits(_LOGIN_ATTEMPTS, ip)
        token = create_session_token("password", subject=ADMIN_EMAIL or "admin")
        resp = JSONResponse(content={"status": "authenticated", "method": "password"})
        _set_session_cookie(resp, request, token)
        logger.info(f"[admin] password login succeeded from {ip}")
        return resp

    @router.post("/api/admin/magic-link")
    async def admin_request_magic_link(req: AdminMagicLinkRequest, request: Request):
        if not admin_magic_link_enabled():
            return JSONResponse(
                status_code=503,
                content={"error": "Magic link login requires ADMIN_EMAIL and RESEND_API_KEY."},
            )
        if not _check_csrf(request):
            return JSONResponse(status_code=403, content={"error": "Invalid request origin."})

        ip = _client_ip(request)
        if _is_rate_limited(_MAGIC_ATTEMPTS, ip, _MAX_MAGIC_REQUESTS):
            return JSONResponse(
                status_code=429,
                content={"error": "Too many magic link requests. Please wait 15 minutes."},
            )
        _record_rate_hit(_MAGIC_ATTEMPTS, ip)

        submitted = (req.email or "").strip().lower()
        generic_msg = "If that address matches the configured admin email, a one-time sign-in link has been sent."
        if not submitted or not hmac.compare_digest(submitted, ADMIN_EMAIL):
            logger.warning(f"[admin] magic link requested for non-admin email from {ip}")
            return {"status": "ok", "message": generic_msg}

        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_magic_token(raw_token)
        expires_dt = datetime.now(timezone.utc) + timedelta(minutes=MAGIC_LINK_TTL_MINUTES)
        expires_iso = expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        await alerts_store.create_admin_magic_token(token_hash, ADMIN_EMAIL, expires_iso)

        base_url = ctx.request_base_url(request)
        magic_url = f"{base_url}/admin/magic?token={raw_token}"
        try:
            await send_admin_magic_link_email(
                to=ADMIN_EMAIL,
                magic_url=magic_url,
                expires_minutes=MAGIC_LINK_TTL_MINUTES,
                base_url=base_url,
                idempotency_key=f"admin-magic-{token_hash[:24]}",
            )
        except Exception as e:
            logger.error(f"[admin] failed to send magic link email: {type(e).__name__}: {e}")
            return JSONResponse(status_code=502, content={"error": "Failed to send sign-in email via Resend."})

        logger.info(f"[admin] magic link sent to configured ADMIN_EMAIL (ip={ip})")
        return {"status": "ok", "message": generic_msg}

    @router.get("/admin/magic")
    async def admin_consume_magic_link(token: str, request: Request):
        if not admin_magic_link_enabled():
            return RedirectResponse(url="/admin?error=Magic+link+login+is+not+enabled", status_code=303)
        raw = (token or "").strip()
        if not raw:
            return RedirectResponse(url="/admin?error=Missing+sign-in+token", status_code=303)

        consumed = await alerts_store.consume_admin_magic_token(_hash_magic_token(raw))
        if not consumed or not hmac.compare_digest(consumed["email"], ADMIN_EMAIL):
            return RedirectResponse(
                url="/admin?error=Sign-in+link+is+invalid+or+expired.+Please+request+a+new+one.",
                status_code=303,
            )

        session_token = create_session_token("magic_link", subject=ADMIN_EMAIL)
        resp = RedirectResponse(url="/admin", status_code=303)
        _set_session_cookie(resp, request, session_token)
        logger.info("[admin] magic link sign-in succeeded")
        return resp

    @router.post("/api/admin/logout")
    async def admin_logout(request: Request):
        resp = JSONResponse(content={"status": "logged_out"})
        _clear_session_cookie(resp, request)
        return resp

    # ------------------------------------------------------------------
    # Overview & System Controls
    # ------------------------------------------------------------------

    @router.get("/api/admin/overview")
    async def admin_overview(request: Request):
        denied = _require_admin(request)
        if denied:
            return denied

        stats = await alerts_store.get_admin_stats()
        cache_info = ctx.get_cache_status()
        llm_info = ctx.get_llm_status()

        # Build product -> active versions catalog for picker dropdowns
        products_data = await ctx.get_all_lifecycle_data(force=False)
        product_catalog = []
        for prod in products_data:
            versions = [v.get("name", "") for v in prod.get("versions", []) if v.get("name")]
            product_catalog.append({"name": prod["product_name"], "versions": versions})
        # Ensure all configured products appear even if cache was partial
        seen = {p["name"] for p in product_catalog}
        for pname in ctx.products_config.keys():
            if pname not in seen:
                product_catalog.append({"name": pname, "versions": []})

        return {
            "stats": stats,
            "system": {
                "store_backend": alerts_store.store_backend_name(),
                "email_configured": EMAIL_CONFIGURED,
                "email_from": EMAIL_FROM,
                "email_reply_to": EMAIL_REPLY_TO,
                "dispatch_secret_configured": ctx.alert_dispatch_configured,
                "password_auth_enabled": admin_password_enabled(),
                "magic_link_auth_enabled": admin_magic_link_enabled(),
                "admin_email": ADMIN_EMAIL,
                "cache": cache_info,
                "llm": llm_info,
                "server_utc": datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S GMT+8"),
            },
            "product_catalog": product_catalog,
        }

    @router.post("/api/admin/cache/refresh")
    async def admin_refresh_cache(request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        products = await ctx.get_all_lifecycle_data(force=True)
        version_count = sum(len(p.get("versions", [])) for p in products)
        logger.info(f"[admin] manual lifecycle cache refresh: {len(products)} products, {version_count} versions")
        return {
            "status": "refreshed",
            "products_count": len(products),
            "versions_count": version_count,
            "cache": ctx.get_cache_status(),
        }

    # ------------------------------------------------------------------
    # Subscriber Management
    # ------------------------------------------------------------------

    @router.get("/api/admin/subscribers")
    async def admin_list_subscribers(request: Request):
        denied = _require_admin(request)
        if denied:
            return denied
        subs = await alerts_store.list_all_subscribers()
        counts = await alerts_store.count_sent_alerts_by_subscriber()
        base_url = ctx.request_base_url(request)
        enriched = []
        for s in subs:
            sc = counts.get(s["id"], {})
            enriched.append(
                {
                    "id": s["id"],
                    "email": s["email"],
                    "items": s["items"],
                    "items_summary": _format_items_text(s["items"]),
                    "thresholds": s["thresholds"],
                    "frequency": s["frequency"],
                    "verified": s["verified"],
                    "sent_emails_count": sc.get("emails", 0),
                    "sent_alerts_count": sc.get("milestones", 0),
                    "manage_url": f"{base_url}/alerts/manage?token={s['manage_token']}",
                    "created_at": s["created_at"],
                    "updated_at": s["updated_at"],
                }
            )
        return {"subscribers": enriched, "total": len(enriched)}

    @router.post("/api/admin/subscribers")
    async def admin_add_subscriber(req: AdminSubscriberCreateRequest, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        email = (req.email or "").strip().lower()
        if not EMAIL_RE.match(email) or len(email) > 254:
            return JSONResponse(status_code=400, content={"error": "Please enter a valid email address."})

        items = ctx.normalize_watch_items(req.items)
        thresholds = ctx.parse_thresholds(req.thresholds)
        frequency = alerts_store.normalize_frequency(req.frequency)
        sub, created = await alerts_store.admin_create_subscriber(
            email=email,
            items=items,
            thresholds=thresholds,
            frequency=frequency,
            verified=req.verified,
        )

        verification_sent = False
        if not req.verified and req.send_verification and EMAIL_CONFIGURED:
            try:
                await send_verification_email(sub, base_url=ctx.request_base_url(request))
                verification_sent = True
            except Exception as e:
                logger.error(f"[admin] failed sending verification to {email}: {e}")

        logger.info(f"[admin] {'created' if created else 'updated'} subscriber {email} (verified={sub['verified']})")
        return {
            "status": "created" if created else "updated",
            "subscriber": {
                "id": sub["id"],
                "email": sub["email"],
                "items": sub["items"],
                "thresholds": sub["thresholds"],
                "frequency": sub["frequency"],
                "verified": sub["verified"],
            },
            "verification_sent": verification_sent,
        }

    @router.put("/api/admin/subscribers/{sub_id}")
    async def admin_edit_subscriber(sub_id: str, req: AdminSubscriberUpdateRequest, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        items = ctx.normalize_watch_items(req.items) if req.items is not None else None
        thresholds = ctx.parse_thresholds(req.thresholds) if req.thresholds is not None else None
        frequency = alerts_store.normalize_frequency(req.frequency) if req.frequency is not None else None
        updated = await alerts_store.admin_update_subscriber(
            sub_id,
            items=items,
            thresholds=thresholds,
            frequency=frequency,
            verified=req.verified,
        )
        if not updated:
            return JSONResponse(status_code=404, content={"error": "Subscriber not found."})
        logger.info(f"[admin] updated subscriber {updated['email']} (id={sub_id})")
        return {
            "status": "updated",
            "subscriber": {
                "id": updated["id"],
                "email": updated["email"],
                "items": updated["items"],
                "thresholds": updated["thresholds"],
                "frequency": updated["frequency"],
                "verified": updated["verified"],
                "updated_at": updated["updated_at"],
            },
        }

    @router.delete("/api/admin/subscribers/{sub_id}")
    async def admin_remove_subscriber(sub_id: str, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        deleted = await alerts_store.admin_delete_subscriber(sub_id)
        if not deleted:
            return JSONResponse(status_code=404, content={"error": "Subscriber not found."})
        logger.info(f"[admin] deleted subscriber id={sub_id}")
        return {"status": "deleted"}

    @router.post("/api/admin/subscribers/{sub_id}/resend-verify")
    async def admin_resend_verification(sub_id: str, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        if not EMAIL_CONFIGURED:
            return JSONResponse(status_code=503, content={"error": "RESEND_API_KEY is not configured."})
        sub = await alerts_store.get_subscriber_by_id(sub_id)
        if not sub:
            return JSONResponse(status_code=404, content={"error": "Subscriber not found."})
        if sub["verified"]:
            return JSONResponse(status_code=400, content={"error": "Subscriber is already verified."})
        if not sub.get("verify_token"):
            sub = await alerts_store.admin_update_subscriber(sub_id, verified=False)
        await send_verification_email(sub, base_url=ctx.request_base_url(request))
        logger.info(f"[admin] resent verification email to {sub['email']}")
        return {"status": "sent", "email": sub["email"]}

    @router.post("/api/admin/subscribers/{sub_id}/send-test-digest")
    async def admin_send_test_digest(sub_id: str, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        if not EMAIL_CONFIGURED:
            return JSONResponse(status_code=503, content={"error": "RESEND_API_KEY is not configured."})
        sub = await alerts_store.get_subscriber_by_id(sub_id)
        if not sub:
            return JSONResponse(status_code=404, content={"error": "Subscriber not found."})

        all_products = await ctx.get_all_lifecycle_data(force=False)
        today_str = datetime.now(timezone.utc).date().strftime("%Y-%m-%d")
        base_url = ctx.request_base_url(request)

        evaluated = _evaluate_all_versions(ctx, all_products, today_str, base_url)
        # Collect matching alerts ignoring sent_alerts so admin gets a real preview
        due, _ = ctx.collect_due_alerts(evaluated, sub["items"], sub.get("thresholds"), set())
        fallback_used = False
        if not due:
            # If nothing currently crosses their thresholds, preview the 5 closest upcoming versions
            candidates = [
                ev
                for ev in evaluated
                if ctx.matches_watch_items(ev["product"], ev["version"], sub["items"])
                and ev["days_remaining"] >= -14
            ]
            candidates.sort(key=lambda a: (a["days_remaining"], a["product"], a["version"]))
            max_thr = max(sub.get("thresholds") or [120])
            due = [{**ev, "threshold_days": max_thr} for ev in candidates[:5]]
            fallback_used = True

        if not due:
            return JSONResponse(
                status_code=400,
                content={"error": "No tracked versions match this subscriber's watchlist."},
            )

        await send_alert_digest_email(
            sub,
            due,
            today_str,
            base_url=base_url,
            subject_prefix="[TEST] ",
            idempotency_suffix=f"test-{int(time.time())}",
        )
        logger.info(f"[admin] sent test digest ({len(due)} items) to {sub['email']}")
        return {
            "status": "sent",
            "email": sub["email"],
            "alerts_included": len(due),
            "fallback_preview": fallback_used,
        }

    @router.post("/api/admin/subscribers/{sub_id}/clear-history")
    async def admin_clear_sub_history(sub_id: str, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        sub = await alerts_store.get_subscriber_by_id(sub_id)
        if not sub:
            return JSONResponse(status_code=404, content={"error": "Subscriber not found."})
        cleared = await alerts_store.clear_sent_alerts_for_subscriber(sub_id)
        logger.info(f"[admin] cleared {cleared} sent_alerts rows for {sub['email']}")
        return {"status": "cleared", "deleted_count": cleared}

    @router.get("/api/admin/subscribers/export.csv")
    async def admin_export_subscribers_csv(request: Request):
        denied = _require_admin(request)
        if denied:
            return denied
        subs = await alerts_store.list_all_subscribers()
        counts = await alerts_store.count_sent_alerts_by_subscriber()

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "email",
                "verified",
                "frequency",
                "watched_items",
                "thresholds_days",
                "emails_sent",
                "milestones_recorded",
                "created_at",
                "updated_at",
            ]
        )
        for s in subs:
            sc = counts.get(s["id"], {})
            writer.writerow(
                [
                    _csv_safe(s["email"]),
                    "yes" if s["verified"] else "no",
                    _csv_safe(s["frequency"]),
                    _csv_safe(_format_items_text(s["items"])),
                    _csv_safe(",".join(str(t) for t in s["thresholds"])),
                    sc.get("emails", 0),
                    sc.get("milestones", 0),
                    _csv_safe(s["created_at"]),
                    _csv_safe(s["updated_at"]),
                ]
            )

        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="rh-lifecycle-subscribers-{today}.csv"',
                "Cache-Control": "no-store",
            },
        )

    # ------------------------------------------------------------------
    # Direct & Broadcast Email Composer
    # ------------------------------------------------------------------

    @router.post("/api/admin/emails/preview")
    async def admin_preview_email(req: AdminEmailPreviewRequest, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        base_url = ctx.request_base_url(request)
        eol_rows: list[dict] = []
        if req.eol_items:
            all_products = await ctx.get_all_lifecycle_data(force=False)
            today_str = datetime.now(timezone.utc).date().strftime("%Y-%m-%d")
            eol_rows = _resolve_eol_rows(
                ctx, all_products, req.eol_items, req.include_eol_expired, today_str, base_url
            )
        html, text = render_custom_email_html(
            subject=req.subject or "(No subject)",
            body_text=req.body or "",
            cta_label=req.cta_label,
            cta_url=req.cta_url,
            eol_rows=eol_rows,
            manage_url=f"{base_url}/alerts/manage?token=preview",
            unsub_url=f"{base_url}/alerts/unsubscribe?token=preview",
            base_url=base_url,
        )
        return {"html": html, "text": text, "eol_count": len(eol_rows)}

    @router.post("/api/admin/emails/send")
    async def admin_send_custom_email(req: AdminEmailSendRequest, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        if not EMAIL_CONFIGURED:
            return JSONResponse(status_code=503, content={"error": "RESEND_API_KEY is not configured."})

        subject = (req.subject or "").strip()
        body = (req.body or "").strip()
        if not subject:
            return JSONResponse(status_code=400, content={"error": "Subject is required."})
        if len(subject) > 200:
            return JSONResponse(status_code=400, content={"error": "Subject must be 200 characters or fewer."})
        if req.cta_url and not req.cta_url.strip().startswith(("http://", "https://")):
            return JSONResponse(status_code=400, content={"error": "Button URL must start with http:// or https://"})

        base_url = ctx.request_base_url(request)
        eol_rows: list[dict] = []
        if req.eol_items:
            all_products = await ctx.get_all_lifecycle_data(force=False)
            today_str = datetime.now(timezone.utc).date().strftime("%Y-%m-%d")
            eol_rows = _resolve_eol_rows(
                ctx, all_products, req.eol_items, req.include_eol_expired, today_str, base_url
            )

        if not body and not eol_rows:
            return JSONResponse(
                status_code=400,
                content={"error": "Enter a message body or include at least one product EOL entry."},
            )

        mode = (req.mode or "").strip().lower()
        all_subs = await alerts_store.list_all_subscribers()
        subs_by_email = {s["email"].lower(): s for s in all_subs}
        subs_by_id = {s["id"]: s for s in all_subs}

        targets: list[tuple[str, Optional[dict]]] = []
        seen_emails: set[str] = set()

        def _add_target(email_addr: str, sub_obj: Optional[dict] = None) -> None:
            clean = email_addr.strip().lower()
            if clean and EMAIL_RE.match(clean) and clean not in seen_emails:
                seen_emails.add(clean)
                targets.append((clean, sub_obj or subs_by_email.get(clean)))

        if mode == "test_self":
            target_addr = (req.test_email or ADMIN_EMAIL or "").strip().lower()
            if not target_addr or not EMAIL_RE.match(target_addr):
                return JSONResponse(
                    status_code=400,
                    content={"error": "Enter a valid test email address (or set ADMIN_EMAIL env var)."},
                )
            _add_target(target_addr)
            if not subject.startswith("[TEST]"):
                subject = f"[TEST] {subject}"
        elif mode == "direct":
            raw_tokens = re.split(r"[\s,;]+", req.direct_emails or "")
            invalid = [t for t in raw_tokens if t.strip() and not EMAIL_RE.match(t.strip())]
            if invalid:
                return JSONResponse(
                    status_code=400,
                    content={"error": f"Invalid email address(es): {', '.join(invalid[:5])}"},
                )
            for t in raw_tokens:
                if t.strip():
                    _add_target(t)
        elif mode == "selected":
            for sid in req.subscriber_ids or []:
                s = subs_by_id.get(sid)
                if s:
                    _add_target(s["email"], s)
        elif mode == "all_verified":
            for s in all_subs:
                if s["verified"]:
                    _add_target(s["email"], s)
        elif mode == "product":
            prod = (req.product_filter or "").strip()
            if not prod:
                return JSONResponse(status_code=400, content={"error": "Select a Red Hat product to filter by."})
            for s in all_subs:
                if not s["verified"]:
                    continue
                if not s["items"] or any(it.get("product") == prod for it in s["items"]):
                    _add_target(s["email"], s)
        else:
            return JSONResponse(status_code=400, content={"error": f"Unsupported target mode: {mode}"})

        if not targets:
            return JSONResponse(status_code=400, content={"error": "No valid recipients matched your selection."})

        batch_id = secrets.token_hex(6)
        sent_emails: list[str] = []
        failed: list[dict] = []

        for idx, (email_addr, sub_obj) in enumerate(targets):
            if idx > 0:
                # Stay comfortably within Resend Free 2 req/sec limit
                await asyncio.sleep(0.55)
            try:
                await send_admin_custom_email(
                    to=email_addr,
                    subject=subject,
                    body_text=body,
                    cta_label=req.cta_label,
                    cta_url=req.cta_url,
                    eol_rows=eol_rows,
                    subscriber=sub_obj,
                    base_url=base_url,
                    idempotency_key=f"admin-msg-{batch_id}-{idx}",
                )
                sent_emails.append(email_addr)
            except Exception as e:
                logger.error(f"[admin] custom email failed for {email_addr}: {type(e).__name__}: {e}")
                failed.append({"email": email_addr, "error": f"{type(e).__name__}: {str(e)[:120]}"})

        log_preview = body
        if eol_rows:
            suffix = f"[{len(eol_rows)} EOL date(s) included]"
            log_preview = f"{body} {suffix}".strip() if body else suffix

        log_entry = await alerts_store.record_admin_email_log(
            recipients=[t[0] for t in targets],
            sent_count=len(sent_emails),
            failed_count=len(failed),
            subject=subject,
            body_preview=log_preview,
            target_mode=mode,
        )
        logger.info(
            f"[admin] custom email batch={batch_id} mode={mode} eol_rows={len(eol_rows)} sent={len(sent_emails)}/{len(targets)} failed={len(failed)}"
        )
        return {
            "status": "completed",
            "recipient_count": len(targets),
            "sent_count": len(sent_emails),
            "failed_count": len(failed),
            "eol_rows_included": len(eol_rows),
            "failed": failed,
            "log": log_entry,
        }

    @router.get("/api/admin/emails/log")
    async def admin_email_logs(request: Request, limit: int = 50):
        denied = _require_admin(request)
        if denied:
            return denied
        logs = await alerts_store.list_admin_email_logs(limit=limit)
        return {"logs": logs}

    # ------------------------------------------------------------------
    # Dispatch Simulator (Dry-Run), Live Trigger, and Sent Alert History
    # ------------------------------------------------------------------

    @router.get("/api/admin/dispatch/preview")
    async def admin_dispatch_preview(
        request: Request,
        sim_date: Optional[str] = None,
        force: bool = False,
    ):
        denied = _require_admin(request)
        if denied:
            return denied

        if sim_date:
            try:
                target_dt = datetime.strptime(sim_date.strip(), "%Y-%m-%d").date()
            except ValueError:
                return JSONResponse(status_code=400, content={"error": "sim_date must be YYYY-MM-DD"})
        else:
            target_dt = datetime.now(timezone.utc).date()

        target_str = target_dt.strftime("%Y-%m-%d")
        weekday_name = target_dt.strftime("%A")
        base_url = ctx.request_base_url(request)

        all_products = await ctx.get_all_lifecycle_data(force=False)
        evaluated = _evaluate_all_versions(ctx, all_products, target_str, base_url)

        subscribers = await alerts_store.list_verified_subscribers()
        email_plan = []
        for sub in subscribers:
            cadence_due = force or ctx.is_cadence_due_today(sub.get("frequency"), target_dt)
            sent_keys = await alerts_store.get_sent_alert_keys(sub["id"])
            due, _ = ctx.collect_due_alerts(evaluated, sub["items"], sub.get("thresholds"), sent_keys)
            email_plan.append(
                {
                    "id": sub["id"],
                    "email": sub["email"],
                    "frequency": sub["frequency"],
                    "cadence_due": cadence_due,
                    "would_send": bool(cadence_due and due and EMAIL_CONFIGURED),
                    "due_count": len(due),
                    "alerts": [
                        {
                            "product": a["product"],
                            "version": a["version"],
                            "status": a["status"],
                            "target_date": a["target_date"],
                            "days_remaining": a["days_remaining"],
                            "threshold_days": a["threshold_days"],
                        }
                        for a in due[:25]
                    ],
                }
            )

        webhooks = await alerts_store.list_webhook_subscriptions()
        webhook_plan = []
        for wh in webhooks:
            cadence_due = force or ctx.is_cadence_due_today(wh.get("frequency"), target_dt)
            sent_keys = await alerts_store.get_sent_webhook_alert_keys(wh["id"])
            due, _ = ctx.collect_due_alerts(evaluated, wh["items"], wh.get("thresholds"), sent_keys)
            webhook_plan.append(
                {
                    "id": wh["id"],
                    "channel_type": wh["channel_type"],
                    "label": wh["label"] or mask_webhook_url(wh["webhook_url"]),
                    "frequency": wh["frequency"],
                    "cadence_due": cadence_due,
                    "would_send": bool(cadence_due and due),
                    "due_count": len(due),
                    "alerts": [
                        {
                            "product": a["product"],
                            "version": a["version"],
                            "status": a["status"],
                            "target_date": a["target_date"],
                            "days_remaining": a["days_remaining"],
                            "threshold_days": a["threshold_days"],
                        }
                        for a in due[:25]
                    ],
                }
            )

        return {
            "date": target_str,
            "weekday": weekday_name,
            "force": force,
            "email_configured": EMAIL_CONFIGURED,
            "emails_would_send": sum(1 for e in email_plan if e["would_send"]),
            "emails_skipped_cadence": sum(1 for e in email_plan if not e["cadence_due"]),
            "webhooks_would_send": sum(1 for w in webhook_plan if w["would_send"]),
            "webhooks_skipped_cadence": sum(1 for w in webhook_plan if not w["cadence_due"]),
            "emails": email_plan,
            "webhooks": webhook_plan,
        }

    @router.post("/api/admin/dispatch/run")
    async def admin_run_dispatch(request: Request, force: bool = False):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        base_url = ctx.request_base_url(request)
        result = await ctx.execute_dispatch(base_url=base_url, force=force)
        logger.info(f"[admin] triggered manual dispatch (force={force}): {result}")
        return result

    @router.get("/api/admin/alerts/history")
    async def admin_alert_history(request: Request, limit: int = 150):
        denied = _require_admin(request)
        if denied:
            return denied
        email_history = await alerts_store.list_recent_sent_alerts(limit=limit)
        webhook_history = await alerts_store.list_recent_sent_webhook_alerts(limit=limit)
        return {
            "email_alerts": email_history,
            "webhook_alerts": webhook_history,
        }

    @router.delete("/api/admin/alerts/history/email")
    async def admin_delete_email_alert_history(req: AdminDeleteAlertHistoryRequest, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        await alerts_store.delete_sent_alert_row(
            req.target_id, req.product, req.version, req.threshold_days, req.target_date
        )
        return {"status": "deleted"}

    @router.delete("/api/admin/alerts/history/webhook")
    async def admin_delete_webhook_alert_history(req: AdminDeleteAlertHistoryRequest, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        await alerts_store.delete_sent_webhook_alert_row(
            req.target_id, req.product, req.version, req.threshold_days, req.target_date
        )
        return {"status": "deleted"}

    # ------------------------------------------------------------------
    # Webhook Management
    # ------------------------------------------------------------------

    @router.get("/api/admin/webhooks")
    async def admin_list_webhooks(request: Request):
        denied = _require_admin(request)
        if denied:
            return denied
        webhooks = await alerts_store.list_webhook_subscriptions()
        counts = await alerts_store.count_sent_alerts_by_webhook()
        base_url = ctx.request_base_url(request)
        return {
            "webhooks": [
                {
                    "id": w["id"],
                    "channel_type": w["channel_type"],
                    "label": w["label"],
                    "masked_url": mask_webhook_url(w["webhook_url"]),
                    "items": w["items"],
                    "items_summary": _format_items_text(w["items"]),
                    "thresholds": w["thresholds"],
                    "frequency": w["frequency"],
                    "sent_deliveries_count": counts.get(w["id"], {}).get("deliveries", 0),
                    "sent_alerts_count": counts.get(w["id"], {}).get("milestones", 0),
                    "manage_url": f"{base_url}/webhooks/manage?token={w['manage_token']}",
                    "created_at": w["created_at"],
                    "updated_at": w["updated_at"],
                }
                for w in webhooks
            ]
        }

    @router.put("/api/admin/webhooks/{wh_id}")
    async def admin_edit_webhook(wh_id: str, req: AdminWebhookUpdateRequest, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        items = ctx.normalize_watch_items(req.items) if req.items is not None else None
        thresholds = ctx.parse_thresholds(req.thresholds) if req.thresholds is not None else None
        frequency = alerts_store.normalize_frequency(req.frequency) if req.frequency is not None else None
        updated = await alerts_store.admin_update_webhook(
            wh_id,
            label=req.label,
            items=items,
            thresholds=thresholds,
            frequency=frequency,
        )
        if not updated:
            return JSONResponse(status_code=404, content={"error": "Webhook not found."})
        return {"status": "updated", "webhook": {**updated, "webhook_url": mask_webhook_url(updated["webhook_url"])}}

    @router.delete("/api/admin/webhooks/{wh_id}")
    async def admin_remove_webhook(wh_id: str, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        deleted = await alerts_store.admin_delete_webhook(wh_id)
        if not deleted:
            return JSONResponse(status_code=404, content={"error": "Webhook not found."})
        logger.info(f"[admin] deleted webhook id={wh_id}")
        return {"status": "deleted"}

    @router.post("/api/admin/webhooks/{wh_id}/test")
    async def admin_test_webhook(wh_id: str, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        wh = await alerts_store.get_webhook_by_id(wh_id)
        if not wh:
            return JSONResponse(status_code=404, content={"error": "Webhook not found."})
        try:
            await send_webhook_welcome(wh, base_url=ctx.request_base_url(request))
        except Exception as e:
            logger.error(f"[admin] test webhook failed for {wh_id}: {type(e).__name__}: {e}")
            return JSONResponse(status_code=502, content={"error": f"Webhook delivery failed: {type(e).__name__}"})
        return {"status": "sent", "channel_type": wh["channel_type"]}

    @router.post("/api/admin/webhooks/{wh_id}/clear-history")
    async def admin_clear_webhook_history(wh_id: str, request: Request):
        denied = _require_admin(request, check_csrf=True)
        if denied:
            return denied
        wh = await alerts_store.get_webhook_by_id(wh_id)
        if not wh:
            return JSONResponse(status_code=404, content={"error": "Webhook not found."})
        cleared = await alerts_store.clear_sent_webhook_alerts(wh_id)
        return {"status": "cleared", "deleted_count": cleared}

    return router


def _evaluate_all_versions(
    ctx: AdminContext, all_products: list[dict], today_str: str, base_url: str
) -> list[dict]:
    evaluated: list[dict] = []
    for prod in all_products:
        for v in prod.get("versions", []):
            status, target_date, days_remaining = ctx.determine_version_status_and_expiry(v, today_str)
            if not target_date or days_remaining is None:
                continue
            evaluated.append(
                {
                    "product": prod["product_name"],
                    "official_link": prod.get("official_link") or base_url,
                    "version": v.get("name", ""),
                    "status": status,
                    "target_date": target_date,
                    "days_remaining": days_remaining,
                }
            )
    return evaluated


def _resolve_eol_rows(
    ctx: AdminContext,
    all_products: list[dict],
    eol_items: list[dict],
    include_expired: bool,
    today_str: str,
    base_url: str,
) -> list[dict]:
    """Resolve admin-selected product/version specs into sorted live lifecycle rows."""
    evaluated = _evaluate_all_versions(ctx, all_products, today_str, base_url)
    seen: set[tuple[str, str]] = set()
    rows: list[dict] = []

    for item in eol_items or []:
        if not isinstance(item, dict):
            continue
        prod = (item.get("product") or "").strip()
        ver = (item.get("version") or "*").strip()
        if not prod:
            continue
        prod_low = prod.lower()

        for ev in evaluated:
            if ev["product"].lower() != prod_low:
                continue
            key = (ev["product"], ev["version"])
            if key in seen:
                continue

            days = ev["days_remaining"]
            if ver == "expiring_120":
                matched = -14 <= days <= 120
            elif ver == "*":
                matched = True if include_expired else days > 0
            else:
                matched = ev["version"] == ver

            if matched:
                seen.add(key)
                rows.append(ev)

    rows.sort(key=lambda r: (r["product"], r["days_remaining"], r["version"]))
    return rows
