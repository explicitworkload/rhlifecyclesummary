"""Resend HTTPS email sender for Red Hat Lifecycle Dashboard alerts.

Sends over HTTPS (port 443) via api.resend.com so it works on Render Free
where outbound SMTP ports are blocked. Follows Resend best practices:
- Sending-only domain-restricted RESEND_API_KEY
- Idempotency-Key header on every request
- Backoff retries on transient network errors, 5xx, and 429 (respecting Retry-After)
- RFC 8058 List-Unsubscribe headers on alert digests
"""

import asyncio
from html import escape
import logging
import os
import re
from typing import Optional

import httpx

logger = logging.getLogger("custom_access")

RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
RESEND_API_URL = "https://api.resend.com/emails"
EMAIL_FROM = os.environ.get(
    "EMAIL_FROM", "Red Hat Lifecycle Dashboard <john@alerts.kubernetes.day>"
).strip()
EMAIL_REPLY_TO = os.environ.get("EMAIL_REPLY_TO", "me@kubernetes.day").strip()
APP_BASE_URL = os.environ.get(
    "APP_BASE_URL", "https://rhlifecycle.kubernetes.day"
).strip().rstrip("/")

EMAIL_CONFIGURED = bool(RESEND_API_KEY)


def _format_watched_summary(items: list[dict]) -> str:
    if not items:
        return "All tracked Red Hat products"
    parts = []
    for item in items:
        prod = item.get("product", "")
        ver = item.get("version", "*")
        if not prod:
            continue
        parts.append(prod if ver == "*" else f"{prod} {ver}")
    return ", ".join(parts) if parts else "All tracked Red Hat products"


async def send_resend_email(
    *,
    to: str,
    subject: str,
    html: str,
    text: str,
    idempotency_key: str,
    headers: Optional[dict[str, str]] = None,
) -> dict:
    """Send a single email via Resend REST API with retries and idempotency."""
    if not EMAIL_CONFIGURED:
        raise RuntimeError("RESEND_API_KEY is not configured")

    payload: dict = {
        "from": EMAIL_FROM,
        "to": [to],
        "subject": subject,
        "html": html,
        "text": text,
    }
    if EMAIL_REPLY_TO:
        payload["reply_to"] = EMAIL_REPLY_TO
    if headers:
        payload["headers"] = headers

    req_headers = {
        "Authorization": f"Bearer {RESEND_API_KEY}",
        "Content-Type": "application/json",
        "Idempotency-Key": idempotency_key[:256],
    }

    last_error = "Unknown error"
    async with httpx.AsyncClient(timeout=20.0) as client:
        for attempt in range(3):
            try:
                resp = await client.post(RESEND_API_URL, headers=req_headers, json=payload)
                if resp.status_code in (200, 201):
                    data = resp.json()
                    logger.info(f"[email] sent id={data.get('id')} to={to} subject={subject!r}")
                    return data
                if resp.status_code == 429:
                    retry_after = float(resp.headers.get("retry-after", str(2 ** attempt)))
                    logger.warning(f"[email] Resend 429 rate limited, retrying in {retry_after}s (attempt {attempt + 1}/3)")
                    await asyncio.sleep(min(retry_after, 30.0))
                    continue
                if resp.status_code >= 500:
                    last_error = f"Resend HTTP {resp.status_code}: {resp.text[:200]}"
                    logger.warning(f"[email] {last_error}, retrying (attempt {attempt + 1}/3)")
                    await asyncio.sleep(1.5 * (attempt + 1))
                    continue
                # Do not retry 4xx client errors
                body = resp.text[:300]
                logger.error(f"[email] Resend client error {resp.status_code}: {body}")
                raise RuntimeError(f"Resend HTTP {resp.status_code}: {body}")
            except httpx.HTTPError as e:
                last_error = f"{type(e).__name__}: {e}"
                logger.warning(f"[email] network error ({last_error}), retrying (attempt {attempt + 1}/3)")
                await asyncio.sleep(1.5 * (attempt + 1))

    raise RuntimeError(f"Failed to send email via Resend after retries: {last_error}")


def _wrap_email_html(title: str, body_html: str, footer_html: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{escape(title)}</title>
</head>
<body style="margin:0;padding:0;background-color:#121519;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#e9ecef;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#121519;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background-color:#1e2228;border:1px solid #343a40;border-top:4px solid #ee0000;border-radius:10px;overflow:hidden;">
          <tr>
            <td style="padding:20px 24px;border-bottom:1px solid #343a40;">
              <div style="font-size:16px;font-weight:700;color:#ffffff;">Red Hat Product Lifecycle Dashboard</div>
              <div style="font-size:12px;color:#adb5bd;margin-top:2px;">Automated Support &amp; EOL Alerts</div>
            </td>
          </tr>
          <tr>
            <td style="padding:24px;font-size:14px;line-height:1.6;color:#e9ecef;">
              {body_html}
            </td>
          </tr>
          <tr>
            <td style="padding:16px 24px;background-color:#16191d;border-top:1px solid #343a40;font-size:12px;color:#adb5bd;line-height:1.5;">
              {footer_html}
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""


def _format_frequency_label(freq: Optional[str]) -> str:
    return {
        "daily": "Daily (immediate when a threshold is crossed)",
        "weekly": "Weekly digest (Mondays)",
        "monthly": "Monthly digest (1st of month)",
    }.get((freq or "weekly").lower(), "Weekly digest (Mondays)")


async def send_verification_email(subscriber: dict, base_url: Optional[str] = None) -> dict:
    root = (base_url or APP_BASE_URL).rstrip("/")
    verify_url = f"{root}/alerts/verify?token={subscriber['verify_token']}"
    unsub_url = f"{root}/alerts/unsubscribe?token={subscriber['manage_token']}"
    watched = _format_watched_summary(subscriber.get("items", []))
    thresholds = ", ".join(f"{d}d" for d in subscriber.get("thresholds", [120, 90, 60, 30]))
    cadence = _format_frequency_label(subscriber.get("frequency"))

    body_html = f"""
      <p style="margin:0 0 14px 0;">Please confirm your email address to activate Red Hat lifecycle expiration alerts.</p>
      <div style="background-color:#16191d;border:1px solid #343a40;border-radius:8px;padding:12px 16px;margin:0 0 20px 0;font-size:13px;">
        <div><strong style="color:#ffffff;">Watching:</strong> {escape(watched)}</div>
        <div style="margin-top:4px;"><strong style="color:#ffffff;">Reminder thresholds:</strong> {escape(thresholds)} before expiry</div>
        <div style="margin-top:4px;"><strong style="color:#ffffff;">Cadence:</strong> {escape(cadence)}</div>
      </div>
      <p style="margin:0 0 20px 0;text-align:center;">
        <a href="{escape(verify_url)}" style="display:inline-block;background-color:#ee0000;color:#ffffff;text-decoration:none;font-weight:600;padding:12px 24px;border-radius:8px;font-size:14px;">
          Confirm Email Subscription
        </a>
      </p>
      <p style="margin:0;font-size:12px;color:#adb5bd;">If you did not request this, you can safely ignore this email — no alerts will be sent unless you confirm.</p>
    """
    footer_html = (
        f'Dashboard: <a href="{escape(root)}" style="color:#f87171;">{escape(root)}</a> &bull; '
        f'<a href="{escape(unsub_url)}" style="color:#adb5bd;">Cancel request</a>'
    )
    html = _wrap_email_html("Confirm Red Hat Lifecycle Alerts", body_html, footer_html)
    text = (
        "Confirm your Red Hat Product Lifecycle Dashboard alerts subscription.\n\n"
        f"Watching: {watched}\n"
        f"Reminder thresholds: {thresholds} before expiry\n"
        f"Cadence: {cadence}\n\n"
        f"Confirm here: {verify_url}\n\n"
        "If you did not request this, ignore this email."
    )
    return await send_resend_email(
        to=subscriber["email"],
        subject="Confirm your Red Hat Lifecycle Alerts subscription",
        html=html,
        text=text,
        idempotency_key=f"verify-{subscriber['id']}-{(subscriber.get('verify_token') or '')[:16]}",
    )


async def send_manage_link_email(subscriber: dict, base_url: Optional[str] = None) -> dict:
    root = (base_url or APP_BASE_URL).rstrip("/")
    manage_url = f"{root}/alerts/manage?token={subscriber['manage_token']}"
    unsub_url = f"{root}/alerts/unsubscribe?token={subscriber['manage_token']}"
    watched = _format_watched_summary(subscriber.get("items", []))
    thresholds = ", ".join(f"{d}d" for d in subscriber.get("thresholds", [120, 90, 60, 30]))
    cadence = _format_frequency_label(subscriber.get("frequency"))

    body_html = f"""
      <p style="margin:0 0 14px 0;">You're already subscribed to Red Hat Lifecycle Alerts. Use the link below to update your watched products, cadence, or reminder thresholds.</p>
      <div style="background-color:#16191d;border:1px solid #343a40;border-radius:8px;padding:12px 16px;margin:0 0 20px 0;font-size:13px;">
        <div><strong style="color:#ffffff;">Currently watching:</strong> {escape(watched)}</div>
        <div style="margin-top:4px;"><strong style="color:#ffffff;">Thresholds:</strong> {escape(thresholds)}</div>
        <div style="margin-top:4px;"><strong style="color:#ffffff;">Cadence:</strong> {escape(cadence)}</div>
      </div>
      <p style="margin:0 0 16px 0;text-align:center;">
        <a href="{escape(manage_url)}" style="display:inline-block;background-color:#ee0000;color:#ffffff;text-decoration:none;font-weight:600;padding:12px 24px;border-radius:8px;font-size:14px;">
          Manage Alert Preferences
        </a>
      </p>
    """
    footer_html = (
        f'<a href="{escape(root)}" style="color:#f87171;">Open Dashboard</a> &bull; '
        f'<a href="{escape(unsub_url)}" style="color:#adb5bd;">Unsubscribe</a>'
    )
    html = _wrap_email_html("Manage Red Hat Lifecycle Alerts", body_html, footer_html)
    text = (
        "You're already subscribed to Red Hat Lifecycle Alerts.\n\n"
        f"Currently watching: {watched}\n"
        f"Thresholds: {thresholds}\n"
        f"Cadence: {cadence}\n\n"
        f"Manage preferences: {manage_url}\n"
        f"Unsubscribe: {unsub_url}\n"
    )
    return await send_resend_email(
        to=subscriber["email"],
        subject="Manage your Red Hat Lifecycle Alerts subscription",
        html=html,
        text=text,
        idempotency_key=f"manage-{subscriber['id']}-{subscriber.get('updated_at', '')}",
    )


def _urgency_badge_style(threshold_days: int) -> tuple[str, str]:
    if threshold_days <= 0:
        return ("#dc3545", "#ffffff")
    if threshold_days <= 30:
        return ("#dc3545", "#ffffff")
    if threshold_days <= 60:
        return ("#fd7e14", "#000000")
    if threshold_days <= 90:
        return ("#ffc107", "#000000")
    return ("#0dcaf0", "#000000")


async def send_alert_digest_email(
    subscriber: dict,
    alerts: list[dict],
    today_str: str,
    base_url: Optional[str] = None,
    *,
    subject_prefix: str = "",
    idempotency_suffix: Optional[str] = None,
) -> dict:
    """Send one consolidated digest email listing all newly-crossed lifecycle milestones."""
    root = (base_url or APP_BASE_URL).rstrip("/")
    manage_url = f"{root}/alerts/manage?token={subscriber['manage_token']}"
    unsub_url = f"{root}/alerts/unsubscribe?token={subscriber['manage_token']}"

    rows_html = []
    text_lines = []
    for a in alerts:
        bg, fg = _urgency_badge_style(a["threshold_days"])
        days_left = a["days_remaining"]
        if days_left <= 0:
            badge_label = "EOL"
            detail = f"Ended {a['target_date']}"
        else:
            badge_label = f"{days_left}d left"
            detail = f"Ends {a['target_date']}"
        link = a.get("official_link") or root
        rows_html.append(
            f"""<tr>
              <td style="padding:10px 8px;border-bottom:1px solid #2b3036;color:#ffffff;font-weight:600;">
                <a href="{escape(link)}" style="color:#ffffff;text-decoration:none;">{escape(a['product'])} {escape(a['version'])}</a>
              </td>
              <td style="padding:10px 8px;border-bottom:1px solid #2b3036;color:#ced4da;">{escape(a['status'])}</td>
              <td style="padding:10px 8px;border-bottom:1px solid #2b3036;color:#ced4da;white-space:nowrap;">{escape(a['target_date'])}</td>
              <td style="padding:10px 8px;border-bottom:1px solid #2b3036;text-align:right;white-space:nowrap;">
                <span style="display:inline-block;background-color:{bg};color:{fg};font-weight:700;font-size:11px;padding:3px 8px;border-radius:12px;">{escape(badge_label)}</span>
              </td>
            </tr>"""
        )
        text_lines.append(
            f"- {a['product']} {a['version']} ({a['status']}): {detail} [{badge_label}] — {link}"
        )

    count = len(alerts)
    base_subject = (
        f"Red Hat Lifecycle Alert: {alerts[0]['product']} {alerts[0]['version']} ({alerts[0]['days_remaining']}d remaining)"
        if count == 1 and alerts[0]["days_remaining"] > 0
        else (
            f"Red Hat Lifecycle Alert: {alerts[0]['product']} {alerts[0]['version']} reached EOL"
            if count == 1
            else f"Red Hat Lifecycle Alert: {count} upcoming support expirations"
        )
    )
    subject = f"{subject_prefix}{base_subject}" if subject_prefix else base_subject

    body_html = f"""
      <p style="margin:0 0 16px 0;">The following Red Hat product versions in your watchlist crossed a support reminder threshold on <strong>{escape(today_str)}</strong>:</p>
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:13px;margin:0 0 20px 0;">
        <thead>
          <tr style="background-color:#16191d;color:#adb5bd;text-transform:uppercase;font-size:11px;">
            <th align="left" style="padding:8px;border-bottom:1px solid #343a40;">Product</th>
            <th align="left" style="padding:8px;border-bottom:1px solid #343a40;">Phase</th>
            <th align="left" style="padding:8px;border-bottom:1px solid #343a40;">Expiry Date</th>
            <th align="right" style="padding:8px;border-bottom:1px solid #343a40;">Urgency</th>
          </tr>
        </thead>
        <tbody>
          {"".join(rows_html)}
        </tbody>
      </table>
      <p style="margin:0 0 8px 0;text-align:center;">
        <a href="{escape(root)}" style="display:inline-block;background-color:#ee0000;color:#ffffff;text-decoration:none;font-weight:600;padding:10px 20px;border-radius:8px;font-size:13px;">
          View Live Lifecycle Dashboard
        </a>
      </p>
      <p style="margin:16px 0 0 0;font-size:12px;color:#adb5bd;">
        Dates are fetched from the official Red Hat Product Life Cycles API. Always verify critical upgrade plans against the linked Red Hat policy pages.
      </p>
    """
    footer_html = (
        f'<a href="{escape(manage_url)}" style="color:#f87171;">Manage alert preferences</a> &bull; '
        f'<a href="{escape(unsub_url)}" style="color:#adb5bd;">Unsubscribe</a> &bull; '
        f'<a href="{escape(root)}" style="color:#adb5bd;">{escape(root)}</a>'
    )
    html = _wrap_email_html(subject, body_html, footer_html)
    text = (
        f"Red Hat Lifecycle Alerts ({today_str})\n\n"
        "The following watched versions crossed a support reminder threshold:\n\n"
        + "\n".join(text_lines)
        + f"\n\nDashboard: {root}\nManage preferences: {manage_url}\nUnsubscribe: {unsub_url}\n"
    )

    idem = f"digest-{subscriber['id']}-{today_str}"
    if idempotency_suffix:
        idem = f"{idem}-{idempotency_suffix}"

    return await send_resend_email(
        to=subscriber["email"],
        subject=subject,
        html=html,
        text=text,
        idempotency_key=idem,
        headers={
            "List-Unsubscribe": f"<{unsub_url}>",
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
        },
    )


async def send_admin_magic_link_email(
    to: str,
    magic_url: str,
    *,
    expires_minutes: int = 15,
    base_url: Optional[str] = None,
    idempotency_key: str = "",
) -> dict:
    """Send a one-time admin sign-in magic link via Resend."""
    root = (base_url or APP_BASE_URL).rstrip("/")
    body_html = f"""
      <p style="margin:0 0 14px 0;">A one-time sign-in link was requested for the <strong>Red Hat Product Lifecycle Dashboard</strong> admin console.</p>
      <p style="margin:0 0 20px 0;text-align:center;">
        <a href="{escape(magic_url)}" style="display:inline-block;background-color:#ee0000;color:#ffffff;text-decoration:none;font-weight:600;padding:12px 26px;border-radius:8px;font-size:14px;">
          Sign in to Admin Console
        </a>
      </p>
      <p style="margin:0;font-size:12px;color:#adb5bd;">
        This link expires in <strong>{expires_minutes} minutes</strong> and can only be used once. If you did not request this, you can safely ignore this email.
      </p>
    """
    footer_html = f'Dashboard: <a href="{escape(root)}" style="color:#f87171;">{escape(root)}</a>'
    html = _wrap_email_html("Admin Sign-In Link", body_html, footer_html)
    text = (
        "Admin Sign-In Link — Red Hat Product Lifecycle Dashboard\n\n"
        f"Sign in here (expires in {expires_minutes} minutes, single use):\n{magic_url}\n\n"
        "If you did not request this, ignore this email."
    )
    return await send_resend_email(
        to=to,
        subject="Your Admin Sign-In Link — Red Hat Lifecycle Dashboard",
        html=html,
        text=text,
        idempotency_key=idempotency_key or f"admin-magic-{to}",
    )


_URL_RE = re.compile(r"(https?://[^\s<>()\"']+)")
_BOLD_RE = re.compile(r"\*\*([^\*\n]+?)\*\*")


def _format_inline_safe(line: str) -> str:
    """HTML-escape a line, then apply safe **bold** and https:// auto-linking."""
    escaped = escape(line)
    escaped = _BOLD_RE.sub(r'<strong style="color:#ffffff;">\1</strong>', escaped)

    def _linkify(m: re.Match) -> str:
        url = m.group(1)
        trailing = ""
        while url and url[-1] in ".,;:!?)":
            trailing = url[-1] + trailing
            url = url[:-1]
        return f'<a href="{url}" style="color:#f87171;text-decoration:underline;">{url}</a>{trailing}'

    return _URL_RE.sub(_linkify, escaped)


def _eol_badge_style(days_remaining: int) -> tuple[str, str, str]:
    """Return (bg_hex, fg_hex, badge_label) for an EOL table row."""
    if days_remaining <= 0:
        return ("#dc3545", "#ffffff", "EOL")
    if days_remaining <= 30:
        return ("#dc3545", "#ffffff", f"{days_remaining}d left")
    if days_remaining <= 60:
        return ("#fd7e14", "#000000", f"{days_remaining}d left")
    if days_remaining <= 90:
        return ("#ffc107", "#000000", f"{days_remaining}d left")
    if days_remaining <= 120:
        return ("#0dcaf0", "#000000", f"{days_remaining}d left")
    return ("#198754", "#ffffff", f"{days_remaining}d left")


def render_custom_email_html(
    subject: str,
    body_text: str,
    *,
    cta_label: str = "",
    cta_url: str = "",
    eol_rows: Optional[list[dict]] = None,
    manage_url: Optional[str] = None,
    unsub_url: Optional[str] = None,
    base_url: Optional[str] = None,
) -> tuple[str, str]:
    """Safely render a plain/light-markdown admin email into branded HTML + plain text."""
    root = (base_url or APP_BASE_URL).rstrip("/")
    clean_body = (body_text or "").replace("\r\n", "\n").strip()

    blocks_html: list[str] = []
    paragraphs = re.split(r"\n\s*\n", clean_body) if clean_body else []
    for para in paragraphs:
        lines = [ln.rstrip() for ln in para.split("\n") if ln.strip()]
        if not lines:
            continue
        if all(ln.lstrip().startswith(("- ", "* ")) for ln in lines):
            items_html = "".join(
                f'<li style="margin:4px 0;">{_format_inline_safe(ln.lstrip()[2:].strip())}</li>'
                for ln in lines
            )
            blocks_html.append(f'<ul style="margin:0 0 14px 0;padding-left:20px;">{items_html}</ul>')
        else:
            joined = "<br>".join(_format_inline_safe(ln) for ln in lines)
            blocks_html.append(f'<p style="margin:0 0 14px 0;">{joined}</p>')

    eol_text_lines: list[str] = []
    if eol_rows:
        tr_html: list[str] = []
        for row in eol_rows:
            days = int(row.get("days_remaining", 0))
            bg, fg, badge_label = _eol_badge_style(days)
            link = row.get("official_link") or root
            prod = row.get("product", "")
            ver = row.get("version", "")
            status = row.get("status", "")
            target_date = row.get("target_date", "")
            tr_html.append(
                f"""<tr>
                  <td style="padding:9px 8px;border-bottom:1px solid #2b3036;color:#ffffff;font-weight:600;">
                    <a href="{escape(link)}" style="color:#ffffff;text-decoration:none;">{escape(prod)} {escape(ver)}</a>
                  </td>
                  <td style="padding:9px 8px;border-bottom:1px solid #2b3036;color:#ced4da;">{escape(status)}</td>
                  <td style="padding:9px 8px;border-bottom:1px solid #2b3036;color:#ced4da;white-space:nowrap;">{escape(target_date)}</td>
                  <td style="padding:9px 8px;border-bottom:1px solid #2b3036;text-align:right;white-space:nowrap;">
                    <span style="display:inline-block;background-color:{bg};color:{fg};font-weight:700;font-size:11px;padding:3px 8px;border-radius:12px;">{escape(badge_label)}</span>
                  </td>
                </tr>"""
            )
            detail = f"Ended {target_date}" if days <= 0 else f"Ends {target_date}"
            eol_text_lines.append(f"- {prod} {ver} ({status}): {detail} [{badge_label}] — {link}")

        blocks_html.append(
            f"""<div style="margin:18px 0 14px 0;">
              <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;color:#f87171;margin:0 0 8px 0;">
                Red Hat Product Support &amp; EOL Dates
              </div>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:13px;border:1px solid #343a40;border-radius:8px;overflow:hidden;">
                <thead>
                  <tr style="background-color:#16191d;color:#adb5bd;text-transform:uppercase;font-size:11px;">
                    <th align="left" style="padding:8px;border-bottom:1px solid #343a40;">Product</th>
                    <th align="left" style="padding:8px;border-bottom:1px solid #343a40;">Phase</th>
                    <th align="left" style="padding:8px;border-bottom:1px solid #343a40;">Support End / EOL</th>
                    <th align="right" style="padding:8px;border-bottom:1px solid #343a40;">Timeline</th>
                  </tr>
                </thead>
                <tbody>
                  {"".join(tr_html)}
                </tbody>
              </table>
              <div style="font-size:11px;color:#adb5bd;margin-top:6px;">
                Dates are fetched live from the official Red Hat Product Life Cycles API.
              </div>
            </div>"""
        )

    clean_cta_label = (cta_label or "").strip()
    clean_cta_url = (cta_url or "").strip()
    if clean_cta_label and clean_cta_url.startswith(("http://", "https://")):
        blocks_html.append(
            f"""<p style="margin:20px 0 8px 0;text-align:center;">
              <a href="{escape(clean_cta_url)}" style="display:inline-block;background-color:#ee0000;color:#ffffff;text-decoration:none;font-weight:600;padding:11px 22px;border-radius:8px;font-size:14px;">
                {escape(clean_cta_label)}
              </a>
            </p>"""
        )

    footer_parts = [f'<a href="{escape(root)}" style="color:#f87171;">Open Dashboard</a>']
    if manage_url:
        footer_parts.append(f'<a href="{escape(manage_url)}" style="color:#adb5bd;">Manage preferences</a>')
    if unsub_url:
        footer_parts.append(f'<a href="{escape(unsub_url)}" style="color:#adb5bd;">Unsubscribe</a>')
    footer_html = " &bull; ".join(footer_parts)

    html = _wrap_email_html(subject, "\n".join(blocks_html), footer_html)

    text_parts: list[str] = []
    if clean_body:
        text_parts.append(clean_body)
    if eol_text_lines:
        text_parts.append("Red Hat Product Support & EOL Dates:\n" + "\n".join(eol_text_lines))
    if clean_cta_label and clean_cta_url.startswith(("http://", "https://")):
        text_parts.append(f"{clean_cta_label}: {clean_cta_url}")
    footer_text = [f"---\nDashboard: {root}"]
    if manage_url:
        footer_text.append(f"Manage preferences: {manage_url}")
    if unsub_url:
        footer_text.append(f"Unsubscribe: {unsub_url}")
    text_parts.append("\n".join(footer_text))
    plain_text = "\n\n".join(text_parts) + "\n"
    return html, plain_text


async def send_admin_custom_email(
    *,
    to: str,
    subject: str,
    body_text: str,
    cta_label: str = "",
    cta_url: str = "",
    eol_rows: Optional[list[dict]] = None,
    subscriber: Optional[dict] = None,
    base_url: Optional[str] = None,
    idempotency_key: str,
) -> dict:
    """Send a custom admin email to a subscriber or ad-hoc email address."""
    root = (base_url or APP_BASE_URL).rstrip("/")
    manage_url = (
        f"{root}/alerts/manage?token={subscriber['manage_token']}"
        if subscriber and subscriber.get("manage_token")
        else None
    )
    unsub_url = (
        f"{root}/alerts/unsubscribe?token={subscriber['manage_token']}"
        if subscriber and subscriber.get("manage_token")
        else None
    )
    html, text = render_custom_email_html(
        subject,
        body_text,
        cta_label=cta_label,
        cta_url=cta_url,
        eol_rows=eol_rows,
        manage_url=manage_url,
        unsub_url=unsub_url,
        base_url=root,
    )
    headers = (
        {
            "List-Unsubscribe": f"<{unsub_url}>",
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
        }
        if unsub_url
        else None
    )
    return await send_resend_email(
        to=to,
        subject=subject,
        html=html,
        text=text,
        idempotency_key=idempotency_key,
        headers=headers,
    )
