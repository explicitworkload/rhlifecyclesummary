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
    subject = (
        f"Red Hat Lifecycle Alert: {alerts[0]['product']} {alerts[0]['version']} ({alerts[0]['days_remaining']}d remaining)"
        if count == 1 and alerts[0]["days_remaining"] > 0
        else (
            f"Red Hat Lifecycle Alert: {alerts[0]['product']} {alerts[0]['version']} reached EOL"
            if count == 1
            else f"Red Hat Lifecycle Alert: {count} upcoming support expirations"
        )
    )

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

    return await send_resend_email(
        to=subscriber["email"],
        subject=subject,
        html=html,
        text=text,
        idempotency_key=f"digest-{subscriber['id']}-{today_str}",
        headers={
            "List-Unsubscribe": f"<{unsub_url}>",
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
        },
    )
