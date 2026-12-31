"""Slack, Microsoft Teams, and Discord webhook sender with strict SSRF host allowlisting.

Sends rich native payloads:
- Slack: Block Kit message
- Discord: Rich Embed
- Microsoft Teams: Adaptive Card v1.4 (compatible with Workflows / Power Automate and legacy webhooks)
"""

import asyncio
import logging
import os
import re
from typing import Optional
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("custom_access")

APP_BASE_URL = os.environ.get(
    "APP_BASE_URL", "https://rhlifecycle.kubernetes.day"
).strip().rstrip("/")

# Strict HTTPS host allowlist to prevent SSRF via user-supplied webhook URLs.
_SLACK_HOSTS = {"hooks.slack.com", "hooks.slack-gov.com"}
_DISCORD_HOSTS = {
    "discord.com",
    "discordapp.com",
    "canary.discord.com",
    "ptb.discord.com",
}
_TEAMS_HOST_SUFFIXES = (
    ".webhook.office.com",
    ".logic.azure.com",
    ".environment.api.powerplatform.com",
)


def validate_and_detect_webhook(url: str) -> tuple[Optional[str], Optional[str]]:
    """Validate a webhook URL against the SSRF allowlist and return (channel_type, error)."""
    cleaned = (url or "").strip()
    if not cleaned or len(cleaned) > 1000:
        return None, "Please enter a valid webhook URL."

    try:
        parsed = urlparse(cleaned)
    except Exception:
        return None, "Invalid webhook URL format."

    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None, "Webhook URL must use HTTPS."
    if parsed.username or parsed.password:
        return None, "Webhook URL must not contain embedded credentials."

    host = parsed.hostname.lower()
    path = parsed.path or ""

    if host in _SLACK_HOSTS:
        if not path.startswith("/services/"):
            return None, "Slack webhook URL must start with https://hooks.slack.com/services/..."
        return "slack", None

    if host in _DISCORD_HOSTS:
        if not re.match(r"^/api(/v\d+)?/webhooks/\d+/[^/\s]+", path):
            return None, "Discord webhook URL must match https://discord.com/api/webhooks/<id>/<token>"
        return "discord", None

    if any(host.endswith(suffix) and len(host) > len(suffix) for suffix in _TEAMS_HOST_SUFFIXES):
        if not path or path == "/":
            return None, "Microsoft Teams webhook URL is missing its path."
        return "teams", None

    return (
        None,
        "Unsupported webhook host. Allowed: Slack (hooks.slack.com), Discord (discord.com/api/webhooks), "
        "and Microsoft Teams (*.webhook.office.com, *.logic.azure.com, *.environment.api.powerplatform.com).",
    )


def mask_webhook_url(url: str) -> str:
    """Mask secret tokens in a webhook URL for safe display/logging."""
    try:
        parsed = urlparse(url)
        parts = [p for p in (parsed.path or "").split("/") if p]
        if len(parts) >= 2:
            shown = "/".join(parts[:2])
            return f"https://{parsed.hostname}/{shown}/•••"
        return f"https://{parsed.hostname}/•••"
    except Exception:
        return "https://•••"


def _format_watched_summary(items: list[dict]) -> str:
    if not items:
        return "All tracked Red Hat products"
    parts = [
        i["product"] if i.get("version", "*") == "*" else f"{i['product']} {i['version']}"
        for i in items
        if i.get("product")
    ]
    return ", ".join(parts) if parts else "All tracked Red Hat products"


def _urgency_icon(days_remaining: int) -> str:
    if days_remaining <= 30:
        return "🔴"
    if days_remaining <= 60:
        return "🟠"
    if days_remaining <= 90:
        return "🟡"
    return "🔵"


def _format_frequency_label(freq: Optional[str]) -> str:
    return {
        "daily": "Daily (immediate)",
        "weekly": "Weekly digest (Mondays)",
        "monthly": "Monthly digest (1st of month)",
    }.get((freq or "weekly").lower(), "Weekly digest (Mondays)")


def _build_welcome_payload(
    channel_type: str, sub: dict, base_url: str
) -> dict:
    watched = _format_watched_summary(sub.get("items", []))
    thresholds = ", ".join(f"{d}d" for d in sub.get("thresholds", [120, 90, 60, 30]))
    cadence = _format_frequency_label(sub.get("frequency"))
    manage_url = f"{base_url}/webhooks/manage?token={sub['manage_token']}"
    label = sub.get("label") or channel_type.title()

    if channel_type == "slack":
        return {
            "text": f"Red Hat Lifecycle Alerts connected ({label})",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": "Red Hat Lifecycle Alerts Connected"},
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*Watching:* {watched}\n"
                            f"*Reminders:* {thresholds} before expiry\n"
                            f"*Cadence:* {cadence}\n"
                            f"You'll receive a concise summary here whenever a watched version crosses a threshold."
                        ),
                    },
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": f"<{base_url}|Open Dashboard>  •  <{manage_url}|Manage or Remove Webhook>",
                        }
                    ],
                },
            ],
        }

    if channel_type == "discord":
        return {
            "username": "Red Hat Lifecycle Dashboard",
            "embeds": [
                {
                    "title": "Red Hat Lifecycle Alerts Connected",
                    "url": base_url,
                    "color": 0xEE0000,
                    "description": "This channel will receive alerts whenever watched Red Hat product versions cross a support reminder threshold.",
                    "fields": [
                        {"name": "Watching", "value": watched[:1024], "inline": False},
                        {"name": "Reminder Lead Times", "value": f"{thresholds} before expiry", "inline": True},
                        {"name": "Cadence", "value": cadence, "inline": True},
                        {"name": "Manage / Remove", "value": f"[Manage preferences]({manage_url})", "inline": False},
                    ],
                }
            ],
        }

    # Microsoft Teams — Adaptive Card v1.4 (works in Power Automate Workflows & Incoming Webhooks)
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "text": "Red Hat Lifecycle Alerts Connected",
                            "weight": "Bolder",
                            "size": "Medium",
                            "color": "Attention",
                        },
                        {
                            "type": "TextBlock",
                            "text": "This channel will receive alerts when watched Red Hat versions cross a support expiration threshold.",
                            "wrap": True,
                        },
                        {
                            "type": "FactSet",
                            "facts": [
                                {"title": "Watching", "value": watched},
                                {"title": "Reminders", "value": f"{thresholds} before expiry"},
                                {"title": "Cadence", "value": cadence},
                            ],
                        },
                    ],
                    "actions": [
                        {"type": "Action.OpenUrl", "title": "Open Dashboard", "url": base_url},
                        {"type": "Action.OpenUrl", "title": "Manage / Remove", "url": manage_url},
                    ],
                },
            }
        ],
    }


def _build_digest_payload(
    channel_type: str, sub: dict, alerts: list[dict], today_str: str, base_url: str
) -> dict:
    manage_url = f"{base_url}/webhooks/manage?token={sub['manage_token']}"
    count = len(alerts)
    headline = (
        f"Red Hat Lifecycle Alert: {alerts[0]['product']} {alerts[0]['version']}"
        if count == 1
        else f"Red Hat Lifecycle Alert: {count} upcoming expirations ({today_str})"
    )

    if channel_type == "slack":
        lines = []
        for a in alerts[:20]:
            icon = _urgency_icon(a["days_remaining"])
            status_tag = "EOL" if a["days_remaining"] <= 0 else f"{a['days_remaining']}d left"
            link = a.get("official_link") or base_url
            lines.append(
                f"{icon} *<{link}|{a['product']} {a['version']}>* — {a['status']} | Ends `{a['target_date']}` (*{status_tag}*)"
            )
        if count > 20:
            lines.append(f"_…and {count - 20} more on the dashboard._")
        return {
            "text": headline,
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": headline[:150]}},
                {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}},
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": f"As of {today_str}  •  <{base_url}|View Dashboard>  •  <{manage_url}|Manage / Remove>",
                        }
                    ],
                },
            ],
        }

    if channel_type == "discord":
        min_days = min(a["days_remaining"] for a in alerts)
        color = 0xDC3545 if min_days <= 30 else (0xFD7E14 if min_days <= 60 else (0xFFC107 if min_days <= 90 else 0x0DCAF0))
        fields = []
        for a in alerts[:15]:
            icon = _urgency_icon(a["days_remaining"])
            status_tag = "EOL" if a["days_remaining"] <= 0 else f"{a['days_remaining']}d remaining"
            link = a.get("official_link") or base_url
            fields.append(
                {
                    "name": f"{icon} {a['product']} {a['version']}",
                    "value": f"{a['status']} • Expires **{a['target_date']}** ({status_tag}) • [Policy]({link})",
                    "inline": False,
                }
            )
        return {
            "username": "Red Hat Lifecycle Dashboard",
            "embeds": [
                {
                    "title": headline[:256],
                    "url": base_url,
                    "color": color,
                    "description": f"Watched versions crossing reminder thresholds on **{today_str}** • [Manage / Remove]({manage_url})",
                    "fields": fields,
                }
            ],
        }

    # Microsoft Teams Adaptive Card
    facts = []
    for a in alerts[:15]:
        icon = _urgency_icon(a["days_remaining"])
        status_tag = "EOL" if a["days_remaining"] <= 0 else f"{a['days_remaining']}d left"
        facts.append(
            {
                "title": f"{icon} {a['product']} {a['version']}",
                "value": f"{a['status']} — ends {a['target_date']} ({status_tag})",
            }
        )
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "text": headline,
                            "weight": "Bolder",
                            "size": "Medium",
                            "color": "Attention",
                            "wrap": True,
                        },
                        {
                            "type": "TextBlock",
                            "text": f"The following watched Red Hat versions crossed a reminder threshold on {today_str}:",
                            "wrap": True,
                        },
                        {"type": "FactSet", "facts": facts},
                    ],
                    "actions": [
                        {"type": "Action.OpenUrl", "title": "View Dashboard", "url": base_url},
                        {"type": "Action.OpenUrl", "title": "Manage / Remove", "url": manage_url},
                    ],
                },
            }
        ],
    }


async def _post_webhook(url: str, payload: dict) -> None:
    masked = mask_webhook_url(url)
    last_error = "Unknown error"
    async with httpx.AsyncClient(timeout=15.0) as client:
        for attempt in range(3):
            try:
                resp = await client.post(
                    url,
                    headers={"Content-Type": "application/json"},
                    json=payload,
                )
                if 200 <= resp.status_code < 300:
                    logger.info(f"[webhook] posted ok status={resp.status_code} target={masked}")
                    return
                if resp.status_code == 429:
                    retry_after = float(resp.headers.get("retry-after", str(2 ** attempt)))
                    logger.warning(f"[webhook] 429 rate limited on {masked}, retrying in {retry_after}s")
                    await asyncio.sleep(min(retry_after, 15.0))
                    continue
                if resp.status_code >= 500:
                    last_error = f"HTTP {resp.status_code}"
                    await asyncio.sleep(1.0 * (attempt + 1))
                    continue
                body = resp.text[:200]
                logger.error(f"[webhook] client error {resp.status_code} on {masked}: {body}")
                raise RuntimeError(f"Webhook returned HTTP {resp.status_code}: {body}")
            except httpx.HTTPError as e:
                last_error = f"{type(e).__name__}: {e}"
                await asyncio.sleep(1.0 * (attempt + 1))
    raise RuntimeError(f"Webhook delivery failed after retries ({last_error})")


async def send_webhook_welcome(sub: dict, base_url: Optional[str] = None) -> None:
    root = (base_url or APP_BASE_URL).rstrip("/")
    payload = _build_welcome_payload(sub["channel_type"], sub, root)
    await _post_webhook(sub["webhook_url"], payload)


async def send_webhook_digest(
    sub: dict, alerts: list[dict], today_str: str, base_url: Optional[str] = None
) -> None:
    root = (base_url or APP_BASE_URL).rstrip("/")
    payload = _build_digest_payload(sub["channel_type"], sub, alerts, today_str, root)
    await _post_webhook(sub["webhook_url"], payload)
