import asyncio
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from difflib import get_close_matches
import hmac
from html import escape as html_escape
import json
import logging
import os
import re
import time
from xml.sax.saxutils import escape as xml_escape

from typing import Optional
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import httpx
from pydantic import BaseModel
import traceback

from starlette.middleware.base import BaseHTTPMiddleware
from azure_token_refresh import AZURE_CONFIGURED, DEPLOYMENT as AZURE_DEPLOYMENT, get_token as azure_get_token, get_chat_url as azure_get_chat_url, start_background_refresh as azure_start_refresh
import alerts_store
from admin import AdminContext, create_admin_router
from email_sender import (
    APP_BASE_URL,
    EMAIL_CONFIGURED,
    EMAIL_FROM,
    send_alert_digest_email,
    send_manage_link_email,
    send_verification_email,
)
from webhook_sender import (
    mask_webhook_url,
    send_webhook_digest,
    send_webhook_welcome,
    validate_and_detect_webhook,
)


@asynccontextmanager
async def _app_lifespan(_app: FastAPI):
    try:
        await alerts_store.ensure_schema()
    except Exception as e:
        logger.warning(f"[startup] alerts_store.ensure_schema() deferred: {type(e).__name__}: {e}")
    yield


# 1. Initialize App & Logger
app = FastAPI(title="Red Hat Product Life Cycle Dashboard", lifespan=_app_lifespan)
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

azure_start_refresh()

# Custom application logger
logger = logging.getLogger("custom_access")
logger.setLevel(logging.INFO)

# Outputs to stdout if no handlers exist
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s: %(asctime)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
    logger.addHandler(handler)

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception on {request.method} {request.url.path}: {type(exc).__name__}: {exc}\n{traceback.format_exc()}")
    return JSONResponse(status_code=500, content={"error": f"{type(exc).__name__}: {str(exc)}"})
    

PRODUCTS_CONFIG = {
    "Red Hat Enterprise Linux": {
        "link": "https://access.redhat.com/support/policy/updates/errata"
    },
    "Red Hat OpenShift Container Platform": {
        "link": "https://access.redhat.com/support/policy/updates/openshift"
    },
    "Red Hat OpenShift AI Self-Managed": {
        "link": "https://access.redhat.com/support/policy/updates/rhoai-sm/lifecycle"
    },
    "Red Hat Ansible Automation Platform": {
        "link": "https://access.redhat.com/support/policy/updates/ansible-automation-platform"
    },
    "Red Hat Quay": {
        "link": "https://access.redhat.com/support/policy/updates/rhquay"
    },
    "Red Hat build of Keycloak": {
        "link": "https://access.redhat.com/support/policy/updates/red_hat_build_of_keycloak_notes"
    },
    "Red Hat Single Sign-On": {
        "link": "https://access.redhat.com/support/policy/updates/jboss_notes#p_sso"
    },
    "Red Hat JBoss Enterprise Application Platform": {
        "link": "https://access.redhat.com/support/policy/updates/jboss_notes#p_eap"
    },
    "Red Hat Data Grid": {
        "link": "https://access.redhat.com/support/policy/updates/jboss_notes#p_rhdg"
    },
    "Red Hat Edge Manager": {
        "link": "https://access.redhat.com/support/policy/updates/rhem"
    },
    "Red Hat build of MicroShift": {
        "link": "https://access.redhat.com/support/policy/updates/microshift"
    },
    "Red Hat OpenStack Platform": {
        "link": "https://access.redhat.com/support/policy/updates/openstack/platform"
    },
    "Red Hat OpenStack Services on OpenShift": {
        "link": "https://access.redhat.com/support/policy/updates/openstack/platform"
    },
    "Red Hat Satellite Server": {
        "link": "https://access.redhat.com/support/policy/updates/satellite/"
    },
}

API_URL = "https://access.redhat.com/product-life-cycles/api/v1/products"

class RealIPLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Safely parse X-Forwarded-For only if it exists
        xff = request.headers.get("X-Forwarded-For")
        first_xff = xff.split(",")[0].strip() if xff else None

        real_ip = (
            request.headers.get("X-Visitor-IP")
            or request.headers.get("X-Real-IP")
            or request.headers.get("CF-Connecting-IP")
            or first_xff
            or (request.client.host if request.client else "127.0.0.1")
        )

        response = await call_next(request)

        # Skip logging internal health checks to keep console output clean
        if request.url.path != "/health":
            logger.info(
                f'{real_ip} - "{request.method} {request.url.path} HTTP/{request.scope.get("http_version", "1.1")}" {response.status_code}'
            )
        return response

app.add_middleware(RealIPLoggingMiddleware)


def clean_date_str(val):
    """Sanitize date strings by stripping ISO timestamps, 'N/A' artifacts, and foreign localized strings."""
    if not val or not isinstance(val, str):
        return None
    val = val.strip()

    # Filter out English & Japanese N/A variants
    na_variations = ["N/A", "NONE", "NULL", "", "該当なし", "該当無し"]
    if val.upper() in na_variations or val in na_variations:
        return None

    if val.lower() == "ongoing":
        return "Ongoing"
    if len(val) >= 10 and val[4] == "-" and val[7] == "-":
        return val[:10]
    return val


def format_phase_date(phase_data):
    """Formats phase objects into clean strings while removing foreign N/A prefixes."""
    if not phase_data:
        return "N/A"

    if isinstance(phase_data, str):
        text = (
            phase_data.replace("N/A to ", "")
            .replace("N/A - ", "")
            .replace("該当なし", "")
            .strip()
        )
        cleaned = clean_date_str(text)
        return cleaned if cleaned else ("N/A" if (text.upper() == "N/A" or not text) else text)

    if isinstance(phase_data, dict):
        raw_text = phase_data.get("date_description") or phase_data.get("description") or phase_data.get("text")
        if raw_text and isinstance(raw_text, str):
            cleaned_raw = (
                raw_text.replace("N/A to ", "")
                .replace("N/A - ", "")
                .replace("該当なし", "")
                .strip()
            )
            if cleaned_raw and cleaned_raw.upper() != "N/A":
                if len(cleaned_raw) >= 10 and cleaned_raw[4] == "-" and cleaned_raw[7] == "-":
                    return clean_date_str(cleaned_raw)
                return cleaned_raw

        start_val = clean_date_str(phase_data.get("start_date_description") or phase_data.get("start_date"))
        end_val = clean_date_str(phase_data.get("end_date_description") or phase_data.get("end_date") or phase_data.get("date"))

        if start_val and end_val and start_val != end_val:
            return f"{start_val} to {end_val}"
        elif end_val:
            return str(end_val)
        elif start_val:
            return str(start_val)

    return "N/A"

def extract_dates(phase_data):
    """Extracts start and end date tuple string for status and days remaining calculations."""
    if not phase_data or isinstance(phase_data, str):
        return None, None
    s = phase_data.get("start_date")
    e = phase_data.get("end_date") or phase_data.get("date")

    return clean_date_str(s), clean_date_str(e)


def calculate_days_remaining(end_date_str):
    if not end_date_str:
        return None
    try:
        end_dt = datetime.strptime(end_date_str, "%Y-%m-%d")
        now = datetime.now()
        delta = (end_dt - now).days
        return delta
    except ValueError:
        return None


async def fetch_product_data(client: httpx.AsyncClient, product_name: str, config: dict):
    try:
        response = await client.get(API_URL, params={"name": product_name})
        if response.status_code != 200:
            return None

        data = response.json().get("data", [])
        if not data:
            return None

        product_info = data[0]
        official_link = config.get("link") or product_info.get("link", "#")

        # 1. Group version objects by unique version name
        grouped_versions = {}

        for ver in product_info.get("versions", []):
            ver_name = ver.get("name", "N/A")
            if ver_name not in grouped_versions:
                grouped_versions[ver_name] = {
                    "name": ver_name,
                    "type": ver.get("type", "N/A"),
                    "tier": ver.get("tier") or "N/A",
                    "ocp_compat": ver.get("openshift_compatibility") or "N/A",
                    "ocp_aligned": ver.get("openshift_aligned_version") or ver.get("extra_header_value") or "N/A",
                    "final_minor": ver.get("final_minor_release") or ver.get("last_minor_release") or "N/A",
                    "raw_phases": []
                }
            
            # Accumulate all phases for this version name
            grouped_versions[ver_name]["raw_phases"].extend(ver.get("phases", []))

        parsed_versions = []

        # 2. Parse accumulated phases per version
        for ver_name, ver in grouped_versions.items():
            phases_map = {
                "ga": None,
                "full": None,
                "third_party": None,
                "maint": None,
                "maint1": None,
                "maint2": None,
                "eus1": None,
                "eus2": None,
                "eus3": None,
                "elc": None,
                "long_life": None,
                "els": None,
                "els1": None,
                "els2": None,
                "els3": None,
                "eol": None,
            }

            for phase in ver["raw_phases"]:
                p_name = phase.get("name", "").lower()

                # Base Support Phases
                if "general availability" in p_name or p_name == "ga":
                    phases_map["ga"] = phase
                elif "full support" in p_name:
                    phases_map["full"] = phase
                elif "third-party" in p_name or "third party" in p_name:
                    phases_map["third_party"] = phase
                elif "maintenance support 1" in p_name:
                    phases_map["maint1"] = phase
                elif "maintenance support 2" in p_name:
                    phases_map["maint2"] = phase
                elif "maintenance" in p_name:
                    phases_map["maint"] = phase

                # --- Strict Term 3 Matches (Evaluated BEFORE general checks) ---
                elif "term 3" in p_name or "3" in p_name:
                    if "els" in p_name or "extended life" in p_name:
                        phases_map["els3"] = phase
                    elif "eus" in p_name or "extended update" in p_name:
                        phases_map["eus3"] = phase

                # --- Strict Term 2 Matches (Evaluated BEFORE general checks) ---
                elif "term 2" in p_name or "2" in p_name:
                    if "els" in p_name or "extended life" in p_name:
                        phases_map["els2"] = phase
                    elif "eus" in p_name or "extended update" in p_name:
                        phases_map["eus2"] = phase

                # --- Term 1 / Generic EUS & ELS Matches ---
                elif "term 1" in p_name or "1" in p_name:
                    if "els" in p_name or "extended life" in p_name:
                        phases_map["els1"] = phase
                        if not phases_map["els"]:
                            phases_map["els"] = phase
                    elif "eus" in p_name or "extended update" in p_name:
                        if not phases_map["eus1"]:
                            phases_map["eus1"] = phase

                # --- Fallbacks ---
                elif "extended update support" in p_name or p_name == "eus":
                    if not phases_map["eus1"]:
                        phases_map["eus1"] = phase
                elif "extended life cycle support" in p_name or "extended life support" in p_name or "els" in p_name:
                    phases_map["elc"] = phase
                    if not phases_map["els"]:
                        phases_map["els"] = phase
                    if not phases_map["els1"]:
                        phases_map["els1"] = phase
                elif "extended life phase" in p_name or "long-life" in p_name or "long life" in p_name:
                    phases_map["long_life"] = phase
                elif "end of life" in p_name or "eol" in p_name:
                    phases_map["eol"] = phase

            # Target active end date for urgency calculation
            target_phase = phases_map["maint2"] or phases_map["maint1"] or phases_map["maint"] or phases_map["full"] or phases_map["eus1"] or phases_map["eol"]
            _, raw_end = extract_dates(target_phase)
            days_remaining = calculate_days_remaining(raw_end)

            # Extract raw phase date ranges for client-side status calculation
            phase_ranges = {}
            for k, p_data in phases_map.items():
                s, e = extract_dates(p_data)
                if s or e:
                    phase_ranges[k] = {"start": s, "end": e}

            parsed_versions.append(
                {
                    "name": ver["name"],
                    "type": ver["type"],
                    "tier": ver["tier"],
                    "ocp_compat": ver["ocp_compat"],
                    "ocp_aligned": ver["ocp_aligned"],
                    "days_remaining": days_remaining,
                    "phase_ranges": phase_ranges,
                    "ga": format_phase_date(phases_map["ga"]),
                    "full": format_phase_date(phases_map["full"]),
                    "third_party": format_phase_date(phases_map["third_party"]),
                    "maint": format_phase_date(phases_map["maint"]),
                    "maint1": format_phase_date(phases_map["maint1"]),
                    "maint2": format_phase_date(phases_map["maint2"]),
                    "eus1": format_phase_date(phases_map["eus1"]),
                    "eus2": format_phase_date(phases_map["eus2"]),
                    "eus3": format_phase_date(phases_map["eus3"]),
                    "elc": format_phase_date(phases_map["elc"]),
                    "long_life": format_phase_date(phases_map["long_life"]),
                    "els": format_phase_date(phases_map["els"]),
                    "els1": format_phase_date(phases_map["els1"]),
                    "els2": format_phase_date(phases_map["els2"]),
                    "els3": format_phase_date(phases_map["els3"]),
                    "eol": format_phase_date(phases_map["eol"]),
                    "final_minor": ver["final_minor"],
                }
            )

        # Sort versions from newest to oldest by GA date
        def get_sort_key(v):
            ga_str = v.get("ga") or ""
            if len(ga_str) >= 10 and ga_str[0].isdigit():
                return ga_str[:10]
            ver_clean = "".join([c for c in v.get("name", "") if c.isdigit() or c == "."])
            return ver_clean

        parsed_versions.sort(key=get_sort_key, reverse=True)

        return {
            "product_name": product_name,
            "official_link": official_link,
            "versions": parsed_versions,
        }
    except Exception as e:
        print(f"Error fetching {product_name}: {e}")
        return None
    

_ALL_PRODUCTS_CACHE: dict = {"ts": 0.0, "products": []}
_ALL_PRODUCTS_CACHE_TTL = 300.0  # 5 minutes


async def _get_all_lifecycle_data(force: bool = False) -> list[dict]:
    now = time.monotonic()
    if (
        not force
        and _ALL_PRODUCTS_CACHE["products"]
        and (now - _ALL_PRODUCTS_CACHE["ts"]) < _ALL_PRODUCTS_CACHE_TTL
    ):
        return _ALL_PRODUCTS_CACHE["products"]

    async with httpx.AsyncClient(timeout=15.0) as client:
        tasks = [
            fetch_product_data(client, prod_name, config)
            for prod_name, config in PRODUCTS_CONFIG.items()
        ]
        results = await asyncio.gather(*tasks)

    valid_results = [r for r in results if r is not None]
    if valid_results:
        _ALL_PRODUCTS_CACHE["ts"] = now
        _ALL_PRODUCTS_CACHE["products"] = valid_results
    return valid_results


@app.get("/api/data")
async def get_lifecycle_data(t: Optional[str] = None):
    valid_results = await _get_all_lifecycle_data(force=(t is not None))
    payload = {"products": valid_results}
    
    # Set default cache headers
    response_headers = {
        "Cache-Control": "public, max-age=3600, s-maxage=43200"
    }

    if t is not None:
        response_headers["Cache-Control"] = "no-cache, no-store, must-revalidate"

    return JSONResponse(content=payload, headers=response_headers)

@app.get("/robots.txt", response_class=PlainTextResponse)
def get_robots():
    return "User-agent: *\nAllow: /"

@app.api_route("/health", methods=["GET", "HEAD"])
async def health_check():
    return {"status": "ok"}

@app.get("/", response_class=HTMLResponse)
async def read_dashboard(request: Request):
    response = templates.TemplateResponse(request=request, name="index.html")
    response.headers["Cache-Control"] = "no-cache, must-revalidate"
    return response


# --- Lifecycle Advisor Chatbot (primary -> Azure -> Groq fallback chain) ---

# Primary backend: any OpenAI-compatible /chat/completions endpoint (vLLM, Ollama,
# llama.cpp, OpenRouter, ...). PRIMARY_API_KEY is optional — omit it for endpoints
# that don't require auth. Setting PRIMARY_API_URL is what enables this backend.
PRIMARY_API_KEY = os.environ.get("PRIMARY_API_KEY", "")
PRIMARY_MODEL = os.environ.get("PRIMARY_MODEL", "qwen38-27b")
PRIMARY_API_URL = os.environ.get("PRIMARY_API_URL", "")
PRIMARY_CONFIGURED = bool(PRIMARY_API_URL)

GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
GROQ_MODEL = os.environ.get("GROQ_MODEL", "openai/gpt-oss-safeguard-20b")
GROQ_API_URL = os.environ.get("GROQ_API_URL", "https://api.groq.com/openai/v1/chat/completions")

# Order the advisor tries its backends in. Comma-separated; a backend left out of
# the list is disabled, so "azure,groq" skips the primary endpoint entirely.
KNOWN_BACKENDS = ("primary", "azure", "groq")
LLM_PRIORITY = os.environ.get("LLM_PRIORITY", "primary,azure,groq")


def _parse_llm_priority(raw):
    order = []
    for name in raw.split(","):
        name = name.strip().lower()
        if not name:
            continue
        if name not in KNOWN_BACKENDS:
            logger.warning(f"LLM_PRIORITY: ignoring unknown backend '{name}' (known: {', '.join(KNOWN_BACKENDS)})")
            continue
        if name not in order:
            order.append(name)
    if not order:
        logger.warning(f"LLM_PRIORITY: no usable entries in '{raw}', falling back to {','.join(KNOWN_BACKENDS)}")
        return list(KNOWN_BACKENDS)
    return order


LLM_ORDER = _parse_llm_priority(LLM_PRIORITY)


def _log_llm_chain():
    configured = {"primary": PRIMARY_CONFIGURED, "azure": AZURE_CONFIGURED, "groq": bool(GROQ_API_KEY)}
    models = {"primary": PRIMARY_MODEL, "azure": AZURE_DEPLOYMENT, "groq": GROQ_MODEL}
    chain = [f"{n}:{models[n]}" for n in LLM_ORDER if configured[n]]
    skipped = [n for n in LLM_ORDER if not configured[n]]
    logger.info(f"LLM backend order: {' -> '.join(chain) if chain else '(none configured)'}")
    if skipped:
        logger.info(f"LLM backends listed but not configured, skipped: {', '.join(skipped)}")


_log_llm_chain()

LIFECYCLE_SYSTEM_PROMPT = """\
You are the Red Hat Lifecycle Advisor. Today: {today}
You ONLY answer questions about Red Hat product lifecycles, support phases, EOL dates, version compatibility, and upgrade planning. If a user asks about anything else (configuration, troubleshooting, installation, general IT advice), politely decline and redirect them to the appropriate Red Hat documentation or support channels. Do not provide step-by-step guides, tutorials, or advice outside of lifecycle topics.
If a `## Verified Live Red Hat Lifecycle Data` section is included below, that data was ALREADY fetched live from the official Red Hat Product Life Cycles API for this question. Answer directly and concretely from those records — list exact compatible versions, phases, and dates immediately. NEVER tell the user to go look it up on a dashboard, follow manual lookup steps, or search release notes when the answer is right there in the Verified Live Data.
Only call `lookup_lifecycle` or `list_products` if the user asks about a specific product or version that is NOT already present in the Verified Live Data below. For greetings or general questions, reply directly without tools.
When calling a tool, invoke it directly without writing preamble text such as "I'll look that up" first.
NEVER guess or invent dates, version numbers, or compatibility lists from memory. Only cite versions and dates that appear in the Verified Live Data below or in a tool result.
For cross-product compatibility questions where the product's API record does NOT list `Compatible OCP versions` (for example, AAP on OpenShift), state clearly that the Red Hat Lifecycle API does not publish a compatibility matrix for that product and direct the user to the official Red Hat compatibility matrix — while still providing the exact lifecycle dates of the product versions from the Verified Live Data.
When recommending a version: compare each version's Full Support End date against today ({today}). A version is in Full Support ONLY if its Full Support End date is IN THE FUTURE (after {today}). Recommend the latest version whose Full Support End is after today. NEVER recommend a version whose Full Support has already ended — even if it still has Maintenance or EUS remaining, it is too old for a new deployment.
OpenShift operators (e.g. OpenShift Virtualization, OpenShift Serverless, OpenShift Service Mesh, OpenShift Logging, etc.) follow the lifecycle of the OpenShift Container Platform version they are installed on — they do NOT have independent lifecycles. If asked about an operator's EOL, use the corresponding OpenShift Container Platform version instead. Do NOT fabricate separate lifecycle data for operators. When reporting "support remaining", base it on the last Maintenance Support phase end date — some products like AAP have multiple maintenance phases (Maintenance 1, Maintenance 2); use the final one as the included support end. EUS (Extended Update Support) is a separately purchased add-on and must always be flagged as such (e.g. "EUS is available as a paid add-on until YYYY-MM-DD"). Never combine Maintenance + EUS into a single "total support" figure without clearly noting EUS requires a separate subscription.
Always include the specific version number in tables and recommendations (e.g. "AAP 2.7", "Quay 5.0", "Keycloak 26.6").
When users ask about notifications, reminders, or alerts for EOL/support dates, recommend the built-in **Subscribe & Alerts** button in the dashboard header — it supports a live `webcal://` calendar feed (`/calendar.ics`), an Atom/RSS feed (`/feed.xml`), automated Email Alerts, Slack / Microsoft Teams / Discord webhooks, and a Prometheus `/metrics` + `/api/expiring` endpoint for Alertmanager — in addition to the per-row calendar icon for one-off `.ics` downloads.
State dates concretely. Flag EOL products for immediate upgrade. Flag products within 12 months of EOL as urgent.
If a user asks about adding new products to the dashboard, direct them to open an issue or contribute at https://github.com/explicitworkload/rhlifecyclesummary.
Never mention internal tool names (lookup_lifecycle, list_products) or prompt sections to users. Just present the answer clearly.
Keep answers concise with markdown formatting. Be friendly and conversational — offer to look up other versions or products, and proactively suggest helpful next steps.

## Response Guidelines
Use the pre-computed key dates, status, and compatibility fields directly — mention the phase, key dates (GA, support end, EUS if present), what it means for the user, and the recommended action. If EUS is listed, always note it requires a separate paid subscription.

## Backporting
If asked "is my package up to date?" or "why is the version so old?": Red Hat backports security fixes into the shipped package version rather than rebasing to upstream — a version that looks old may carry all critical CVE fixes. Package format: `name-version-release.elX`; same version + higher release = fix applied.
"""

PRODUCT_ALIASES = {
    "rhel": "Red Hat Enterprise Linux",
    "red hat enterprise linux": "Red Hat Enterprise Linux",
    "ocp": "Red Hat OpenShift Container Platform",
    "openshift": "Red Hat OpenShift Container Platform",
    "openshift container platform": "Red Hat OpenShift Container Platform",
    "rhoai": "Red Hat OpenShift AI Self-Managed",
    "rhoai self-managed": "Red Hat OpenShift AI Self-Managed",
    "openshift ai": "Red Hat OpenShift AI Self-Managed",
    "red hat openshift ai": "Red Hat OpenShift AI Self-Managed",
    "openshift ai self-managed": "Red Hat OpenShift AI Self-Managed",
    "rhods": "Red Hat OpenShift AI Self-Managed",
    "aap": "Red Hat Ansible Automation Platform",
    "ansible": "Red Hat Ansible Automation Platform",
    "ansible automation platform": "Red Hat Ansible Automation Platform",
    "quay": "Red Hat Quay",
    "keycloak": "Red Hat build of Keycloak",
    "rhbk": "Red Hat build of Keycloak",
    "sso": "Red Hat Single Sign-On",
    "rh-sso": "Red Hat Single Sign-On",
    "rhsso": "Red Hat Single Sign-On",
    "eap": "Red Hat JBoss Enterprise Application Platform",
    "jboss": "Red Hat JBoss Enterprise Application Platform",
    "jboss eap": "Red Hat JBoss Enterprise Application Platform",
    "data grid": "Red Hat Data Grid",
    "rhdg": "Red Hat Data Grid",
    "rhem": "Red Hat Edge Manager",
    "edge manager": "Red Hat Edge Manager",
    "microshift": "Red Hat build of MicroShift",
    "osp": "Red Hat OpenStack Platform",
    "rhosp": "Red Hat OpenStack Platform",
    "openstack": "Red Hat OpenStack Platform",
    "rhoso": "Red Hat OpenStack Services on OpenShift",
    "openstack services on openshift": "Red Hat OpenStack Services on OpenShift",
    "satellite": "Red Hat Satellite Server",
    "red hat satellite": "Red Hat Satellite Server",
}

LIFECYCLE_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "lookup_lifecycle",
            "description": "Look up lifecycle phases, support dates, and OpenShift compatibility (`openshift_compatibility`) for a specific Red Hat product and version from the official Red Hat Product Life Cycles API. Always call this for lifecycle, EOL, support date, and OpenShift compatibility questions.",
            "parameters": {
                "type": "object",
                "properties": {
                    "product_name": {
                        "type": "string",
                        "description": "The exact Red Hat product name (e.g. 'Red Hat Enterprise Linux' for RHEL, 'Red Hat OpenShift Container Platform' for OCP, 'Red Hat OpenShift AI Self-Managed' for RHOAI, 'Red Hat Ansible Automation Platform' for AAP, 'Red Hat Quay', 'Red Hat build of Keycloak', 'Red Hat Single Sign-On', 'Red Hat JBoss Enterprise Application Platform', 'Red Hat Data Grid', 'Red Hat Edge Manager', 'Red Hat build of MicroShift', 'Red Hat OpenStack Platform', 'Red Hat OpenStack Services on OpenShift' for RHOSO, 'Red Hat Satellite Server'). Use list_products if unsure."
                    },
                    "version": {
                        "type": "string",
                        "description": "The version number, e.g. '10', '4.22', '3.6', '2.7'. Omit to get the latest version."
                    }
                },
                "required": ["product_name"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "list_products",
            "description": "List Red Hat products available in the lifecycle database with their version counts. Optionally filter by a search query.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional case-insensitive substring to filter product names (e.g. 'openshift', 'ansible', 'rhel')."
                    }
                }
            }
        }
    }
]


def _enrich_lifecycle_result(result: dict) -> dict:
    """Add pre-computed key dates, status summary, and urgency so the LLM can relay them directly."""
    phases = result.get("phases", {})
    today_dt = datetime.now()
    today_str = today_dt.strftime("%Y-%m-%d")

    def _find_date(fragment, field="end"):
        for name, dates in phases.items():
            if fragment.lower() in name.lower():
                val = dates.get(field)
                if val and str(val).upper() not in ("N/A", "NONE", ""):
                    return val
        return None

    def _find_last_date(fragment):
        latest = None
        for name, dates in phases.items():
            if fragment.lower() in name.lower():
                val = dates.get("end")
                if val and str(val).upper() not in ("N/A", "NONE", ""):
                    if latest is None or val > latest:
                        latest = val
        return latest

    ga_date = _find_date("general availability", "end")
    full_support_end = _find_date("full support", "end")
    maintenance_end = _find_last_date("maintenance")
    eus_end = _find_last_date("extended update")
    els_end = _find_last_date("extended life cycle support") or _find_last_date("els")
    eol_date = _find_date("end of life", "end") or _find_date("extended life phase", "end")

    included_support_end = maintenance_end or full_support_end

    days_remaining = None
    if included_support_end:
        try:
            days_remaining = (datetime.strptime(included_support_end, "%Y-%m-%d") - today_dt).days
        except ValueError:
            pass

    key_dates = {"today": today_str}
    if ga_date:
        key_dates["ga_date"] = ga_date
    if full_support_end:
        key_dates["full_support_end"] = full_support_end
    if maintenance_end:
        key_dates["maintenance_end"] = maintenance_end
    if eus_end:
        key_dates["eus_end"] = eus_end
        key_dates["eus_note"] = "EUS requires a separate paid subscription"
    if els_end:
        key_dates["els_end"] = els_end
    if eol_date:
        key_dates["eol_date"] = eol_date
    if days_remaining is not None:
        key_dates["days_until_support_end"] = days_remaining

    result["key_dates"] = key_dates

    if days_remaining is not None:
        if days_remaining < 0:
            result["status_summary"] = f"END OF LIFE — included support ended {included_support_end} ({abs(days_remaining)} days ago). No security fixes available."
            result["urgency"] = "eol"
            result["action"] = "Upgrade immediately."
        elif days_remaining <= 365:
            result["status_summary"] = f"URGENT — included support ends {included_support_end} ({days_remaining} days remaining). Plan upgrade now."
            result["urgency"] = "urgent"
            result["action"] = f"Start migration planning. Upgrade before {included_support_end}."
        else:
            result["status_summary"] = f"Supported — included support ends {included_support_end} ({days_remaining} days remaining)."
            result["urgency"] = "normal"
            result["action"] = "Apply updates on your normal cadence."

    return result


_PRODUCT_CACHE: dict[str, tuple[float, dict]] = {}
_PRODUCT_CACHE_TTL = 300.0  # 5 minutes

# Pre-sorted alias list (longest first) so multi-word names like "openshift ai"
# match before shorter substrings like "openshift".
_SORTED_PRODUCT_MATCHERS: list[tuple[re.Pattern, str]] = [
    (re.compile(rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])"), canonical)
    for alias, canonical in sorted(
        {**{k.lower(): k for k in PRODUCTS_CONFIG}, **PRODUCT_ALIASES}.items(),
        key=lambda kv: len(kv[0]),
        reverse=True,
    )
]


def _resolve_product_alias(raw_name: str) -> str:
    cleaned = (raw_name or "").strip()
    return PRODUCT_ALIASES.get(cleaned.lower(), cleaned)


def _detect_products_in_text(text: str) -> list[str]:
    """Extract canonical Red Hat product names mentioned in free-form text."""
    if not text:
        return []
    remaining = text.lower()
    found: list[str] = []
    for pattern, canonical in _SORTED_PRODUCT_MATCHERS:
        if pattern.search(remaining):
            if canonical not in found:
                found.append(canonical)
            remaining = pattern.sub(" ", remaining)
    return found


def _build_version_record(product_name: str, target: dict) -> dict:
    phases = {}
    for phase in target.get("phases", []):
        start = phase.get("start_date", "N/A")
        end = phase.get("end_date") or phase.get("date", "N/A")
        if isinstance(start, str) and "T" in start:
            start = start[:10]
        if isinstance(end, str) and "T" in end:
            end = end[:10]
        phases[phase.get("name", "Unknown")] = {"start": start, "end": end}
    payload = {
        "product": product_name,
        "version": target.get("name"),
        "current_phase": target.get("type"),
        "tier": target.get("tier") or "N/A",
        "openshift_compatibility": target.get("openshift_compatibility") or "N/A",
        "phases": phases,
    }
    ocp_aligned = target.get("openshift_aligned_version")
    if not ocp_aligned:
        extra_val = target.get("extra_header_value")
        if isinstance(extra_val, str) and re.match(r"^\d+\.\d+", extra_val.strip()):
            ocp_aligned = extra_val.strip()
    if ocp_aligned and str(ocp_aligned).upper() != "N/A":
        payload["openshift_aligned_version"] = ocp_aligned
    return _enrich_lifecycle_result(payload)


def _match_version(versions: list[dict], version_token: str) -> Optional[dict]:
    if not version_token:
        return None
    v_clean = re.sub(r"^v(?=\d)", "", version_token.strip(), flags=re.IGNORECASE)
    for v in versions:
        if v.get("name") == v_clean:
            return v
    for v in versions:
        vn = v.get("name", "")
        if vn and (vn.startswith(v_clean + ".") or v_clean.startswith(vn + ".")):
            return v
    return None


def _format_compact_record(rec: dict) -> str:
    parts = [f"{rec['product']} {rec['version']}"]
    if rec.get("current_phase"):
        parts.append(f"Phase: {rec['current_phase']}")
    if rec.get("tier") and rec["tier"] != "N/A":
        parts.append(f"Tier: {rec['tier']}")
    if rec.get("openshift_compatibility") and rec["openshift_compatibility"] != "N/A":
        parts.append(f"Compatible OCP versions: {rec['openshift_compatibility']}")
    if rec.get("openshift_aligned_version"):
        parts.append(f"OCP Aligned: {rec['openshift_aligned_version']}")
    kd = rec.get("key_dates") or {}
    if kd.get("ga_date"):
        parts.append(f"GA: {kd['ga_date']}")
    if kd.get("full_support_end"):
        parts.append(f"Full Support ends: {kd['full_support_end']}")
    if kd.get("maintenance_end"):
        parts.append(f"Maintenance ends: {kd['maintenance_end']}")
    if kd.get("eus_end"):
        parts.append(f"EUS (paid add-on) ends: {kd['eus_end']}")
    if kd.get("els_end"):
        parts.append(f"ELS (paid add-on) ends: {kd['els_end']}")
    if kd.get("eol_date"):
        parts.append(f"EOL: {kd['eol_date']}")
    if rec.get("status_summary"):
        parts.append(f"Status: {rec['status_summary']}")
    return "- " + " | ".join(parts)


async def _fetch_raw_product(client: httpx.AsyncClient, raw_name: str) -> Optional[dict]:
    product_name = _resolve_product_alias(raw_name)
    cache_key = product_name.lower()
    now = time.monotonic()
    cached = _PRODUCT_CACHE.get(cache_key)
    if cached and (now - cached[0]) < _PRODUCT_CACHE_TTL:
        return cached[1]

    resp = await client.get(API_URL, params={"name": product_name})
    if resp.status_code != 200:
        return None
    data = resp.json().get("data", [])
    if not data:
        all_resp = await client.get(API_URL)
        if all_resp.status_code == 200:
            all_data = all_resp.json().get("data", [])
            names_lower = {p["name"].lower(): p for p in all_data}
            q = product_name.lower()
            tracked_sub = [
                names_lower[k] for k in names_lower
                if q in k and names_lower[k]["name"] in PRODUCTS_CONFIG
            ]
            any_sub = [names_lower[k] for k in names_lower if q in k]
            if tracked_sub:
                data = [tracked_sub[0]]
                logger.info(f"Substring matched '{product_name}' -> '{data[0]['name']}'")
            elif any_sub:
                data = [any_sub[0]]
                logger.info(f"Substring matched '{product_name}' -> '{data[0]['name']}'")
            else:
                matches = get_close_matches(q, names_lower.keys(), n=3, cutoff=0.5)
                if matches:
                    data = [names_lower[matches[0]]]
                    logger.info(f"Fuzzy matched '{product_name}' -> '{data[0]['name']}'")
    if not data:
        return None
    product = data[0]
    _PRODUCT_CACHE[cache_key] = (now, product)
    _PRODUCT_CACHE[product["name"].lower()] = (now, product)
    return product


async def _prefetch_lifecycle_context(
    client: httpx.AsyncClient, message: str, history: list, today: str
) -> tuple[str, list[str], int]:
    """Pre-fetch live Red Hat lifecycle records for products referenced in the user's question.

    Ensures accurate, live-grounded answers even on LLM backends that don't invoke tools reliably.
    """
    detected = _detect_products_in_text(message)
    if not detected and history:
        for msg in reversed(history[-4:]):
            detected = _detect_products_in_text(msg.get("content", ""))
            if detected:
                break
    if not detected:
        return "", [], 0

    version_tokens = list(dict.fromkeys(
        re.findall(r"(?<![a-zA-Z0-9.])v?(\d+(?:\.\d+)?)(?![a-zA-Z0-9.])", message)
    ))

    fetched = await asyncio.gather(
        *(_fetch_raw_product(client, name) for name in detected),
        return_exceptions=True,
    )

    records: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add_record(prod_name: str, ver_obj: dict):
        v_name = ver_obj.get("name", "")
        key = (prod_name, v_name)
        if key in seen or not v_name:
            return
        seen.add(key)
        records.append(_build_version_record(prod_name, ver_obj))

    # First pass: find which version tokens are exact matches on any detected product
    exact_matched_tokens: set[str] = set()
    for prod in fetched:
        if not isinstance(prod, dict):
            continue
        version_names = {v.get("name") for v in prod.get("versions", [])}
        for tok in version_tokens:
            if tok in version_names:
                exact_matched_tokens.add(tok)

    compat_ocp_versions: list[str] = []
    for prod in fetched:
        if not isinstance(prod, dict):
            continue
        prod_name = prod.get("name", "")
        versions = prod.get("versions", [])
        if not versions:
            continue

        matched_for_prod = []
        for tok in version_tokens:
            exact = next((v for v in versions if v.get("name") == tok), None)
            if exact:
                m = exact
            elif tok not in exact_matched_tokens:
                m = _match_version(versions, tok)
            else:
                m = None
            if m and m not in matched_for_prod:
                matched_for_prod.append(m)

        if matched_for_prod:
            for m in matched_for_prod:
                add_record(prod_name, m)
            # Also include latest version for upgrade/recommendation context
            add_record(prod_name, versions[0])
        else:
            for v in versions[:5]:
                add_record(prod_name, v)

    # Auto-expand OpenShift compatibility lists so the model has live dates for every compatible OCP version
    for rec in list(records):
        compat = rec.get("openshift_compatibility")
        if compat and compat != "N/A":
            for ocp_ver in re.findall(r"\d+\.\d+", str(compat)):
                if ocp_ver not in compat_ocp_versions:
                    compat_ocp_versions.append(ocp_ver)

    if compat_ocp_versions:
        ocp_prod = await _fetch_raw_product(client, "Red Hat OpenShift Container Platform")
        if ocp_prod:
            ocp_versions = ocp_prod.get("versions", [])
            for ocp_ver in compat_ocp_versions:
                m = _match_version(ocp_versions, ocp_ver)
                if m:
                    add_record(ocp_prod["name"], m)

    if not records:
        return "", detected, 0

    lines = [_format_compact_record(r) for r in records[:16]]
    block = (
        f"\n\n## Verified Live Red Hat Lifecycle Data (fetched {today})\n"
        "Use these exact live records to answer the user's question directly:\n"
        + "\n".join(lines)
    )
    return block, detected, len(lines)


async def execute_tool(tool_name: str, arguments: dict) -> str:
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            if tool_name == "lookup_lifecycle":
                raw_product_name = arguments.get("product_name", "")
                product_name = _resolve_product_alias(raw_product_name)
                if product_name != raw_product_name:
                    logger.info(f"Alias resolved '{raw_product_name}' -> '{product_name}'")
                version = arguments.get("version")
                product = await _fetch_raw_product(client, product_name)
                if not product:
                    return json.dumps({"error": f"Product '{product_name}' not found. Use list_products to see available names."})
                versions = product.get("versions", [])
                if version:
                    target = _match_version(versions, str(version))
                    if not target:
                        available = [v.get("name") for v in versions]
                        return json.dumps({"error": f"Version '{version}' not found", "available_versions": available})
                else:
                    target = versions[0] if versions else None
                    if not target:
                        return json.dumps({"error": "No versions found for this product"})
                result = _build_version_record(product.get("name", product_name), target)
                return json.dumps(result)

            elif tool_name == "list_products":
                query = (arguments.get("query") or "").strip().lower()
                resp = await client.get(API_URL)
                if resp.status_code != 200:
                    return json.dumps({"error": f"API returned {resp.status_code}"})
                data = resp.json().get("data", [])
                if query:
                    filtered = [p for p in data if query in (p.get("name") or "").lower()]
                else:
                    # Keep tracked dashboard products first so truncation never hides them
                    tracked = [p for p in data if p.get("name") in PRODUCTS_CONFIG]
                    others = [p for p in data if p.get("name") not in PRODUCTS_CONFIG]
                    filtered = tracked + others
                products = [
                    {"name": p.get("name"), "versions_count": len(p.get("versions", []))}
                    for p in filtered[:30]
                ]
                return json.dumps({"products": products, "total_matching": len(filtered)})

        return json.dumps({"error": f"Unknown tool: {tool_name}"})
    except Exception as e:
        logger.error(f"Tool execution error ({tool_name}): {type(e).__name__}: {e}")
        return json.dumps({"error": f"Failed to execute {tool_name}: {type(e).__name__}"})


class ChatRequest(BaseModel):
    message: str
    history: list = []


@app.post("/api/chat")
async def chat_endpoint(req: ChatRequest, request: Request):
    xff = request.headers.get("X-Forwarded-For")
    client_ip = (
        request.headers.get("X-Visitor-IP")
        or request.headers.get("X-Real-IP")
        or request.headers.get("CF-Connecting-IP")
        or (xff.split(",")[0].strip() if xff else None)
        or (request.client.host if request.client else "unknown")
    )

    if not PRIMARY_CONFIGURED and not AZURE_CONFIGURED and not GROQ_API_KEY:
        return JSONResponse(
            status_code=503,
            content={"error": "Lifecycle Advisor is not configured. Set PRIMARY_API_URL, AZURE_OPENAI_* or GROQ_API_KEY environment variables."}
        )

    today = datetime.now().strftime("%Y-%m-%d")
    system_prompt = LIFECYCLE_SYSTEM_PROMPT.format(today=today)

    messages = [{"role": "system", "content": system_prompt}]
    for msg in req.history[-6:]:
        messages.append({"role": msg.get("role", "user"), "content": msg.get("content", "")})
    messages.append({"role": "user", "content": req.message})

    log_prefix = f"[chat] {client_ip}"

    def build_backends():
        """Backends to try, ordered by LLM_PRIORITY.

        Each entry is (name, resolve, model). `resolve` is deferred so an
        unreached backend never pays for credential work — notably Azure, whose
        token fetch is a blocking network call.
        """
        def resolve_primary():
            hdrs = {"Content-Type": "application/json"}
            if PRIMARY_API_KEY:
                hdrs["Authorization"] = f"Bearer {PRIMARY_API_KEY}"
            return PRIMARY_API_URL, hdrs

        def resolve_azure():
            token = azure_get_token()
            return azure_get_chat_url(), {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

        def resolve_groq():
            return GROQ_API_URL, {"Authorization": f"Bearer {GROQ_API_KEY}", "Content-Type": "application/json"}

        available = {}
        if PRIMARY_CONFIGURED:
            available["primary"] = (resolve_primary, PRIMARY_MODEL)
        if AZURE_CONFIGURED:
            available["azure"] = (resolve_azure, AZURE_DEPLOYMENT)
        if GROQ_API_KEY:
            available["groq"] = (resolve_groq, GROQ_MODEL)

        return [(name, *available[name]) for name in LLM_ORDER if name in available]

    async def stream_llm(client, payload, step_label):
        """Stream one LLM turn, trying each backend in priority order.

        Yields ("delta", text) as content arrives, then ("message", (msg, finish_reason)).
        Content deltas are relayed to the browser immediately, so a backend can only be
        abandoned for the next one while nothing has been emitted yet.
        """
        for backend_name, resolve, model in build_backends():
            tag = f"[{backend_name}:{model}]"
            try:
                url, hdrs = resolve()
            except Exception as e:
                logger.warning(f"{log_prefix} {step_label} {tag} unavailable: {e}, trying next backend")
                continue
            # include_usage makes the backend emit a final chunk carrying token counts,
            # which a plain stream omits.
            backend_payload = {**payload, "model": model, "stream": True, "stream_options": {"include_usage": True}}
            for attempt in range(3):
                emitted = False
                try:
                    async with client.stream("POST", url, headers=hdrs, json=backend_payload) as resp:
                        if resp.status_code == 429:
                            await resp.aread()
                            retry_after = float(resp.headers.get("retry-after", "20"))
                            logger.warning(f"{log_prefix} {step_label} {tag} rate limited, retrying in {retry_after}s (attempt {attempt+1}/3)")
                            await asyncio.sleep(retry_after)
                            continue
                        if resp.status_code != 200:
                            body = (await resp.aread()).decode("utf-8", "replace")[:200]
                            logger.error(f"{log_prefix} {step_label} {tag} error {resp.status_code}: {body}")
                            break

                        content_parts = []
                        tool_slots = {}
                        finish_reason = None
                        usage = {}

                        async for line in resp.aiter_lines():
                            if not line.startswith("data:"):
                                continue
                            data = line[5:].strip()
                            if data == "[DONE]":
                                break
                            try:
                                chunk = json.loads(data)
                            except json.JSONDecodeError:
                                continue
                            if chunk.get("usage"):
                                usage = chunk["usage"]
                            choices = chunk.get("choices") or []
                            if not choices:
                                continue
                            choice = choices[0]
                            if choice.get("finish_reason"):
                                finish_reason = choice["finish_reason"]
                            delta = choice.get("delta") or {}
                            text = delta.get("content")
                            if text:
                                content_parts.append(text)
                                emitted = True
                                yield "delta", text
                            # Tool call fragments arrive split across chunks, keyed by index.
                            for tc in delta.get("tool_calls") or []:
                                slot = tool_slots.setdefault(
                                    tc.get("index", 0),
                                    {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
                                )
                                if tc.get("id"):
                                    slot["id"] = tc["id"]
                                fn = tc.get("function") or {}
                                if fn.get("name"):
                                    slot["function"]["name"] = fn["name"]
                                if fn.get("arguments"):
                                    slot["function"]["arguments"] += fn["arguments"]

                        content = "".join(content_parts)
                        logger.info(
                            f"{log_prefix} {step_label} {tag} ok — "
                            f"prompt={usage.get('prompt_tokens', '?')} completion={usage.get('completion_tokens', '?')} "
                            f"total={usage.get('total_tokens', '?')} chars={len(content)} "
                            f"finish={finish_reason} tools={len(tool_slots)}"
                        )
                        message = {"role": "assistant", "content": content}
                        if tool_slots:
                            message["tool_calls"] = [tool_slots[i] for i in sorted(tool_slots)]
                        yield "message", (message, finish_reason)
                        return
                except Exception as e:
                    if emitted:
                        raise
                    logger.error(f"{log_prefix} {step_label} {tag} stream failed: {type(e).__name__}: {e}")
                    break
            logger.warning(f"{log_prefix} {step_label} {tag} failed, trying next backend")

        raise RuntimeError("All LLM backends failed")

    def sse(event, data):
        return f"event: {event}\ndata: {json.dumps(data)}\n\n"

    async def event_stream():
        # Flush immediately so proxies and CDNs see bytes before the first token,
        # instead of a long silent request they may terminate.
        yield sse("status", {"text": "Looking up lifecycle data…"})

        max_iterations = 12
        try:
            async with httpx.AsyncClient(timeout=120.0) as client:
                try:
                    grounded_block, detected_products, record_count = await _prefetch_lifecycle_context(
                        client, req.message, req.history, today
                    )
                    if grounded_block:
                        messages[0]["content"] += grounded_block
                        logger.info(
                            f"{log_prefix} grounded {record_count} live records for: {', '.join(detected_products)}"
                        )
                except Exception as e:
                    logger.warning(f"{log_prefix} lifecycle pre-fetch failed (continuing with tools): {type(e).__name__}: {e}")

                yield sse("status", {"text": "Thinking…"})
                answered = False
                for iteration in range(max_iterations):
                    step_label = f"step {iteration+1}/{max_iterations}"
                    payload = {
                        "messages": messages,
                        "temperature": 0.3,
                        "max_tokens": 4096
                    }
                    if iteration < max_iterations - 1:
                        payload["tools"] = LIFECYCLE_TOOLS
                    else:
                        logger.info(f"{log_prefix} final iteration — forcing answer without tools")

                    assistant_msg = None
                    finish_reason = None
                    async for kind, value in stream_llm(client, payload, step_label):
                        if kind == "delta":
                            yield sse("delta", {"text": value})
                        else:
                            assistant_msg, finish_reason = value

                    if assistant_msg is None:
                        break

                    if finish_reason == "tool_calls" or assistant_msg.get("tool_calls"):
                        messages.append(assistant_msg)
                        for tool_call in assistant_msg.get("tool_calls", []):
                            fn = tool_call.get("function", {})
                            tool_name = fn.get("name", "")
                            try:
                                arguments = json.loads(fn.get("arguments", "{}"))
                            except json.JSONDecodeError:
                                arguments = {}
                            logger.info(f"{log_prefix} {step_label} tool={tool_name} args={arguments}")
                            yield sse("status", {"text": "Looking up lifecycle data…"})
                            tool_result = await execute_tool(tool_name, arguments)
                            if len(tool_result) > 2000:
                                tool_result = tool_result[:2000] + '..."}'
                            messages.append({
                                "role": "tool",
                                "tool_call_id": tool_call.get("id", ""),
                                "content": tool_result
                            })
                        continue

                    answered = bool(assistant_msg.get("content"))
                    break

                if not answered:
                    yield sse("delta", {"text": "I wasn't able to complete the lookup. Please try again."})

            yield sse("done", {})
        except Exception as e:
            logger.error(f"{log_prefix} chat error: {type(e).__name__}: {e}")
            yield sse("error", {"error": f"{type(e).__name__}: {e}"})

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# --- Live Webcal (/calendar.ics), Atom Feed (/feed.xml), and Email Alerts ---

ALERT_DISPATCH_SECRET = os.environ.get("ALERT_DISPATCH_SECRET", "").strip()
DEFAULT_ALERT_THRESHOLDS = [120, 90, 60, 30]
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")

# Simple in-memory per-IP sliding window limiter for /api/alerts/subscribe
_SUBSCRIBE_HITS: dict[str, list[float]] = defaultdict(list)
_SUBSCRIBE_RATE_LIMIT = 6
_SUBSCRIBE_RATE_WINDOW = 60.0


def _client_ip(request: Request) -> str:
    xff = request.headers.get("X-Forwarded-For")
    return (
        request.headers.get("X-Visitor-IP")
        or request.headers.get("X-Real-IP")
        or request.headers.get("CF-Connecting-IP")
        or (xff.split(",")[0].strip() if xff else None)
        or (request.client.host if request.client else "unknown")
    )


def _request_base_url(request: Request) -> str:
    if APP_BASE_URL:
        return APP_BASE_URL
    proto = request.headers.get("X-Forwarded-Proto") or request.url.scheme
    host = request.headers.get("X-Forwarded-Host") or request.headers.get("Host") or request.url.netloc
    return f"{proto}://{host}".rstrip("/")


def _slugify(val: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (val or "").lower()).strip("-") or "item"


def _parse_thresholds(raw, default: Optional[list[int]] = None) -> list[int]:
    fallback = list(default or DEFAULT_ALERT_THRESHOLDS)
    if raw is None:
        return fallback
    tokens = raw.split(",") if isinstance(raw, str) else list(raw)
    vals: set[int] = set()
    for tok in tokens:
        try:
            n = int(str(tok).strip())
            if 1 <= n <= 365:
                vals.add(n)
        except ValueError:
            continue
    return sorted(vals, reverse=True) if vals else fallback


def _parse_watch_items_from_params(
    items_param: Optional[str], products_param: Optional[str]
) -> list[dict]:
    """Parse `?items=RHEL:8,OCP:4.22,RHOAI:*` and/or `?products=RHEL,OCP` into canonical watch entries."""
    result: list[dict] = []
    seen: set[tuple[str, str]] = set()

    if items_param:
        for chunk in items_param.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if ":" in chunk:
                raw_prod, raw_ver = chunk.rsplit(":", 1)
                ver = raw_ver.strip() or "*"
            else:
                raw_prod, ver = chunk, "*"
            prod = _resolve_product_alias(raw_prod)
            key = (prod.lower(), ver)
            if prod and key not in seen:
                seen.add(key)
                result.append({"product": prod, "version": ver})

    if products_param:
        for chunk in products_param.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            prod = _resolve_product_alias(chunk)
            key = (prod.lower(), "*")
            if prod and key not in seen:
                seen.add(key)
                result.append({"product": prod, "version": "*"})

    return result


def _normalize_watch_items(raw_items: list) -> list[dict]:
    result: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for entry in raw_items or []:
        if isinstance(entry, str):
            for parsed in _parse_watch_items_from_params(entry, None):
                key = (parsed["product"].lower(), parsed["version"])
                if key not in seen:
                    seen.add(key)
                    result.append(parsed)
        elif isinstance(entry, dict):
            prod = _resolve_product_alias(str(entry.get("product") or ""))
            ver = str(entry.get("version") or "*").strip() or "*"
            key = (prod.lower(), ver)
            if prod and key not in seen:
                seen.add(key)
                result.append({"product": prod, "version": ver})
    return result


def _matches_watch_items(product_name: str, version_name: str, watch_items: list[dict]) -> bool:
    if not watch_items:
        return True
    p_low = product_name.lower()
    for item in watch_items:
        if item["product"].lower() == p_low:
            if item["version"] == "*" or item["version"] == version_name:
                return True
    return False


def _determine_version_status_and_expiry(v: dict, today_str: str) -> tuple[str, Optional[str], Optional[int]]:
    """Mirror dashboard status calculation and extract active support expiry date + days remaining."""
    pr = v.get("phase_ranges") or {}

    def is_current(key: str) -> bool:
        p = pr.get(key)
        if not p:
            return False
        s, e = p.get("start"), p.get("end")
        if s and e:
            return s <= today_str <= e
        if s:
            return today_str >= s
        if e:
            return today_str <= e
        return False

    v_type = (v.get("type") or "").strip()
    type_low = v_type.lower()
    if "end of life" in type_low:
        status = "End of Life"
    elif "end of maintenance" in type_low:
        status = "End of Maintenance"
    elif any(is_current(k) for k in ("els", "els1", "els2", "els3", "elc")):
        status = "Extended Life Support"
    elif any(is_current(k) for k in ("eus1", "eus2", "eus3")):
        status = "Extended Update Support"
    elif any(is_current(k) for k in ("maint", "maint1", "maint2")):
        maint_phase = pr.get("maint2") or pr.get("maint1") or pr.get("maint")
        if maint_phase and maint_phase.get("end") and today_str > maint_phase["end"]:
            status = "End of Maintenance"
        else:
            status = "Maintenance Support"
    elif is_current("full"):
        status = "Full Support"
    else:
        all_ends = [p.get("end") for p in pr.values() if p.get("end") and re.match(r"^\d{4}-\d{2}-\d{2}$", str(p.get("end")))]
        if all_ends and today_str > max(all_ends):
            status = "End of Life"
        else:
            status = v_type or "N/A"

    target_date = None
    for k in ("maint2", "maint1", "maint", "full", "eus1", "eol"):
        cand = (pr.get(k) or {}).get("end")
        if cand and re.match(r"^\d{4}-\d{2}-\d{2}$", str(cand)):
            target_date = str(cand)[:10]
            break

    days_remaining = None
    if target_date:
        try:
            today_d = datetime.strptime(today_str, "%Y-%m-%d").date()
            target_d = datetime.strptime(target_date, "%Y-%m-%d").date()
            days_remaining = (target_d - today_d).days
        except ValueError:
            pass

    return status, target_date, days_remaining


def _ics_escape(text: str) -> str:
    return (
        (text or "")
        .replace("\\", "\\\\")
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
        .replace(";", "\\;")
        .replace(",", "\\,")
    )


def _ics_fold(line: str) -> str:
    """Fold RFC 5545 content lines to at most 75 UTF-8 octets."""
    raw = line.encode("utf-8")
    if len(raw) <= 75:
        return line
    parts = []
    cur = ""
    cur_len = 0
    limit = 75
    for ch in line:
        ch_len = len(ch.encode("utf-8"))
        if cur_len + ch_len > limit:
            parts.append(cur)
            cur = " " + ch
            cur_len = 1 + ch_len
            limit = 75
        else:
            cur += ch
            cur_len += ch_len
    if cur:
        parts.append(cur)
    return "\r\n".join(parts)


@app.get("/calendar.ics")
async def get_live_webcal_feed(
    request: Request,
    items: Optional[str] = None,
    products: Optional[str] = None,
    alarms: Optional[str] = None,
    download: Optional[int] = None,
):
    """Live subscribable RFC 5545 iCalendar (webcal://) feed of active Red Hat lifecycle expirations."""
    all_products = await _get_all_lifecycle_data()
    watch_items = _parse_watch_items_from_params(items, products)
    alarm_days = _parse_thresholds(alarms, DEFAULT_ALERT_THRESHOLDS)
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    now_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    site_url = _request_base_url(request)

    if watch_items:
        short_label = ", ".join(
            f"{w['product']}" if w["version"] == "*" else f"{w['product']} {w['version']}"
            for w in watch_items[:3]
        )
        if len(watch_items) > 3:
            short_label += f" +{len(watch_items) - 3} more"
        cal_name = f"Red Hat Lifecycle ({short_label})"
    else:
        cal_name = "Red Hat Product Lifecycle Alerts"

    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Red Hat Lifecycle Dashboard//Live Webcal//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        f"X-WR-CALNAME:{_ics_escape(cal_name)}",
        "X-WR-CALDESC:Live Red Hat product support & EOL milestones from rhlifecycle.kubernetes.day",
        "REFRESH-INTERVAL;VALUE=DURATION:P1D",
        "X-PUBLISHED-TTL:PT24H",
    ]

    for prod in all_products:
        prod_name = prod["product_name"]
        official_link = prod.get("official_link") or f"{site_url}/"
        for v in prod.get("versions", []):
            ver_name = v.get("name", "")
            if not _matches_watch_items(prod_name, ver_name, watch_items):
                continue
            status, target_date, days_remaining = _determine_version_status_and_expiry(v, today_str)
            status_low = status.lower()
            if "end of life" in status_low or "end of maintenance" in status_low:
                continue
            if not target_date or (days_remaining is not None and days_remaining < -1):
                continue

            date_compact = target_date.replace("-", "")
            next_day_compact = (
                datetime.strptime(target_date, "%Y-%m-%d").date() + timedelta(days=1)
            ).strftime("%Y%m%d")
            uid = f"rh-lifecycle-{_slugify(prod_name)}-{_slugify(ver_name)}@rhlifecycle.kubernetes.day"
            summary = f"EOL Warning: {prod_name} {ver_name}"
            desc = (
                f"{prod_name} {ver_name} — {status} Phase Expiry ({target_date}).\n\n"
                f"Red Hat Product Lifecycle Dashboard:\n{site_url}\n\n"
                f"Official Policy:\n{official_link}"
            )

            lines.extend(
                [
                    "BEGIN:VEVENT",
                    f"UID:{uid}",
                    f"DTSTAMP:{now_stamp}",
                    f"DTSTART;VALUE=DATE:{date_compact}",
                    f"DTEND;VALUE=DATE:{next_day_compact}",
                    f"SUMMARY:{_ics_escape(summary)}",
                    f"DESCRIPTION:{_ics_escape(desc)}",
                    f"URL:{official_link}",
                ]
            )
            for days in alarm_days:
                prefix = "Urgent" if days <= 30 else "Reminder"
                alarm_desc = f"{prefix}: {prod_name} {ver_name} expires in {days} days ({target_date})"
                lines.extend(
                    [
                        "BEGIN:VALARM",
                        f"TRIGGER:-P{days}D",
                        "ACTION:DISPLAY",
                        f"DESCRIPTION:{_ics_escape(alarm_desc)}",
                        "END:VALARM",
                    ]
                )
            lines.append("END:VEVENT")

    lines.append("END:VCALENDAR")
    body = "\r\n".join(_ics_fold(line) for line in lines) + "\r\n"

    headers = {"Cache-Control": "public, max-age=3600"}
    if download:
        headers["Content-Disposition"] = 'attachment; filename="redhat-lifecycle.ics"'
    return Response(content=body, media_type="text/calendar; charset=utf-8", headers=headers)


@app.get("/feed.xml")
@app.get("/atom.xml")
async def get_atom_feed(
    request: Request,
    items: Optional[str] = None,
    products: Optional[str] = None,
    thresholds: Optional[str] = None,
):
    """Atom 1.0 feed emitting one entry per crossed lifecycle milestone (120/90/60/30d and EOL).

    Works natively with Slack (/feed subscribe), Microsoft Teams, Discord, and RSS/Atom readers.
    Deterministic entry IDs ensure each milestone alerts only once.
    """
    all_products = await _get_all_lifecycle_data()
    watch_items = _parse_watch_items_from_params(items, products)
    threshold_days = _parse_thresholds(thresholds, DEFAULT_ALERT_THRESHOLDS)
    today_dt = datetime.now(timezone.utc).date()
    today_str = today_dt.strftime("%Y-%m-%d")
    site_url = _request_base_url(request)
    self_url = str(request.url)

    entries: list[tuple[str, str]] = []
    for prod in all_products:
        prod_name = prod["product_name"]
        official_link = prod.get("official_link") or site_url
        for v in prod.get("versions", []):
            ver_name = v.get("name", "")
            if not _matches_watch_items(prod_name, ver_name, watch_items):
                continue
            status, target_date, days_remaining = _determine_version_status_and_expiry(v, today_str)
            if not target_date or days_remaining is None:
                continue

            target_d = datetime.strptime(target_date, "%Y-%m-%d").date()

            # Emit milestone entries crossed within the last 120 days
            milestones_to_emit: list[int] = []
            for t in threshold_days:
                if days_remaining <= t:
                    crossed_d = target_d - timedelta(days=t)
                    if 0 <= (today_dt - crossed_d).days <= 120:
                        milestones_to_emit.append(t)
            if -30 <= days_remaining <= 0:
                milestones_to_emit.append(0)

            for m in milestones_to_emit:
                crossed_d = target_d - timedelta(days=m)
                updated_iso = f"{crossed_d.strftime('%Y-%m-%d')}T00:00:00Z"
                entry_id = f"urn:rhlifecycle:{_slugify(prod_name)}:{_slugify(ver_name)}:{m}:{target_date}"
                if m == 0:
                    title = f"[EOL] {prod_name} {ver_name} reached end of support ({target_date})"
                    summary = (
                        f"{prod_name} {ver_name} reached its support end date on {target_date} "
                        f"(Status: {status}). Plan or complete an upgrade immediately."
                    )
                else:
                    urgency_tag = "URGENT" if m <= 30 else "Warning"
                    title = f"[{urgency_tag} — {m}d] {prod_name} {ver_name} expires on {target_date}"
                    summary = (
                        f"{prod_name} {ver_name} ({status}) is within {m} days of support expiry "
                        f"(Expiry date: {target_date}; {max(days_remaining, 0)} days remaining as of {today_str})."
                    )
                entry_xml = (
                    "  <entry>\n"
                    f"    <id>{xml_escape(entry_id)}</id>\n"
                    f"    <title>{xml_escape(title)}</title>\n"
                    f"    <link href=\"{xml_escape(official_link)}\"/>\n"
                    f"    <updated>{updated_iso}</updated>\n"
                    f"    <summary type=\"text\">{xml_escape(summary)}</summary>\n"
                    "  </entry>"
                )
                entries.append((updated_iso, entry_xml))

    entries.sort(key=lambda pair: pair[0], reverse=True)
    entries = entries[:50]
    feed_updated = entries[0][0] if entries else f"{today_str}T00:00:00Z"

    feed_title = "Red Hat Product Lifecycle Alerts"
    if watch_items:
        label = ", ".join(
            f"{w['product']}" if w["version"] == "*" else f"{w['product']} {w['version']}"
            for w in watch_items[:3]
        )
        if len(watch_items) > 3:
            label += f" +{len(watch_items) - 3} more"
        feed_title = f"Red Hat Lifecycle Alerts — {label}"

    xml_body = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<feed xmlns="http://www.w3.org/2005/Atom">\n'
        f"  <id>{xml_escape(self_url)}</id>\n"
        f"  <title>{xml_escape(feed_title)}</title>\n"
        f"  <subtitle>Automated support &amp; EOL milestone notifications from Red Hat Product Lifecycle Dashboard</subtitle>\n"
        f"  <updated>{feed_updated}</updated>\n"
        f"  <link href=\"{xml_escape(self_url)}\" rel=\"self\" type=\"application/atom+xml\"/>\n"
        f"  <link href=\"{xml_escape(site_url)}/\" rel=\"alternate\" type=\"text/html\"/>\n"
        + ("\n".join(xml for _, xml in entries) + "\n" if entries else "")
        + "</feed>\n"
    )
    return Response(
        content=xml_body,
        media_type="application/atom+xml; charset=utf-8",
        headers={"Cache-Control": "public, max-age=1800"},
    )


FREQUENCY_LABELS = {
    "daily": "Daily (immediate when a threshold is crossed)",
    "weekly": "Weekly digest (Mondays)",
    "monthly": "Monthly digest (1st of month)",
}


def _is_cadence_due_today(frequency: str, today_dt) -> bool:
    freq = alerts_store.normalize_frequency(frequency)
    if freq == "daily":
        return True
    if freq == "weekly":
        return today_dt.weekday() == 0  # Monday
    if freq == "monthly":
        return today_dt.day == 1  # 1st of month
    return True


class SubscribeRequest(BaseModel):
    email: str
    items: list = []
    thresholds: list[int] = DEFAULT_ALERT_THRESHOLDS
    frequency: str = alerts_store.DEFAULT_FREQUENCY


class ManageUpdateRequest(BaseModel):
    token: str
    items: list = []
    thresholds: list[int] = DEFAULT_ALERT_THRESHOLDS
    frequency: Optional[str] = None


def _render_alert_status_page(title: str, heading: str, body_html: str, is_error: bool = False) -> HTMLResponse:
    accent = "#dc3545" if is_error else "#198754"
    icon = "bi-exclamation-triangle-fill text-danger" if is_error else "bi-check-circle-fill text-success"
    page = f"""<!DOCTYPE html>
<html lang="en" data-bs-theme="dark">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{html_escape(title)} — Red Hat Product Lifecycle Dashboard</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
  <style>
    body {{ background-color: #121519; color: #f8f9fa; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1.5rem; }}
    .status-card {{ max-width: 540px; width: 100%; background: #1e2228; border: 1px solid #343a40; border-top: 4px solid {accent}; border-radius: 12px; padding: 2rem; }}
  </style>
</head>
<body>
  <div class="status-card">
    <h1 class="h4 mb-3"><i class="bi {icon} me-2"></i>{html_escape(heading)}</h1>
    <div class="text-light small mb-4">{body_html}</div>
    <a href="/" class="btn btn-danger btn-sm"><i class="bi bi-arrow-left me-1"></i>Back to Lifecycle Dashboard</a>
  </div>
</body>
</html>"""
    return HTMLResponse(content=page, status_code=400 if is_error else 200)


@app.get("/api/alerts/config")
async def get_alerts_config():
    return {
        "email_enabled": EMAIL_CONFIGURED,
        "store": alerts_store.store_backend_name(),
        "from_address": EMAIL_FROM,
        "default_thresholds": DEFAULT_ALERT_THRESHOLDS,
        "default_frequency": alerts_store.DEFAULT_FREQUENCY,
    }


@app.post("/api/alerts/subscribe")
async def subscribe_email_alerts(req: SubscribeRequest, request: Request):
    if not EMAIL_CONFIGURED:
        return JSONResponse(
            status_code=503,
            content={"error": "Email alerts are not configured on this instance yet (missing RESEND_API_KEY)."},
        )

    ip = _client_ip(request)
    now = time.monotonic()
    recent = [ts for ts in _SUBSCRIBE_HITS[ip] if now - ts < _SUBSCRIBE_RATE_WINDOW]
    if len(recent) >= _SUBSCRIBE_RATE_LIMIT:
        return JSONResponse(
            status_code=429,
            content={"error": "Too many requests. Please wait a minute and try again."},
        )
    recent.append(now)
    _SUBSCRIBE_HITS[ip] = recent

    email = (req.email or "").strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 254:
        return JSONResponse(status_code=400, content={"error": "Please enter a valid email address."})

    items = _normalize_watch_items(req.items)
    thresholds = _parse_thresholds(req.thresholds, DEFAULT_ALERT_THRESHOLDS)
    frequency = alerts_store.normalize_frequency(req.frequency)
    base_url = _request_base_url(request)

    try:
        subscriber, needs_verification = await alerts_store.upsert_subscription(
            email, items, thresholds, frequency=frequency
        )
        if needs_verification:
            await send_verification_email(subscriber, base_url=base_url)
            return {
                "status": "verification_sent",
                "message": f"Confirmation email sent to {email}. Click the link in your inbox to activate alerts.",
            }
        await send_manage_link_email(subscriber, base_url=base_url)
        return {
            "status": "already_subscribed",
            "message": f"{email} is already subscribed — we sent a link to manage your alert preferences.",
        }
    except Exception as e:
        logger.error(f"[alerts] subscribe failed for {email}: {type(e).__name__}: {e}")
        return JSONResponse(
            status_code=500,
            content={"error": "Could not process subscription right now. Please try again shortly."},
        )


@app.get("/alerts/verify", response_class=HTMLResponse)
async def verify_email_subscription(token: str = ""):
    sub = await alerts_store.verify_subscription(token.strip())
    if not sub:
        return _render_alert_status_page(
            "Invalid Link",
            "Confirmation link is invalid or already used",
            "<p>This confirmation link has expired or was already confirmed. You can subscribe again from the dashboard anytime.</p>",
            is_error=True,
        )
    manage_url = f"/alerts/manage?token={sub['manage_token']}"
    watched = (
        ", ".join(
            html_escape(i["product"] if i["version"] == "*" else f"{i['product']} {i['version']}")
            for i in sub["items"]
        )
        if sub["items"]
        else "All tracked Red Hat products"
    )
    thresholds = ", ".join(f"{d}d" for d in sub["thresholds"])
    cadence = FREQUENCY_LABELS.get(sub.get("frequency", "weekly"), FREQUENCY_LABELS["weekly"])
    return _render_alert_status_page(
        "Subscription Confirmed",
        "Email alerts are now active!",
        f"<p><strong>{html_escape(sub['email'])}</strong> is confirmed.</p>"
        f"<p><strong>Watching:</strong> {watched}<br><strong>Reminders:</strong> {html_escape(thresholds)} before expiry<br><strong>Cadence:</strong> {html_escape(cadence)}</p>"
        f'<p><a href="{html_escape(manage_url)}" class="link-danger">Manage preferences or unsubscribe</a></p>',
    )


@app.api_route("/alerts/unsubscribe", methods=["GET", "POST"], response_class=HTMLResponse)
async def unsubscribe_email_alerts(request: Request, token: str = ""):
    deleted = await alerts_store.delete_by_manage_token(token.strip())
    # RFC 8058 One-Click POST returns plain 200 OK for mail clients
    if request.method == "POST":
        return PlainTextResponse("Unsubscribed" if deleted else "Not found", status_code=200 if deleted else 404)
    if not deleted:
        return _render_alert_status_page(
            "Already Unsubscribed",
            "Subscription not found",
            "<p>This subscription has already been removed or the link is invalid.</p>",
            is_error=True,
        )
    return _render_alert_status_page(
        "Unsubscribed",
        "You've been unsubscribed",
        "<p>Your email and alert preferences have been permanently deleted. You will not receive further notifications.</p>",
    )


@app.get("/alerts/manage", response_class=HTMLResponse)
async def manage_alerts_page(token: str = ""):
    sub = await alerts_store.get_by_manage_token(token.strip())
    if not sub:
        return _render_alert_status_page(
            "Invalid Manage Link",
            "Preferences link not found",
            "<p>This link is invalid or the subscription was already unsubscribed.</p>",
            is_error=True,
        )
    all_products = list(PRODUCTS_CONFIG.keys())
    selected_json = json.dumps(sub["items"])
    thresholds_json = json.dumps(sub["thresholds"])
    products_json = json.dumps(all_products)
    current_freq = alerts_store.normalize_frequency(sub.get("frequency"))
    safe_token = html_escape(sub["manage_token"])
    safe_email = html_escape(sub["email"])

    html = f"""<!DOCTYPE html>
<html lang="en" data-bs-theme="dark">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Manage Alert Preferences — Red Hat Product Lifecycle Dashboard</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
  <style>
    body {{ background-color: #121519; color: #f8f9fa; padding: 2rem 1rem; }}
    .manage-card {{ max-width: 680px; margin: 0 auto; background: #1e2228; border: 1px solid #343a40; border-top: 4px solid #ee0000; border-radius: 12px; padding: 1.75rem; }}
  </style>
</head>
<body>
  <div class="manage-card">
    <div class="d-flex justify-content-between align-items-center mb-3 flex-wrap gap-2">
      <h1 class="h4 mb-0"><i class="bi bi-bell-fill text-danger me-2"></i>Alert Preferences</h1>
      <a href="/" class="btn btn-outline-secondary btn-sm"><i class="bi bi-arrow-left me-1"></i>Dashboard</a>
    </div>
    <p class="small text-secondary mb-3">Subscribed email: <strong class="text-light">{safe_email}</strong></p>

    <div class="mb-3">
      <label class="form-label small fw-semibold text-uppercase text-secondary">Delivery Cadence</label>
      <div class="d-flex gap-3 flex-wrap" id="frequencyRadios">
        <div class="form-check"><input class="form-check-input" type="radio" name="freq" value="weekly" id="fWeekly" {"checked" if current_freq == "weekly" else ""}><label class="form-check-label small" for="fWeekly">Weekly (Mondays)</label></div>
        <div class="form-check"><input class="form-check-input" type="radio" name="freq" value="daily" id="fDaily" {"checked" if current_freq == "daily" else ""}><label class="form-check-label small" for="fDaily">Daily (Immediate)</label></div>
        <div class="form-check"><input class="form-check-input" type="radio" name="freq" value="monthly" id="fMonthly" {"checked" if current_freq == "monthly" else ""}><label class="form-check-label small" for="fMonthly">Monthly (1st of month)</label></div>
      </div>
    </div>

    <div class="mb-3">
      <label class="form-label small fw-semibold text-uppercase text-secondary">Reminder Lead Times</label>
      <div class="d-flex gap-3 flex-wrap" id="thresholdChecks">
        <div class="form-check"><input class="form-check-input" type="checkbox" value="120" id="t120"><label class="form-check-label small" for="t120">120 days</label></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" value="90" id="t90"><label class="form-check-label small" for="t90">90 days</label></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" value="60" id="t60"><label class="form-check-label small" for="t60">60 days</label></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" value="30" id="t30"><label class="form-check-label small" for="t30">30 days</label></div>
      </div>
    </div>

    <div class="mb-3">
      <label class="form-label small fw-semibold text-uppercase text-secondary">Watched Products</label>
      <div class="form-check mb-2">
        <input class="form-check-input" type="checkbox" id="watchAllCheck">
        <label class="form-check-label small fw-semibold" for="watchAllCheck">Watch all tracked Red Hat products</label>
      </div>
      <div id="productChecks" class="border border-secondary rounded p-2 bg-dark" style="max-height:280px;overflow-y:auto;"></div>
    </div>

    <div id="manageMsg" class="alert d-none py-2 small"></div>

    <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mt-4">
      <a href="/alerts/unsubscribe?token={safe_token}" class="btn btn-outline-danger btn-sm" onclick="return confirm('Unsubscribe and delete all alert preferences?');">
        <i class="bi bi-trash me-1"></i>Unsubscribe
      </a>
      <button type="button" class="btn btn-danger btn-sm px-4" onclick="savePreferences()" id="saveBtn">
        <i class="bi bi-check-lg me-1"></i>Save Changes
      </button>
    </div>
  </div>
  <script>
    const TOKEN = {json.dumps(sub["manage_token"])};
    const ALL_PRODUCTS = {products_json};
    const INITIAL_ITEMS = {selected_json};
    const INITIAL_THRESHOLDS = {thresholds_json};

    const watchAllCheck = document.getElementById('watchAllCheck');
    const productChecks = document.getElementById('productChecks');

    INITIAL_THRESHOLDS.forEach(t => {{
      const el = document.getElementById('t' + t);
      if (el) el.checked = true;
    }});

    const watchedMap = new Map();
    INITIAL_ITEMS.forEach(i => {{
      const existing = watchedMap.get(i.product) || [];
      existing.push(i.version);
      watchedMap.set(i.product, existing);
    }});

    watchAllCheck.checked = INITIAL_ITEMS.length === 0;
    ALL_PRODUCTS.forEach((p, idx) => {{
      const vers = watchedMap.get(p);
      const isChecked = !!vers;
      const verNote = vers && !vers.includes('*') ? ` (versions: ${{vers.join(', ')}})` : '';
      const row = document.createElement('div');
      row.className = 'form-check mb-1';
      row.innerHTML = `<input class="form-check-input prod-check" type="checkbox" id="p${{idx}}" value="${{p.replace(/"/g, '&quot;')}}" ${{isChecked ? 'checked' : ''}}>
        <label class="form-check-label small" for="p${{idx}}">${{p}}${{verNote}}</label>`;
      productChecks.appendChild(row);
    }});

    function syncDisabled() {{
      productChecks.style.opacity = watchAllCheck.checked ? '0.45' : '1';
      productChecks.querySelectorAll('input').forEach(i => i.disabled = watchAllCheck.checked);
    }}
    watchAllCheck.addEventListener('change', syncDisabled);
    syncDisabled();

    async function savePreferences() {{
      const btn = document.getElementById('saveBtn');
      const msg = document.getElementById('manageMsg');
      const thresholds = [...document.querySelectorAll('#thresholdChecks input:checked')].map(i => Number(i.value));
      const frequency = document.querySelector('#frequencyRadios input:checked')?.value || 'weekly';
      if (!thresholds.length) {{
        msg.className = 'alert alert-warning py-2 small';
        msg.textContent = 'Select at least one reminder threshold.';
        return;
      }}
      let items = [];
      if (!watchAllCheck.checked) {{
        const checked = [...document.querySelectorAll('.prod-check:checked')].map(i => i.value);
        checked.forEach(p => {{
          const origVers = watchedMap.get(p);
          if (origVers && origVers.length && !origVers.includes('*')) {{
            origVers.forEach(v => items.push({{ product: p, version: v }}));
          }} else {{
            items.push({{ product: p, version: '*' }});
          }}
        }});
      }}
      btn.disabled = true;
      try {{
        const resp = await fetch('/api/alerts/manage', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ token: TOKEN, items, thresholds, frequency }})
        }});
        const data = await resp.json();
        if (!resp.ok) {{
          msg.className = 'alert alert-danger py-2 small';
          msg.textContent = data.error || 'Failed to save preferences.';
        }} else {{
          msg.className = 'alert alert-success py-2 small';
          msg.textContent = 'Preferences saved!';
        }}
      }} catch (e) {{
        msg.className = 'alert alert-danger py-2 small';
        msg.textContent = 'Network error. Please try again.';
      }} finally {{
        btn.disabled = false;
      }}
    }}
  </script>
</body>
</html>"""
    return HTMLResponse(content=html)


@app.post("/api/alerts/manage")
async def update_managed_preferences(req: ManageUpdateRequest):
    items = _normalize_watch_items(req.items)
    thresholds = _parse_thresholds(req.thresholds, DEFAULT_ALERT_THRESHOLDS)
    updated = await alerts_store.update_by_manage_token(
        req.token.strip(), items, thresholds, frequency=req.frequency
    )
    if not updated:
        return JSONResponse(status_code=404, content={"error": "Subscription not found."})
    return {
        "status": "updated",
        "items": updated["items"],
        "thresholds": updated["thresholds"],
        "frequency": updated["frequency"],
    }


def _collect_due_alerts(
    evaluated_versions: list[dict],
    watch_items: list[dict],
    thresholds: list[int],
    sent_keys: set[tuple[str, str, int, str]],
) -> tuple[list[dict], list[tuple[str, str, int, str]]]:
    """Compute newly-crossed milestones for one subscriber/webhook without duplicating coarser thresholds."""
    due: list[dict] = []
    keys_to_record: list[tuple[str, str, int, str]] = []
    clean_thresholds = sorted(set(int(t) for t in (thresholds or DEFAULT_ALERT_THRESHOLDS)), reverse=True)

    for ev in evaluated_versions:
        if not _matches_watch_items(ev["product"], ev["version"], watch_items):
            continue
        days = ev["days_remaining"]
        if days < -14:
            continue

        crossed = [t for t in clean_thresholds if days <= t]
        if days <= 0:
            crossed.append(0)
        if not crossed:
            continue

        most_urgent = min(crossed)
        urgent_key = (ev["product"], ev["version"], most_urgent, ev["target_date"])
        if urgent_key not in sent_keys:
            due.append({**ev, "threshold_days": most_urgent})
            for m in crossed:
                k = (ev["product"], ev["version"], m, ev["target_date"])
                if k not in sent_keys:
                    keys_to_record.append(k)

    due.sort(key=lambda a: (a["days_remaining"], a["product"], a["version"]))
    return due, keys_to_record


def _prom_escape(val: str) -> str:
    return (val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


@app.get("/metrics")
async def get_prometheus_metrics(
    items: Optional[str] = None,
    products: Optional[str] = None,
):
    """Prometheus text exposition endpoint for OpenShift Monitoring / Prometheus + Alertmanager.

    Supports optional `?items=RHEL:8,OCP:4.22` or `?products=RHEL,OCP` filtering.
    """
    all_products = await _get_all_lifecycle_data()
    watch_items = _parse_watch_items_from_params(items, products)
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    lines = [
        "# HELP rh_lifecycle_days_remaining Days remaining until included support end date (negative means past expiry).",
        "# TYPE rh_lifecycle_days_remaining gauge",
    ]
    expiring_120_count = 0
    matched_products: set[str] = set()

    for prod in all_products:
        prod_name = prod["product_name"]
        for v in prod.get("versions", []):
            ver_name = v.get("name", "")
            if not _matches_watch_items(prod_name, ver_name, watch_items):
                continue
            status, target_date, days_remaining = _determine_version_status_and_expiry(v, today_str)
            if days_remaining is None or not target_date:
                continue
            matched_products.add(prod_name)
            if 0 <= days_remaining <= 120:
                expiring_120_count += 1
            labels = (
                f'product="{_prom_escape(prod_name)}",'
                f'version="{_prom_escape(ver_name)}",'
                f'phase="{_prom_escape(status)}",'
                f'expiry_date="{_prom_escape(target_date)}"'
            )
            lines.append(f"rh_lifecycle_days_remaining{{{labels}}} {days_remaining}")

    lines.extend(
        [
            "# HELP rh_lifecycle_products_tracked Number of Red Hat products included in this scrape.",
            "# TYPE rh_lifecycle_products_tracked gauge",
            f"rh_lifecycle_products_tracked {len(matched_products)}",
            "# HELP rh_lifecycle_versions_expiring_120d Active product versions expiring within 120 days.",
            "# TYPE rh_lifecycle_versions_expiring_120d gauge",
            f"rh_lifecycle_versions_expiring_120d {expiring_120_count}",
            "# HELP rh_lifecycle_scrape_timestamp_seconds Unix timestamp of this metrics response.",
            "# TYPE rh_lifecycle_scrape_timestamp_seconds gauge",
            f"rh_lifecycle_scrape_timestamp_seconds {int(time.time())}",
        ]
    )

    body = "\n".join(lines) + "\n"
    return Response(
        content=body,
        media_type="text/plain; version=0.0.4; charset=utf-8",
        headers={"Cache-Control": "public, max-age=300"},
    )


@app.get("/api/expiring")
async def get_expiring_versions_json(
    days: int = 120,
    include_eol: bool = False,
    items: Optional[str] = None,
    products: Optional[str] = None,
):
    """JSON endpoint listing Red Hat product versions expiring within `days` (default 120)."""
    clamped_days = max(1, min(int(days), 3650))
    all_products = await _get_all_lifecycle_data()
    watch_items = _parse_watch_items_from_params(items, products)
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    expiring: list[dict] = []
    for prod in all_products:
        prod_name = prod["product_name"]
        for v in prod.get("versions", []):
            ver_name = v.get("name", "")
            if not _matches_watch_items(prod_name, ver_name, watch_items):
                continue
            status, target_date, days_remaining = _determine_version_status_and_expiry(v, today_str)
            if not target_date or days_remaining is None:
                continue
            if days_remaining > clamped_days:
                continue
            if not include_eol and days_remaining < 0:
                continue
            expiring.append(
                {
                    "product": prod_name,
                    "version": ver_name,
                    "status": status,
                    "expiry_date": target_date,
                    "days_remaining": days_remaining,
                    "official_link": prod.get("official_link"),
                }
            )

    expiring.sort(key=lambda x: (x["days_remaining"], x["product"], x["version"]))
    return JSONResponse(
        content={
            "date": today_str,
            "days_threshold": clamped_days,
            "count": len(expiring),
            "expiring": expiring,
        },
        headers={"Cache-Control": "public, max-age=300"},
    )


class WebhookSubscribeRequest(BaseModel):
    webhook_url: str
    label: str = ""
    items: list = []
    thresholds: list[int] = DEFAULT_ALERT_THRESHOLDS
    frequency: str = alerts_store.DEFAULT_FREQUENCY


@app.post("/api/webhooks/subscribe")
async def subscribe_webhook(req: WebhookSubscribeRequest, request: Request):
    """Register a Slack, Microsoft Teams, or Discord webhook and send a live welcome message."""
    ip = _client_ip(request)
    now = time.monotonic()
    recent = [ts for ts in _SUBSCRIBE_HITS[ip] if now - ts < _SUBSCRIBE_RATE_WINDOW]
    if len(recent) >= _SUBSCRIBE_RATE_LIMIT:
        return JSONResponse(
            status_code=429,
            content={"error": "Too many requests. Please wait a minute and try again."},
        )
    recent.append(now)
    _SUBSCRIBE_HITS[ip] = recent

    channel_type, err = validate_and_detect_webhook(req.webhook_url)
    if err or not channel_type:
        return JSONResponse(status_code=400, content={"error": err or "Invalid webhook URL."})

    items = _normalize_watch_items(req.items)
    thresholds = _parse_thresholds(req.thresholds, DEFAULT_ALERT_THRESHOLDS)
    frequency = alerts_store.normalize_frequency(req.frequency)
    base_url = _request_base_url(request)

    try:
        sub, created = await alerts_store.upsert_webhook_subscription(
            channel_type=channel_type,
            webhook_url=req.webhook_url,
            items=items,
            thresholds=thresholds,
            label=req.label,
            frequency=frequency,
        )
    except Exception as e:
        logger.error(f"[webhook] store error: {type(e).__name__}: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not save webhook subscription."})

    try:
        await send_webhook_welcome(sub, base_url=base_url)
    except Exception as e:
        if created:
            try:
                await alerts_store.delete_webhook_by_manage_token(sub["manage_token"])
            except Exception:
                pass
        return JSONResponse(
            status_code=400,
            content={"error": f"Could not deliver test message to webhook: {e}"},
        )

    channel_label = {"slack": "Slack", "discord": "Discord", "teams": "Microsoft Teams"}[channel_type]
    manage_url = f"{base_url}/webhooks/manage?token={sub['manage_token']}"
    return {
        "status": "created" if created else "updated",
        "channel_type": channel_type,
        "frequency": sub["frequency"],
        "masked_url": mask_webhook_url(sub["webhook_url"]),
        "manage_url": manage_url,
        "message": f"{channel_label} webhook verified and connected! A confirmation card was posted to your channel.",
    }


@app.api_route("/webhooks/unsubscribe", methods=["GET", "POST"], response_class=HTMLResponse)
async def unsubscribe_webhook(request: Request, token: str = ""):
    deleted = await alerts_store.delete_webhook_by_manage_token(token.strip())
    if request.method == "POST":
        return PlainTextResponse("Removed" if deleted else "Not found", status_code=200 if deleted else 404)
    if not deleted:
        return _render_alert_status_page(
            "Webhook Not Found",
            "Webhook not found",
            "<p>This webhook has already been removed or the link is invalid.</p>",
            is_error=True,
        )
    return _render_alert_status_page(
        "Webhook Removed",
        "Webhook subscription removed",
        "<p>This webhook URL and its alert history have been permanently deleted.</p>",
    )


@app.get("/webhooks/manage", response_class=HTMLResponse)
async def manage_webhook_page(token: str = ""):
    sub = await alerts_store.get_webhook_by_manage_token(token.strip())
    if not sub:
        return _render_alert_status_page(
            "Invalid Manage Link",
            "Webhook link not found",
            "<p>This link is invalid or the webhook was already removed.</p>",
            is_error=True,
        )
    all_products = list(PRODUCTS_CONFIG.keys())
    selected_json = json.dumps(sub["items"])
    thresholds_json = json.dumps(sub["thresholds"])
    products_json = json.dumps(all_products)
    current_freq = alerts_store.normalize_frequency(sub.get("frequency"))
    safe_token = html_escape(sub["manage_token"])
    channel_label = {"slack": "Slack", "discord": "Discord", "teams": "Microsoft Teams"}.get(sub["channel_type"], sub["channel_type"])
    safe_target = html_escape(f"{channel_label} ({mask_webhook_url(sub['webhook_url'])})")

    html = f"""<!DOCTYPE html>
<html lang="en" data-bs-theme="dark">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Manage Webhook Alerts — Red Hat Product Lifecycle Dashboard</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
  <style>
    body {{ background-color: #121519; color: #f8f9fa; padding: 2rem 1rem; }}
    .manage-card {{ max-width: 680px; margin: 0 auto; background: #1e2228; border: 1px solid #343a40; border-top: 4px solid #ee0000; border-radius: 12px; padding: 1.75rem; }}
  </style>
</head>
<body>
  <div class="manage-card">
    <div class="d-flex justify-content-between align-items-center mb-3 flex-wrap gap-2">
      <h1 class="h4 mb-0"><i class="bi bi-broadcast text-danger me-2"></i>Webhook Alert Preferences</h1>
      <a href="/" class="btn btn-outline-secondary btn-sm"><i class="bi bi-arrow-left me-1"></i>Dashboard</a>
    </div>
    <p class="small text-secondary mb-3">Connected target: <strong class="text-light">{safe_target}</strong></p>

    <div class="mb-3">
      <label class="form-label small fw-semibold text-uppercase text-secondary">Delivery Cadence</label>
      <div class="d-flex gap-3 flex-wrap" id="frequencyRadios">
        <div class="form-check"><input class="form-check-input" type="radio" name="freq" value="weekly" id="fWeekly" {"checked" if current_freq == "weekly" else ""}><label class="form-check-label small" for="fWeekly">Weekly (Mondays)</label></div>
        <div class="form-check"><input class="form-check-input" type="radio" name="freq" value="daily" id="fDaily" {"checked" if current_freq == "daily" else ""}><label class="form-check-label small" for="fDaily">Daily (Immediate)</label></div>
        <div class="form-check"><input class="form-check-input" type="radio" name="freq" value="monthly" id="fMonthly" {"checked" if current_freq == "monthly" else ""}><label class="form-check-label small" for="fMonthly">Monthly (1st of month)</label></div>
      </div>
    </div>

    <div class="mb-3">
      <label class="form-label small fw-semibold text-uppercase text-secondary">Reminder Lead Times</label>
      <div class="d-flex gap-3 flex-wrap" id="thresholdChecks">
        <div class="form-check"><input class="form-check-input" type="checkbox" value="120" id="t120"><label class="form-check-label small" for="t120">120 days</label></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" value="90" id="t90"><label class="form-check-label small" for="t90">90 days</label></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" value="60" id="t60"><label class="form-check-label small" for="t60">60 days</label></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" value="30" id="t30"><label class="form-check-label small" for="t30">30 days</label></div>
      </div>
    </div>

    <div class="mb-3">
      <label class="form-label small fw-semibold text-uppercase text-secondary">Watched Products</label>
      <div class="form-check mb-2">
        <input class="form-check-input" type="checkbox" id="watchAllCheck">
        <label class="form-check-label small fw-semibold" for="watchAllCheck">Watch all tracked Red Hat products</label>
      </div>
      <div id="productChecks" class="border border-secondary rounded p-2 bg-dark" style="max-height:280px;overflow-y:auto;"></div>
    </div>

    <div id="manageMsg" class="alert d-none py-2 small"></div>

    <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mt-4">
      <a href="/webhooks/unsubscribe?token={safe_token}" class="btn btn-outline-danger btn-sm" onclick="return confirm('Remove this webhook permanently?');">
        <i class="bi bi-trash me-1"></i>Remove Webhook
      </a>
      <button type="button" class="btn btn-danger btn-sm px-4" onclick="savePreferences()" id="saveBtn">
        <i class="bi bi-check-lg me-1"></i>Save Changes
      </button>
    </div>
  </div>
  <script>
    const TOKEN = {json.dumps(sub["manage_token"])};
    const ALL_PRODUCTS = {products_json};
    const INITIAL_ITEMS = {selected_json};
    const INITIAL_THRESHOLDS = {thresholds_json};

    const watchAllCheck = document.getElementById('watchAllCheck');
    const productChecks = document.getElementById('productChecks');

    INITIAL_THRESHOLDS.forEach(t => {{
      const el = document.getElementById('t' + t);
      if (el) el.checked = true;
    }});

    const watchedMap = new Map();
    INITIAL_ITEMS.forEach(i => {{
      const existing = watchedMap.get(i.product) || [];
      existing.push(i.version);
      watchedMap.set(i.product, existing);
    }});

    watchAllCheck.checked = INITIAL_ITEMS.length === 0;
    ALL_PRODUCTS.forEach((p, idx) => {{
      const vers = watchedMap.get(p);
      const isChecked = !!vers;
      const verNote = vers && !vers.includes('*') ? ` (versions: ${{vers.join(', ')}})` : '';
      const row = document.createElement('div');
      row.className = 'form-check mb-1';
      row.innerHTML = `<input class="form-check-input prod-check" type="checkbox" id="p${{idx}}" value="${{p.replace(/"/g, '&quot;')}}" ${{isChecked ? 'checked' : ''}}>
        <label class="form-check-label small" for="p${{idx}}">${{p}}${{verNote}}</label>`;
      productChecks.appendChild(row);
    }});

    function syncDisabled() {{
      productChecks.style.opacity = watchAllCheck.checked ? '0.45' : '1';
      productChecks.querySelectorAll('input').forEach(i => i.disabled = watchAllCheck.checked);
    }}
    watchAllCheck.addEventListener('change', syncDisabled);
    syncDisabled();

    async function savePreferences() {{
      const btn = document.getElementById('saveBtn');
      const msg = document.getElementById('manageMsg');
      const thresholds = [...document.querySelectorAll('#thresholdChecks input:checked')].map(i => Number(i.value));
      const frequency = document.querySelector('#frequencyRadios input:checked')?.value || 'weekly';
      if (!thresholds.length) {{
        msg.className = 'alert alert-warning py-2 small';
        msg.textContent = 'Select at least one reminder threshold.';
        return;
      }}
      let items = [];
      if (!watchAllCheck.checked) {{
        const checked = [...document.querySelectorAll('.prod-check:checked')].map(i => i.value);
        checked.forEach(p => {{
          const origVers = watchedMap.get(p);
          if (origVers && origVers.length && !origVers.includes('*')) {{
            origVers.forEach(v => items.push({{ product: p, version: v }}));
          }} else {{
            items.push({{ product: p, version: '*' }});
          }}
        }});
      }}
      btn.disabled = true;
      try {{
        const resp = await fetch('/api/webhooks/manage', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ token: TOKEN, items, thresholds, frequency }})
        }});
        const data = await resp.json();
        if (!resp.ok) {{
          msg.className = 'alert alert-danger py-2 small';
          msg.textContent = data.error || 'Failed to save preferences.';
        }} else {{
          msg.className = 'alert alert-success py-2 small';
          msg.textContent = 'Webhook preferences saved!';
        }}
      }} catch (e) {{
        msg.className = 'alert alert-danger py-2 small';
        msg.textContent = 'Network error. Please try again.';
      }} finally {{
        btn.disabled = false;
      }}
    }}
  </script>
</body>
</html>"""
    return HTMLResponse(content=html)


@app.post("/api/webhooks/manage")
async def update_managed_webhook(req: ManageUpdateRequest):
    items = _normalize_watch_items(req.items)
    thresholds = _parse_thresholds(req.thresholds, DEFAULT_ALERT_THRESHOLDS)
    updated = await alerts_store.update_webhook_by_manage_token(
        req.token.strip(), items, thresholds, frequency=req.frequency
    )
    if not updated:
        return JSONResponse(status_code=404, content={"error": "Webhook subscription not found."})
    return {
        "status": "updated",
        "items": updated["items"],
        "thresholds": updated["thresholds"],
        "frequency": updated["frequency"],
    }


async def _execute_dispatch(base_url: str, force: bool = False) -> dict:
    """Shared dispatch pipeline used by POST /api/alerts/dispatch and the Admin Console."""
    all_products = await _get_all_lifecycle_data(force=True)
    today_dt = datetime.now(timezone.utc).date()
    today_str = today_dt.strftime("%Y-%m-%d")

    evaluated_versions: list[dict] = []
    for prod in all_products:
        for v in prod.get("versions", []):
            status, target_date, days_remaining = _determine_version_status_and_expiry(v, today_str)
            if not target_date or days_remaining is None:
                continue
            evaluated_versions.append(
                {
                    "product": prod["product_name"],
                    "official_link": prod.get("official_link") or base_url,
                    "version": v.get("name", ""),
                    "status": status,
                    "target_date": target_date,
                    "days_remaining": days_remaining,
                }
            )

    emails_sent = 0
    email_alerts_recorded = 0
    emails_skipped_cadence = 0
    webhooks_sent = 0
    webhook_alerts_recorded = 0
    webhooks_skipped_cadence = 0
    errors: list[str] = []

    # 1. Dispatch to verified email subscribers (when Resend is configured)
    subscribers = await alerts_store.list_verified_subscribers() if EMAIL_CONFIGURED else []
    for sub in subscribers:
        if not force and not _is_cadence_due_today(sub.get("frequency"), today_dt):
            emails_skipped_cadence += 1
            continue
        try:
            sent_keys = await alerts_store.get_sent_alert_keys(sub["id"])
            due, keys_to_record = _collect_due_alerts(
                evaluated_versions, sub["items"], sub.get("thresholds"), sent_keys
            )
            if not due:
                continue
            await send_alert_digest_email(sub, due, today_str, base_url=base_url)
            await alerts_store.record_sent_alerts(sub["id"], keys_to_record)
            emails_sent += 1
            email_alerts_recorded += len(keys_to_record)
        except Exception as e:
            logger.error(f"[alerts] email dispatch failed for {sub.get('id')}: {type(e).__name__}: {e}")
            errors.append(f"email:{sub.get('id')}: {type(e).__name__}")

    # 2. Dispatch to registered Slack / Microsoft Teams / Discord webhooks
    webhooks = await alerts_store.list_webhook_subscriptions()
    for wh in webhooks:
        if not force and not _is_cadence_due_today(wh.get("frequency"), today_dt):
            webhooks_skipped_cadence += 1
            continue
        try:
            sent_keys = await alerts_store.get_sent_webhook_alert_keys(wh["id"])
            due, keys_to_record = _collect_due_alerts(
                evaluated_versions, wh["items"], wh.get("thresholds"), sent_keys
            )
            if not due:
                continue
            await send_webhook_digest(wh, due, today_str, base_url=base_url)
            await alerts_store.record_sent_webhook_alerts(wh["id"], keys_to_record)
            webhooks_sent += 1
            webhook_alerts_recorded += len(keys_to_record)
        except Exception as e:
            logger.error(f"[alerts] webhook dispatch failed for {wh.get('id')}: {type(e).__name__}: {e}")
            errors.append(f"webhook:{wh.get('id')}: {type(e).__name__}")

    logger.info(
        f"[alerts] dispatch complete — emails={emails_sent}/{len(subscribers)} (skipped={emails_skipped_cadence}) "
        f"webhooks={webhooks_sent}/{len(webhooks)} (skipped={webhooks_skipped_cadence}) errors={len(errors)}"
    )
    return {
        "date": today_str,
        "subscribers_checked": len(subscribers),
        "emails_sent": emails_sent,
        "emails_skipped_cadence": emails_skipped_cadence,
        "alerts_recorded": email_alerts_recorded,
        "webhooks_checked": len(webhooks),
        "webhooks_sent": webhooks_sent,
        "webhooks_skipped_cadence": webhooks_skipped_cadence,
        "webhook_alerts_recorded": webhook_alerts_recorded,
        "errors": errors,
    }


@app.post("/api/alerts/dispatch")
async def dispatch_due_alerts(request: Request, force: bool = False):
    """Evaluate all verified email subscribers AND registered webhooks against live Red Hat lifecycle dates.

    Runs daily via Cron-Job.org or GitHub Actions with `Authorization: Bearer <ALERT_DISPATCH_SECRET>`
    (or `X-Dispatch-Secret`). Respects each subscriber/webhook's `frequency`:
    - `daily`: checked every day
    - `weekly`: dispatched on Mondays (batches all milestones crossed over the week)
    - `monthly`: dispatched on the 1st of each month
    Pass `?force=true` to bypass cadence checks during manual testing.
    """
    if not ALERT_DISPATCH_SECRET:
        return JSONResponse(status_code=503, content={"error": "ALERT_DISPATCH_SECRET is not configured."})

    auth_header = request.headers.get("Authorization", "")
    provided = auth_header[7:].strip() if auth_header.startswith("Bearer ") else request.headers.get("X-Dispatch-Secret", "").strip()
    if not provided or not hmac.compare_digest(provided, ALERT_DISPATCH_SECRET):
        return JSONResponse(status_code=401, content={"error": "Unauthorized"})

    return await _execute_dispatch(base_url=_request_base_url(request), force=force)


def _get_cache_status() -> dict:
    has_products = bool(_ALL_PRODUCTS_CACHE["products"])
    age = (time.monotonic() - _ALL_PRODUCTS_CACHE["ts"]) if has_products and _ALL_PRODUCTS_CACHE["ts"] > 0 else None
    return {
        "cached_products": len(_ALL_PRODUCTS_CACHE["products"]),
        "age_seconds": age,
        "ttl_seconds": _ALL_PRODUCTS_CACHE_TTL,
    }


def _get_llm_status() -> dict:
    configured_map = {"primary": PRIMARY_CONFIGURED, "azure": AZURE_CONFIGURED, "groq": bool(GROQ_API_KEY)}
    models_map = {"primary": PRIMARY_MODEL, "azure": AZURE_DEPLOYMENT, "groq": GROQ_MODEL}
    return {
        "order": LLM_ORDER,
        "configured": [f"{n}:{models_map[n]}" for n in LLM_ORDER if configured_map[n]],
    }


app.include_router(
    create_admin_router(
        AdminContext(
            templates=templates,
            products_config=PRODUCTS_CONFIG,
            get_all_lifecycle_data=_get_all_lifecycle_data,
            get_cache_status=_get_cache_status,
            get_llm_status=_get_llm_status,
            determine_version_status_and_expiry=_determine_version_status_and_expiry,
            collect_due_alerts=_collect_due_alerts,
            matches_watch_items=_matches_watch_items,
            is_cadence_due_today=_is_cadence_due_today,
            normalize_watch_items=_normalize_watch_items,
            parse_thresholds=_parse_thresholds,
            request_base_url=_request_base_url,
            execute_dispatch=_execute_dispatch,
            alert_dispatch_configured=bool(ALERT_DISPATCH_SECRET),
        )
    )
)