import asyncio
from datetime import datetime
from difflib import get_close_matches
import json
import logging
import os
import re
import time

from typing import Optional
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import httpx
from pydantic import BaseModel
import traceback

from starlette.middleware.base import BaseHTTPMiddleware
from azure_token_refresh import AZURE_CONFIGURED, DEPLOYMENT as AZURE_DEPLOYMENT, get_token as azure_get_token, get_chat_url as azure_get_chat_url, start_background_refresh as azure_start_refresh

# 1. Initialize App & Logger
app = FastAPI(title="Red Hat Product Life Cycle Dashboard")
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
    

@app.get("/api/data")
async def get_lifecycle_data(t: Optional[str] = None):
    async with httpx.AsyncClient(timeout=10.0) as client:
        tasks = [
            fetch_product_data(client, prod_name, config)
            for prod_name, config in PRODUCTS_CONFIG.items()
        ]
        results = await asyncio.gather(*tasks)

    valid_results = [r for r in results if r is not None]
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
When users ask about notifications, reminders, or alerts for EOL/support dates, always first recommend using the calendar export feature built into this dashboard — each product version row has a calendar icon that downloads an .ics file with reminder alerts at 120, 90, 60, and 30 days before expiry. Suggest this as the primary option before mentioning any other methods.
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