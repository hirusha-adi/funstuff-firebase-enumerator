#!/usr/bin/env python3
import argparse
import json
import re
import sys
import uuid
from dataclasses import asdict, dataclass
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote, unquote, urlencode, urljoin, urlparse

import requests


COMMON_FIRESTORE_COLLECTIONS = [
    "users",
    "user",
    "profiles",
    "admins",
    "admin",
    "messages",
    "chats",
    "rooms",
    "posts",
    "comments",
    "orders",
    "payments",
    "transactions",
    "config",
    "settings",
    "public",
    "private",
    "logs",
    "notifications",
    "tasks",
    "todos",
]

AGGRESSIVE_FIRESTORE_COLLECTIONS = [
    "accounts",
    "account",
    "applications",
    "audit",
    "billing",
    "carts",
    "customers",
    "debug",
    "devices",
    "events",
    "feedback",
    "files",
    "groups",
    "images",
    "invoices",
    "invites",
    "mail",
    "metadata",
    "notes",
    "organizations",
    "orgs",
    "permissions",
    "products",
    "reports",
    "roles",
    "secrets",
    "sessions",
    "subscriptions",
    "support",
    "teams",
    "tokens",
    "uploads",
]

COMMON_FIRESTORE_DOC_IDS = [
    "admin",
    "config",
    "default",
    "global",
    "index",
    "metadata",
    "private",
    "public",
    "settings",
    "test",
]

COMMON_RTDB_PATHS = [
    "users",
    "admins",
    "config",
    "settings",
    "public",
    "private",
    "messages",
    "orders",
    "payments",
    "transactions",
    "logs",
    "tokens",
    "sessions",
    "debug",
]

COMMON_STORAGE_OBJECTS = [
    "test.txt",
    "robots.txt",
    "logo.png",
    "favicon.ico",
    "profile.png",
    "avatar.png",
    "uploads/test.txt",
    "images/logo.png",
    "public/test.txt",
    "files/test.txt",
    "backups/db.json",
    "backup.zip",
]

AGGRESSIVE_STORAGE_OBJECTS = [
    ".env",
    ".env.local",
    ".env.production",
    "admin.json",
    "backup.json",
    "backups/backup.json",
    "backups/firestore.json",
    "config.json",
    "db.json",
    "debug.log",
    "dump.json",
    "export.json",
    "firebase-adminsdk.json",
    "firebase.json",
    "firestore.rules",
    "service-account.json",
    "settings.json",
    "uploads/backup.json",
    "users.json",
]

HOSTING_DISCOVERY_PATHS = [
    "/__/firebase/init.json",
    "/__/firebase/init.js",
    "/asset-manifest.json",
    "/firebase-messaging-sw.js",
    "/manifest.json",
    "/ngsw.json",
    "/robots.txt",
    "/service-worker.js",
    "/site.webmanifest",
    "/sitemap.xml",
    "/sw.js",
]

RTDB_REGIONS = [
    "us-central1",
    "europe-west1",
    "asia-southeast1",
    "australia-southeast1",
]

CONFIG_KEYS = [
    "apiKey",
    "authDomain",
    "projectId",
    "storageBucket",
    "databaseURL",
    "messagingSenderId",
    "appId",
]

USER_AGENT = "Zeacer's-Security-Toolset-FirebaseAudit/2.0"
MAX_FETCH_BYTES = 2_500_000
MAX_ENDPOINT_PROBES = 20
MAX_FIRESTORE_DOC_PROBES = 240
MAX_DISCOVERED_TARGETS = 100


@dataclass
class Finding:
    severity: str
    component: str
    target: str
    message: str
    evidence: str = ""


def dedupe(items: Iterable[str], limit: Optional[int] = None) -> List[str]:
    seen = set()
    result = []

    for item in items:
        if not item or item in seen:
            continue

        seen.add(item)
        result.append(item)

        if limit and len(result) >= limit:
            break

    return result


def compact(values: Iterable[str], limit: int = 20) -> str:
    values = list(values)
    shown = ", ".join(values[:limit])

    if len(values) > limit:
        shown += f", ... (+{len(values) - limit} more)"

    return shown


def request(
    method: str,
    url: str,
    *,
    json_body=None,
    data=None,
    headers=None,
    timeout=12,
) -> Tuple[Optional[requests.Response], str]:
    try:
        h = {"User-Agent": USER_AGENT}
        if headers:
            h.update(headers)

        resp = requests.request(
            method,
            url,
            json=json_body,
            data=data,
            headers=h,
            timeout=timeout,
            allow_redirects=True,
        )
        return resp, ""
    except requests.RequestException as e:
        return None, str(e)


def short_body(resp: requests.Response, limit: int = 300) -> str:
    text = resp.text.replace("\n", " ").replace("\r", " ")
    return text[:limit]


def response_text(resp: requests.Response) -> str:
    text = resp.text

    if len(text) > MAX_FETCH_BYTES:
        return text[:MAX_FETCH_BYTES]

    return text


def normalise_host(value: str) -> str:
    if not value.startswith(("http://", "https://")):
        value = "https://" + value
    return value.rstrip("/")


def origin_for(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def quote_path(path: str) -> str:
    return "/".join(quote(part, safe="") for part in path.strip("/").split("/") if part)


def clean_candidate_path(path: str) -> Optional[str]:
    path = unquote(path).strip().strip("/").strip("'\"`")
    path = path.split("?", 1)[0].split("#", 1)[0]

    if not path or path.startswith(("http://", "https://", "data:", "blob:")):
        return None

    if any(ch in path for ch in "{}$<>\\"):
        return None

    if len(path) > 180:
        return None

    return path


def extract_config_from_text(text: str) -> Dict[str, str]:
    config = {}
    candidate_texts = [text]

    if '\\"' in text:
        candidate_texts.append(text.replace('\\"', '"'))

    for key in CONFIG_KEYS:
        patterns = [
            rf'"{re.escape(key)}"\s*:\s*"([^"]+)"',
            rf"'{re.escape(key)}'\s*:\s*'([^']+)'",
            rf"{re.escape(key)}\s*:\s*\"([^\"]+)\"",
            rf"{re.escape(key)}\s*:\s*'([^']+)'",
        ]

        for pattern in patterns:
            for candidate_text in candidate_texts:
                m = re.search(pattern, candidate_text)
                if m:
                    config[key] = m.group(1)
                    break
            if key in config:
                break

    return config


def extract_linked_asset_urls(base_url: str, text: str) -> List[str]:
    candidates = []

    patterns = [
        r"<script[^>]+src=[\"']([^\"']+)[\"']",
        r"<link[^>]+href=[\"']([^\"']+\.(?:js|json|map|webmanifest))(?:[?#][^\"']*)?[\"']",
        r"(?:serviceWorker\.register|importScripts)\(\s*[\"']([^\"']+)[\"']",
        r"sourceMappingURL=([^\s\"'<>]+)",
    ]

    for pattern in patterns:
        candidates.extend(re.findall(pattern, text, flags=re.IGNORECASE))

    urls = []
    for candidate in candidates:
        if candidate.startswith("data:"):
            continue

        url = urljoin(base_url, candidate)
        parsed = urlparse(url)

        if parsed.scheme in ("http", "https"):
            urls.append(url)

    return dedupe(urls)


def collect_page_and_js(
    base_url: str,
    max_js: int = 30,
    aggressive: bool = False,
) -> Tuple[str, List[str], List[str]]:
    combined_parts = []
    fetched_urls = []
    source_map_urls = []

    resp, err = request("GET", base_url)
    if resp is None:
        raise RuntimeError(f"Could not fetch app URL: {err}")

    html = response_text(resp)
    combined_parts.append(html)
    fetched_urls.append(base_url)

    asset_urls = extract_linked_asset_urls(base_url, html)

    if aggressive:
        origin = origin_for(base_url)
        asset_urls.extend(urljoin(origin + "/", path.lstrip("/")) for path in HOSTING_DISCOVERY_PATHS)

    asset_limit = max_js + len(HOSTING_DISCOVERY_PATHS) if aggressive else max_js
    asset_urls = dedupe(asset_urls, asset_limit)

    for asset_url in asset_urls:
        parsed = urlparse(asset_url)

        if parsed.scheme not in ("http", "https"):
            continue

        asset_resp, _ = request("GET", asset_url)
        if asset_resp is None or asset_resp.status_code != 200:
            continue

        text = response_text(asset_resp)
        combined_parts.append(text)
        fetched_urls.append(asset_url)

        if asset_url.endswith(".map"):
            source_map_urls.append(asset_url)

        if aggressive and asset_url.endswith(".js"):
            for map_url in extract_linked_asset_urls(asset_url, text):
                if not map_url.endswith(".map") or map_url in fetched_urls:
                    continue

                map_resp, _ = request("GET", map_url)
                if map_resp is not None and map_resp.status_code == 200:
                    combined_parts.append(response_text(map_resp))
                    fetched_urls.append(map_url)
                    source_map_urls.append(map_url)

            guessed_map = asset_url + ".map"
            if guessed_map not in fetched_urls:
                map_resp, _ = request("GET", guessed_map)
                if map_resp is not None and map_resp.status_code == 200:
                    combined_parts.append(response_text(map_resp))
                    fetched_urls.append(guessed_map)
                    source_map_urls.append(guessed_map)

    return "\n".join(combined_parts), fetched_urls, dedupe(source_map_urls)


def infer_project_id(base_url: str, config: Dict[str, str]) -> Optional[str]:
    if config.get("projectId"):
        return config["projectId"]

    auth_domain = config.get("authDomain")
    if auth_domain:
        m = re.match(r"^([a-z0-9-]+)\.firebaseapp\.com$", auth_domain)
        if m:
            return m.group(1)

    storage_bucket = config.get("storageBucket")
    if storage_bucket:
        m = re.match(r"^([a-z0-9-]+)\.(?:appspot\.com|firebasestorage\.app)$", storage_bucket)
        if m:
            return m.group(1)

    database_url = config.get("databaseURL")
    if database_url:
        host = urlparse(database_url).hostname or ""
        m = re.match(
            r"^([a-z0-9-]+?)(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)$",
            host,
        )
        if m:
            return m.group(1)

    host = urlparse(base_url).hostname or ""
    m = re.match(r"^([a-z0-9-]+)\.firebaseapp\.com$", host)
    if m:
        return m.group(1)

    return None


def api_key_param(config: Dict[str, str]) -> str:
    if config.get("apiKey"):
        return "?key=" + quote(config["apiKey"])
    return ""


def with_key(url: str, config: Dict[str, str], extra_params: Optional[dict] = None) -> str:
    params = dict(extra_params or {})
    if config.get("apiKey"):
        params["key"] = config["apiKey"]

    if not params:
        return url

    sep = "&" if "?" in url else "?"
    return url + sep + urlencode(params)


def discover_firestore_collections(text: str) -> List[str]:
    patterns = [
        r"\bcollection\s*\([^)]*[\"']([A-Za-z0-9_-]{2,80})[\"']",
        r"\.collection\s*\(\s*[\"']([A-Za-z0-9_-]{2,80})[\"']",
        r"[\"']collection(?:Id)?[\"']\s*:\s*[\"']([A-Za-z0-9_-]{2,80})[\"']",
        r"/databases/\(default\)/documents/([A-Za-z0-9_-]{2,80})(?:/|[?\"'\s])",
    ]

    candidates = []
    for pattern in patterns:
        candidates.extend(re.findall(pattern, text, flags=re.IGNORECASE))

    ignored = {
        "firebase",
        "firestore",
        "function",
        "promise",
        "return",
        "string",
    }

    return dedupe(
        (c for c in candidates if c.lower() not in ignored and not c.startswith("_")),
        MAX_DISCOVERED_TARGETS,
    )


def discover_rtdb_paths(text: str) -> List[str]:
    patterns = [
        r"(?:\.ref|ref)\s*\([^)]*[\"']([A-Za-z0-9_./-]{2,160})[\"']",
        r"firebaseio\.com/([A-Za-z0-9_./-]+)\.json",
        r"firebasedatabase\.app/([A-Za-z0-9_./-]+)\.json",
    ]

    candidates = []
    for pattern in patterns:
        candidates.extend(re.findall(pattern, text, flags=re.IGNORECASE))

    cleaned = []
    for candidate in candidates:
        path = clean_candidate_path(candidate)
        if path:
            cleaned.append(path)

    return dedupe(cleaned, MAX_DISCOVERED_TARGETS)


def discover_storage_objects(text: str) -> List[str]:
    patterns = [
        r"firebasestorage\.googleapis\.com/v0/b/[^/]+/o/([^\s\"'<>?#]+)",
        r"storage\.googleapis\.com/[A-Za-z0-9_.-]+/([^\s\"'<>?#]+)",
        r"(?:ref|child)\s*\([^)]*[\"']([A-Za-z0-9_./ -]{2,180}\.[A-Za-z0-9]{1,8})[\"']",
        r"[\"']((?:uploads|images|files|avatars|public|backups)/[A-Za-z0-9_./ -]{2,180}\.[A-Za-z0-9]{1,8})[\"']",
    ]

    candidates = []
    for pattern in patterns:
        candidates.extend(re.findall(pattern, text, flags=re.IGNORECASE))

    cleaned = []
    for candidate in candidates:
        path = clean_candidate_path(candidate)
        if path:
            cleaned.append(path)

    return dedupe(cleaned, MAX_DISCOVERED_TARGETS)


def scan_static_exposures(text: str, source_map_urls: List[str]) -> List[Finding]:
    findings = []

    if source_map_urls:
        findings.append(Finding(
            "WARN",
            "Hosting / Static Assets",
            compact(source_map_urls, limit=5),
            "Public JavaScript source maps were found. Review them for secrets, internal paths, and hidden Firebase targets.",
            f"{len(source_map_urls)} source map(s) reachable.",
        ))

    secret_indicators = {
        "CRITICAL": [
            r"-----BEGIN PRIVATE KEY-----",
            r"[\"']type[\"']\s*:\s*[\"']service_account[\"']",
            r"[\"']private_key[\"']\s*:",
            r"firebase-adminsdk",
        ],
        "HIGH": [
            r"[\"']client_secret[\"']\s*:",
            r"[\"']serverKey[\"']\s*:",
            r"AAAA[A-Za-z0-9_-]{7,}:[A-Za-z0-9_-]{20,}",
        ],
    }

    for severity, patterns in secret_indicators.items():
        hits = []
        for pattern in patterns:
            if re.search(pattern, text):
                hits.append(pattern)

        if hits:
            findings.append(Finding(
                severity,
                "Hosting / Static Assets",
                "Fetched frontend assets",
                "Potential backend credential or secret material is present in public frontend assets.",
                compact(hits, limit=6),
            ))

    api_keys = dedupe(re.findall(r"AIza[0-9A-Za-z_-]{35}", text), limit=10)
    if len(api_keys) > 1:
        findings.append(Finding(
            "WARN",
            "API Keys",
            "Fetched frontend assets",
            "Multiple Google API keys were found in frontend assets. Confirm each key is restricted to required APIs and HTTP referrers.",
            compact(api_keys, limit=5),
        ))

    return findings


def check_auth(project_id: str, config: Dict[str, str]) -> List[Finding]:
    findings = []

    if not config.get("apiKey"):
        findings.append(Finding(
            "INFO",
            "Firebase Auth",
            project_id,
            "No Firebase API key was discovered, so public Identity Toolkit configuration was not checked.",
        ))
        return findings

    params = {}
    if config.get("appId"):
        params["firebaseAppId"] = config["appId"]

    url = with_key("https://identitytoolkit.googleapis.com/v1/projects", config, params)
    resp, err = request("GET", url)

    if resp is None:
        findings.append(Finding(
            "WARN",
            "Firebase Auth",
            url,
            "Could not check public Identity Toolkit configuration.",
            err,
        ))
        return findings

    if resp.status_code == 200:
        try:
            body = resp.json()
        except Exception:
            body = {}

        domains = body.get("authorizedDomains", []) or []
        evidence = []

        if domains:
            evidence.append(f"authorizedDomains={compact(domains, limit=10)}")

        if body.get("enableAnonymousUser") is True:
            findings.append(Finding(
                "WARN",
                "Firebase Auth",
                url,
                "Anonymous Firebase Auth is enabled. Confirm Firestore, RTDB, Storage, and Functions rules do not trust any authenticated user.",
                compact(domains, limit=10),
            ))

        if body.get("allowPasswordUser") is True:
            evidence.append("passwordSignUp=true")

        risky_domains = [
            domain for domain in domains
            if domain in ("localhost", "127.0.0.1") or domain.endswith(".localhost")
        ]
        if risky_domains:
            findings.append(Finding(
                "WARN",
                "Firebase Auth",
                url,
                "Development hosts are authorized for Firebase Auth redirects.",
                compact(risky_domains),
            ))

        findings.append(Finding(
            "WARN",
            "API Key Restrictions",
            url,
            "Firebase API key was accepted from this non-browser audit client. Restrict the key by HTTP referrer and allowed APIs unless this is intentional.",
            "; ".join(evidence) if evidence else "Identity Toolkit returned HTTP 200.",
        ))
    elif resp.status_code in (401, 403):
        findings.append(Finding(
            "PASS",
            "API Key Restrictions",
            url,
            "Identity Toolkit rejected this API key from the audit client.",
            f"HTTP {resp.status_code}: {short_body(resp)}",
        ))
    elif resp.status_code in (400, 404):
        findings.append(Finding(
            "INFO",
            "Firebase Auth",
            url,
            "Identity Toolkit public config was unavailable or Firebase Auth is not enabled.",
            f"HTTP {resp.status_code}: {short_body(resp)}",
        ))
    else:
        findings.append(Finding(
            "WARN",
            "Firebase Auth",
            url,
            "Unexpected response while checking Identity Toolkit public config.",
            f"HTTP {resp.status_code}: {short_body(resp)}",
        ))

    return findings


def check_rtdb(
    project_id: str,
    config: Dict[str, str],
    test_write: bool,
    extra_paths: List[str],
    discovered_paths: List[str],
    aggressive: bool,
) -> List[Finding]:
    findings = []

    candidates = []

    if config.get("databaseURL"):
        candidates.append(config["databaseURL"].rstrip("/"))

    candidates.extend([
        f"https://{project_id}-default-rtdb.firebaseio.com",
        f"https://{project_id}.firebaseio.com",
    ])

    if aggressive:
        candidates.extend(
            f"https://{project_id}-default-rtdb.{region}.firebasedatabase.app"
            for region in RTDB_REGIONS
        )

    candidates = dedupe(candidates)
    path_targets = []
    if aggressive:
        path_targets.extend(COMMON_RTDB_PATHS)
    path_targets.extend(extra_paths)
    path_targets.extend(discovered_paths)
    path_targets = dedupe(path_targets, MAX_DISCOVERED_TARGETS)

    for base in candidates:
        read_url = f"{base}/.json?shallow=true"
        resp, err = request("GET", read_url)

        if resp is None:
            findings.append(Finding(
                "INFO",
                "Realtime Database",
                base,
                "Could not reach this RTDB endpoint.",
                err,
            ))
            continue

        if resp.status_code == 200:
            findings.append(Finding(
                "HIGH",
                "Realtime Database",
                read_url,
                "Anonymous read appears to be allowed.",
                f"HTTP {resp.status_code}: {short_body(resp)}",
            ))
        elif resp.status_code in (401, 403):
            findings.append(Finding(
                "PASS",
                "Realtime Database",
                read_url,
                "Anonymous read denied.",
                f"HTTP {resp.status_code}",
            ))
        elif resp.status_code == 404:
            findings.append(Finding(
                "INFO",
                "Realtime Database",
                read_url,
                "Database endpoint not found or not enabled.",
                f"HTTP {resp.status_code}",
            ))
        else:
            findings.append(Finding(
                "WARN",
                "Realtime Database",
                read_url,
                "Unexpected response while checking anonymous read.",
                f"HTTP {resp.status_code}: {short_body(resp)}",
            ))

        rules_url = f"{base}/.settings/rules.json"
        rules_resp, _ = request("GET", rules_url)

        if rules_resp is not None and rules_resp.status_code == 200:
            findings.append(Finding(
                "CRITICAL",
                "Realtime Database",
                rules_url,
                "Realtime Database security rules are publicly readable.",
                f"HTTP {rules_resp.status_code}: {short_body(rules_resp)}",
            ))
        elif rules_resp is not None and rules_resp.status_code in (401, 403):
            findings.append(Finding(
                "PASS",
                "Realtime Database",
                rules_url,
                "Realtime Database security rules are not publicly readable.",
                f"HTTP {rules_resp.status_code}",
            ))

        for path in path_targets:
            encoded = quote_path(path)
            if not encoded:
                continue

            path_url = f"{base}/{encoded}.json?shallow=true"
            path_resp, path_err = request("GET", path_url)

            if path_resp is None:
                findings.append(Finding(
                    "WARN",
                    "Realtime Database",
                    path_url,
                    f"Could not test RTDB path '{path}'.",
                    path_err,
                ))
                continue

            if path_resp.status_code == 200:
                findings.append(Finding(
                    "HIGH",
                    "Realtime Database",
                    path_url,
                    f"Anonymous read appears to be allowed for RTDB path '{path}'.",
                    f"HTTP {path_resp.status_code}: {short_body(path_resp)}",
                ))
            elif path_resp.status_code not in (401, 403, 404):
                findings.append(Finding(
                    "WARN",
                    "Realtime Database",
                    path_url,
                    f"Unexpected response for RTDB path '{path}'.",
                    f"HTTP {path_resp.status_code}: {short_body(path_resp)}",
                ))

        if test_write:
            marker = f"_security_probe_{uuid.uuid4().hex}"
            write_url = f"{base}/{marker}.json"
            payload = {
                "probe": "Zeacer's-security-toolset-firebase-audit",
                "safe_to_delete": True,
            }

            wresp, werr = request("PUT", write_url, json_body=payload)

            if wresp is None:
                findings.append(Finding(
                    "WARN",
                    "Realtime Database",
                    write_url,
                    "Could not test anonymous write.",
                    werr,
                ))
                continue

            if wresp.status_code in (200, 201):
                findings.append(Finding(
                    "CRITICAL",
                    "Realtime Database",
                    write_url,
                    "Anonymous write appears to be allowed.",
                    f"HTTP {wresp.status_code}: {short_body(wresp)}",
                ))

                request("DELETE", write_url)
            elif wresp.status_code in (401, 403):
                findings.append(Finding(
                    "PASS",
                    "Realtime Database",
                    write_url,
                    "Anonymous write denied.",
                    f"HTTP {wresp.status_code}",
                ))
            else:
                findings.append(Finding(
                    "WARN",
                    "Realtime Database",
                    write_url,
                    "Unexpected response while checking anonymous write.",
                    f"HTTP {wresp.status_code}: {short_body(wresp)}",
                ))

    return findings


def check_firestore(
    project_id: str,
    config: Dict[str, str],
    test_write: bool,
    extra_collections: List[str],
    discovered_collections: List[str],
    aggressive: bool,
) -> List[Finding]:
    findings = []

    base = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents"

    root_list_url = with_key(f"{base}:listCollectionIds", config)
    resp, err = request("POST", root_list_url, json_body={"pageSize": 100})

    if resp is None:
        findings.append(Finding(
            "WARN",
            "Firestore",
            root_list_url,
            "Could not test root collection listing.",
            err,
        ))
    elif resp.status_code == 200:
        try:
            body = resp.json()
            ids = body.get("collectionIds", [])
        except Exception:
            ids = []

        if ids:
            findings.append(Finding(
                "HIGH",
                "Firestore",
                root_list_url,
                "Anonymous root collection listing appears to be allowed.",
                ", ".join(ids[:25]),
            ))
        else:
            findings.append(Finding(
                "WARN",
                "Firestore",
                root_list_url,
                "Root collection listing returned HTTP 200 but no collection IDs.",
                short_body(resp),
            ))
    elif resp.status_code in (401, 403):
        findings.append(Finding(
            "PASS",
            "Firestore",
            root_list_url,
            "Anonymous root collection listing denied.",
            f"HTTP {resp.status_code}",
        ))
    elif resp.status_code == 404:
        findings.append(Finding(
            "INFO",
            "Firestore",
            root_list_url,
            "Firestore may not be enabled for this project.",
            f"HTTP {resp.status_code}",
        ))
    else:
        findings.append(Finding(
            "WARN",
            "Firestore",
            root_list_url,
            "Unexpected response while checking root collection listing.",
            f"HTTP {resp.status_code}: {short_body(resp)}",
        ))

    collections = list(COMMON_FIRESTORE_COLLECTIONS)
    if aggressive:
        collections.extend(AGGRESSIVE_FIRESTORE_COLLECTIONS)
    collections.extend(extra_collections)
    collections.extend(discovered_collections)
    collections = dedupe(collections, MAX_DISCOVERED_TARGETS)
    denied_collections = []

    for collection in collections:
        url = with_key(
            f"{base}/{quote(collection)}",
            config,
            {"pageSize": 1},
        )

        r, e = request("GET", url)

        if r is None:
            findings.append(Finding(
                "WARN",
                "Firestore",
                url,
                f"Could not test collection '{collection}'.",
                e,
            ))
            continue

        if r.status_code == 200:
            findings.append(Finding(
                "HIGH",
                "Firestore",
                url,
                f"Anonymous read/list appears to be allowed for collection '{collection}'.",
                short_body(r),
            ))
        elif r.status_code in (401, 403):
            denied_collections.append(collection)
        elif r.status_code == 404:
            pass
        else:
            findings.append(Finding(
                "WARN",
                "Firestore",
                url,
                f"Unexpected response for collection '{collection}'.",
                f"HTTP {r.status_code}: {short_body(r)}",
            ))

    if denied_collections:
        findings.append(Finding(
            "PASS",
            "Firestore",
            f"{base}/<collection>",
            f"Anonymous read/list denied for {len(denied_collections)} tested collection IDs.",
            compact(denied_collections),
        ))

    if aggressive:
        query_url = with_key(f"{base}:runQuery", config)
        denied_group_queries = []

        for collection in collections:
            payload = {
                "structuredQuery": {
                    "select": {"fields": [{"fieldPath": "__name__"}]},
                    "from": [{"collectionId": collection, "allDescendants": True}],
                    "limit": 1,
                }
            }

            q, e = request("POST", query_url, json_body=payload)

            if q is None:
                findings.append(Finding(
                    "WARN",
                    "Firestore",
                    query_url,
                    f"Could not test collection group query for '{collection}'.",
                    e,
                ))
                continue

            if q.status_code == 200:
                try:
                    rows = q.json()
                except Exception:
                    rows = []

                if any(isinstance(row, dict) and row.get("document") for row in rows):
                    findings.append(Finding(
                        "HIGH",
                        "Firestore",
                        query_url,
                        f"Anonymous collection group query returned at least one document for '{collection}'.",
                        short_body(q),
                    ))
            elif q.status_code in (401, 403):
                denied_group_queries.append(collection)
            elif q.status_code not in (400, 404):
                findings.append(Finding(
                    "WARN",
                    "Firestore",
                    query_url,
                    f"Unexpected response for collection group query '{collection}'.",
                    f"HTTP {q.status_code}: {short_body(q)}",
                ))

        if denied_group_queries:
            findings.append(Finding(
                "PASS",
                "Firestore",
                query_url,
                f"Anonymous collection group queries denied for {len(denied_group_queries)} tested collection IDs.",
                compact(denied_group_queries),
            ))

        doc_probe_count = 0
        denied_docs = 0
        for collection in collections:
            for doc_id in COMMON_FIRESTORE_DOC_IDS:
                if doc_probe_count >= MAX_FIRESTORE_DOC_PROBES:
                    break

                doc_probe_count += 1
                doc_url = with_key(f"{base}/{quote(collection)}/{quote(doc_id)}", config)
                doc_resp, doc_err = request("GET", doc_url)

                if doc_resp is None:
                    findings.append(Finding(
                        "WARN",
                        "Firestore",
                        doc_url,
                        f"Could not test direct document read '{collection}/{doc_id}'.",
                        doc_err,
                    ))
                    continue

                if doc_resp.status_code == 200:
                    findings.append(Finding(
                        "HIGH",
                        "Firestore",
                        doc_url,
                        f"Anonymous direct document read appears allowed for '{collection}/{doc_id}'.",
                        short_body(doc_resp),
                    ))
                elif doc_resp.status_code in (401, 403):
                    denied_docs += 1
                elif doc_resp.status_code not in (404,):
                    findings.append(Finding(
                        "WARN",
                        "Firestore",
                        doc_url,
                        f"Unexpected response for direct document read '{collection}/{doc_id}'.",
                        f"HTTP {doc_resp.status_code}: {short_body(doc_resp)}",
                    ))

            if doc_probe_count >= MAX_FIRESTORE_DOC_PROBES:
                break

        if denied_docs:
            findings.append(Finding(
                "PASS",
                "Firestore",
                f"{base}/<collection>/<document>",
                f"Anonymous direct document reads denied for {denied_docs} tested document IDs.",
            ))

    if test_write:
        marker = "_security_probe"
        doc_id = f"probe_{uuid.uuid4().hex}"
        write_url = with_key(
            f"{base}/{marker}",
            config,
            {"documentId": doc_id},
        )

        payload = {
            "fields": {
                "probe": {"stringValue": "Zeacer's-security-toolset-firebase-audit"},
                "safe_to_delete": {"booleanValue": True},
            }
        }

        w, e = request("POST", write_url, json_body=payload)

        if w is None:
            findings.append(Finding(
                "WARN",
                "Firestore",
                write_url,
                "Could not test anonymous write.",
                e,
            ))
        elif w.status_code in (200, 201):
            findings.append(Finding(
                "CRITICAL",
                "Firestore",
                write_url,
                "Anonymous write appears to be allowed.",
                f"HTTP {w.status_code}: {short_body(w)}",
            ))

            delete_url = with_key(f"{base}/{marker}/{doc_id}", config)
            request("DELETE", delete_url)
        elif w.status_code in (401, 403):
            findings.append(Finding(
                "PASS",
                "Firestore",
                write_url,
                "Anonymous write denied.",
                f"HTTP {w.status_code}",
            ))
        else:
            findings.append(Finding(
                "WARN",
                "Firestore",
                write_url,
                "Unexpected response while checking anonymous write.",
                f"HTTP {w.status_code}: {short_body(w)}",
            ))

    return findings


def storage_buckets(project_id: str, config: Dict[str, str], extra_buckets: List[str]) -> List[str]:
    candidates = []

    if config.get("storageBucket"):
        candidates.append(config["storageBucket"])

    candidates.extend([
        f"{project_id}.appspot.com",
        f"{project_id}.firebasestorage.app",
    ])

    candidates.extend(extra_buckets)

    return list(dict.fromkeys([b for b in candidates if b]))


def check_storage(
    project_id: str,
    config: Dict[str, str],
    test_write: bool,
    extra_buckets: List[str],
    extra_objects: List[str],
    discovered_objects: List[str],
    aggressive: bool,
) -> List[Finding]:
    findings = []

    for bucket in storage_buckets(project_id, config, extra_buckets):
        list_size = 50 if aggressive else 1
        firebase_list_url = f"https://firebasestorage.googleapis.com/v0/b/{quote(bucket)}/o?maxResults={list_size}"
        resp, err = request("GET", firebase_list_url)

        if resp is None:
            findings.append(Finding(
                "WARN",
                "Cloud Storage",
                bucket,
                "Could not test Firebase Storage object listing.",
                err,
            ))
        elif resp.status_code == 200:
            try:
                body = resp.json()
                items = body.get("items", [])
            except Exception:
                items = []

            if items:
                findings.append(Finding(
                    "HIGH",
                    "Cloud Storage",
                    firebase_list_url,
                    "Anonymous Firebase Storage object listing appears to be allowed.",
                    json.dumps(items[:1])[:500],
                ))
            else:
                findings.append(Finding(
                    "WARN",
                    "Cloud Storage",
                    firebase_list_url,
                    "Firebase Storage list returned HTTP 200 but no items.",
                    short_body(resp),
                ))
        elif resp.status_code in (401, 403):
            findings.append(Finding(
                "PASS",
                "Cloud Storage",
                firebase_list_url,
                "Anonymous Firebase Storage listing denied.",
                f"HTTP {resp.status_code}",
            ))
        elif resp.status_code == 404:
            findings.append(Finding(
                "INFO",
                "Cloud Storage",
                firebase_list_url,
                "Bucket not found or not enabled.",
                f"HTTP {resp.status_code}",
            ))
        else:
            findings.append(Finding(
                "WARN",
                "Cloud Storage",
                firebase_list_url,
                "Unexpected response while checking Firebase Storage listing.",
                f"HTTP {resp.status_code}: {short_body(resp)}",
            ))

        gcs_list_url = f"https://storage.googleapis.com/storage/v1/b/{quote(bucket)}/o?maxResults=1"
        gcs, _ = request("GET", gcs_list_url)

        if gcs is not None and gcs.status_code == 200:
            findings.append(Finding(
                "CRITICAL",
                "Cloud Storage IAM",
                gcs_list_url,
                "Google Cloud Storage IAM listing appears public. This can bypass Firebase Storage Rules.",
                short_body(gcs),
            ))
        elif gcs is not None and gcs.status_code in (401, 403):
            findings.append(Finding(
                "PASS",
                "Cloud Storage IAM",
                gcs_list_url,
                "GCS IAM public listing denied.",
                f"HTTP {gcs.status_code}",
            ))

        gcs_xml_list_url = f"https://storage.googleapis.com/{quote(bucket)}?max-keys=1"
        gcs_xml, _ = request("GET", gcs_xml_list_url)

        if gcs_xml is not None and gcs_xml.status_code == 200:
            findings.append(Finding(
                "CRITICAL",
                "Cloud Storage IAM",
                gcs_xml_list_url,
                "Google Cloud Storage XML API listing appears public. This can bypass Firebase Storage Rules.",
                short_body(gcs_xml),
            ))
        elif gcs_xml is not None and gcs_xml.status_code in (401, 403):
            findings.append(Finding(
                "PASS",
                "Cloud Storage IAM",
                gcs_xml_list_url,
                "GCS XML public listing denied.",
                f"HTTP {gcs_xml.status_code}",
            ))

        objects = list(COMMON_STORAGE_OBJECTS)
        if aggressive:
            objects.extend(AGGRESSIVE_STORAGE_OBJECTS)
        objects.extend(extra_objects)
        objects.extend(discovered_objects)
        objects = dedupe(objects, MAX_DISCOVERED_TARGETS)
        denied_objects = []

        for obj in objects:
            encoded_obj = quote(obj, safe="")
            metadata_url = f"https://firebasestorage.googleapis.com/v0/b/{quote(bucket)}/o/{encoded_obj}"

            r, _ = request("GET", metadata_url)

            if r is not None and r.status_code == 200:
                findings.append(Finding(
                    "HIGH",
                    "Cloud Storage",
                    metadata_url,
                    f"Anonymous metadata/read appears allowed for object '{obj}'.",
                    short_body(r),
                ))
                try:
                    body = r.json()
                except Exception:
                    body = {}

                tokens = body.get("downloadTokens") if isinstance(body, dict) else None
                if tokens:
                    findings.append(Finding(
                        "HIGH",
                        "Cloud Storage",
                        metadata_url,
                        f"Object metadata exposes download token(s) for '{obj}'.",
                        "downloadTokens present",
                    ))
            elif r is not None and r.status_code in (401, 403):
                denied_objects.append(obj)
            elif r is not None and r.status_code == 404:
                pass
            elif r is not None:
                findings.append(Finding(
                    "WARN",
                    "Cloud Storage",
                    metadata_url,
                    f"Unexpected response for object metadata '{obj}'.",
                    f"HTTP {r.status_code}: {short_body(r)}",
                ))

            if aggressive:
                gcs_object_url = f"https://storage.googleapis.com/{quote(bucket)}/{quote_path(obj)}"
                head, _ = request("HEAD", gcs_object_url)

                if head is not None and head.status_code == 200:
                    findings.append(Finding(
                        "HIGH",
                        "Cloud Storage IAM",
                        gcs_object_url,
                        f"Direct GCS object read appears public for '{obj}'. This can bypass Firebase Storage Rules.",
                        f"HTTP {head.status_code}",
                    ))
                elif head is not None and head.status_code not in (401, 403, 404):
                    findings.append(Finding(
                        "WARN",
                        "Cloud Storage IAM",
                        gcs_object_url,
                        f"Unexpected response for direct GCS object read '{obj}'.",
                        f"HTTP {head.status_code}: {short_body(head)}",
                    ))

        if denied_objects:
            findings.append(Finding(
                "PASS",
                "Cloud Storage",
                f"https://firebasestorage.googleapis.com/v0/b/{quote(bucket)}/o/<object>",
                f"Anonymous metadata/read denied for {len(denied_objects)} tested object paths.",
                compact(denied_objects),
            ))

        if test_write:
            marker = f"security-probe/probe_{uuid.uuid4().hex}.txt"
            upload_url = (
                f"https://firebasestorage.googleapis.com/v0/b/{quote(bucket)}/o"
                f"?uploadType=media&name={quote(marker, safe='')}"
            )

            w, e = request(
                "POST",
                upload_url,
                data=b"Zeacer's-security-toolset-firebase-audit\n",
                headers={"Content-Type": "text/plain"},
            )

            if w is None:
                findings.append(Finding(
                    "WARN",
                    "Cloud Storage",
                    upload_url,
                    "Could not test anonymous upload.",
                    e,
                ))
            elif w.status_code in (200, 201):
                findings.append(Finding(
                    "CRITICAL",
                    "Cloud Storage",
                    upload_url,
                    "Anonymous upload appears to be allowed.",
                    f"HTTP {w.status_code}: {short_body(w)}",
                ))

                delete_url = f"https://firebasestorage.googleapis.com/v0/b/{quote(bucket)}/o/{quote(marker, safe='')}"
                request("DELETE", delete_url)
            elif w.status_code in (401, 403):
                findings.append(Finding(
                    "PASS",
                    "Cloud Storage",
                    upload_url,
                    "Anonymous upload denied.",
                    f"HTTP {w.status_code}",
                ))
            else:
                findings.append(Finding(
                    "WARN",
                    "Cloud Storage",
                    upload_url,
                    "Unexpected response while checking anonymous upload.",
                    f"HTTP {w.status_code}: {short_body(w)}",
                ))

    return findings


def discover_cloud_endpoints(combined_text: str) -> List[str]:
    patterns = [
        r"https://[a-z0-9-]+-[a-z0-9-]+\.cloudfunctions\.net/[^\s\"'<>\\)]+",
        r"https://[a-z0-9-]+-[a-z0-9-]+\.a\.run\.app[^\s\"'<>\\)]*",
        r"https://[a-z0-9-]+\.run\.app[^\s\"'<>\\)]*",
    ]

    found = []

    for pattern in patterns:
        found.extend(re.findall(pattern, combined_text, flags=re.IGNORECASE))

    cleaned = []
    for url in found:
        cleaned.append(url.rstrip(".,;"))

    return list(dict.fromkeys(cleaned))


def check_cloud_endpoints(endpoints: List[str], probe: bool) -> List[Finding]:
    findings = []

    for endpoint in endpoints[:MAX_ENDPOINT_PROBES]:
        if not probe:
            findings.append(Finding(
                "INFO",
                "Cloud Functions / Cloud Run",
                endpoint,
                "Discovered public backend endpoint in frontend code. Review authentication and CORS manually.",
            ))
            continue

        origin = "https://Zeacer's-security.invalid"
        options_resp, options_err = request(
            "OPTIONS",
            endpoint,
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,authorization",
            },
        )

        if options_resp is None:
            findings.append(Finding(
                "WARN",
                "Cloud Functions / Cloud Run",
                endpoint,
                "Could not test CORS preflight behavior for discovered endpoint.",
                options_err,
            ))
        else:
            allow_origin = options_resp.headers.get("Access-Control-Allow-Origin", "")
            allow_credentials = options_resp.headers.get("Access-Control-Allow-Credentials", "")
            allow_methods = options_resp.headers.get("Access-Control-Allow-Methods", "")

            if allow_origin == origin or allow_origin == "*":
                severity = "HIGH" if allow_credentials.lower() == "true" else "WARN"
                findings.append(Finding(
                    severity,
                    "Cloud Functions / Cloud Run",
                    endpoint,
                    "Endpoint returns permissive CORS headers to an arbitrary Origin.",
                    (
                        f"HTTP {options_resp.status_code}; "
                        f"Access-Control-Allow-Origin={allow_origin}; "
                        f"Access-Control-Allow-Credentials={allow_credentials or 'not set'}; "
                        f"Access-Control-Allow-Methods={allow_methods or 'not set'}"
                    ),
                ))
            elif options_resp.status_code in (401, 403):
                findings.append(Finding(
                    "PASS",
                    "Cloud Functions / Cloud Run",
                    endpoint,
                    "CORS preflight denied for arbitrary Origin.",
                    f"HTTP {options_resp.status_code}",
                ))
            else:
                findings.append(Finding(
                    "INFO",
                    "Cloud Functions / Cloud Run",
                    endpoint,
                    "Discovered endpoint did not return obviously permissive CORS headers to the audit Origin.",
                    f"HTTP {options_resp.status_code}",
                ))

        head_resp, _ = request("HEAD", endpoint)
        if head_resp is not None and head_resp.status_code == 200:
            findings.append(Finding(
                "INFO",
                "Cloud Functions / Cloud Run",
                endpoint,
                "Endpoint responded to unauthenticated HEAD. Confirm state-changing behavior requires authentication.",
                "HTTP 200",
            ))

    if len(endpoints) > MAX_ENDPOINT_PROBES:
        findings.append(Finding(
            "INFO",
            "Cloud Functions / Cloud Run",
            "Discovered endpoints",
            f"Skipped active endpoint checks after {MAX_ENDPOINT_PROBES} endpoints to keep the audit bounded.",
            f"{len(endpoints)} endpoint(s) discovered.",
        ))

    return findings


def print_config(config: Dict[str, str], project_id: Optional[str], fetched: List[str]):
    print("\n[+] Firebase config discovered")
    print("-" * 70)
    print(f"projectId:     {project_id or 'NOT FOUND'}")
    print(f"apiKey:        {config.get('apiKey', 'NOT FOUND')}")
    print(f"authDomain:    {config.get('authDomain', 'NOT FOUND')}")
    print(f"storageBucket: {config.get('storageBucket', 'NOT FOUND')}")
    print(f"databaseURL:   {config.get('databaseURL', 'NOT FOUND')}")
    print(f"appId:         {config.get('appId', 'NOT FOUND')}")

    print("\n[+] Files checked for config")
    print("-" * 70)
    for u in fetched[:20]:
        print(u)


def print_findings(findings: List[Finding]):
    order = {
        "CRITICAL": 0,
        "HIGH": 1,
        "WARN": 2,
        "INFO": 3,
        "PASS": 4,
    }

    findings = sorted(findings, key=lambda f: order.get(f.severity, 99))

    print("\n[+] Findings")
    print("-" * 70)

    for f in findings:
        print(f"\n[{f.severity}] {f.component}")
        print(f"Target:  {f.target}")
        print(f"Issue:   {f.message}")
        if f.evidence:
            print(f"Evidence: {f.evidence}")

    critical = sum(1 for f in findings if f.severity == "CRITICAL")
    high = sum(1 for f in findings if f.severity == "HIGH")
    warn = sum(1 for f in findings if f.severity == "WARN")
    info = sum(1 for f in findings if f.severity == "INFO")
    passed = sum(1 for f in findings if f.severity == "PASS")

    print("\n[+] Summary")
    print("-" * 70)
    print(f"CRITICAL: {critical}")
    print(f"HIGH:     {high}")
    print(f"WARN:     {warn}")
    print(f"INFO:     {info}")
    print(f"PASS:     {passed}")

    if critical or high:
        print("\nResult: Review your Firebase rules immediately.")
    else:
        print("\nResult: No obvious anonymous exposure found by this script.")


def main():
    parser = argparse.ArgumentParser(
        description="Zeacer's Security Toolset Firebase misconfiguration auditor."
    )

    parser.add_argument(
        "url",
        help="Firebase Hosting URL, for example timeleft-16fe7.firebaseapp.com",
    )

    parser.add_argument(
        "--test-write",
        action="store_true",
        help="Perform tiny harmless write probes and try to delete them afterwards.",
    )

    parser.add_argument(
        "--aggressive",
        action="store_true",
        help="Run deeper bounded enumeration: more static assets, source maps, RTDB paths, Firestore doc IDs, Storage object names, and CORS preflights.",
    )

    parser.add_argument(
        "--max-js",
        type=int,
        default=30,
        help="Maximum linked JS/JSON assets to fetch while extracting Firebase config and targets.",
    )

    parser.add_argument(
        "--check-endpoints",
        action="store_true",
        help="Probe discovered Cloud Functions/Cloud Run endpoints with OPTIONS/HEAD only.",
    )

    parser.add_argument(
        "--collection",
        action="append",
        default=[],
        help="Extra Firestore collection name to test. Can be used multiple times.",
    )

    parser.add_argument(
        "--bucket",
        action="append",
        default=[],
        help="Extra Storage bucket name to test. Can be used multiple times.",
    )

    parser.add_argument(
        "--object",
        action="append",
        default=[],
        help="Extra Storage object path to test. Can be used multiple times.",
    )

    parser.add_argument(
        "--rtdb-path",
        action="append",
        default=[],
        help="Extra Realtime Database path to test. Can be used multiple times.",
    )

    parser.add_argument(
        "--json-out",
        help="Write findings to a JSON file.",
    )

    args = parser.parse_args()

    base_url = normalise_host(args.url)

    print("[+] Zeacer's Security Toolset Firebase Audit")
    print(f"[+] Fetching app: {base_url}")

    combined_text, fetched, source_maps = collect_page_and_js(
        base_url,
        max_js=max(args.max_js, 1),
        aggressive=args.aggressive,
    )
    config = extract_config_from_text(combined_text)
    project_id = infer_project_id(base_url, config)

    print_config(config, project_id, fetched)

    if not project_id:
        print("\n[-] Could not determine Firebase projectId. Stop.")
        sys.exit(2)

    findings: List[Finding] = []

    discovered_collections = discover_firestore_collections(combined_text)
    discovered_rtdb_paths = discover_rtdb_paths(combined_text)
    discovered_storage_objects = discover_storage_objects(combined_text)

    if args.aggressive:
        print("\n[+] Aggressive target discovery")
        print("-" * 70)
        print(f"Firestore collections: {compact(discovered_collections) if discovered_collections else 'none'}")
        print(f"RTDB paths:            {compact(discovered_rtdb_paths) if discovered_rtdb_paths else 'none'}")
        print(f"Storage objects:       {compact(discovered_storage_objects) if discovered_storage_objects else 'none'}")

    findings.extend(scan_static_exposures(combined_text, source_maps))
    findings.extend(check_auth(project_id, config))
    findings.extend(check_rtdb(
        project_id,
        config,
        args.test_write,
        args.rtdb_path,
        discovered_rtdb_paths,
        args.aggressive,
    ))
    findings.extend(check_firestore(
        project_id,
        config,
        args.test_write,
        args.collection,
        discovered_collections,
        args.aggressive,
    ))
    findings.extend(check_storage(
        project_id,
        config,
        args.test_write,
        args.bucket,
        args.object,
        discovered_storage_objects,
        args.aggressive,
    ))

    endpoints = discover_cloud_endpoints(combined_text)
    findings.extend(check_cloud_endpoints(endpoints, args.check_endpoints or args.aggressive))

    print_findings(findings)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump([asdict(finding) for finding in findings], f, indent=2)
        print(f"\n[+] Wrote JSON findings to {args.json_out}")

    if any(f.severity in ("CRITICAL", "HIGH") for f in findings):
        sys.exit(1)


if __name__ == "__main__":
    main()
