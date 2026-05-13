#!/usr/bin/env python3
import argparse
import json
import re
import sys
import uuid
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode, urljoin, urlparse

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

CONFIG_KEYS = [
    "apiKey",
    "authDomain",
    "projectId",
    "storageBucket",
    "databaseURL",
    "messagingSenderId",
    "appId",
]

USER_AGENT = "FirebaseSecurityAudit/1.0"


@dataclass
class Finding:
    severity: str
    component: str
    target: str
    message: str
    evidence: str = ""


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


def normalise_host(value: str) -> str:
    if not value.startswith(("http://", "https://")):
        value = "https://" + value
    return value.rstrip("/")


def extract_config_from_text(text: str) -> Dict[str, str]:
    config = {}

    for key in CONFIG_KEYS:
        patterns = [
            rf'"{re.escape(key)}"\s*:\s*"([^"]+)"',
            rf"'{re.escape(key)}'\s*:\s*'([^']+)'",
            rf"{re.escape(key)}\s*:\s*\"([^\"]+)\"",
            rf"{re.escape(key)}\s*:\s*'([^']+)'",
        ]

        for pattern in patterns:
            m = re.search(pattern, text)
            if m:
                config[key] = m.group(1)
                break

    return config


def collect_page_and_js(base_url: str, max_js: int = 30) -> Tuple[str, List[str]]:
    combined = ""
    fetched_urls = []

    resp, err = request("GET", base_url)
    if not resp:
        raise RuntimeError(f"Could not fetch app URL: {err}")

    combined += resp.text
    fetched_urls.append(base_url)

    script_sources = re.findall(
        r"<script[^>]+src=[\"']([^\"']+)[\"']",
        resp.text,
        flags=re.IGNORECASE,
    )

    for src in script_sources[:max_js]:
        js_url = urljoin(base_url + "/", src)
        parsed = urlparse(js_url)

        if parsed.scheme not in ("http", "https"):
            continue

        js_resp, _ = request("GET", js_url)
        if js_resp and js_resp.status_code == 200:
            combined += "\n" + js_resp.text
            fetched_urls.append(js_url)

    return combined, fetched_urls


def infer_project_id(base_url: str, config: Dict[str, str]) -> Optional[str]:
    if config.get("projectId"):
        return config["projectId"]

    auth_domain = config.get("authDomain")
    if auth_domain:
        m = re.match(r"^([a-z0-9-]+)\.firebaseapp\.com$", auth_domain)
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
    params = extra_params or {}
    if config.get("apiKey"):
        params["key"] = config["apiKey"]

    if not params:
        return url

    sep = "&" if "?" in url else "?"
    return url + sep + urlencode(params)


def check_rtdb(project_id: str, config: Dict[str, str], test_write: bool) -> List[Finding]:
    findings = []

    candidates = []

    if config.get("databaseURL"):
        candidates.append(config["databaseURL"].rstrip("/"))

    candidates.extend([
        f"https://{project_id}-default-rtdb.firebaseio.com",
        f"https://{project_id}.firebaseio.com",
    ])

    candidates = list(dict.fromkeys(candidates))

    for base in candidates:
        read_url = f"{base}/.json?shallow=true"
        resp, err = request("GET", read_url)

        if not resp:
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

        if test_write:
            marker = f"_security_probe_{uuid.uuid4().hex}"
            write_url = f"{base}/{marker}.json"
            payload = {
                "probe": "firebase-security-audit",
                "safe_to_delete": True,
            }

            wresp, werr = request("PUT", write_url, json_body=payload)

            if not wresp:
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
) -> List[Finding]:
    findings = []

    base = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents"

    root_list_url = with_key(f"{base}:listCollectionIds", config)
    resp, err = request("POST", root_list_url, json_body={"pageSize": 100})

    if not resp:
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

    collections = list(dict.fromkeys(COMMON_FIRESTORE_COLLECTIONS + extra_collections))

    for collection in collections:
        url = with_key(
            f"{base}/{quote(collection)}",
            config,
            {"pageSize": 1},
        )

        r, e = request("GET", url)

        if not r:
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
            findings.append(Finding(
                "PASS",
                "Firestore",
                url,
                f"Anonymous read/list denied for collection '{collection}'.",
                f"HTTP {r.status_code}",
            ))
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
                "probe": {"stringValue": "firebase-security-audit"},
                "safe_to_delete": {"booleanValue": True},
            }
        }

        w, e = request("POST", write_url, json_body=payload)

        if not w:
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
) -> List[Finding]:
    findings = []

    for bucket in storage_buckets(project_id, config, extra_buckets):
        firebase_list_url = f"https://firebasestorage.googleapis.com/v0/b/{quote(bucket)}/o?maxResults=1"
        resp, err = request("GET", firebase_list_url)

        if not resp:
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

        if gcs and gcs.status_code == 200:
            findings.append(Finding(
                "CRITICAL",
                "Cloud Storage IAM",
                gcs_list_url,
                "Google Cloud Storage IAM listing appears public. This can bypass Firebase Storage Rules.",
                short_body(gcs),
            ))
        elif gcs and gcs.status_code in (401, 403):
            findings.append(Finding(
                "PASS",
                "Cloud Storage IAM",
                gcs_list_url,
                "GCS IAM public listing denied.",
                f"HTTP {gcs.status_code}",
            ))

        objects = list(dict.fromkeys(COMMON_STORAGE_OBJECTS + extra_objects))

        for obj in objects:
            encoded_obj = quote(obj, safe="")
            metadata_url = f"https://firebasestorage.googleapis.com/v0/b/{quote(bucket)}/o/{encoded_obj}"

            r, _ = request("GET", metadata_url)

            if r and r.status_code == 200:
                findings.append(Finding(
                    "HIGH",
                    "Cloud Storage",
                    metadata_url,
                    f"Anonymous metadata/read appears allowed for object '{obj}'.",
                    short_body(r),
                ))
            elif r and r.status_code in (401, 403):
                pass
            elif r and r.status_code == 404:
                pass

        if test_write:
            marker = f"security-probe/probe_{uuid.uuid4().hex}.txt"
            upload_url = (
                f"https://firebasestorage.googleapis.com/v0/b/{quote(bucket)}/o"
                f"?uploadType=media&name={quote(marker, safe='')}"
            )

            w, e = request(
                "POST",
                upload_url,
                data=b"firebase-security-audit\n",
                headers={"Content-Type": "text/plain"},
            )

            if not w:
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
    passed = sum(1 for f in findings if f.severity == "PASS")

    print("\n[+] Summary")
    print("-" * 70)
    print(f"CRITICAL: {critical}")
    print(f"HIGH:     {high}")
    print(f"WARN:     {warn}")
    print(f"PASS:     {passed}")

    if critical or high:
        print("\nResult: Review your Firebase rules immediately.")
    else:
        print("\nResult: No obvious anonymous exposure found by this script.")


def main():
    parser = argparse.ArgumentParser(
        description="Check a Firebase web app for anonymous Firebase exposure."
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

    args = parser.parse_args()

    base_url = normalise_host(args.url)

    print(f"[+] Fetching app: {base_url}")

    combined_text, fetched = collect_page_and_js(base_url)
    config = extract_config_from_text(combined_text)
    project_id = infer_project_id(base_url, config)

    print_config(config, project_id, fetched)

    if not project_id:
        print("\n[-] Could not determine Firebase projectId. Stop.")
        sys.exit(2)

    findings: List[Finding] = []

    findings.extend(check_rtdb(project_id, config, args.test_write))
    findings.extend(check_firestore(project_id, config, args.test_write, args.collection))
    findings.extend(check_storage(project_id, config, args.test_write, args.bucket, args.object))

    endpoints = discover_cloud_endpoints(combined_text)
    for endpoint in endpoints:
        findings.append(Finding(
            "INFO",
            "Cloud Functions / Cloud Run",
            endpoint,
            "Discovered public backend endpoint in frontend code. Review authentication and CORS manually.",
        ))

    print_findings(findings)

    if any(f.severity in ("CRITICAL", "HIGH") for f in findings):
        sys.exit(1)


if __name__ == "__main__":
    main()