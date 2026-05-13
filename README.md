# Zeacer's Security Toolset Firebase Auditor

Authorized Firebase misconfiguration checks for web apps. The script extracts
Firebase client config from the target app, then tests common anonymous exposure
paths across Realtime Database, Firestore, Cloud Storage, Firebase Auth, and
discovered Cloud Functions / Cloud Run endpoints.

## Usage

```bash
python3 firebase_audit.py https://example.firebaseapp.com
```

Deeper bounded enumeration:

```bash
python3 firebase_audit.py https://example.firebaseapp.com --aggressive
```

Optional write probes are disabled by default. Enable them only for systems you
are authorized to test:

```bash
python3 firebase_audit.py https://example.firebaseapp.com --test-write
```

Useful targeted options:

```bash
python3 firebase_audit.py https://example.firebaseapp.com \
  --aggressive \
  --collection users \
  --rtdb-path config \
  --object backups/db.json \
  --check-endpoints \
  --json-out findings.json
```

## What Aggressive Mode Adds

- Extra Firebase Hosting/static asset discovery, including Firebase init files,
  service workers, manifests, robots/sitemaps, and public source maps.
- Frontend-derived Firestore collection, RTDB path, and Storage object probes.
- More common Firestore collection and direct document ID probes.
- More RTDB regional endpoint and path checks.
- More Storage object metadata and direct GCS object checks.
- CORS preflight and HEAD-only checks for discovered Cloud Functions / Cloud
  Run endpoints.
