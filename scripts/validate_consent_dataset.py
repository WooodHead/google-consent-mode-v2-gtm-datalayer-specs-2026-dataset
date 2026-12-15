#!/usr/bin/env python3
"""
Google Consent Mode v2, EEA/UK/CH Regional Rules, & GA4/Meta/TikTok dataLayer Validator (2026)

Zero-dependency Python 3 CLI that:
1. Validates CSV/JSON parity and schema integrity across all dataset files (--self-test).
2. Audits HTML <head> snippets and dataLayer JSON payloads for Consent Mode v2 readiness,
   pre-consent tag execution, missing v2 parameters, and unhashed PII leaks.
3. Normalizes and SHA-256 hashes email and E.164 phone numbers per Google Enhanced Conversions
   and Meta CAPI rules.
4. Looks up Consent Mode v2 regional defaults for any ISO-2 country code.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
EXAMPLES_DIR = REPO_ROOT / "examples"

REQUIRED_V2_PARAMS = (
    "ad_storage",
    "analytics_storage",
    "ad_user_data",
    "ad_personalization",
)
ALL_7_CONSENT_PARAMS = REQUIRED_V2_PARAMS + (
    "functionality_storage",
    "personalization_storage",
    "security_storage",
)

EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_REGEX = re.compile(r"(?:\+|%2B)\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}")
SHA256_HEX_REGEX = re.compile(r"^[0-9a-f]{64}$")


def load_csv(path: pathlib.Path) -> List[Dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def load_json(path: pathlib.Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def normalize_email_google(email: str) -> str:
    cleaned = email.strip().lower()
    if "@" in cleaned:
        local, domain = cleaned.split("@", 1)
        if domain in ("gmail.com", "googlemail.com"):
            local = local.replace(".", "")
        cleaned = f"{local}@{domain}"
    return cleaned


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_phone_e164(phone: str) -> str:
    stripped = phone.strip()
    has_plus = stripped.startswith("+")
    digits = re.sub(r"\D", "", stripped)
    if not digits:
        return ""
    return f"+{digits}" if has_plus else f"+{digits}"


def normalize_phone_meta_capi(phone: str) -> str:
    return re.sub(r"\D", "", phone.strip())


def audit_html_snippet(html: str) -> Dict[str, Any]:
    """Static Consent Mode v2 & pre-consent tag execution auditor for HTML <head> snippets."""
    score = 100
    findings: List[Dict[str, Any]] = []

    m_default = re.search(r"gtag\s*\(\s*['\"]consent['\"]\s*,\s*['\"]default['\"]", html)
    m_update = re.search(r"gtag\s*\(\s*['\"]consent['\"]\s*,\s*['\"]update['\"]", html)
    m_gtm = re.search(r"googletagmanager\.com/gtm\.js|gtm\.start", html)
    m_meta = re.search(r"connect\.facebook\.net|fbq\s*\(\s*['\"]init['\"]", html)
    m_tiktok = re.search(r"analytics\.tiktok\.com|ttq\.load\s*\(", html)

    if not m_default:
        score -= 30
        findings.append({
            "code": "MISSING_CONSENT_DEFAULT",
            "severity": "critical",
            "penalty": -30,
            "message": "No gtag('consent', 'default', ...) command found."
        })
    else:
        default_pos = m_default.start()
        if m_gtm and m_gtm.start() < default_pos:
            score -= 22
            findings.append({
                "code": "GTM_LOADED_BEFORE_CONSENT_DEFAULT",
                "severity": "critical",
                "penalty": -22,
                "message": "Google Tag Manager loads before gtag('consent', 'default')."
            })
        if m_meta and m_meta.start() < default_pos:
            score -= 15
            findings.append({
                "code": "PRE_CONSENT_META_PIXEL",
                "severity": "critical",
                "penalty": -15,
                "message": "Meta Pixel initializes before default consent state is declared."
            })
        if m_tiktok and m_tiktok.start() < default_pos:
            score -= 10
            findings.append({
                "code": "PRE_CONSENT_TIKTOK_PIXEL",
                "severity": "high",
                "penalty": -10,
                "message": "TikTok Pixel loads before default consent state is declared."
            })

    # Inspect default block parameters
    default_block = ""
    if m_default:
        block_match = re.search(
            r"gtag\s*\(\s*['\"]consent['\"]\s*,\s*['\"]default['\"]\s*,\s*\{([\s\S]*?)\}\s*\)",
            html
        )
        if block_match:
            default_block = block_match.group(1)

    for param in REQUIRED_V2_PARAMS:
        p_match = re.search(rf"{param}\s*:\s*['\"](granted|denied)['\"]", default_block)
        if not p_match:
            penalty = 10 if param in ("ad_user_data", "ad_personalization") else 8
            score -= penalty
            findings.append({
                "code": f"MISSING_{param.upper()}",
                "severity": "critical",
                "penalty": -penalty,
                "message": f"Consent Mode v2 parameter '{param}' is missing from default command."
            })
        elif p_match.group(1) != "denied":
            score -= 8
            findings.append({
                "code": f"DEFAULT_GRANTED_{param.upper()}",
                "severity": "high",
                "penalty": -8,
                "message": f"Parameter '{param}' defaults to 'granted' instead of 'denied' for EEA/UK/CH."
            })

    if m_default and "wait_for_update" not in default_block:
        score -= 5
        findings.append({
            "code": "MISSING_WAIT_FOR_UPDATE",
            "severity": "medium",
            "penalty": -5,
            "message": "Missing wait_for_update (recommended 500 ms) for async CMP load."
        })

    if not m_update:
        score -= 5
        findings.append({
            "code": "MISSING_CONSENT_UPDATE",
            "severity": "medium",
            "penalty": -5,
            "message": "No gtag('consent', 'update', ...) callback detected."
        })

    if "ads_data_redaction" not in html:
        score -= 2
        findings.append({
            "code": "MISSING_ADS_DATA_REDACTION",
            "severity": "low",
            "penalty": -2,
            "message": "ads_data_redaction not enabled for denied ad_storage state."
        })

    # Raw PII leak scan
    raw_emails = EMAIL_REGEX.findall(html)
    if raw_emails:
        score -= 20
        findings.append({
            "code": "RAW_EMAIL_PII_LEAK",
            "severity": "critical",
            "penalty": -20,
            "message": f"Detected {len(raw_emails)} unhashed email string(s) in snippet."
        })

    score = max(0, min(100, score))
    return {"mode": "html", "score": score, "findings": findings}


def audit_datalayer_json(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Static GA4 ecommerce schema & PII leak auditor for dataLayer JSON exports."""
    score = 100
    findings: List[Dict[str, Any]] = []
    serialized = json.dumps(payload)

    # 1. Check URL query string or payload for raw emails
    raw_emails = EMAIL_REGEX.findall(serialized)
    if raw_emails:
        score -= 25
        findings.append({
            "code": "RAW_EMAIL_PII_LEAK",
            "severity": "critical",
            "penalty": -25,
            "message": f"Detected {len(raw_emails)} unhashed email address(es) in dataLayer/URL."
        })

    # 2. Check for raw phone numbers
    raw_phones = PHONE_REGEX.findall(serialized)
    if raw_phones:
        score -= 15
        findings.append({
            "code": "RAW_PHONE_PII_LEAK",
            "severity": "critical",
            "penalty": -15,
            "message": f"Detected {len(raw_phones)} unhashed phone number(s) in dataLayer/URL."
        })

    # 3. Inspect raw forbidden customer keys
    forbidden_keys = {"email", "phone_number", "first_name", "last_name", "street"}
    found_forbidden: List[str] = []

    def walk_keys(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in forbidden_keys and isinstance(v, str) and not SHA256_HEX_REGEX.match(v):
                    found_forbidden.append(k)
                walk_keys(v)
        elif isinstance(obj, list):
            for item in obj:
                walk_keys(item)

    walk_keys(payload)
    if found_forbidden:
        score -= 10
        findings.append({
            "code": "UNHASHED_PII_KEYS",
            "severity": "high",
            "penalty": -10,
            "message": f"Unhashed PII keys present: {', '.join(sorted(set(found_forbidden)))}."
        })

    # 4. Validate GA4 ecommerce events
    events_list = payload.get("dataLayer_events", [])
    saw_null_reset = False
    for ev in events_list:
        if not isinstance(ev, dict):
            continue
        if ev.get("ecommerce") is None and "ecommerce" in ev:
            saw_null_reset = True
            continue
        if ev.get("event") == "purchase":
            if not saw_null_reset:
                score -= 5
                findings.append({
                    "code": "MISSING_ECOMMERCE_NULL_RESET",
                    "severity": "medium",
                    "penalty": -5,
                    "message": "Purchase event pushed without preceding { ecommerce: null } reset."
                })
            ecom = ev.get("ecommerce", {})
            for req in ("transaction_id", "currency", "value", "items"):
                if req not in ecom or ecom[req] in (None, "", []):
                    score -= 10
                    findings.append({
                        "code": f"MISSING_PURCHASE_{req.upper()}",
                        "severity": "high",
                        "penalty": -10,
                        "message": f"GA4 purchase event missing required ecommerce.{req}."
                    })
            saw_null_reset = False

    score = max(0, min(100, score))
    return {"mode": "json", "score": score, "findings": findings}


def run_self_test() -> int:
    assertions = 0

    def check(cond: bool, msg: str) -> None:
        nonlocal assertions
        if not cond:
            raise AssertionError(f"FAILED: {msg}")
        assertions += 1

    # --- 1. Consent Mode v2 signals CSV/JSON parity ---
    sig_csv = load_csv(DATA_DIR / "consent-mode-v2-signals.csv")
    sig_json = load_json(DATA_DIR / "consent-mode-v2-signals.json")
    check(len(sig_csv) == 7, "signals CSV must have 7 rows")
    check(sig_json["record_count"] == 7, "signals JSON record_count must be 7")
    check(len(sig_json["signals"]) == 7, "signals JSON array must have 7 items")
    check(sig_json["recommended_wait_for_update_ms"] == 500, "recommended wait_for_update must be 500")

    csv_params = [r["parameter"] for r in sig_csv]
    for p in ALL_7_CONSENT_PARAMS:
        check(p in csv_params, f"parameter {p} must exist in signals CSV")

    for row_c, row_j in zip(sig_csv, sig_json["signals"]):
        check(row_c["parameter"] == row_j["parameter"], f"CSV/JSON parameter mismatch: {row_c['parameter']}")
        check(row_c["introduced_version"] == row_j["introduced_version"], f"version mismatch for {row_c['parameter']}")
        check(row_c["eea_uk_ch_default_state"] == row_j["eea_uk_ch_default_state"], f"default mismatch for {row_c['parameter']}")
        check(int(row_c["gcd_slot_index"]) == int(row_j["gcd_slot_index"]), f"gcd_slot_index mismatch for {row_c['parameter']}")
        check(row_c["official_doc_url"].startswith("https://developers.google.com/"), f"official doc URL check for {row_c['parameter']}")

    v2_new = [r["parameter"] for r in sig_csv if r["introduced_version"] == "v2"]
    check(set(v2_new) == {"ad_user_data", "ad_personalization"}, "v2 introduced parameters must be ad_user_data and ad_personalization")
    ads_req = [r["parameter"] for r in sig_csv if r["eea_uk_ch_required_for_ads"] == "true"]
    check(set(ads_req) == {"ad_storage", "ad_user_data", "ad_personalization"}, "EEA ads required parameters")

    # --- 2. EEA/UK/CH regional requirements CSV/JSON parity ---
    reg_csv = load_csv(DATA_DIR / "eea-uk-ch-regional-requirements.csv")
    reg_json = load_json(DATA_DIR / "eea-uk-ch-regional-requirements.json")
    check(len(reg_csv) == 32, "regional CSV must have 32 jurisdictions (27 EU + 3 EEA-EFTA + GB + CH)")
    check(reg_json["total_jurisdictions"] == 32, "regional JSON total_jurisdictions must be 32")
    check(len(reg_json["jurisdictions"]) == 32, "regional JSON array must have 32 entries")
    check(len(reg_json["gtag_region_array_iso2"]) == 32, "gtag_region_array_iso2 must have 32 codes")

    iso_set = set()
    eu_count = efta_count = uk_count = ch_count = 0
    for rc, rj in zip(reg_csv, reg_json["jurisdictions"]):
        code = rc["iso2"]
        check(bool(re.match(r"^[A-Z]{2}$", code)), f"valid ISO-2 code: {code}")
        check(code == rj["iso2"], f"regional ISO-2 parity: {code}")
        check(rc["region_group"] == rj["region_group"], f"region_group parity: {code}")
        check(rc["default_ad_analytics_state"] == "denied", f"default denied for {code}")
        iso_set.add(code)
        if rc["region_group"] == "EEA-EU":
            eu_count += 1
        elif rc["region_group"] == "EEA-EFTA":
            efta_count += 1
        elif rc["region_group"] == "UK":
            uk_count += 1
        elif rc["region_group"] == "Switzerland":
            ch_count += 1

    check(len(iso_set) == 32, "all 32 ISO-2 codes must be unique")
    check(eu_count == 27, "27 EU member states")
    check(efta_count == 3, "3 EEA EFTA states (IS, LI, NO)")
    check(uk_count == 1 and "GB" in iso_set, "UK (GB) present")
    check(ch_count == 1 and "CH" in iso_set, "Switzerland (CH) present")
    ch_row = next(r for r in reg_csv if r["iso2"] == "CH")
    check(ch_row["consent_mode_v2_enforced_since"] == "2024-07-31", "CH enforcement date 2024-07-31")
    de_row = next(r for r in reg_csv if r["iso2"] == "DE")
    check(de_row["consent_mode_v2_enforced_since"] == "2024-03-06", "DE enforcement date 2024-03-06")

    # --- 3. Ecommerce dataLayer schema CSV/JSON parity ---
    ev_csv = load_csv(DATA_DIR / "ecommerce-datalayer-schema.csv")
    ev_json = load_json(DATA_DIR / "ecommerce-datalayer-schema.json")
    check(len(ev_csv) == 8, "ecommerce schema CSV must have 8 funnel events")
    check(ev_json["event_count"] == 8, "ecommerce schema JSON event_count must be 8")
    check(len(ev_json["events"]) == 8, "ecommerce schema JSON events length must be 8")

    core_ga4 = {r["ga4_event"] for r in ev_csv}
    for req_ev in ("view_item", "add_to_cart", "begin_checkout", "purchase"):
        check(req_ev in core_ga4, f"core GA4 event {req_ev} present")

    for ec, ej in zip(ev_csv, ev_json["events"]):
        check(ec["ga4_event"] == ej["ga4_event"], f"ga4_event parity: {ec['ga4_event']}")
        check(ec["meta_pixel_event"] == ej["meta_pixel_event"], f"meta_pixel_event parity: {ec['ga4_event']}")
        check(ec["tiktok_pixel_event"] == ej["tiktok_pixel_event"], f"tiktok_pixel_event parity: {ec['ga4_event']}")
        check(ec["requires_ecommerce_null_reset"] == "true", f"null reset required for {ec['ga4_event']}")

    purchase_row = next(r for r in ev_csv if r["ga4_event"] == "purchase")
    check(purchase_row["meta_pixel_event"] == "Purchase", "purchase -> Meta Purchase")
    check(purchase_row["tiktok_pixel_event"] == "CompletePayment", "purchase -> TikTok CompletePayment")
    check("transaction_id" in purchase_row["required_top_level_params"], "purchase requires transaction_id")

    pii_fields = {p["field"] for p in ev_json["pii_hashing_requirements"]}
    check(pii_fields == {"email", "phone_number", "address"}, "PII hashing specs cover email, phone_number, address")

    # --- 4. SHA-256 & PII normalization checks ---
    # RFC 6234 / NIST FIPS 180-4 test vector for "abc"
    check(
        sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "SHA-256 RFC 6234 test vector for 'abc'"
    )
    check(normalize_email_google("  J.Doe@Gmail.com ") == "jdoe@gmail.com", "Google Gmail dot removal & lowercase")
    check(normalize_email_google("  Alice.Smith@Example.COM ") == "alice.smith@example.com", "Non-Gmail preserves dot")
    check(normalize_phone_e164(" +1 (415) 555-0199 ") == "+14155550199", "E.164 normalization for Google/TikTok")
    check(normalize_phone_meta_capi("+1 (415) 555-0199") == "14155550199", "Meta CAPI phone digits normalization")
    check(bool(SHA256_HEX_REGEX.match(sha256_hex("jdoe@gmail.com"))), "hashed email is 64-char lowercase hex")

    # --- 5. Example fixtures auditor checks ---
    ex1_html = (EXAMPLES_DIR / "01-compliant-eea-default-denied-gtm.html").read_text(encoding="utf-8")
    r1 = audit_html_snippet(ex1_html)
    check(r1["score"] == 100, f"Example 1 compliant HTML must score 100, got {r1['score']} ({r1['findings']})")
    check(len(r1["findings"]) == 0, "Example 1 must have 0 findings")

    ex2_html = (EXAMPLES_DIR / "02-misconfigured-pre-consent-firing.html").read_text(encoding="utf-8")
    r2 = audit_html_snippet(ex2_html)
    r2_codes = {f["code"] for f in r2["findings"]}
    check(r2["score"] <= 35, f"Example 2 broken HTML must score <= 35, got {r2['score']}")
    check("GTM_LOADED_BEFORE_CONSENT_DEFAULT" in r2_codes, "Example 2 detects GTM loaded before consent default")
    check("PRE_CONSENT_META_PIXEL" in r2_codes, "Example 2 detects pre-consent Meta Pixel")
    check("PRE_CONSENT_TIKTOK_PIXEL" in r2_codes, "Example 2 detects pre-consent TikTok Pixel")
    check("MISSING_AD_USER_DATA" in r2_codes, "Example 2 detects missing ad_user_data")
    check("MISSING_AD_PERSONALIZATION" in r2_codes, "Example 2 detects missing ad_personalization")
    check("DEFAULT_GRANTED_ANALYTICS_STORAGE" in r2_codes, "Example 2 detects default-granted analytics_storage")
    check("MISSING_WAIT_FOR_UPDATE" in r2_codes, "Example 2 detects missing wait_for_update")
    check("MISSING_CONSENT_UPDATE" in r2_codes, "Example 2 detects missing consent update")

    ex3_json = load_json(EXAMPLES_DIR / "03-unhashed-pii-datalayer-leak.json")
    r3 = audit_datalayer_json(ex3_json)
    r3_codes = {f["code"] for f in r3["findings"]}
    check(r3["score"] <= 45, f"Example 3 PII leak JSON must score <= 45, got {r3['score']}")
    check("RAW_EMAIL_PII_LEAK" in r3_codes, "Example 3 detects raw email PII leak")
    check("RAW_PHONE_PII_LEAK" in r3_codes, "Example 3 detects raw phone PII leak")
    check("UNHASHED_PII_KEYS" in r3_codes, "Example 3 detects unhashed PII keys")
    check("MISSING_ECOMMERCE_NULL_RESET" in r3_codes, "Example 3 detects missing ecommerce: null reset")
    check("MISSING_PURCHASE_CURRENCY" in r3_codes, "Example 3 detects missing purchase currency")

    print(f"ALL {assertions} ASSERTIONS PASSED.")
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Google Consent Mode v2, EEA/UK/CH rules, and GA4/Meta/TikTok dataLayer specs."
    )
    parser.add_argument("--self-test", action="store_true", help="Run full dataset & auditor self-test suite")
    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit an HTML <head> snippet or dataLayer JSON file")
    p_audit.add_argument("file", type=pathlib.Path, help="Path to HTML or JSON file")

    p_hash = sub.add_parser("hash-pii", help="Normalize and SHA-256 hash email/phone for Enhanced Conversions & Meta CAPI")
    p_hash.add_argument("--email", default="", help="Email address to normalize and hash")
    p_hash.add_argument("--phone", default="", help="Phone number to normalize and hash")

    p_reg = sub.add_parser("check-region", help="Look up Consent Mode v2 requirement for an ISO-2 country code")
    p_reg.add_argument("iso2", help="Two-letter ISO-3166-1 alpha-2 country code (e.g. DE, GB, CH, US)")

    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()

    if args.command == "audit":
        raw = args.file.read_text(encoding="utf-8")
        if args.file.suffix.lower() == ".json":
            res = audit_datalayer_json(json.loads(raw))
        else:
            res = audit_html_snippet(raw)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "hash-pii":
        out: Dict[str, Any] = {}
        if args.email:
            norm_e = normalize_email_google(args.email)
            out["email"] = {
                "normalized_google": norm_e,
                "sha256_email_address": sha256_hex(norm_e),
            }
        if args.phone:
            e164 = normalize_phone_e164(args.phone)
            meta_p = normalize_phone_meta_capi(args.phone)
            out["phone"] = {
                "e164_google_tiktok": e164,
                "sha256_phone_number_google_tiktok": sha256_hex(e164),
                "digits_meta_capi": meta_p,
                "sha256_ph_meta_capi": sha256_hex(meta_p),
            }
        print(json.dumps(out, indent=2))
        return 0

    if args.command == "check-region":
        code = args.iso2.strip().upper()
        regs = load_csv(DATA_DIR / "eea-uk-ch-regional-requirements.csv")
        match = next((r for r in regs if r["iso2"] == code), None)
        if match:
            print(json.dumps({"in_eea_uk_ch_policy_scope": True, **match}, indent=2))
        else:
            print(json.dumps({
                "in_eea_uk_ch_policy_scope": False,
                "iso2": code,
                "note": "Outside Google's EEA/UK/CH EU User Consent Policy scope; evaluate local privacy laws (e.g. CCPA/CPRA, LGPD, PIPEDA)."
            }, indent=2))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
