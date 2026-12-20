# Google Consent Mode v2 & GTM `dataLayer` Specifications Dataset (2026)

MIT-licensed CSV and JSON technical specifications covering all 7 Google Consent Mode v2 signals, 32 EEA/UK/Switzerland regional consent requirements, GA4 / Meta Pixel / TikTok Pixel ecommerce `dataLayer` event mappings, SHA-256 PII normalization rules, 3 real audit fixtures, and a zero-dependency Python 3 validator CLI.

Maintained as the open data companion to the [DevData Google Consent Mode v2 & GTM dataLayer Studio](https://devdata.windseed.app/tools/gtm-consent-tag-studio) and its [2026 Google Consent Mode v2 & GTM dataLayer Audit Guide](https://devdata.windseed.app/guides/google-consent-mode-v2-gtm-datalayer-audit-guide-2026).

---

## Repository Structure

```text
.
├── data/
│   ├── consent-mode-v2-signals.csv
│   ├── consent-mode-v2-signals.json
│   ├── eea-uk-ch-regional-requirements.csv
│   ├── eea-uk-ch-regional-requirements.json
│   ├── ecommerce-datalayer-schema.csv
│   └── ecommerce-datalayer-schema.json
├── examples/
│   ├── 01-compliant-eea-default-denied-gtm.html
│   ├── 02-misconfigured-pre-consent-firing.html
│   └── 03-unhashed-pii-datalayer-leak.json
├── docs/
│   └── benchmarks.md
├── scripts/
│   └── validate_consent_dataset.py
└── LICENSE
```

---

## Datasets Included

| File | Records | Contents |
| :--- | ---: | :--- |
| `data/consent-mode-v2-signals.{csv,json}` | 7 | All 7 Google Consent Mode v2 parameters (`ad_storage`, `analytics_storage`, `ad_user_data`, `ad_personalization`, `functionality_storage`, `personalization_storage`, `security_storage`), EEA/UK/CH defaults, and Basic vs. Advanced ping behavior |
| `data/eea-uk-ch-regional-requirements.{csv,json}` | 32 | 27 EU member states + 3 EEA EFTA states (`IS`, `LI`, `NO`) + United Kingdom (`GB`) + Switzerland (`CH`), ISO-2 codes, enforcement dates, national laws, and CMP requirements |
| `data/ecommerce-datalayer-schema.{csv,json}` | 8 events · 3 PII rules | Cross-platform GA4, Meta Pixel, and TikTok Pixel funnel mapping (`view_item` through `purchase`), required ecommerce fields, `ecommerce: null` reset rules, and SHA-256 PII normalization specs (`email`, `phone_number`, `address`) |
| `examples/` | 3 fixtures | Compliant EEA default-denied `<head>` snippet (score `100/100`), broken pre-consent tag order snippet (score `13/100`), and unhashed PII `dataLayer` leak JSON (score `35/100`) |

Full multi-column reference tables, scoring weights, and worked audit examples are kept in [docs/benchmarks.md](docs/benchmarks.md).

---

## Quickstart

Requires Python 3.9+ (standard library only, no external dependencies):

```bash
# Validate CSV/JSON parity, ISO-2 codes, SHA-256 vectors, and all 3 audit fixtures (253 assertions)
python3 scripts/validate_consent_dataset.py --self-test

# Audit an HTML <head> tag setup or dataLayer JSON export
python3 scripts/validate_consent_dataset.py audit examples/01-compliant-eea-default-denied-gtm.html
python3 scripts/validate_consent_dataset.py audit examples/02-misconfigured-pre-consent-firing.html
python3 scripts/validate_consent_dataset.py audit examples/03-unhashed-pii-datalayer-leak.json

# Normalize and SHA-256 hash customer email & E.164 phone for Enhanced Conversions / Meta CAPI
python3 scripts/validate_consent_dataset.py hash-pii --email "J.Doe@Gmail.com" --phone "+1 (415) 555-0199"

# Check Consent Mode v2 regional requirement by ISO-2 code
python3 scripts/validate_consent_dataset.py check-region DE
```

---

## Interactive Browser-Local Tools

- [Google Consent Mode v2 & GTM dataLayer Studio](https://devdata.windseed.app/tools/gtm-consent-tag-studio) — Audit `<head>` snippets, detect pre-consent pixels and unhashed PII leaks, and export GTM v2 container JSON locally.
- [GA4 Ecommerce dataLayer & Event Builder](https://devdata.windseed.app/tools/gtm-consent-tag-studio/datalayer-builder) — Generate `view_item`, `add_to_cart`, `begin_checkout`, and `purchase` snippets with `ecommerce: null` resets.
- [Consent Mode v2 Technical Auditor](https://devdata.windseed.app/tools/gtm-consent-tag-studio/consent-audit) — Inspect tag execution order, `wait_for_update`, and v2 signal coverage with zero data uploaded.
- [GA4 Ecommerce dataLayer & PII Redaction Guide](https://devdata.windseed.app/guides/ga4-ecommerce-datalayer-and-pii-redaction-guide-2026) — Field-by-field GA4 schema and SHA-256 hashing reference.

---

## Disclaimer & License

Released under the [MIT License](LICENSE) for technical tag verification, analytics QA automation, and educational reference.

This dataset documents public technical specifications and does not constitute legal, GDPR, ePrivacy, UK PECR, or Swiss FADP counsel. Consult qualified privacy counsel and verify your Consent Management Platform (CMP) configuration before deploying tracking tags in regulated regions.

---

## Sources & Official References

1. Google Developers — [Consent Mode Overview & Concepts](https://developers.google.com/tag-platform/security/concepts/consent-mode)
2. Google Developers — [Set Up Consent Mode on Websites](https://developers.google.com/tag-platform/security/guides/consent)
3. Google Developers — [Debug Consent Mode Configuration](https://developers.google.com/tag-platform/security/guides/consent-debugging)
4. Google Developers — [Google Tag (`gtag.js`) API Reference](https://developers.google.com/tag-platform/gtagjs/reference)
5. Google Developers — [Google Tag Manager Data Layer Specification](https://developers.google.com/tag-platform/tag-manager/datalayer)
6. Google Developers — [GTM Custom Template Consent APIs](https://developers.google.com/tag-platform/tag-manager/templates/consent-apis)
7. Google Developers — [Measure Ecommerce Events in GA4](https://developers.google.com/analytics/devguides/collection/ga4/ecommerce)
8. Google Developers — [GA4 Recommended Events Reference](https://developers.google.com/analytics/devguides/collection/ga4/reference/events)
9. Google Developers — [Google Ads Enhanced Conversions for Web](https://developers.google.com/google-ads/api/docs/conversions/enhanced-conversions/web)
10. Google — [EU User Consent Policy](https://www.google.com/about/company/user-consent-policy/)
11. Meta for Developers — [Meta Pixel Reference](https://developers.facebook.com/docs/meta-pixel/reference)
12. Meta for Developers — [Conversions API Customer Information Parameters](https://developers.facebook.com/docs/marketing-api/conversions-api/parameters/customer-information-parameters)
13. TikTok Business Help Center — [Standard Events and Parameters](https://ads.tiktok.com/help/article/standard-events-parameters)
14. European Data Protection Board (EDPB) — [Guidelines 05/2020 on Consent under GDPR](https://edpb.europa.eu/our-work-tools/our-documents/guidelines/guidelines-052020-consent-under-regulation-2016679_en)
15. European Commission — [Digital Markets Act (DMA)](https://digital-markets-act.ec.europa.eu/index_en)
16. UK Legislation — [PECR 2003 Regulation 6 (Storage and Access to Information)](https://www.legislation.gov.uk/uksi/2003/2426/regulation/6)
17. Swiss Federal Portal (Fedlex) — [Federal Act on Data Protection (FADP)](https://www.fedlex.admin.ch/eli/cc/2022/491/en)
18. IETF — [RFC 6234: US Secure Hash Algorithms (SHA-256)](https://datatracker.ietf.org/doc/html/rfc6234)

---

## More Open Datasets & WindSeed All-Access Pro

- **[2026 Verified 500 Paid Micro-SaaS Database](https://windseed.app/niche-database?from=gh-gtm-dataset)** — Live pricing tiers, billing models & backlink signals (25-row free preview + CSV/JSON).
- **[2026 Verified 300 Paid Chrome Extensions & iOS Apps](https://windseed.app/app-niches-database?from=gh-gtm-dataset)** — Paid extensions & US paid iOS apps with 60 under-4.2★ opportunity gaps.
- **[WindSeed All-Access Pro ($19/mo or $74.25/yr)](https://windseed.app/pricing?from=gh-gtm-dataset)** — Unlocks Pro exports across 128 local web tools plus both 2026 CSV databases ($12 one-time standalone each).
