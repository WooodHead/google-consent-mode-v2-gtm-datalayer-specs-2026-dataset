# Google Consent Mode v2, EEA/UK/CH & `dataLayer` Specification Tables (2026)

Complete multi-column reference tables backing `data/*.csv`, `data/*.json`, and `scripts/validate_consent_dataset.py`.

---

## 1. All 7 Google Consent Mode v2 Parameters

| Parameter | Version | Category | Required for EEA/UK/CH Ads | Recommended EEA/UK/CH Default | Basic Mode (Denied) | Advanced Mode (Denied) |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| `ad_storage` | v1 | Advertising | Yes | `denied` | Tags blocked; zero ad pings | Cookieless ad pings; conversion modeling |
| `analytics_storage` | v1 | Analytics | No (required for GA4 cookies) | `denied` | GA4 tags blocked until granted | Cookieless pings; behavioral modeling |
| `ad_user_data` | v2 | Advertising | Yes | `denied` | No user data sent to Google Ads | No identifiable user data in pings |
| `ad_personalization` | v2 | Advertising | Yes | `denied` | Remarketing audiences blocked | Personalized ads disabled (`npa=1`) |
| `functionality_storage` | v1 | Functional | No | `granted` (or CMP-gated) | Functional tags wait for grant | No functional cookies written if denied |
| `personalization_storage` | v1 | Personalization | No | `denied` | Personalization tags blocked | No recommendation cookies written |
| `security_storage` | v1 | Security | No | `granted` | Exempt for auth/CSRF/fraud | Strictly necessary security cookies permitted |

Key companion flags for denied ad states:
- `wait_for_update: 500` — delays tag execution up to 500 ms so asynchronous CMP scripts can push `gtag('consent', 'update', ...)` for returning visitors with saved preferences.
- `gtag('set', 'ads_data_redaction', true)` — strips `gclid` / `dclid` ad click identifiers when `ad_storage` is `denied`.
- `gtag('set', 'url_passthrough', true)` — forwards `gclid`, `dclid`, `gclsrc`, `_gl`, and `wbraid` across internal page transitions via query parameters without writing cookies.

---

## 2. EEA, UK & Switzerland Regional Scope (32 Jurisdictions)

Google's EU User Consent Policy and Digital Markets Act (DMA) gatekeeper requirements apply to **30 EEA states** (27 EU member states + 3 EEA EFTA states: `IS`, `LI`, `NO`), **1 United Kingdom jurisdiction** (`GB`, effective March 6, 2024 alongside EEA), and **1 Swiss jurisdiction** (`CH`, added July 31, 2024 under Swiss FADP alignment).

| Group | Count | ISO-2 Codes | Enforcement Start | Default Ad/Analytics State |
| :--- | ---: | :--- | :---: | :---: |
| EEA — EU Member States | 27 | `AT, BE, BG, HR, CY, CZ, DK, EE, FI, FR, DE, GR, HU, IE, IT, LV, LT, LU, MT, NL, PL, PT, RO, SK, SI, ES, SE` | 2024-03-06 | `denied` |
| EEA — EFTA States | 3 | `IS, LI, NO` | 2024-03-06 | `denied` |
| United Kingdom (UK GDPR / PECR) | 1 | `GB` | 2024-03-06 | `denied` |
| Switzerland (FADP) | 1 | `CH` | 2024-07-31 | `denied` |
| **Total Policy Scope** | **32** | All 32 ISO-2 codes in `data/eea-uk-ch-regional-requirements.csv` | 2024-03-06 / 2024-07-31 | `denied` |

---

## 3. GA4, Meta Pixel & TikTok Pixel Ecommerce Event Mapping

| Funnel Stage | GA4 Event | Meta Pixel Event | TikTok Pixel Event | Required Top-Level Params | Deduplication Key |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1. Discovery | `view_item_list` | `ViewContent` | `ViewContent` | `ecommerce.items` | — |
| 2. Product View | `view_item` | `ViewContent` | `ViewContent` | `currency`, `value`, `items` | `event_id` |
| 3. Cart Add | `add_to_cart` | `AddToCart` | `AddToCart` | `currency`, `value`, `items` | `event_id` |
| 4. Cart Remove | `remove_from_cart` | `CustomEvent:RemoveFromCart` | `CustomEvent:RemoveFromCart` | `currency`, `value`, `items` | — |
| 5. Checkout Start | `begin_checkout` | `InitiateCheckout` | `InitiateCheckout` | `currency`, `value`, `items` | `event_id` |
| 6. Shipping Info | `add_shipping_info` | `CustomEvent:AddShippingInfo` | `CustomEvent:AddShippingInfo` | `currency`, `value`, `items` | `event_id` |
| 7. Payment Info | `add_payment_info` | `AddPaymentInfo` | `AddPaymentInfo` | `currency`, `value`, `items` | `event_id` |
| 8. Purchase | `purchase` | `Purchase` | `CompletePayment` | `transaction_id`, `currency`, `value`, `items` | `transaction_id` + `event_id` |

Every GA4 ecommerce push should be preceded by `window.dataLayer.push({ ecommerce: null });` to prevent stale `items` arrays from leaking across SPA route transitions or consecutive events.

---

## 4. SHA-256 PII Normalization Rules (`email`, `phone_number`, `address`)

| PII Field | Google Enhanced Conversions Key | Meta CAPI Key | TikTok Events API Key | Pre-Hash Normalization |
| :--- | :--- | :--- | :--- | :--- |
| Email | `sha256_email_address` | `em` | `email` | Trim whitespace, lowercase; remove dots before `@` for `gmail.com`/`googlemail.com` (Google Ads) |
| Phone Number | `sha256_phone_number` | `ph` | `phone_number` | E.164 with `+` (`+14155550199`) for Google/TikTok; digits only (`14155550199`) for Meta CAPI |
| Address / Name | `address.sha256_first_name`, `sha256_last_name`, `sha256_street` | `fn`, `ln`, `ct`, `st`, `zp`, `country` | `external_id` (optional) | Trim whitespace and lowercase before SHA-256; never push raw customer names or street lines into GA4 params |

---

## 5. Static Audit Scoring Fixture Benchmarks

| Fixture File | Mode | Audit Score | Key Findings Triggered |
| :--- | :---: | ---: | :--- |
| `examples/01-compliant-eea-default-denied-gtm.html` | HTML | `100 / 100` | Zero issues: default-denied all 4 v2 signals before `gtm.js`, `wait_for_update: 500`, `ads_data_redaction`, CMP `consent update`, hashed `user_data` |
| `examples/02-misconfigured-pre-consent-firing.html` | HTML | `13 / 100` | GTM before consent default (`-22`), pre-consent Meta (`-15`) & TikTok (`-10`), missing `ad_user_data` (`-10`) & `ad_personalization` (`-10`), default-granted `analytics_storage` (`-8`), missing `wait_for_update` (`-5`), missing `consent update` (`-5`), missing `ads_data_redaction` (`-2`) (`100 - 87 = 13`) |
| `examples/03-unhashed-pii-datalayer-leak.json` | JSON | `35 / 100` | Raw email (`-25`), raw phone (`-15`), unhashed PII keys (`-10`), missing `ecommerce: null` reset (`-5`), missing `ecommerce.currency` (`-10`) |
