import csv
import re

def load_keywords_with_scores(filepath="keywords.csv"):
    """
    Loads keywords from a CSV.
    Returns: (keywords_dict, warnings_list, critical_error_string)
    FIX #6: Deduplication — if a keyword appears twice, keep the higher score.
    """
    keywords_with_scores = {}
    warnings = []

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            for row in reader:
                if not row:
                    continue
                if row[0].strip().startswith("#"):
                    continue

                if len(row) >= 2:
                    keyword = row[0].strip().lower()
                    try:
                        score = int(row[1].strip())
                        # FIX #6: On duplicate, keep the higher absolute score
                        if keyword in keywords_with_scores:
                            if abs(score) > abs(keywords_with_scores[keyword]):
                                keywords_with_scores[keyword] = score
                                warnings.append(f"Duplicate keyword '{keyword}' — kept higher score ({score}).")
                        else:
                            keywords_with_scores[keyword] = score
                    except ValueError:
                        warnings.append(f"Invalid score for keyword '{keyword}' (score: '{row[1].strip()}'). Skipping.")
                else:
                    warnings.append(f"Malformed row: '{', '.join(row)}'. Skipping.")

        return keywords_with_scores, warnings, None

    except FileNotFoundError:
        return {}, [], f"Critical Error: Keyword file '{filepath}' not found."
    except Exception as e:
        return {}, [], f"An unexpected error occurred while loading keywords: {e}"


# ---------------------------------------------------------------------------
# FIX #2 & #4: Brand spoofing + typosquat detection helpers
# ---------------------------------------------------------------------------

# Well-known brands that phishers impersonate
IMPERSONATED_BRANDS = [
    "paypal", "amazon", "apple", "microsoft", "google", "netflix", "facebook",
    "instagram", "dropbox", "linkedin", "twitter", "bankofamerica", "chase",
    "wellsfargo", "citibank", "dhl", "fedex", "ups", "usps", "docusign"
]

# Common legitimate TLDs/domains for those brands (used as an allowlist)
LEGITIMATE_DOMAINS = [
    "paypal.com", "amazon.com", "apple.com", "microsoft.com", "google.com",
    "netflix.com", "facebook.com", "instagram.com", "dropbox.com",
    "linkedin.com", "twitter.com", "x.com", "bankofamerica.com", "chase.com",
    "wellsfargo.com", "citibank.com", "dhl.com", "fedex.com", "ups.com",
    "usps.com", "docusign.com"
]

def _extract_domain(url: str) -> str:
    """Pull out just the hostname from a URL."""
    url = re.sub(r'^https?://', '', url)
    return url.split('/')[0].split('?')[0].lower()


def _is_brand_spoofed(domain: str) -> tuple[bool, str]:
    """
    Returns (True, reason) if the domain looks like it's spoofing a brand.
    Checks:
      - Brand name in subdomain but root domain is NOT the brand's real domain
        e.g. paypal.secure-update.com  → paypal is not the root
      - Brand name inside a hyphenated root domain
        e.g. amazon-account-verify.com
    """
    # Normalise: remove port
    domain = domain.split(':')[0]

    for brand in IMPERSONATED_BRANDS:
        if brand not in domain:
            continue

        # Check if it matches a known-good domain exactly
        if any(domain == legit or domain.endswith('.' + legit) for legit in LEGITIMATE_DOMAINS):
            continue  # Looks legitimate

        # Flag it — brand name is present but domain is NOT the real one
        return True, f"Brand spoofing detected: '{brand}' in suspicious domain '{domain}'"

    return False, ""


def _has_typosquat_signals(domain: str) -> tuple[bool, str]:
    """
    FIX #4: Detect digits replacing letters (paypa1.com, micros0ft.com),
    excessive hyphens (secure-paypal-login.com), or suspiciously long hostnames.
    """
    bare = domain.split(':')[0]

    # Digits replacing common letters
    digit_swap_pattern = re.compile(
        r'(pay[p]?a[1l]|amaz[o0]n|g[o0]{2}g[l1]e|micr[o0]s[o0]ft|fac[e3]b[o0]{2}k)'
    )
    if digit_swap_pattern.search(bare):
        return True, f"Typosquat/homograph domain detected: '{bare}'"

    # Three or more hyphens → very suspicious
    if bare.count('-') >= 3:
        return True, f"Excessive hyphens in domain (possible spoof): '{bare}'"

    # Hostname > 40 chars is unusual for a real brand
    hostname_part = bare.split('.')[0]
    if len(hostname_part) > 40:
        return True, f"Unusually long subdomain/hostname: '{bare}'"

    return False, ""


def _check_url_risk(url: str) -> tuple[int, list[str]]:
    """
    FIX #1 & #2 & #4: Comprehensive URL risk scorer.
    Returns (risk_score, list_of_reasons).
    """
    score = 0
    reasons = []
    domain = _extract_domain(url)

    # --- Insecure protocol ---
    if url.startswith("http://"):
        score += 5
        reasons.append(f"Insecure Protocol (HTTP): {url}")

    # --- Raw IP address ---
    if re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', domain):
        score += 15
        reasons.append(f"Raw IP address link (highly suspicious): {url}")

    # --- Known shorteners / free hosts ---
    suspicious_domains = [
        "bit.ly", "tinyurl", "ngrok", "vercel.app", "firebaseapp",
        "cutt.ly", "rebrand.ly", "t.co", "ow.ly", "buff.ly",
        "goo.gl", "is.gd", "tiny.cc"
    ]
    if any(sd in domain for sd in suspicious_domains):
        score += 10
        reasons.append(f"Link shortener / free host detected: {url}")

    # --- FIX #2: Brand spoofing in domain ---
    spoofed, spoof_reason = _is_brand_spoofed(domain)
    if spoofed:
        score += 20           # Serious — this is a deliberate impersonation
        reasons.append(spoof_reason)

    # --- FIX #4: Typosquat / homograph ---
    typo, typo_reason = _has_typosquat_signals(domain)
    if typo:
        score += 15
        reasons.append(typo_reason)

    # --- FIX #1: HTTPS ≠ safe — flag ANY external link combined with bad context ---
    # (caller applies the CTA/urgency multipliers; we just note the link exists)

    return score, reasons


# ---------------------------------------------------------------------------
# Main analyser
# ---------------------------------------------------------------------------

def analyze_email(email_text, keywords_with_scores):
    """
    Analyzes email text and returns scores and structured findings.
    """
    total_score = 0
    email_text_lower = email_text.lower()

    pos_matches = {}
    neg_matches = {}
    rule_triggers = []

    # ── Phase 1: Keyword scoring (length-priority masking) ──────────────────
    sorted_keywords = sorted(keywords_with_scores.keys(), key=len, reverse=True)
    working_text = email_text_lower

    for keyword in sorted_keywords:
        if re.search(r'\b' + re.escape(keyword) + r'\b', working_text):
            score = keywords_with_scores[keyword]
            total_score += score

            if score > 0:
                pos_matches[keyword] = score
            elif score < 0:
                neg_matches[keyword] = score

            working_text = working_text.replace(keyword, " [MATCHED] ")

    # ── Phase 2: Rule-based logic ────────────────────────────────────────────

    # Rule 1: Strong anti-phishing warning
    # FIX #5: Reduced penalty from -70 to -25 so a crafty phisher can't easily
    #         zero out a HIGH score by inserting one disclaimer phrase.
    anti_phishing_phrases = [
        "do not click on the link", "report the e-mail",
        "do not click", "forward this email to"
    ]
    for phrase in anti_phishing_phrases:
        if phrase in email_text_lower:
            total_score = max(0, total_score - 25)   # was -70
            rule_triggers.append(f"Anti-Phishing Warning Detected: '{phrase}' (−25)")
            break

    # Rule 2: Legitimate verification context
    has_verification_words = any(w in email_text_lower for w in [
        "verify email", "password reset", "verification email", "activate account"
    ])
    has_legit_context = any(w in email_text_lower for w in [
        "to start using your account", "this link is only valid for",
        "click the button below", "request a new", "valid for", "create a new password"
    ])
    if has_verification_words and has_legit_context:
        total_score = max(0, total_score - 40)
        rule_triggers.append("Legitimate Verification/Reset Context Detected (−40)")

    # Rule 3: URL analysis  (OVERHAULED — FIX #1 #2 #4)
    urls_found = re.findall(r'(https?://\S+|www\.\S+)', email_text_lower)

    if urls_found:
        has_cta = any(w in email_text_lower for w in [
            "click", "login", "verify", "update", "sign", "review", "portal", "confirm"
        ])
        has_urgency = any(w in email_text_lower for w in [
            "immediately", "urgent", "expire", "within", "action required", "failure to"
        ])

        link_risk_score = 0
        for url in urls_found:
            url_score, url_reasons = _check_url_risk(url)
            link_risk_score += url_score
            rule_triggers.extend(url_reasons)

        # FIX #1: Any link (HTTP *or* HTTPS) with a CTA still gets the combo penalty
        if link_risk_score > 0 and has_cta:
            link_risk_score += 10
            rule_triggers.append("Suspicious Link + Call-to-Action combo (+10)")

            if has_urgency:
                link_risk_score += 10
                rule_triggers.append("Suspicious Link + Urgency tactics (+10)")

        # FIX #1 (new): Even a plain HTTPS link earns a small bump when combined
        #               with BOTH a CTA and urgency — covers "clean-looking" phish
        elif urls_found and has_cta and has_urgency:
            link_risk_score += 8
            rule_triggers.append("Link present with CTA + Urgency (low-confidence phish signal) (+8)")

        total_score += link_risk_score

    # Rule 4: Business Email Compromise / CEO Fraud
    has_extreme_urgency = any(w in email_text_lower for w in [
        "urgent", "asap", "right away", "need a favor", "are you free"
    ])
    has_unusual_financial_request = any(w in email_text_lower for w in [
        "gift card", "apple itunes", "wire transfer", "bank details", "steam card"
    ])
    if has_extreme_urgency and has_unusual_financial_request:
        total_score += 20
        rule_triggers.append("CEO Fraud / BEC: Urgent Financial Request (+20)")

    # Rule 5: Fake Courier / Package Scam
    has_package_context = any(w in email_text_lower for w in [
        "package", "parcel", "delivery", "shipment", "courier"
    ])
    has_fee_demand = any(w in email_text_lower for w in [
        "redelivery fee", "shipping fee", "customs fee", "pay the", "unpaid fee"
    ])
    if has_package_context and has_fee_demand:
        total_score += 15
        rule_triggers.append("Fake Courier Scam: Package + Fee Demand (+15)")
    
    # Rule 6: "Copy and paste" URL instruction — legitimate emails don't ask this
    if "copy and paste" in email_text_lower and urls_found:
        total_score += 4
        rule_triggers.append("'Copy and paste URL' instruction detected (+4)")

# Rule 7: No unsubscribe + external link = mild flag (legit bulk email always has opt-out)
    has_no_optout = not any(w in email_text_lower for w in ["unsubscribe", "opt-out", "privacy policy"])
    if has_no_optout and urls_found:
        total_score += 3
        rule_triggers.append("No unsubscribe/opt-out found with external link (+3)")


    # ── Phase 3: Normalise ───────────────────────────────────────────────────
    total_score = max(0, total_score)

    return total_score, pos_matches, neg_matches, rule_triggers