"""
classifier.py — Stage 6 of the destination analysis pipeline.

Classifies each destination as first party, support party, or third party
based on:
  1. manufacturer_domains.json — maps device names to their known domains
  2. A built-in set of known CDN/cloud provider SLDs (support parties)
  3. Everything else defaults to "third"

The IMC'19 paper did this classification semi-manually. This script automates
the common cases and flags unknowns for manual review.

CONFIGURATION:
  Create a manufacturer_domains.json file mapping your device names
  (as they appear in your folder names) to their known first-party domains.
  See the template at the bottom of this file.
"""

import json
from pathlib import Path


# ── Built-in known support-party SLDs (CDN / cloud infrastructure) ──────────
# These are organizations that provide hosting/CDN services.
# A device contacting amazonaws.com doesn't mean Amazon is a third party —
# the device manufacturer likely hosts their backend on AWS.

SUPPORT_SLDS = {
    # Amazon Web Services
    "amazonaws.com", "cloudfront.net", "awsglobalaccelerator.com",
    "elasticloadbalancing.com", "aws.amazon.com",
    # Akamai
    "akamai.net", "akamaiedge.net", "akamaihd.net",
    "akamaitechnologies.com", "edgesuite.net", "edgekey.net",
    # Google Cloud / GCP
    "googleapis.com", "googleusercontent.com", "gstatic.com",
    "google-analytics.com", "googlevideo.com", "withgoogle.com",
    "1e100.net",
    # Microsoft Azure
    "azure.com", "azureedge.net", "msecnd.net",
    "windows.net", "windowsupdate.com",
    # Cloudflare
    "cloudflare.com", "cloudflareinsights.com", "cloudflare-dns.com",
    # Fastly
    "fastly.net", "fastlylb.net",
    # Other CDNs
    "edgecastcdn.net", "limelight.com", "llnwd.net",
    "cdn77.org", "stackpathcdn.com", "cachefly.net",
    # Alibaba Cloud (common for Chinese IoT devices)
    "alibabacloud.com", "aliyuncs.com", "alicdn.com",
    "taobao.com",
    # Other cloud
    "digitalocean.com", "linode.com", "vultr.com",
    "heroku.com", "herokuapp.com",
    # NTP servers (time sync — support infrastructure)
    "ntp.org", "pool.ntp.org",
}

# ── Built-in known third-party SLDs (trackers / analytics / ads) ────────────
# These are definitively third-party regardless of device.

KNOWN_THIRD_PARTY_SLDS = {
    # Advertising
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "moatads.com", "serving-sys.com", "adnxs.com",
    # Analytics / tracking
    "mixpanel.com", "omtrdc.net", "branch.io",
    "scorecardresearch.com", "quantserve.com", "segment.io",
    "amplitude.com", "crashlytics.com",
    # Social tracking
    "facebook.com", "facebook.net", "fbcdn.net",
    "twitter.com", "t.co",
}


def load_manufacturer_domains(config_path: str | Path) -> dict[str, list[str]]:
    """
    Load manufacturer domain mappings from JSON file.

    Expected format:
    {
        "s-applehomepod": ["apple.com", "icloud.com", "mzstatic.com"],
        "s-echodot": ["amazon.com", "alexa.com"],
        "s-ringdoorbell": ["ring.com", "ringtone.com"],
        ...
    }

    Keys should match the device name portion of your folder names
    (everything before " POWER").
    """
    config_path = Path(config_path)
    if not config_path.exists():
        print(f"  WARNING: {config_path} not found. All non-support parties will be 'unknown'.")
        print(f"  Create this file to enable first-party classification.")
        print(f"  See template at bottom of classifier.py")
        return {}

    with open(config_path) as f:
        content = f.read().strip()
    if not content:
        return {}
    return json.loads(content)


def classify(results: list[dict], device_name: str,
             mfr_domains: dict[str, list[str]],
             verbose: bool = True) -> list[dict]:
    """
    Classify each destination record as first/support/third party.

    Modifies each dict in-place, adding:
      - party: "first" | "support" | "third" | "unknown"

    Args:
        results: list of destination dicts (must have 'host' and 'organization' keys)
        device_name: the device identifier (e.g., "s-applehomepod-1")
        mfr_domains: dict from load_manufacturer_domains()
        verbose: print classification summary

    Returns:
        The same list, with party field added.
    """
    # Build the first-party domain set for this device
    # Try exact match first, then try without trailing number (e.g., "s-echodot-1" → "s-echodot")
    first_party_slds = set()
    if device_name in mfr_domains:
        first_party_slds = set(mfr_domains[device_name])
    else:
        # Folder names include a replication index (e.g. "s-applehomepod-1"),
        # but the config key is the base name ("s-applehomepod"). rsplit with
        # maxsplit=1 splits only at the rightmost "-", so a name like
        # "s-echodot-gen2-1" correctly becomes "s-echodot-gen2" rather than
        # stripping a meaningful segment.
        base_name = "-".join(device_name.rsplit("-", 1)[:-1]) if "-" in device_name else device_name
        if base_name in mfr_domains:
            first_party_slds = set(mfr_domains[base_name])

    counts = {"first": 0, "support": 0, "third": 0, "unknown": 0}

    for r in results:
        sld = r["host"].lower()

        # Priority 1: known first-party domain for this device
        if sld in first_party_slds:
            r["party"] = "first"

        # Priority 2: known support-party (CDN/cloud)
        elif sld in SUPPORT_SLDS:
            r["party"] = "support"

        # Priority 3: known third-party (trackers/ads).
        # Must come before the org-name heuristic: Google's ad domains
        # (doubleclick.net) would otherwise match "google" in cloud_keywords
        # and be misclassified as support.
        elif sld in KNOWN_THIRD_PARTY_SLDS:
            r["party"] = "third"

        # Priority 4: fuzzy fallback on whois org name.
        # Only reached when the SLD isn't in any explicit set — org names are
        # noisier signals than domains, so explicit sets take precedence.
        # The empty-string default handles the --skip-enrich case gracefully.
        elif _org_looks_like_support(r.get("organization", "")):
            r["party"] = "support"

        # Priority 5: unknown — needs manual review
        else:
            r["party"] = "unknown"

        counts[r["party"]] += 1

    if verbose:
        print(f"  Classification: {counts['first']} first, {counts['support']} support, "
              f"{counts['third']} third, {counts['unknown']} unknown")

    return results


def _org_looks_like_support(org_name: str) -> bool:
    """Heuristic: does the org name suggest a CDN/cloud/hosting provider?"""
    org_lower = org_name.lower()
    cloud_keywords = [
        "amazon", "aws", "akamai", "cloudflare", "fastly", "google cloud",
        "microsoft", "azure", "alibaba", "tencent cloud", "digitalocean",
        "limelight", "edgecast", "cdn", "hosting",
    ]
    return any(kw in org_lower for kw in cloud_keywords)


# ---------------------------------------------------------------------------
# TEMPLATE: manufacturer_domains.json
# ---------------------------------------------------------------------------
# Copy the JSON below into a file called config/manufacturer_domains.json
# and fill in domains for YOUR devices. You can discover these by running
# pcap_parser.py first and inspecting the SLDs that appear.
#
# {
#     "s-applehomepod": [
#         "apple.com",
#         "icloud.com",
#         "mzstatic.com",
#         "cdn-apple.com",
#         "push.apple.com"
#     ],
#     "s-echodot": [
#         "amazon.com",
#         "alexa.com",
#         "amazonalexa.com"
#     ],
#     "s-ringdoorbell": [
#         "ring.com"
#     ],
#     "s-googlehome": [
#         "google.com",
#         "goog.com",
#         "google.net"
#     ]
# }


if __name__ == "__main__":
    # Quick demo with fake data
    test_results = [
        {"ip": "1.2.3.4", "host": "apple.com", "organization": "Apple Inc."},
        {"ip": "5.6.7.8", "host": "amazonaws.com", "organization": "Amazon.com Inc."},
        {"ip": "9.10.11.12", "host": "doubleclick.net", "organization": "Google LLC"},
        {"ip": "13.14.15.16", "host": "mystery.io", "organization": "Unknown Corp"},
    ]
    mfr = {"s-applehomepod": ["apple.com", "icloud.com"]}
    classified = classify(test_results, "s-applehomepod-1", mfr)
    for r in classified:
        print(f"  {r['host']:<25s}  →  {r['party']}")
