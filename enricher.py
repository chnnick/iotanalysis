"""
enricher.py — Stage 5 of the destination analysis pipeline.

Takes parsed destination records and adds organization names using
Team Cymru's bulk IP-to-ASN whois service (no local database needed).

Falls back to ipwhois RDAP lookups for IPs that Cymru can't resolve.

Optionally enriches with MaxMind GeoLite2 for country and ASN org data.
Pass geoip_dir to enrich() pointing to a folder containing:
  - GeoLite2-Country.mmdb
  - GeoLite2-ASN.mmdb  (optional, improves org names)

Download free databases at: https://www.maxmind.com/en/geolite2/signup
"""

import time
from pathlib import Path

try:
    from cymruwhois import Client as CymruClient
    HAS_CYMRU = True
except ImportError:
    HAS_CYMRU = False
    print("WARNING: cymruwhois not installed. Run: pip install cymruwhois")

try:
    from ipwhois import IPWhois
    HAS_IPWHOIS = True
except ImportError:
    HAS_IPWHOIS = False

try:
    import geoip2.database
    import geoip2.errors
    HAS_GEOIP2 = True
except ImportError:
    HAS_GEOIP2 = False


def _bulk_cymru_lookup(ip_list: list[str]) -> dict[str, str]:
    """
    Bulk IP → organization lookup via Team Cymru whois.
    Returns dict of {ip: org_name}.
    """
    if not HAS_CYMRU or not ip_list:
        return {}

    try:
        client = CymruClient()
        results = client.lookupmany(ip_list)
        return {str(r.ip): (r.owner or "N/A") for r in results}
    except Exception as e:
        print(f"  WARNING: Cymru bulk lookup failed: {e}")
        return {}


def _ipwhois_lookup(ip: str) -> str:
    """Single IP → organization via RDAP/WHOIS. Slow but reliable fallback."""
    if not HAS_IPWHOIS:
        return "N/A"
    try:
        obj = IPWhois(ip)
        result = obj.lookup_rdap(depth=0)
        return result.get("asn_description", "N/A") or "N/A"
    except Exception:
        return "N/A"


def _enrich_geoip(results: list[dict], geoip_dir: Path, verbose: bool) -> None:
    """
    Add country_code, country_name, and (optionally) asn_org to each record
    using MaxMind GeoLite2 local databases. Modifies records in-place.
    """
    if not HAS_GEOIP2:
        print("  WARNING: geoip2 not installed. Run: pip install geoip2")
        return

    country_db = geoip_dir / "GeoLite2-Country.mmdb"
    asn_db = geoip_dir / "GeoLite2-ASN.mmdb"

    if not country_db.exists():
        print(f"  WARNING: GeoLite2-Country.mmdb not found in {geoip_dir}")
        print(f"  Download from https://www.maxmind.com/en/geolite2/signup")
        return

    if verbose:
        print(f"  Running MaxMind GeoIP enrichment...")

    geo_reader = geoip2.database.Reader(str(country_db))
    asn_reader = geoip2.database.Reader(str(asn_db)) if asn_db.exists() else None

    resolved = 0
    for r in results:
        ip = r["ip"]

        # Country lookup
        try:
            resp = geo_reader.country(ip)
            r["country_code"] = resp.country.iso_code or "XX"
            r["country_name"] = resp.country.name or "Unknown"
            resolved += 1
        except Exception:
            r["country_code"] = "XX"
            r["country_name"] = "Unknown"

        # ASN org lookup — supplements Cymru org name when available
        if asn_reader:
            try:
                asn_resp = asn_reader.asn(ip)
                mm_org = asn_resp.autonomous_system_organization
                if mm_org:
                    r["asn_org"] = mm_org
            except Exception:
                pass

    geo_reader.close()
    if asn_reader:
        asn_reader.close()

    if verbose:
        print(f"  GeoIP resolved {resolved}/{len(results)} IPs to country")


def enrich(results: list[dict], verbose: bool = True,
           geoip_dir: str | Path | None = None) -> list[dict]:
    """
    Enrich destination records with organization names and optional geo data.

    Modifies each dict in-place, adding:
      - organization: str   (org name from ASN lookup)
      - country_code: str   (ISO 3166-1 alpha-2, e.g. "US") — if geoip_dir set
      - country_name: str   (e.g. "United States")           — if geoip_dir set
      - asn_org: str        (MaxMind ASN org name)           — if GeoLite2-ASN.mmdb present

    Args:
        results:   list of destination dicts from pcap_parser.parse_pcap()
        verbose:   print progress to terminal
        geoip_dir: path to folder containing GeoLite2-*.mmdb files (optional)

    Returns:
        The same list, with enrichment fields added.
    """
    if not results:
        return results

    # Collect unique IPs to look up
    unique_ips = list({r["ip"] for r in results})

    if verbose:
        print(f"  Enriching {len(unique_ips)} unique IPs...")

    # --- Bulk lookup via Cymru ---
    org_map = {}
    if HAS_CYMRU:
        if verbose:
            print(f"  Querying Team Cymru for {len(unique_ips)} IPs...")
        org_map = _bulk_cymru_lookup(unique_ips)
        if verbose:
            resolved = sum(1 for v in org_map.values() if v != "N/A")
            print(f"  Cymru resolved {resolved}/{len(unique_ips)} IPs")

    # --- Fallback: ipwhois for anything Cymru missed ---
    unresolved = [ip for ip in unique_ips if org_map.get(ip, "N/A") == "N/A"]
    if unresolved and HAS_IPWHOIS:
        if verbose:
            print(f"  Falling back to ipwhois for {len(unresolved)} unresolved IPs...")
        for i, ip in enumerate(unresolved):
            org = _ipwhois_lookup(ip)
            org_map[ip] = org
            # Rate limit to avoid getting blocked
            if i < len(unresolved) - 1:
                time.sleep(0.5)

    # --- Apply org names to results ---
    for r in results:
        r["organization"] = org_map.get(r["ip"], "N/A")

    # --- MaxMind GeoIP enrichment (country + ASN org) ---
    if geoip_dir is not None:
        _enrich_geoip(results, Path(geoip_dir), verbose)

    return results


# ---------------------------------------------------------------------------
# Quick test: run on a few IPs
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    test_ips = ["13.107.42.14", "52.94.236.248", "104.16.249.249", "180.76.4.31"]
    test_results = [{"ip": ip} for ip in test_ips]

    geoip = sys.argv[1] if len(sys.argv) > 1 else None
    enriched = enrich(test_results, verbose=True, geoip_dir=geoip)

    print()
    for r in enriched:
        country = f"  [{r.get('country_code', '--')}]" if geoip else ""
        print(f"  {r['ip']:>18s}{country}  →  {r['organization']}")
