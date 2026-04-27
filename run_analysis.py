#!/usr/bin/env python3
"""
run_analysis.py — Main entry point for the IoT destination analysis pipeline.

Walks a directory of power experiment pcap files, runs each through:
  pcap_parser  →  enricher  →  classifier
then outputs CSVs and prints IMC'19-style summary tables.

USAGE:
  python run_analysis.py /path/to/pcap/parent/dir

  Optional flags:
    --mfr-config PATH     Path to manufacturer_domains.json (default: config/manufacturer_domains.json)
    --output-dir PATH     Output directory (default: output/)
    --geoip-dir PATH      Path to folder with GeoLite2-Country.mmdb (and optionally GeoLite2-ASN.mmdb)
    --skip-enrich         Skip cymruwhois org lookups (faster, for testing)
    --verbose             Print detailed per-device output

EXPECTED INPUT STRUCTURE:
  pcap_parent_dir/
  ├── s-applehomepod-1 POWER 1/
  │   └── realiot.chnnick.neuiot.pcap
  ├── s-applehomepod-1 POWER 2/
  │   └── realiot.chnnick.neuiot.pcap
  ├── s-echodot-1 POWER 1/
  │   └── realiot.chnnick.neuiot.pcap
  └── ...

SETUP:
  pip3 install -r requirements.txt
"""

import argparse
import re
import sys
from pathlib import Path

import pandas as pd

from classifier import classify, load_manufacturer_domains
from enricher import enrich

# Import the pipeline modules (must be in the same directory)
from pcap_parser import parse_pcap

# ── Parse folder name into device name, experiment type, and rep number ─────

FOLDER_PATTERN = re.compile(
    r"^(?P<device>.+?)\s+(?P<exp_type>POWER|INTERACTION|IDLE)\s+(?P<rep>\d+)$",
    re.IGNORECASE,
)


def parse_folder_name(folder_name: str) -> dict | None:
    """
    Extract metadata from folder name.

    "s-applehomepod-1 POWER 1" → {
        "device": "s-applehomepod-1",
        "exp_type": "power",
        "rep": 1
    }
    """
    match = FOLDER_PATTERN.match(folder_name.strip())
    if not match:
        return None
    return {
        "device": match.group("device").strip(),
        "exp_type": match.group("exp_type").lower(),
        "rep": int(match.group("rep")),
    }


def discover_pcaps(parent_dir: Path) -> list[dict]:
    """
    Walk the parent directory and find all pcap files.
    Returns list of dicts with keys: device, exp_type, rep, pcap_path
    """
    experiments = []
    for subdir in sorted(parent_dir.iterdir()):
        if not subdir.is_dir():
            continue

        meta = parse_folder_name(subdir.name)
        if meta is None:
            print(f"  SKIP: Could not parse folder name: {subdir.name}")
            continue

        # Find the pcap file inside
        pcaps = list(subdir.glob("*.pcap"))
        if not pcaps:
            print(f"  SKIP: No .pcap file in {subdir.name}/")
            continue

        # Use the first pcap found (you mentioned one file per folder)
        meta["pcap_path"] = str(pcaps[0])
        meta["folder_name"] = subdir.name
        experiments.append(meta)

    return experiments


# ── Main pipeline ───────────────────────────────────────────────────────────


def run_pipeline(
    experiments: list[dict],
    mfr_domains: dict,
    skip_enrich: bool = False,
    verbose: bool = False,
    geoip_dir: str | None = None,
) -> pd.DataFrame:
    """
    Run the full analysis pipeline on all discovered experiments.
    Returns a DataFrame with one row per destination per experiment.
    """
    all_rows = []

    for i, exp in enumerate(experiments):
        label = f"[{i + 1}/{len(experiments)}] {exp['folder_name']}"
        print(f"\n{'=' * 60}")
        print(f"  {label}")
        print(f"{'=' * 60}")

        # Stage 1-4: Parse pcap
        print(f"  Parsing pcap...")
        results = parse_pcap(exp["pcap_path"])
        print(f"  Found {len(results)} unique public destinations")

        if not results:
            print(f"  No public destinations found, skipping.")
            continue

        # Stage 5: Enrich with org names (and optionally GeoIP)
        if not skip_enrich:
            results = enrich(results, verbose=verbose, geoip_dir=geoip_dir)
        else:
            for r in results:
                r["organization"] = "N/A (enrichment skipped)"

        # Stage 6: Classify party type
        results = classify(results, exp["device"], mfr_domains, verbose=verbose)

        # Add experiment metadata to each row
        for r in results:
            r["device"] = exp["device"]
            r["exp_type"] = exp["exp_type"]
            r["rep"] = exp["rep"]
            r["pcap_file"] = exp["pcap_path"]
            all_rows.append(r)

        if verbose:
            for r in sorted(results, key=lambda x: x["bytes_total"], reverse=True)[:10]:
                print(
                    f"    {r['ip']:>18s}  {r['host']:<35s}  "
                    f"{r['party']:<8s}  {r['organization'][:30]}"
                )

    return pd.DataFrame(all_rows)


# ── Summary table generation ────────────────────────────────────────────────


def print_summary_tables(df: pd.DataFrame, output_dir: Path):
    output_dir.mkdir(parents=True, exist_ok=True)

    # ── Save full results ──
    full_csv = output_dir / "full_results.csv"
    df.to_csv(full_csv, index=False)
    print(f"\n  Full results saved to: {full_csv}")

    # Filter to non-first parties for summary tables
    nfp = df[df["party"].isin(["support", "third", "unknown"])]

    # ── TABLE 1: Unique non-first-party SLDs by party type ──
    # (Simplified Table 2 from IMC'19 — single "power" experiment type)
    print(f"\n{'=' * 60}")
    print(f"  TABLE 1: Non-First-Party Destinations (Power Experiments)")
    print(f"{'=' * 60}")

    party_counts = nfp.groupby("party")["host"].nunique().reset_index()
    party_counts.columns = ["Party Type", "Unique SLDs"]
    print(party_counts.to_string(index=False))

    party_csv = output_dir / "parties_summary.csv"
    party_counts.to_csv(party_csv, index=False)

    # ── TABLE 2: Per-device destination summary ──
    print(f"\n{'=' * 60}")
    print(f"  TABLE 2: Per-Device Destination Summary")
    print(f"{'=' * 60}")

    device_summary = (
        df.groupby("device")
        .agg(
            total_destinations=("host", "nunique"),
            first_party=("party", lambda x: (x == "first").sum()),
            support_party=("party", lambda x: (x == "support").sum()),
            third_party=("party", lambda x: (x == "third").sum()),
            unknown_party=("party", lambda x: (x == "unknown").sum()),
            total_bytes=("bytes_total", "sum"),
        )
        .reset_index()
        .sort_values("total_destinations", ascending=False)
    )

    print(device_summary.to_string(index=False))

    device_csv = output_dir / "devices_summary.csv"
    device_summary.to_csv(device_csv, index=False)

    # ── TABLE 3: Organizations contacted by multiple devices ──
    # (Mirrors IMC'19 Table 4)
    print(f"\n{'=' * 60}")
    print(f"  TABLE 3: Organizations Contacted by Multiple Devices")
    print(f"{'=' * 60}")

    org_counts = df.groupby("organization")["device"].nunique().reset_index()
    org_counts.columns = pd.Index(["Organization", "Num_Devices"])
    org_counts = org_counts[org_counts["Num_Devices"] > 1]
    org_counts = org_counts.sort_values("Num_Devices", ascending=False)
    org_counts = org_counts.rename(columns={"Num_Devices": "# Devices"})

    if org_counts.empty:
        print("  No organizations contacted by more than one device.")
    else:
        print(org_counts.to_string(index=False))

    org_csv = output_dir / "summary_orgs.csv"
    org_counts.to_csv(org_csv, index=False)

    # ── TABLE 5: Country breakdown (only when GeoIP was run) ──
    if "country_code" in df.columns:
        print(f"\n{'=' * 60}")
        print(f"  TABLE 5: Traffic by Country")
        print(f"{'=' * 60}")

        country_summary = (
            df.groupby(["country_code", "country_name"])
            .agg(
                unique_ips=("ip", "nunique"),
                unique_hosts=("host", "nunique"),
                total_bytes=("bytes_total", "sum"),
                devices=("device", lambda x: ", ".join(sorted(x.unique()))),
            )
            .reset_index()
            .sort_values("total_bytes", ascending=False)
        )

        unknown_ips_str = (
            ", ".join(sorted(df.loc[df["country_code"] == "XX", "ip"].unique()))
            if (df["country_code"] == "XX").any() else ""
        )
        country_summary["unknown_ips"] = country_summary["country_code"].apply(
            lambda c: unknown_ips_str if c == "XX" else ""
        )

        print(country_summary.to_string(index=False))

        country_csv = output_dir / "countries_summary.csv"
        country_summary.to_csv(country_csv, index=False)
        print(f"\n  Country breakdown saved to: {country_csv}")

    # ── TABLE 4: All unique SLDs with party classification ──
    # (Useful for building/updating your manufacturer_domains.json)
    print(f"\n{'=' * 60}")
    print(f"  TABLE 4: All Unique Destinations (for manual review)")
    print(f"{'=' * 60}")

    all_slds = (
        df.groupby(["host", "party", "organization"])
        .agg(
            devices=("device", lambda x: ", ".join(sorted(x.unique()))),
            num_devices=("device", "nunique"),
        )
        .reset_index()
        .sort_values("num_devices", ascending=False)
    )

    print(all_slds.head(30).to_string(index=False))

    sld_csv = output_dir / "all_destinations.csv"
    all_slds.to_csv(sld_csv, index=False)
    print(f"\n  Full destination list saved to: {sld_csv}")

    # ── Quick stats ──
    print(f"\n{'=' * 60}")
    print(f"  SUMMARY STATS")
    print(f"{'=' * 60}")
    total_devices = df["device"].nunique()
    total_exps = len(df.groupby(["device", "rep"]))
    devices_w_third = nfp.loc[nfp["party"] == "third", "device"].nunique()
    devices_w_support = nfp.loc[nfp["party"] == "support", "device"].nunique()

    print(f"  Total devices analyzed:                  {total_devices}")
    print(f"  Total experiments processed:             {total_exps}")
    print(f"  Total unique public destinations:        {df['host'].nunique()}")
    print(f"  Total unique organizations:              {df['organization'].nunique()}")
    print(
        f"  Devices with ≥1 support-party dest:      {devices_w_support}/{total_devices}"
    )
    print(
        f"  Devices with ≥1 third-party dest:        {devices_w_third}/{total_devices}"
    )
    print(
        f"  Devices with ≥1 non-first-party dest:    "
        f"{nfp['device'].nunique()}/{total_devices}"
    )


# ── CLI entry point ─────────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(
        description="IoT Destination Analysis Pipeline — IMC'19 Replication"
    )
    parser.add_argument(
        "pcap_dir",
        help="Parent directory containing experiment folders with pcap files",
    )
    parser.add_argument(
        "--mfr-config",
        default="config/manufacturer_domains.json",
        help="Path to manufacturer domains JSON (default: config/manufacturer_domains.json)",
    )
    parser.add_argument(
        "--output-dir",
        default="output",
        help="Output directory for CSVs (default: output/)",
    )
    parser.add_argument(
        "--geoip-dir",
        default=None,
        help="Path to folder containing GeoLite2-Country.mmdb (and optionally GeoLite2-ASN.mmdb)",
    )
    parser.add_argument(
        "--skip-enrich",
        action="store_true",
        help="Skip cymruwhois org lookups (faster, for testing pcap parsing)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Print detailed per-device output"
    )

    args = parser.parse_args()

    pcap_dir = Path(args.pcap_dir)
    if not pcap_dir.exists():
        print(f"ERROR: Directory not found: {pcap_dir}")
        sys.exit(1)

    output_dir = Path(args.output_dir)

    # Load manufacturer domain config
    mfr_domains = load_manufacturer_domains(args.mfr_config)
    if mfr_domains:
        print(f"Loaded manufacturer domains for {len(mfr_domains)} devices")
    else:
        print(
            f"No manufacturer domain config loaded — all non-CDN parties will be 'unknown'"
        )
        print(f"(This is fine for a first pass — use the output to build the config)\n")

    # Discover pcap files
    print(f"Scanning {pcap_dir} for experiment folders...")
    experiments = discover_pcaps(pcap_dir)
    print(
        f"Found {len(experiments)} experiments across {len({e['device'] for e in experiments})} devices\n"
    )

    if not experiments:
        print("ERROR: No valid experiment folders found.")
        print(f"Expected folder format: 'device-name POWER N/' containing a .pcap file")
        sys.exit(1)

    # Run the pipeline
    df = run_pipeline(
        experiments,
        mfr_domains,
        skip_enrich=args.skip_enrich,
        verbose=args.verbose,
        geoip_dir=args.geoip_dir,
    )

    if df.empty:
        print("\nNo destinations found across any experiments.")
        sys.exit(0)

    # Generate summaries
    print_summary_tables(df, output_dir)

    print(f"\n{'=' * 60}")
    print(f"  DONE — All output saved to {output_dir}/")
    print(f"{'=' * 60}")
    print(f"\n  Next steps:")
    print(f"  1. Review output/all_destinations.csv for 'unknown' party types")
    print(f"  2. Add recognized domains to config/manufacturer_domains.json")
    print(f"  3. Re-run to refine classification")


if __name__ == "__main__":
    main()
