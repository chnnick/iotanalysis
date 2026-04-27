# IoT Traffic Analysis Pipeline

A pipeline for analyzing network traffic from IoT devices captured in `.pcap`/`.pcapng` files. Extracts outbound destinations, enriches them with organization/GeoIP data, and classifies them by first/third-party status.

## Setup

```bash
# Create and activate the virtual environment
python -m venv iot-analysis
source iot-analysis/bin/activate

# Install dependencies
pip install -r requirements.txt
```

For GeoIP enrichment, download `GeoLite2-Country.mmdb` and `GeoLite2-ASN.mmdb` from MaxMind (free account required) and place them in a `geoip/` folder.

## Running the Pipeline

```bash
# Full run on all pcap experiments
python run_analysis.py to_scan/

# With GeoIP country enrichment
python run_analysis.py to_scan/ --geoip-dir geoip/

# Skip org lookups (fast, for testing pcap parsing only)
python run_analysis.py to_scan/ --skip-enrich

# Verbose per-device output
python run_analysis.py to_scan/ --verbose
```

### Testing individual stages

```bash
python pcap_parser.py to_scan/"s-applehomepod-1 POWER 1/realiot.chnnick.neuiot.pcap"
python enricher.py                          # tests on hardcoded IPs
python enricher.py geoip/                   # same, with GeoIP
python classifier.py                        # tests on fake data
```

## Architecture

The pipeline is a linear 6-stage chain, all driven by `run_analysis.py`:

```
pcap_parser.parse_pcap()   →   enricher.enrich()   →   classifier.classify()
     (stages 1–4)                  (stage 5)                (stage 6)
```

**Stage 1–4 (`pcap_parser.py`):** Reads a `.pcap`/`.pcapng` file and extracts all outbound public destinations from a device IP matching `172.30.*.3`. Resolves IPs to domains via DNS responses, TLS SNI, and HTTP Host headers (in priority order). Returns a list of dicts with `ip`, `host` (SLD), `host_full`, `resolution_method`, `bytes_total`, `pkts_total`.

**Stage 5 (`enricher.py`):** Adds `organization` via Team Cymru bulk whois (fast), falling back to ipwhois RDAP for unresolved IPs (slow, rate-limited). Optionally adds `country_code`, `country_name`, and `asn_org` from MaxMind GeoLite2 local databases when `geoip_dir` is passed.

**Stage 6 (`classifier.py`):** Adds `party` field (`first` / `support` / `third` / `unknown`). Classification priority:
1. `config/manufacturer_domains.json` for first-party
2. Hardcoded `SUPPORT_SLDS` set for CDN/cloud infrastructure
3. Hardcoded `KNOWN_THIRD_PARTY_SLDS` for trackers/ads
4. Org-name heuristic for cloud providers
5. `unknown`

## Output

CSVs are written to `output/`:

| File | Contents |
|------|----------|
| `destinations_all.csv` | Full per-connection data |
| `summary_by_party.csv` | Aggregated by first/third-party |
| `summary_by_device.csv` | Aggregated by device |
| `summary_orgs.csv` | Aggregated by organization |
| `summary_by_country.csv` | Aggregated by country *(GeoIP only)* |

## Configuration

`config/manufacturer_domains.json` maps device base names to their known first-party SLDs. Device names are matched by stripping the trailing `-N` index (e.g., `s-applehomepod-1` → `s-applehomepod`). See the template at the bottom of `classifier.py`.

### Input folder naming

Input folders must follow the pattern:

```
<device-name> POWER|INTERACTION|IDLE <rep>
```

Each folder should contain a single `.pcap` file.
