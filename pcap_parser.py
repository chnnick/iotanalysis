"""
pcap_parser.py — Stage 1-4 of the destination analysis pipeline.

Reads a pcap file and extracts:
  - All destination IPs
  - DNS response mappings (IP → domain)
  - HTTP Host headers (IP → domain)
  - TLS ClientHello SNI fields (IP → domain)
  - SLD (second-level domain) for each destination via tldextract

IMPORTANT: Assumes that the device IP pattern is 172.30.*.3

Returns a list of dicts, one per unique destination IP, with domain resolution
and traffic volume stats.
"""

import socket
from collections import defaultdict

import dpkt
import dpkt.ssl
import tldextract

# Reuse a single extractor instance (caches the Mozilla Public Suffix List)
_extractor = tldextract.TLDExtract(cache_dir=".tld_cache")


def _is_private_ip(ip_str: str) -> bool:
    """Check if an IP is private/reserved (skip LAN traffic)."""
    return (
        ip_str.startswith("10.")
        or ip_str.startswith("192.168.")
        or ip_str.startswith("172.16.")
        or ip_str.startswith("172.17.")
        or ip_str.startswith("172.18.")
        or ip_str.startswith("172.19.")
        or ip_str.startswith("172.2")
        or ip_str.startswith("172.30.")
        or ip_str.startswith("172.31.")
        or ip_str.startswith("127.")
        or ip_str.startswith("224.")  # multicast
        or ip_str == "255.255.255.255"
        or ip_str == "0.0.0.0"
    )


# Assumes that the device IP pattern is 172.30.*.3
def _is_device_ip(ip_str: str) -> bool:
    """Check if an IP matches the device source pattern 172.30.*.3."""
    parts = ip_str.split(".")
    return (
        len(parts) == 4 and parts[0] == "172" and parts[1] == "30" and parts[3] == "3"
    )


def _parse_dns(udp_data: bytes, dns_map: dict):
    """Parse a DNS response and populate dns_map with IP → domain mappings."""
    try:
        dns = dpkt.dns.DNS(udp_data)
        if dns.qr != dpkt.dns.DNS_R:  # Only responses
            return
        # Some DNS implementations leave rr.name blank; the question section
        # always carries the original queried hostname, so use it as a fallback.
        qname = dns.qd[0].name if dns.qd else None
        for rr in dns.an:
            if rr.type == dpkt.dns.DNS_A:
                try:
                    resolved_ip = socket.inet_ntoa(rr.rdata)
                    domain = rr.name or qname
                    if domain:
                        # One IP can legitimately map to multiple names (CDN endpoints
                        # shared across services), so accumulate all names as a set
                        # and pick one deterministically later.
                        dns_map.setdefault(resolved_ip, set()).add(domain)
                except (socket.error, ValueError):
                    pass
    except (dpkt.dpkt.UnpackError, dpkt.dpkt.NeedData):
        pass


def _parse_http_host(tcp_data: bytes) -> str | None:
    """Extract Host header from an HTTP request."""
    try:
        http_req = dpkt.http.Request(tcp_data)
        host = http_req.headers.get("host", "")
        if host:
            return host.split(":")[0]  # Strip port if present
    except (dpkt.dpkt.UnpackError, dpkt.dpkt.NeedData, ValueError):
        pass
    return None


def _parse_tls_sni(tcp_data: bytes) -> str | None:
    """Extract Server Name Indication from a TLS ClientHello."""
    try:
        # 0x16 is the TLS record content type for Handshake. Checking this byte
        # first avoids the overhead of dpkt parsing on non-TLS TCP segments.
        if len(tcp_data) < 6 or tcp_data[0] != 0x16:
            return None

        records, _ = dpkt.ssl.tls_multi_factory(tcp_data)
        for record in records:
            # record.type == 22 is the Handshake content type; data[0] == 1 is
            # the ClientHello message type (the only message that carries SNI).
            if record.type == 22 and len(record.data) > 0 and record.data[0] == 1:
                handshake = dpkt.ssl.TLSHandshake(record.data)
                ch = handshake.data
                if hasattr(ch, "extensions"):
                    for ext_type, ext_data in ch.extensions:
                        if ext_type == 0x00:  # SNI extension (RFC 6066)
                            # Binary layout of the SNI extension data:
                            #   [0:2]  ServerNameList length (2 bytes, big-endian)
                            #   [2]    NameType (0x00 = host_name)
                            #   [3:5]  HostName length (2 bytes, big-endian)
                            #   [5:]   HostName (ASCII string)
                            if len(ext_data) < 5:
                                continue
                            name_len = int.from_bytes(ext_data[3:5], "big")
                            sni = ext_data[5 : 5 + name_len].decode(
                                "ascii", errors="ignore"
                            )
                            if sni:
                                return sni
    except (
        dpkt.dpkt.UnpackError,
        dpkt.dpkt.NeedData,
        dpkt.ssl.SSL3Exception,
        Exception,
    ):
        pass
    return None


def parse_pcap(pcap_path: str) -> list[dict]:
    """
    Parse a single pcap file and return a list of destination records.

    Each record is a dict with keys:
      - ip: destination IP address (str)
      - host: second-level domain (str, or raw IP if unresolved)
      - host_full: full domain name (str, or raw IP)
      - resolution_method: "dns" | "tls_sni" | "http_host" | "unresolved"
      - bytes_total: total bytes in packets to this IP (int)
      - pkts_total: total packet count to this IP (int)
    """
    dns_map = {}  # IP → set of domain names from DNS responses
    http_hosts = {}  # IP → domain from HTTP Host header
    tls_snis = {}  # IP → domain from TLS ClientHello SNI
    ip_traffic = defaultdict(lambda: {"bytes": 0, "pkts": 0})
    device_src_ip = None  # Track the device's 172.30.*.3 source IP

    with open(pcap_path, "rb") as f:
        # Check magic bytes to determine format BEFORE reading
        magic = f.read(4)
        f.seek(0)  # Reset to start

        if magic in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1"):
            # Standard pcap (big-endian or little-endian)
            pcap = dpkt.pcap.Reader(f)
        elif magic == b"\x0a\x0d\x0d\x0a":
            # pcapng format
            pcap = dpkt.pcapng.Reader(f)
        else:
            raise ValueError(
                f"Unrecognized pcap format (magic bytes: {magic.hex()}). "
                f"Try converting with: editcap -F pcap {pcap_path} output.pcap"
            )

        try:
            pcap_iter = iter(pcap)
        except Exception as e:
            raise ValueError(f"Failed to initialize pcap reader: {e}")

        while True:
            try:
                ts, buf = next(pcap_iter)
            except StopIteration:
                break
            except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError) as e:
                # Truncated packet at end of file — stop gracefully
                print(f"  WARNING: Truncated packet encountered, stopping read ({e})")
                break

            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if not isinstance(eth.data, dpkt.ip.IP):
                    continue
                ip_pkt = eth.data
                src_ip = socket.inet_ntoa(ip_pkt.src)
                dst_ip = socket.inet_ntoa(ip_pkt.dst)

                # DNS is parsed before the device-IP filter because responses come
                # FROM the gateway (or upstream resolver), not from the device itself.
                # Filtering by src_ip first would silently discard all DNS mappings.
                if isinstance(ip_pkt.data, dpkt.udp.UDP):
                    udp = ip_pkt.data
                    if udp.sport == 53 or udp.dport == 53:
                        _parse_dns(udp.data, dns_map)

                # --- Only process outbound traffic FROM the device (172.30.*.3) ---
                if not _is_device_ip(src_ip):
                    continue

                # Record the device's source IP
                if device_src_ip is None:
                    device_src_ip = src_ip

                # Skip LAN / broadcast / multicast destinations
                if _is_private_ip(dst_ip):
                    continue

                # --- TCP: HTTP Host + TLS SNI ---
                if isinstance(ip_pkt.data, dpkt.tcp.TCP):
                    tcp = ip_pkt.data
                    if len(tcp.data) > 0:
                        # HTTP Host (typically port 80, but check any port)
                        host = _parse_http_host(tcp.data)
                        if host:
                            http_hosts[dst_ip] = host

                        # TLS SNI (typically port 443, but check any port)
                        sni = _parse_tls_sni(tcp.data)
                        if sni:
                            tls_snis[dst_ip] = sni

                # Track traffic volumes
                ip_traffic[dst_ip]["bytes"] += len(buf)
                ip_traffic[dst_ip]["pkts"] += 1

            except Exception:
                continue

    # --- Build results: resolve each destination IP to its best domain ---
    results = []
    seen_ips = set(ip_traffic.keys())

    # Also include IPs that only appeared in DNS responses to private IPs
    # (the device's gateway might respond with DNS for public IPs)

    for ip_addr in seen_ips:
        domain_full = None
        method = "unresolved"

        # Resolution priority: DNS > TLS SNI > HTTP Host.
        # DNS is ground truth — the device explicitly asked for this mapping.
        # SNI is next because it identifies the intended hostname even for HTTPS.
        # HTTP Host is last: it's plaintext and may lag behind a DNS CNAME chain.
        if ip_addr in dns_map:
            # Multiple names can map to one IP (e.g. via CNAMEs); sort for
            # deterministic output across runs rather than relying on set order.
            domain_full = sorted(dns_map[ip_addr])[0]
            method = "dns"
        elif ip_addr in tls_snis:
            domain_full = tls_snis[ip_addr]
            method = "tls_sni"
        elif ip_addr in http_hosts:
            domain_full = http_hosts[ip_addr]
            method = "http_host"

        # Extract SLD
        if domain_full:
            ext = _extractor(domain_full)
            sld = ext.registered_domain or domain_full
        else:
            sld = ip_addr
            domain_full = ip_addr

        results.append(
            {
                "device_src_ip": device_src_ip or "unknown",
                "ip": ip_addr,
                "host": sld,
                "host_full": domain_full,
                "resolution_method": method,
                "bytes_total": ip_traffic[ip_addr]["bytes"],
                "pkts_total": ip_traffic[ip_addr]["pkts"],
            }
        )

    return results


# ---------------------------------------------------------------------------
# Quick test: run this file directly on a single pcap
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python pcap_parser.py <path_to_pcap>")
        sys.exit(1)

    results = parse_pcap(sys.argv[1])
    if results:
        print(f"\nDevice source IP: {results[0]['device_src_ip']}")
    print(f"Found {len(results)} unique public destination IPs:\n")
    for r in sorted(results, key=lambda x: x["bytes_total"], reverse=True):
        print(
            f"  {r['ip']:>18s}  {r['host']:<40s}  [{r['resolution_method']}]  "
            f"{r['bytes_total']:>8d} bytes  {r['pkts_total']:>5d} pkts"
        )
