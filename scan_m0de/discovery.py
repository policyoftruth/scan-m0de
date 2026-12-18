"""Network service discovery engine: mDNS/ZeroConf, UPnP/SSDP, and HTTP title scraping."""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import re
import socket
import ssl
import struct
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

logger = logging.getLogger(__name__)

# Maximum response sizes for untrusted LAN HTTP/XML fetches
MAX_SSDP_XML_BYTES = 65_536
MAX_HTTP_TITLE_BYTES = 4096

# Bounds for multicast discovery receive loops (SEC-04)
MAX_MULTICAST_RESPONSES = 512
MAX_MULTICAST_PACKETS = 2048

# Maximum length for network-sourced metadata strings (SEC-05)
MAX_NETWORK_STRING_LEN = 128

# Strip ANSI CSI, OSC, and 2-byte escape sequences
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]"
)

# Reject XML documents containing DTD or entity declarations (defense against entity expansion DoS)
_XML_DTD_RE = re.compile(rb"<!\s*(?:doctype|entity)\b", re.IGNORECASE)

# SSL context that ignores self-signed certs for direct LAN IP probes (e.g. router web UIs)
_NO_VERIFY_SSL = ssl.create_default_context()
_NO_VERIFY_SSL.check_hostname = False
_NO_VERIFY_SSL.verify_mode = ssl.CERT_NONE


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject all HTTP 3xx redirects to prevent SSRF and TLS-bypass pivoting."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"Redirects disabled ({code})", headers, fp
        )


_SAFE_OPENER = urllib.request.build_opener(_NoRedirectHandler())
_NO_VERIFY_HTTPS_OPENER = urllib.request.build_opener(
    _NoRedirectHandler(),
    urllib.request.HTTPSHandler(context=_NO_VERIFY_SSL),
)


def _read_bounded(resp, max_bytes: int, timeout: float) -> bytes:
    """Read up to max_bytes from an HTTP response without exceeding a wall-clock timeout."""
    deadline = time.monotonic() + timeout
    chunks: list[bytes] = []
    remaining = max_bytes
    while remaining > 0:
        if time.monotonic() >= deadline:
            break
        chunk = resp.read(min(remaining, 4096))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _is_safe_ssdp_location(loc: str, expected_ip: str) -> bool:
    """Validate that an SSDP LOCATION URL points strictly to the responding private LAN IP."""
    try:
        parsed = urllib.parse.urlparse(loc)
        if parsed.scheme not in ("http", "https"):
            return False
        if not parsed.hostname or parsed.hostname != expected_ip:
            return False
        ip_obj = ipaddress.IPv4Address(expected_ip)
        if (
            not ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            return False
        # Validate explicit port range if present
        _ = parsed.port
        return True
    except ValueError:
        return False


def sanitize_network_string(value: str, max_len: int = MAX_NETWORK_STRING_LEN) -> str:
    """Strip ANSI escape sequences, control/BiDi chars, and cap length on untrusted LAN strings."""
    if not value:
        return ""
    no_ansi = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = "".join(
        " " if ch in ("\t", "\n", "\r") else ch
        for ch in no_ansi
        if ch in ("\t", "\n", "\r") or unicodedata.category(ch) not in ("Cc", "Cf")
    )
    return " ".join(cleaned.split()).strip()[:max_len]


def _parse_ssdp_xml(raw_xml: bytes) -> dict[str, str]:
    """Parse UPnP device description XML after rejecting DTD/entity declarations."""
    if not raw_xml or _XML_DTD_RE.search(raw_xml):
        return {}
    dev_info: dict[str, str] = {}
    xml_root = ET.fromstring(raw_xml)
    key_map = {
        "friendlyName": "friendly_name",
        "modelName": "model_name",
        "modelNumber": "model_number",
        "manufacturer": "manufacturer",
    }
    for elem in xml_root.iter():
        tag = elem.tag.split("}")[-1]
        if tag in key_map and elem.text:
            cleaned_val = sanitize_network_string(elem.text)
            if cleaned_val:
                key = key_map[tag]
                if key not in dev_info:
                    dev_info[key] = cleaned_val
    return dev_info


class _TitleParser(HTMLParser):
    """Extract text from the first HTML <title> element without regex backtracking."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._done = False
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if not self._done and tag.lower() == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if self._in_title and tag.lower() == "title":
            self._in_title = False
            self._done = True

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._parts.append(data)

    @property
    def title(self) -> str:
        return " ".join("".join(self._parts).split()).strip()


# ---------------------------------------------------------------------------
# 1. UPnP / SSDP Multicast Probe (UDP 1900 -> 239.255.255.250)
# ---------------------------------------------------------------------------


def probe_ssdp(timeout: float = 1.2) -> dict[str, dict[str, str]]:
    """Broadcast an SSDP M-SEARCH packet to discover UPnP devices on the LAN.

    Returns a dict mapping IP -> {
        'friendly_name': ...,
        'model_name': ...,
        'manufacturer': ...,
        'model_number': ...,
        'server': ...
    }
    """
    search_msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    with contextlib.suppress(OSError):
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)

    raw_responses: dict[str, dict[str, str]] = {}

    try:
        sock.sendto(search_msg.encode("utf-8"), ("239.255.255.250", 1900))
        deadline = time.monotonic() + timeout
        packets_seen = 0
        while packets_seen < MAX_MULTICAST_PACKETS and len(raw_responses) < MAX_MULTICAST_RESPONSES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(2048)
                packets_seen += 1
                ip = addr[0]
                if ip not in raw_responses:
                    text = data.decode("utf-8", errors="ignore")
                    loc_match = re.search(r"LOCATION:\s*(\S+)", text, re.IGNORECASE)
                    server_match = re.search(r"SERVER:\s*([^\r\n]+)", text, re.IGNORECASE)
                    raw_responses[ip] = {
                        "location": loc_match.group(1).strip() if loc_match else "",
                        "server": (
                            sanitize_network_string(server_match.group(1)) if server_match else ""
                        ),
                    }
            except socket.timeout:
                break
    except OSError as e:
        logger.debug("SSDP multicast query failed: %s", e)
    finally:
        sock.close()

    # Resolve XML device descriptions from responding locations
    results: dict[str, dict[str, str]] = {}
    for ip, info in raw_responses.items():
        dev_info: dict[str, str] = {}
        if info.get("server"):
            dev_info["server"] = info["server"]

        loc = info.get("location")
        if loc and _is_safe_ssdp_location(loc, ip):
            try:
                req = urllib.request.Request(loc, headers={"User-Agent": "scan-m0de/0.1"})
                with _SAFE_OPENER.open(req, timeout=0.8) as resp:
                    raw_xml = _read_bounded(resp, MAX_SSDP_XML_BYTES, timeout=0.8)
                    dev_info.update(_parse_ssdp_xml(raw_xml))
            except (OSError, urllib.error.URLError, ET.ParseError, TimeoutError):
                pass

        if dev_info:
            results[ip] = dev_info

    return results


# ---------------------------------------------------------------------------
# 2. mDNS / Bonjour (ZeroConf) Multicast Probe (UDP 5353 -> 224.0.0.251)
# ---------------------------------------------------------------------------


def _decode_dns_labels(data: bytes, offset: int) -> tuple[str, int]:
    """Decode DNS wire-format labels with pointer compression support."""
    labels: list[str] = []
    visited: set[int] = set()
    orig_offset = offset
    jumped = False

    while offset < len(data):
        if offset in visited:
            break
        visited.add(offset)

        length = data[offset]
        if length == 0:
            offset += 1
            break
        elif (length & 0xC0) == 0xC0:
            # Pointer compression
            if offset + 1 >= len(data):
                break
            pointer = struct.unpack("!H", data[offset : offset + 2])[0] & 0x3FFF
            if not jumped:
                orig_offset = offset + 2
                jumped = True
            offset = pointer
        else:
            offset += 1
            if offset + length <= len(data):
                labels.append(data[offset : offset + length].decode("utf-8", errors="ignore"))
            offset += length

    return ".".join(labels), (orig_offset if jumped else offset)


def _parse_mdns_response(data: bytes) -> dict[str, str]:
    """Parse an mDNS response packet, extracting friendly names and models."""
    if len(data) < 12:
        return {}

    info: dict[str, str] = {}
    try:
        header = struct.unpack("!HHHHHH", data[:12])
        qdcount, ancount, nscount, arcount = header[2], header[3], header[4], header[5]
        total_records = ancount + nscount + arcount

        offset = 12
        # Skip questions
        for _ in range(qdcount):
            _, offset = _decode_dns_labels(data, offset)
            offset += 4  # qtype + qclass

        # Parse resource records
        for _ in range(total_records):
            if offset >= len(data):
                break
            _rname, offset = _decode_dns_labels(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
            offset += 10
            rdata_end = offset + rdlength

            if rtype == 12:  # PTR record
                target, _ = _decode_dns_labels(data, offset)
                instance = sanitize_network_string(target.split("._")[0])
                if instance and not instance.startswith("_"):
                    info["instance_name"] = instance

            elif rtype == 16:  # TXT record
                txt_data = data[offset:rdata_end]
                pos = 0
                while pos < len(txt_data):
                    tlen = txt_data[pos]
                    if pos + 1 + tlen <= len(txt_data):
                        entry = txt_data[pos + 1 : pos + 1 + tlen].decode("utf-8", errors="ignore")
                        entry_lower = entry.lower()
                        # Google Cast / AirPlay friendly name: fn=...
                        if entry_lower.startswith("fn="):
                            cleaned = sanitize_network_string(entry[3:])
                            if cleaned:
                                info["friendly_name"] = cleaned
                        # Model name: md=... or model=...
                        elif entry_lower.startswith("md="):
                            cleaned = sanitize_network_string(entry[3:])
                            if cleaned:
                                info["model_name"] = cleaned
                        elif entry_lower.startswith("model="):
                            cleaned = sanitize_network_string(entry[6:])
                            if cleaned:
                                info["model_name"] = cleaned
                        elif entry_lower.startswith("name="):
                            cleaned = sanitize_network_string(entry[5:])
                            if cleaned:
                                info["friendly_name"] = cleaned
                    pos += 1 + tlen

            offset = rdata_end
    except (struct.error, IndexError):
        pass

    return info


def probe_mdns(timeout: float = 1.2) -> dict[str, dict[str, str]]:
    """Broadcast mDNS queries for common smart home, media, and printer service types.

    Returns a dict mapping IP -> {
        'friendly_name': ...,
        'model_name': ...,
        'instance_name': ...
    }
    """
    services = [
        "_googlecast._tcp.local",
        "_airplay._tcp.local",
        "_spotify-connect._tcp.local",
        "_ipp._tcp.local",
        "_printer._tcp.local",
        "_http._tcp.local",
        "_companion-link._tcp.local",
        "_smb._tcp.local",
        "_device-info._tcp.local",
    ]

    def build_query(name: str) -> bytes:
        header = struct.pack("!HHHHHH", 0x1234, 0x0000, 1, 0, 0, 0)
        qname = b""
        for part in name.split("."):
            qname += struct.pack("B", len(part)) + part.encode("utf-8")
        qname += b"\x00"
        return header + qname + struct.pack("!HH", 12, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    with contextlib.suppress(OSError):
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)

    devices: dict[str, dict[str, str]] = {}

    try:
        for svc in services:
            with contextlib.suppress(OSError):
                sock.sendto(build_query(svc), ("224.0.0.251", 5353))

        deadline = time.monotonic() + timeout
        packets_seen = 0
        while packets_seen < MAX_MULTICAST_PACKETS:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(4096)
                packets_seen += 1
                ip = addr[0]
                if ip not in devices and len(devices) >= MAX_MULTICAST_RESPONSES:
                    continue
                parsed = _parse_mdns_response(data)
                if parsed:
                    if ip not in devices:
                        devices[ip] = {}
                    # Update fields, preserving best friendly name
                    for k, v in parsed.items():
                        if v and (k not in devices[ip] or len(v) > len(devices[ip][k])):
                            devices[ip][k] = v
            except socket.timeout:
                break
    except OSError as e:
        logger.debug("mDNS query failed: %s", e)
    finally:
        sock.close()

    return devices


# ---------------------------------------------------------------------------
# 3. Lightweight HTTP/HTTPS <title> Scraper
# ---------------------------------------------------------------------------


def fetch_http_title(ip: str, open_ports: list[int], timeout: float = 0.6) -> str:
    """If ports 80, 8080, or 443 are open, quickly grab the HTML <title> tag.

    Redirects are disabled to prevent SSRF or TLS-bypass pivoting to other hosts.
    Returns the stripped title string, or empty string if not found.
    """
    try:
        validated_ip = str(ipaddress.IPv4Address(ip))
    except ValueError:
        return ""

    web_candidates = []
    if 80 in open_ports:
        web_candidates.append(("http", 80))
    if 8080 in open_ports:
        web_candidates.append(("http", 8080))
    if 443 in open_ports:
        web_candidates.append(("https", 443))

    for proto, port in web_candidates:
        url = f"{proto}://{validated_ip}:{port}/"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "scan-m0de/0.1"})
            opener = _NO_VERIFY_HTTPS_OPENER if proto == "https" else _SAFE_OPENER
            with opener.open(req, timeout=timeout) as resp:
                raw_html = _read_bounded(resp, MAX_HTTP_TITLE_BYTES, timeout=timeout)
                chunk = raw_html.decode("utf-8", errors="ignore")
                parser = _TitleParser()
                parser.feed(chunk)
                parser.close()
                title = sanitize_network_string(parser.title)
                # Filter out useless generic titles
                if title and title.lower() not in (
                    "index of /",
                    "404 not found",
                    "error",
                    "untitled",
                    "loading...",
                ):
                    return title
        except (OSError, urllib.error.URLError, TimeoutError):
            pass

    return ""


# ---------------------------------------------------------------------------
# 4. Device Category Heuristic
# ---------------------------------------------------------------------------


def infer_device_category(
    vendor: str,
    hostname: str,
    open_ports: list[int],
    model: str = "",
) -> str:
    """Infer device category based on vendor, detected hostname, model, and open ports."""
    combined = f"{vendor} {hostname} {model}".lower()

    # Network Hardware (Routers, Switches, Gateways)
    network_keywords = (
        "router",
        "gateway",
        "access point",
        "switch",
        "ubiquiti",
        "unifi",
        "tp-link",
        "netgear",
        "asus",
        "cisco",
        "mikrotik",
        "eero",
        "synology router",
        "miniupnp",
    )
    if any(kw in combined for kw in network_keywords):
        return "Network"

    # Printers & Imaging
    printer_keywords = (
        "printer",
        "print",
        "brother",
        "hp laser",
        "epson",
        "canon",
        "xerox",
        "kyocera",
        "ricoh",
        "deskjet",
        "laserjet",
        "mfc-",
        "ipp",
    )
    if (
        any(kw in combined for kw in printer_keywords)
        or 515 in open_ports
        or 631 in open_ports
        or 9100 in open_ports
    ):
        return "Printer"

    # Gaming Consoles
    gaming_keywords = (
        "nintendo",
        "switch",
        "playstation",
        "xbox",
        "steam deck",
        "steamdeck",
        "sony interactive",
    )
    if any(kw in combined for kw in gaming_keywords):
        return "Gaming"

    # Smart Home / Streaming / Media / IoT
    smart_home_keywords = (
        "nest",
        "chromecast",
        "cast",
        "google",
        "hub",
        "mini",
        "roku",
        "apple tv",
        "appletv",
        "homepod",
        "echo",
        "alexa",
        "dot",
        "sonos",
        "hue",
        "espressif",
        "esp32",
        "esp8266",
        "smart",
        "tv",
        "speaker",
        "bulb",
        "tuya",
        "shelly",
        "wemo",
        "camera",
        "hisense",
    )
    if any(kw in combined for kw in smart_home_keywords):
        return "Smart Home"

    # Servers & Storage / NAS
    server_keywords = (
        "nas",
        "synology",
        "qnap",
        "truenas",
        "unraid",
        "proxmox",
        "pve",
        "server",
        "storage",
        "plex",
        "pi-hole",
        "pihole",
        "docker",
        "omv",
    )
    if any(kw in combined for kw in server_keywords):
        return "Server"

    # Workstations / PCs
    workstation_keywords = (
        "macmini",
        "macpro",
        "imac",
        "desktop",
        "workstation",
        "thinkcentre",
        "optiplex",
    )
    if any(kw in combined for kw in workstation_keywords):
        return "Workstation"

    # Laptops & Mobile
    mobile_keywords = (
        "iphone",
        "ipad",
        "android",
        "galaxy",
        "pixel",
        "macbook",
        "laptop",
        "thinkpad",
        "mac1",
        "phone",
    )
    if any(kw in combined for kw in mobile_keywords):
        return "Mobile"

    return "Uncategorized"
