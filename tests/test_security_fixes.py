"""Security regression tests for SEC-01, SEC-02, and SEC-03."""

from __future__ import annotations

import csv
import http.server
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import ClassVar
from unittest import mock

from scan_m0de import cli, discovery
from scan_m0de.db import Database


class _TestHTTPHandler(http.server.BaseHTTPRequestHandler):
    """Minimal local HTTP handler for testing redirects, titles, and bounded reads."""

    hits: ClassVar[list[str]] = []

    def log_message(self, format: str, *args) -> None:
        return

    def do_GET(self) -> None:
        self.__class__.hits.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/secret")
            self.end_headers()
        elif self.path == "/secret":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><head><title>Secret Internal Service</title></head></html>")
        elif self.path == "/title":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b"<html><head><title>  Router &amp; Gateway  </title></head><body>Hi</body></html>"
            )
        elif self.path == "/large":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            self.wfile.write(b"A" * 100_000)
        else:
            self.send_response(404)
            self.end_headers()


class TestSEC01SSDPValidation(unittest.TestCase):
    """SEC-01: SSRF validation, redirect blocking, bounded reads, and XML DTD rejection."""

    def test_safe_ssdp_location_allows_matching_private_lan_ip(self) -> None:
        self.assertTrue(
            discovery._is_safe_ssdp_location("http://192.168.1.1:1900/desc.xml", "192.168.1.1")
        )
        self.assertTrue(
            discovery._is_safe_ssdp_location("https://10.0.0.42/upnp/root.xml", "10.0.0.42")
        )
        self.assertTrue(
            discovery._is_safe_ssdp_location("http://172.16.5.10:49152/dev.xml", "172.16.5.10")
        )

    def test_safe_ssdp_location_blocks_ssrf_targets(self) -> None:
        # Mismatched host
        self.assertFalse(
            discovery._is_safe_ssdp_location("http://192.168.1.2/desc.xml", "192.168.1.1")
        )
        # Loopback
        self.assertFalse(
            discovery._is_safe_ssdp_location("http://127.0.0.1:8080/admin", "127.0.0.1")
        )
        self.assertFalse(
            discovery._is_safe_ssdp_location("http://127.0.0.1:8080/admin", "192.168.1.1")
        )
        # Cloud metadata / link-local
        self.assertFalse(
            discovery._is_safe_ssdp_location(
                "http://169.254.169.254/latest/meta-data/", "169.254.169.254"
            )
        )
        # Public / external hosts and userinfo tricks
        self.assertFalse(discovery._is_safe_ssdp_location("http://8.8.8.8/desc.xml", "8.8.8.8"))
        self.assertFalse(
            discovery._is_safe_ssdp_location("http://example.com/desc.xml", "192.168.1.1")
        )
        self.assertFalse(
            discovery._is_safe_ssdp_location(
                "http://192.168.1.1@example.com/desc.xml", "192.168.1.1"
            )
        )
        # Disallowed schemes & invalid port
        self.assertFalse(discovery._is_safe_ssdp_location("file:///etc/passwd", "192.168.1.1"))
        self.assertFalse(
            discovery._is_safe_ssdp_location("ftp://192.168.1.1/desc.xml", "192.168.1.1")
        )
        self.assertFalse(
            discovery._is_safe_ssdp_location("http://192.168.1.1:99999/desc.xml", "192.168.1.1")
        )

    def test_parse_ssdp_xml_valid(self) -> None:
        xml_bytes = (
            b'<?xml version="1.0"?>'
            b'<root xmlns="urn:schemas-upnp-org:device-1-0">'
            b"<device>"
            b"<friendlyName>Living Room Router</friendlyName>"
            b"<manufacturer>Ubiquiti</manufacturer>"
            b"<modelName>UDM Pro</modelName>"
            b"<modelNumber>UDM-PRO</modelNumber>"
            b"</device>"
            b"</root>"
        )
        parsed = discovery._parse_ssdp_xml(xml_bytes)
        self.assertEqual(parsed["friendly_name"], "Living Room Router")
        self.assertEqual(parsed["manufacturer"], "Ubiquiti")
        self.assertEqual(parsed["model_name"], "UDM Pro")
        self.assertEqual(parsed["model_number"], "UDM-PRO")

    def test_parse_ssdp_xml_rejects_doctype_and_entity(self) -> None:
        dtd_xml = (
            b'<?xml version="1.0"?>'
            b'<!DOCTYPE foo [<!ENTITY x "bar">]>'
            b"<root><device><friendlyName>&x;</friendlyName></device></root>"
        )
        self.assertEqual(discovery._parse_ssdp_xml(dtd_xml), {})

        lower_dtd = b"<!doctype html><root><friendlyName>Test</friendlyName></root>"
        self.assertEqual(discovery._parse_ssdp_xml(lower_dtd), {})

    def test_read_bounded_caps_response_size(self) -> None:
        stream = io.BytesIO(b"X" * 200_000)
        data = discovery._read_bounded(stream, discovery.MAX_SSDP_XML_BYTES, timeout=2.0)
        self.assertEqual(len(data), discovery.MAX_SSDP_XML_BYTES)


class TestSEC03HTTPTitleAndRedirects(unittest.TestCase):
    """SEC-03: Redirect blocking, HTMLParser title extraction, and bounded reads."""

    server: http.server.HTTPServer
    thread: threading.Thread
    port: int

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _TestHTTPHandler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _TestHTTPHandler.hits.clear()

    def test_safe_opener_blocks_redirects(self) -> None:
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/redirect")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            discovery._SAFE_OPENER.open(req, timeout=2.0)
        self.assertEqual(ctx.exception.code, 302)
        self.assertEqual(_TestHTTPHandler.hits, ["/redirect"])
        self.assertNotIn("/secret", _TestHTTPHandler.hits)

    def test_safe_opener_bounded_read_over_http(self) -> None:
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/large")
        with discovery._SAFE_OPENER.open(req, timeout=2.0) as resp:
            data = discovery._read_bounded(resp, discovery.MAX_HTTP_TITLE_BYTES, timeout=2.0)
        self.assertEqual(len(data), discovery.MAX_HTTP_TITLE_BYTES)

    def test_title_parser_decodes_entities_and_normalizes_whitespace(self) -> None:
        parser = discovery._TitleParser()
        parser.feed("<html><head><TITLE>  My &amp; Router &#39;UI&#39;\n</TITLE></head></html>")
        parser.close()
        self.assertEqual(parser.title, "My & Router 'UI'")

    def test_fetch_http_title_rejects_invalid_ip(self) -> None:
        self.assertEqual(discovery.fetch_http_title("not-an-ip", [80]), "")
        self.assertEqual(discovery.fetch_http_title("127.0.0.1@evil.com", [80]), "")

    def test_fetch_http_title_reads_direct_title_and_ignores_redirect(self) -> None:
        # Direct 200 OK page
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/title")
        with discovery._SAFE_OPENER.open(req, timeout=2.0) as resp:
            raw = discovery._read_bounded(resp, discovery.MAX_HTTP_TITLE_BYTES, timeout=2.0)
        parser = discovery._TitleParser()
        parser.feed(raw.decode("utf-8", errors="ignore"))
        parser.close()
        self.assertEqual(parser.title, "Router & Gateway")

        # Verify fetch_http_title does not follow redirects when hitting our local server
        orig_open = discovery._SAFE_OPENER.open

        def _redirect_open(req_obj, timeout=None):
            redirect_req = urllib.request.Request(f"http://127.0.0.1:{self.port}/redirect")
            return orig_open(redirect_req, timeout=timeout)

        _TestHTTPHandler.hits.clear()
        with mock.patch.object(discovery._SAFE_OPENER, "open", side_effect=_redirect_open):
            title = discovery.fetch_http_title("127.0.0.1", [80], timeout=2.0)
        self.assertEqual(title, "")
        self.assertEqual(_TestHTTPHandler.hits, ["/redirect"])


class TestSEC02CSVAndExportPermissions(unittest.TestCase):
    """SEC-02: CSV formula injection neutralization and 0600 export permissions."""

    def test_sanitize_csv_cell_neutralizes_formula_triggers(self) -> None:
        for payload in (
            "=1+1",
            "+1+1",
            "-1+1",
            "@SUM(1,2)",
            "\t=1+1",
            "\r=1+1",
            "  =1+1",
            "  +cmd",
        ):
            sanitized = cli.sanitize_csv_cell(payload)
            self.assertTrue(
                sanitized.startswith("'"),
                f"Expected leading quote for {payload!r}, got {sanitized!r}",
            )

    def test_sanitize_csv_cell_preserves_safe_values(self) -> None:
        self.assertEqual(cli.sanitize_csv_cell("Kitchen Nest Hub"), "Kitchen Nest Hub")
        self.assertEqual(cli.sanitize_csv_cell("192.168.1.10"), "192.168.1.10")
        self.assertEqual(cli.sanitize_csv_cell(""), "")
        self.assertEqual(cli.sanitize_csv_cell(1), 1)
        self.assertIsNone(cli.sanitize_csv_cell(None))

    def test_cli_exports_sanitized_csv_and_enforces_0600_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            db_path = tmp_path / "test.db"
            csv_path = tmp_path / "export.csv"
            json_path = tmp_path / "export.json"

            # Pre-create with permissive 0644 to verify overwrite tightens permissions to 0600
            csv_path.write_text("old", encoding="utf-8")
            os.chmod(csv_path, 0o644)
            json_path.write_text("old", encoding="utf-8")
            os.chmod(json_path, 0o644)

            db = Database(db_path)
            db.sync_scan_results(
                [
                    {
                        "ip": "192.168.1.50",
                        "mac": "AA:BB:CC:DD:EE:FF",
                        "hostname": "=SUM(A1:A2)",
                        "vendor": "@UntrustedVendor",
                        "category": "Uncategorized",
                        "open_ports": "80",
                    }
                ],
                "192.168.1.0/24",
            )

            # Export CSV
            with (
                mock.patch.object(
                    sys, "argv", ["scan-m0de", "--db", str(db_path), "--export-csv", str(csv_path)]
                ),
                self.assertRaises(SystemExit) as cm_csv,
            ):
                cli.main()
            self.assertEqual(cm_csv.exception.code, 0)

            csv_mode = stat.S_IMODE(csv_path.stat().st_mode)
            self.assertEqual(csv_mode, 0o600)

            with open(csv_path, encoding="utf-8", newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["hostname"], "'=SUM(A1:A2)")
            self.assertEqual(rows[0]["vendor"], "'@UntrustedVendor")
            self.assertEqual(rows[0]["ip"], "192.168.1.50")

            # Export JSON
            with (
                mock.patch.object(
                    sys,
                    "argv",
                    ["scan-m0de", "--db", str(db_path), "--export-json", str(json_path)],
                ),
                self.assertRaises(SystemExit) as cm_json,
            ):
                cli.main()
            self.assertEqual(cm_json.exception.code, 0)

            json_mode = stat.S_IMODE(json_path.stat().st_mode)
            self.assertEqual(json_mode, 0o600)

            exported_json = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(len(exported_json), 1)
            self.assertEqual(exported_json[0]["mac"], "AA:BB:CC:DD:EE:FF")


if __name__ == "__main__":
    unittest.main()
