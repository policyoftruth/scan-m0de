"""Security regression tests for SEC-04 through SEC-08."""

from __future__ import annotations

import io
import os
import stat
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from scan_m0de import db as db_mod
from scan_m0de import discovery, oui, scanner


class _EndlessUDPFloodSocket:
    """Fake UDP socket that endlessly yields packets without ever timing out."""

    def __init__(self, payload: bytes, unique_ips: bool = True) -> None:
        self.payload = payload
        self.unique_ips = unique_ips
        self.recv_count = 0

    def settimeout(self, timeout: float) -> None:
        return

    def setsockopt(self, *args) -> None:
        return

    def sendto(self, *args) -> int:
        return 0

    def recvfrom(self, bufsize: int) -> tuple[bytes, tuple[str, int]]:
        self.recv_count += 1
        if self.unique_ips:
            a = (self.recv_count // 250) % 250 + 1
            b = (self.recv_count % 250) + 1
            ip = f"10.0.{a}.{b}"
        else:
            ip = "10.0.0.1"
        return self.payload, (ip, 1900)

    def close(self) -> None:
        return


class TestSEC04MulticastBounds(unittest.TestCase):
    """SEC-04: Multicast receive loops must terminate under continuous traffic."""

    def test_probe_ssdp_terminates_and_caps_responses(self) -> None:
        fake_sock = _EndlessUDPFloodSocket(b"HTTP/1.1 200 OK\r\nSERVER: Test/1.0\r\n\r\n")
        with mock.patch("scan_m0de.discovery.socket.socket", return_value=fake_sock):
            results = discovery.probe_ssdp(timeout=5.0)
        self.assertLessEqual(len(results), discovery.MAX_MULTICAST_RESPONSES)
        self.assertEqual(len(results), discovery.MAX_MULTICAST_RESPONSES)

    def test_probe_mdns_terminates_under_packet_flood(self) -> None:
        # Minimal valid 12-byte mDNS header with 0 records
        empty_mdns = struct.pack("!HHHHHH", 0, 0x8400, 0, 0, 0, 0)
        fake_sock = _EndlessUDPFloodSocket(empty_mdns, unique_ips=False)
        with mock.patch("scan_m0de.discovery.socket.socket", return_value=fake_sock):
            results = discovery.probe_mdns(timeout=5.0)
        self.assertEqual(results, {})
        self.assertEqual(fake_sock.recv_count, discovery.MAX_MULTICAST_PACKETS)


class TestSEC05NetworkStringSanitization(unittest.TestCase):
    """SEC-05: Strip ANSI/OSC/control/BiDi characters and cap length on untrusted strings."""

    def test_sanitize_network_string_strips_escapes_control_and_bidi(self) -> None:
        raw = "\x1b[31mEvil\x1b[0m \x1b]0;WindowTitle\x07\u202eDevice\x00\x07\r\nName"
        cleaned = discovery.sanitize_network_string(raw)
        self.assertEqual(cleaned, "Evil Device Name")

    def test_sanitize_network_string_enforces_max_len(self) -> None:
        long_str = "A" * 500
        cleaned = discovery.sanitize_network_string(long_str)
        self.assertEqual(len(cleaned), discovery.MAX_NETWORK_STRING_LEN)

    def test_ssdp_xml_sanitizes_fields(self) -> None:
        xml_bytes = (
            "<root><device>"
            "<friendlyName>  Router\u202e\n\tPro  </friendlyName>"
            "<manufacturer>Acme\u200bCorp</manufacturer>"
            "</device></root>"
        ).encode("utf-8")
        parsed = discovery._parse_ssdp_xml(xml_bytes)
        self.assertEqual(parsed["friendly_name"], "Router Pro")
        self.assertEqual(parsed["manufacturer"], "AcmeCorp")

    def test_resolve_hostname_sanitizes_dns_result(self) -> None:
        with mock.patch(
            "scan_m0de.scanner.socket.gethostbyaddr",
            return_value=("\x1b[31mhost.local\x1b[0m\u202e", [], ["192.168.1.5"]),
        ):
            self.assertEqual(scanner.resolve_hostname("192.168.1.5"), "host.local")


class TestSEC06TrustedPathAndPingGuard(unittest.TestCase):
    """SEC-06: Resolve ping/arp from trusted system paths and validate IPv4 in ping_host."""

    def test_resolve_system_binary_ignores_hijacked_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_ping = Path(tmpdir) / "ping"
            fake_ping.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_ping.chmod(0o755)

            hijacked_path = f"{tmpdir}:{os.environ.get('PATH', '')}"
            with mock.patch.dict(os.environ, {"PATH": hijacked_path}):
                resolved = scanner._resolve_system_binary("ping")
            self.assertNotEqual(Path(resolved).resolve(), fake_ping.resolve())
            self.assertTrue(resolved.startswith("/"))

    def test_ping_host_rejects_invalid_ip_and_option_injection(self) -> None:
        with mock.patch("scan_m0de.scanner.subprocess.run") as mock_run:
            self.assertFalse(scanner.ping_host("-c"))
            self.assertFalse(scanner.ping_host("--help"))
            self.assertFalse(scanner.ping_host("192.168.1.1;id"))
            mock_run.assert_not_called()


class TestSEC07OUICacheHardening(unittest.TestCase):
    """SEC-07: Thread-safe OUI download, size cap, validation, and atomic replace."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.cache_dir = Path(self._tmpdir.name) / "scan-m0de"
        self.cache_file = self.cache_dir / "ieee_oui.csv"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _valid_oui_csv(self, count: int) -> bytes:
        lines = ["Registry,Assignment,Organization Name,Organization Address"]
        for i in range(count):
            lines.append(f'MA-L,{i:06X},"Vendor {i}","Address"')
        return ("\n".join(lines) + "\n").encode("utf-8")

    def test_download_rejects_captive_portal_html_and_preserves_cache(self) -> None:
        self.cache_dir.mkdir(parents=True, mode=0o755)
        self.cache_file.write_bytes(b"existing-good-cache")

        html_resp = io.BytesIO(b"<html><body>Captive Portal Login</body></html>")
        with (
            mock.patch.object(oui, "CACHE_DIR", self.cache_dir),
            mock.patch.object(oui, "CACHE_FILE", self.cache_file),
            mock.patch("scan_m0de.oui.urllib.request.urlopen", return_value=html_resp),
        ):
            self.assertFalse(oui._download_ieee_db())

        self.assertEqual(self.cache_file.read_bytes(), b"existing-good-cache")
        self.assertEqual(stat.S_IMODE(self.cache_dir.stat().st_mode), 0o700)
        self.assertEqual(list(self.cache_dir.glob("*.tmp")), [])

    def test_download_rejects_too_few_entries_and_oversized_payload(self) -> None:
        small_csv = self._valid_oui_csv(5)
        with (
            mock.patch.object(oui, "CACHE_DIR", self.cache_dir),
            mock.patch.object(oui, "CACHE_FILE", self.cache_file),
            mock.patch("scan_m0de.oui.urllib.request.urlopen", return_value=io.BytesIO(small_csv)),
        ):
            self.assertFalse(oui._download_ieee_db())
        self.assertFalse(self.cache_file.exists())
        self.assertEqual(list(self.cache_dir.glob("*.tmp")), [])

        oversized = io.BytesIO(b"A" * 200)
        with (
            mock.patch.object(oui, "CACHE_DIR", self.cache_dir),
            mock.patch.object(oui, "CACHE_FILE", self.cache_file),
            mock.patch.object(oui, "MAX_OUI_BYTES", 100),
            mock.patch("scan_m0de.oui.urllib.request.urlopen", return_value=oversized),
        ):
            self.assertFalse(oui._download_ieee_db())

    def test_download_accepts_valid_csv_and_is_thread_safe(self) -> None:
        valid_csv = self._valid_oui_csv(1050)
        download_calls = 0

        def fake_urlopen(req, timeout=30):
            nonlocal download_calls
            download_calls += 1
            return io.BytesIO(valid_csv)

        with (
            mock.patch.object(oui, "CACHE_DIR", self.cache_dir),
            mock.patch.object(oui, "CACHE_FILE", self.cache_file),
            mock.patch.object(oui, "_ieee_db", None),
            mock.patch("scan_m0de.oui.urllib.request.urlopen", side_effect=fake_urlopen),
        ):
            barrier = threading.Barrier(12)
            results: list[int] = []

            def worker():
                barrier.wait()
                results.append(len(oui._get_ieee_db()))

            threads = [threading.Thread(target=worker) for _ in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        self.assertEqual(download_calls, 1)
        self.assertEqual(results, [1050] * 12)
        self.assertTrue(self.cache_file.exists())
        self.assertEqual(stat.S_IMODE(self.cache_dir.stat().st_mode), 0o700)


class TestSEC08DatabaseDirectoryAndMigration(unittest.TestCase):
    """SEC-08: Owner-only DATA_DIR (0700), atomic 0600 creation, and safe migration."""

    def test_data_dir_tightened_to_0700_and_db_created_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            data_dir = Path(tmpdir) / "scan-m0de"
            data_dir.mkdir(mode=0o755)
            os.chmod(data_dir, 0o755)
            db_path = data_dir / "devices.db"

            with (
                mock.patch.object(db_mod, "DATA_DIR", data_dir),
                mock.patch.object(db_mod, "DEFAULT_DB_PATH", db_path),
            ):
                db_mod.Database(db_path)

            self.assertEqual(stat.S_IMODE(data_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)

    def test_copy_file_secure_creates_0600_even_from_0644_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "src.db"
            dst = Path(tmpdir) / "dst.db"
            src.write_bytes(b"sqlite-test-bytes")
            os.chmod(src, 0o644)

            db_mod._copy_file_secure(src, dst)
            self.assertEqual(dst.read_bytes(), b"sqlite-test-bytes")
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)

    def test_is_owned_by_current_user_rejects_symlinks_and_other_uid(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            real_file = Path(tmpdir) / "real.db"
            real_file.write_bytes(b"data")
            symlink = Path(tmpdir) / "link.db"
            symlink.symlink_to(real_file)

            self.assertTrue(db_mod._is_owned_by_current_user(real_file))
            self.assertFalse(db_mod._is_owned_by_current_user(symlink))

            with mock.patch("scan_m0de.db.os.getuid", return_value=os.getuid() + 1):
                self.assertFalse(db_mod._is_owned_by_current_user(real_file))


if __name__ == "__main__":
    unittest.main()
