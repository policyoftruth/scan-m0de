"""Unit tests for automatic stale-device aging and pruning (Option 1)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from scan_m0de import cli
from scan_m0de.db import RANDOMIZED_MAC_VENDOR, Database


class TestDeviceAging(unittest.TestCase):
    """Verify labeled/noted devices are protected while stale unlabeled devices age out."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "devices.db"
        self.db = Database(self.db_path)
        self.now = datetime.now().astimezone()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _insert_device(
        self,
        mac: str,
        ip: str,
        *,
        vendor: str = "Apple",
        custom_label: str = "",
        notes: str = "",
        is_online: int = 0,
        days_ago: int = 0,
    ) -> None:
        ts = (self.now - timedelta(days=days_ago)).isoformat(timespec="seconds")
        with self.db.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO devices (
                    mac, ip, hostname, custom_label, category, vendor, notes,
                    first_seen, last_seen, is_online, is_new, open_ports
                ) VALUES (?, ?, '', ?, 'Uncategorized', ?, ?, ?, ?, ?, 0, '')
                """,
                (mac, ip, custom_label, vendor, notes, ts, ts, is_online),
            )
            conn.commit()

    def test_labeled_and_noted_devices_are_never_pruned(self) -> None:
        self._insert_device(
            "AA:AA:AA:00:00:01",
            "192.168.1.10",
            custom_label="Guest Printer",
            days_ago=90,
        )
        self._insert_device(
            "AA:AA:AA:00:00:02",
            "192.168.1.11",
            notes="Basement UPS",
            days_ago=120,
        )
        self._insert_device(
            "02:AA:AA:00:00:03",
            "192.168.1.12",
            vendor=RANDOMIZED_MAC_VENDOR,
            custom_label="My iPhone",
            days_ago=60,
        )

        pruned = self.db.prune_stale_devices(stale_days=30, randomized_days=7, now=self.now)
        self.assertEqual(pruned, [])
        self.assertEqual(len(self.db.get_all_devices()), 3)

    def test_unlabeled_stale_and_randomized_macs_are_pruned(self) -> None:
        # Should be pruned: unlabeled standard device offline 35 days (> 30)
        self._insert_device("AA:BB:CC:00:00:01", "192.168.1.20", vendor="Apple", days_ago=35)
        # Should be kept: unlabeled standard device offline 15 days (< 30)
        self._insert_device("AA:BB:CC:00:00:02", "192.168.1.21", vendor="Apple", days_ago=15)
        # Should be pruned: unlabeled randomized MAC offline 10 days (> 7)
        self._insert_device(
            "02:BB:CC:00:00:03",
            "192.168.1.22",
            vendor=RANDOMIZED_MAC_VENDOR,
            days_ago=10,
        )
        # Should be kept: unlabeled randomized MAC offline 3 days (< 7)
        self._insert_device(
            "02:BB:CC:00:00:04",
            "192.168.1.23",
            vendor=RANDOMIZED_MAC_VENDOR,
            days_ago=3,
        )
        # Should be pruned: whitespace-only label/notes treated as unlabeled
        self._insert_device(
            "AA:BB:CC:00:00:05",
            "192.168.1.24",
            custom_label="   ",
            notes="\t",
            days_ago=40,
        )
        # Should be kept: currently online even if timestamp were old
        self._insert_device(
            "AA:BB:CC:00:00:06",
            "192.168.1.25",
            is_online=1,
            days_ago=60,
        )

        pruned = self.db.prune_stale_devices(stale_days=30, randomized_days=7, now=self.now)
        pruned_macs = {d["mac"] for d in pruned}
        self.assertEqual(
            pruned_macs,
            {"AA:BB:CC:00:00:01", "02:BB:CC:00:00:03", "AA:BB:CC:00:00:05"},
        )

        remaining_macs = {d["mac"] for d in self.db.get_all_devices()}
        self.assertEqual(
            remaining_macs,
            {"AA:BB:CC:00:00:02", "02:BB:CC:00:00:04", "AA:BB:CC:00:00:06"},
        )

    def test_sync_scan_results_prunes_and_logs_audit_diffs(self) -> None:
        self._insert_device("AA:BB:CC:00:00:10", "192.168.1.30", vendor="Samsung", days_ago=45)
        self._insert_device(
            "AA:BB:CC:00:00:11",
            "192.168.1.31",
            vendor="Samsung",
            custom_label="Living Room TV",
            days_ago=45,
        )

        summary = self.db.sync_scan_results(
            [
                {
                    "ip": "192.168.1.1",
                    "mac": "11:22:33:44:55:66",
                    "hostname": "Router",
                    "vendor": "Ubiquiti",
                    "category": "Network",
                    "open_ports": "80,443",
                }
            ],
            "192.168.1.0/24",
        )

        self.assertEqual(summary["pruned_count"], 1)
        remaining_macs = {d["mac"] for d in self.db.get_all_devices()}
        self.assertEqual(remaining_macs, {"AA:BB:CC:00:00:11", "11:22:33:44:55:66"})

        diffs = self.db.get_scan_diffs()
        pruned_diffs = [d for d in diffs if d["change_type"] == "PRUNED"]
        self.assertEqual(len(pruned_diffs), 1)
        self.assertEqual(pruned_diffs[0]["mac"], "AA:BB:CC:00:00:10")

    def test_prune_disabled_when_thresholds_are_zero(self) -> None:
        self._insert_device("AA:BB:CC:00:00:20", "192.168.1.40", days_ago=100)
        self._insert_device(
            "02:BB:CC:00:00:21",
            "192.168.1.41",
            vendor=RANDOMIZED_MAC_VENDOR,
            days_ago=100,
        )

        pruned = self.db.prune_stale_devices(stale_days=0, randomized_days=0, now=self.now)
        self.assertEqual(pruned, [])
        self.assertEqual(len(self.db.get_all_devices()), 2)

    def test_cli_rejects_negative_prune_days(self) -> None:
        with (
            mock.patch.object(sys, "argv", ["scan-m0de", "--prune-days", "-5"]),
            self.assertRaises(SystemExit) as cm,
        ):
            cli.main()
        self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
