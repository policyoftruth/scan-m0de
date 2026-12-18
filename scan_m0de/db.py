"""SQLite Database storage manager for device cataloging and diff tracking."""

from __future__ import annotations

import contextlib
import ipaddress
import os
import shutil
import sqlite3
import stat
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

DATA_DIR = Path.home() / ".local" / "share" / "scan-m0de"
DEFAULT_DB_PATH = DATA_DIR / "devices.db"

# Default auto-pruning thresholds for unlabeled offline devices (0 disables pruning)
DEFAULT_PRUNE_DAYS = 30
DEFAULT_RANDOMIZED_PRUNE_DAYS = 7
RANDOMIZED_MAC_VENDOR = "Private/Randomized MAC"


def _ensure_secure_dir(path: Path) -> None:
    """Create directory if missing and enforce owner-only (0700) permissions (SEC-08)."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        current = path.stat().st_mode
        if current & (stat.S_IRWXG | stat.S_IRWXO):
            path.chmod(0o700)


def _is_owned_by_current_user(path: Path) -> bool:
    """Return True if path is a regular non-symlink file owned by the current user."""
    if path.is_symlink() or not path.is_file():
        return False
    if hasattr(os, "getuid"):
        try:
            return path.stat().st_uid == os.getuid()
        except OSError:
            return False
    return True


def _copy_file_secure(src: Path, dst: Path) -> None:
    """Copy src to dst creating dst atomically with owner-only (0600) permissions."""
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with contextlib.suppress(AttributeError, OSError):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as dst_f, open(src, "rb") as src_f:
            shutil.copyfileobj(src_f, dst_f)
    except Exception:
        with contextlib.suppress(OSError):
            dst.unlink(missing_ok=True)
        raise


def resolve_db_path(custom_path: Path | None = None) -> Path:
    """Resolve database path: explicit arg -> existing local DB -> persistent global storage."""
    if custom_path:
        return Path(custom_path).expanduser().resolve()

    local_db = Path("devices.db")
    global_db = DEFAULT_DB_PATH

    # If global DB doesn't exist yet, migrate a user-owned local devices.db securely
    if not global_db.exists() and _is_owned_by_current_user(local_db):
        try:
            _ensure_secure_dir(DATA_DIR)
            _copy_file_secure(local_db, global_db)
        except OSError:
            return local_db.resolve()

    return global_db


class Database:
    def __init__(self, db_path: Path | None = None):
        self.db_path = resolve_db_path(db_path)
        self._ensure_secure_file()
        self._init_db()

    def _ensure_secure_file(self):
        """Create the database file with restrictive permissions (owner-only) if it doesn't exist."""
        db_file = Path(self.db_path)
        if db_file.parent == DATA_DIR or db_file.parent.resolve() == DATA_DIR.resolve():
            _ensure_secure_dir(db_file.parent)
        else:
            db_file.parent.mkdir(parents=True, exist_ok=True)

        if not db_file.exists():
            fd = os.open(db_file, os.O_WRONLY | os.O_CREAT, 0o600)
            try:
                with contextlib.suppress(AttributeError, OSError):
                    os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        else:
            # Tighten permissions on existing files
            with contextlib.suppress(OSError):
                current = db_file.stat().st_mode
                if current & (stat.S_IRGRP | stat.S_IWGRP | stat.S_IROTH | stat.S_IWOTH):
                    db_file.chmod(0o600)

    def get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            # Devices catalog table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    hostname TEXT,
                    custom_label TEXT DEFAULT '',
                    category TEXT DEFAULT 'Uncategorized',
                    vendor TEXT DEFAULT 'Unknown',
                    notes TEXT DEFAULT '',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    is_online INTEGER DEFAULT 1,
                    is_new INTEGER DEFAULT 0,
                    open_ports TEXT DEFAULT ''
                )
            """)

            # Scan history table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    subnet TEXT NOT NULL,
                    devices_found INTEGER DEFAULT 0,
                    new_devices_count INTEGER DEFAULT 0
                )
            """)

            # Scan diffs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_diffs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    mac TEXT NOT NULL,
                    change_type TEXT NOT NULL,
                    details TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(id)
                )
            """)
            conn.commit()

    def _parse_timestamp(self, raw_ts: str) -> datetime | None:
        """Parse an ISO-8601 timestamp string into a datetime object, or None if invalid."""
        if not raw_ts:
            return None
        try:
            return datetime.fromisoformat(raw_ts)
        except ValueError:
            return None

    def _prune_stale_in_cursor(
        self,
        cursor: sqlite3.Cursor,
        *,
        stale_days: int = DEFAULT_PRUNE_DAYS,
        randomized_days: int = DEFAULT_RANDOMIZED_PRUNE_DAYS,
        scan_id: int | None = None,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Delete stale unlabeled offline devices using an existing DB cursor.

        Devices with a non-empty `custom_label` or `notes`, or currently online,
        are always protected and never auto-pruned.
        """
        if stale_days <= 0 and randomized_days <= 0:
            return []

        now_dt = now if now is not None else datetime.now().astimezone()
        now_iso = now_dt.isoformat(timespec="seconds")

        cursor.execute(
            """
            SELECT mac, ip, vendor, custom_label, notes, last_seen
            FROM devices
            WHERE is_online = 0
            """
        )
        candidates = [dict(row) for row in cursor.fetchall()]

        pruned: list[dict[str, Any]] = []
        for dev in candidates:
            if (dev.get("custom_label") or "").strip() or (dev.get("notes") or "").strip():
                continue

            last_seen_dt = self._parse_timestamp(dev.get("last_seen", ""))
            if last_seen_dt is None:
                continue

            # Align timezone awareness if legacy naive timestamps exist
            ref_now = now_dt if last_seen_dt.tzinfo is not None else now_dt.replace(tzinfo=None)
            age = ref_now - last_seen_dt

            is_randomized = dev.get("vendor") == RANDOMIZED_MAC_VENDOR
            if is_randomized and randomized_days > 0:
                threshold_days = randomized_days
            elif stale_days > 0:
                threshold_days = stale_days
            else:
                continue

            if age >= timedelta(days=threshold_days):
                pruned.append(dev)

        if not pruned:
            return []

        cursor.executemany(
            "DELETE FROM devices WHERE mac = ?",
            [(dev["mac"],) for dev in pruned],
        )

        if scan_id is not None:
            prune_diffs = [
                (
                    scan_id,
                    dev["mac"],
                    "PRUNED",
                    f"Auto-pruned stale unlabeled device (was at {dev['ip']}, last seen {dev['last_seen']})",
                    now_iso,
                )
                for dev in pruned
            ]
            cursor.executemany(
                "INSERT INTO scan_diffs (scan_id, mac, change_type, details, timestamp) VALUES (?, ?, ?, ?, ?)",
                prune_diffs,
            )

        return pruned

    def prune_stale_devices(
        self,
        stale_days: int = DEFAULT_PRUNE_DAYS,
        randomized_days: int = DEFAULT_RANDOMIZED_PRUNE_DAYS,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Prune unlabeled offline devices older than the configured day thresholds."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            pruned = self._prune_stale_in_cursor(
                cursor,
                stale_days=stale_days,
                randomized_days=randomized_days,
                scan_id=None,
                now=now,
            )
            conn.commit()
            return pruned

    def sync_scan_results(
        self,
        discovered_devices: list[dict[str, Any]],
        subnet: str,
        *,
        prune_days: int = DEFAULT_PRUNE_DAYS,
        randomized_prune_days: int = DEFAULT_RANDOMIZED_PRUNE_DAYS,
    ) -> dict[str, Any]:
        """
        Synchronize scan results with catalog database.
        Calculates diffs: NEW devices, JOINED (went offline->online), LEFT (went online->offline),
        IP changes, and auto-prunes stale unlabeled offline devices.
        """
        now_dt = datetime.now().astimezone()
        now = now_dt.isoformat(timespec="seconds")

        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Create scan record
            cursor.execute(
                "INSERT INTO scans (timestamp, subnet, devices_found, new_devices_count) VALUES (?, ?, ?, 0)",
                (now, subnet, len(discovered_devices)),
            )
            scan_id = cursor.lastrowid

            # Get current catalog state
            cursor.execute(
                "SELECT mac, ip, hostname, custom_label, category, vendor, is_online, first_seen FROM devices"
            )
            catalog = {row["mac"]: dict(row) for row in cursor.fetchall()}

            discovered_macs = {dev["mac"].upper(): dev for dev in discovered_devices}

            new_devices = []
            diffs = []

            # Mark all existing devices as offline initially for this sync pass
            cursor.execute("UPDATE devices SET is_online = 0, is_new = 0")

            # Process discovered devices
            for mac, dev in discovered_macs.items():
                ip = dev.get("ip", "")
                hostname = dev.get("hostname", "")
                category = dev.get("category", "Uncategorized")
                vendor = dev.get("vendor", "Unknown")
                open_ports = dev.get("open_ports", "")

                if mac not in catalog:
                    # New Device!
                    cursor.execute(
                        """
                        INSERT INTO devices (
                            mac, ip, hostname, custom_label, category, vendor, notes,
                            first_seen, last_seen, is_online, is_new, open_ports
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?)
                    """,
                        (
                            mac,
                            ip,
                            hostname,
                            "",
                            category,
                            vendor,
                            "",
                            now,
                            now,
                            open_ports,
                        ),
                    )

                    new_devices.append(mac)
                    diffs.append(
                        (
                            scan_id,
                            mac,
                            "NEW",
                            f"Discovered new device at {ip} ({vendor})",
                            now,
                        )
                    )
                else:
                    prev = catalog[mac]
                    custom_label = prev.get("custom_label", "")
                    existing_vendor = prev.get("vendor", "Unknown")
                    existing_category = prev.get("category", "Uncategorized")

                    # If device has no manual custom label, allow auto-detected vendor & category updates
                    if not custom_label:
                        updated_vendor = (
                            vendor
                            if vendor not in ("Unknown", "Unknown Vendor")
                            else existing_vendor
                        )
                        updated_category = (
                            category if category != "Uncategorized" else existing_category
                        )
                    else:
                        updated_vendor = existing_vendor
                        updated_category = existing_category

                    # Update hostname if previously empty or if a better name was discovered
                    existing_hostname = prev.get("hostname", "")
                    updated_hostname = hostname if hostname else existing_hostname

                    # Update existing device
                    cursor.execute(
                        """
                        UPDATE devices
                        SET ip = ?, hostname = ?, category = ?, vendor = ?, last_seen = ?, is_online = 1, is_new = 0, open_ports = ?
                        WHERE mac = ?
                    """,
                        (
                            ip,
                            updated_hostname,
                            updated_category,
                            updated_vendor,
                            now,
                            open_ports,
                            mac,
                        ),
                    )

                    # Check for diffs
                    if prev["is_online"] == 0:
                        diffs.append(
                            (
                                scan_id,
                                mac,
                                "JOINED",
                                f"Device re-appeared online at {ip}",
                                now,
                            )
                        )
                    if prev["ip"] != ip:
                        diffs.append(
                            (
                                scan_id,
                                mac,
                                "IP_CHANGE",
                                f"IP changed from {prev['ip']} to {ip}",
                                now,
                            )
                        )

            # Check devices that went offline
            for mac, prev in catalog.items():
                if mac not in discovered_macs and prev["is_online"] == 1:
                    diffs.append(
                        (
                            scan_id,
                            mac,
                            "LEFT",
                            f"Device offline (was at {prev['ip']})",
                            now,
                        )
                    )

            # Insert scan diffs
            if diffs:
                cursor.executemany(
                    "INSERT INTO scan_diffs (scan_id, mac, change_type, details, timestamp) VALUES (?, ?, ?, ?, ?)",
                    diffs,
                )

            # Auto-prune stale unlabeled offline devices (labeled/noted devices are protected)
            pruned = self._prune_stale_in_cursor(
                cursor,
                stale_days=prune_days,
                randomized_days=randomized_prune_days,
                scan_id=scan_id,
                now=now_dt,
            )

            # Update scan record with new count
            cursor.execute(
                "UPDATE scans SET new_devices_count = ? WHERE id = ?",
                (len(new_devices), scan_id),
            )

            conn.commit()

        return {
            "scan_id": scan_id,
            "total_found": len(discovered_devices),
            "new_count": len(new_devices),
            "diff_count": len(diffs) + len(pruned),
            "pruned_count": len(pruned),
        }

    def update_device_label(self, mac: str, label: str, category: str, notes: str):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                UPDATE devices
                SET custom_label = ?, category = ?, notes = ?
                WHERE mac = ?
            """,
                (label, category, notes, mac.upper()),
            )
            conn.commit()

    def get_device_by_mac(self, mac: str) -> dict[str, Any] | None:
        """Fetch a single device by MAC address."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM devices WHERE mac = ?", (mac.upper(),))
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_all_devices(self) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT * FROM devices
                ORDER BY
                    CASE WHEN (custom_label IS NOT NULL AND custom_label != '') OR (notes IS NOT NULL AND notes != '') THEN 0 ELSE 1 END ASC,
                    is_online DESC,
                    CASE WHEN custom_label IS NOT NULL AND custom_label != '' THEN custom_label ELSE notes END COLLATE NOCASE ASC
                """
            )
            devices = [dict(row) for row in cursor.fetchall()]

        def device_sort_key(dev: dict[str, Any]) -> tuple[int, int, str, int]:
            # Tier 1: Devices with user descriptions / custom labels / notes at the top
            has_custom = 0 if (dev.get("custom_label") or dev.get("notes")) else 1
            # Tier 2: Online devices before offline devices within each tier
            online_rank = 0 if dev.get("is_online") else 1
            # Tier 3: Alphabetical sort by label/notes (case-insensitive)
            label_text = (dev.get("custom_label") or dev.get("notes") or "").lower()
            # Tier 4: Numerical IPv4 sorting
            try:
                ip_num = int(ipaddress.IPv4Address(dev.get("ip", "0.0.0.0")))
            except Exception:
                ip_num = 0
            return (has_custom, online_rank, label_text, ip_num)

        devices.sort(key=device_sort_key)
        return devices

    def get_scan_diffs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT d.*, dev.custom_label, dev.hostname, dev.vendor
                FROM scan_diffs d
                LEFT JOIN devices dev ON d.mac = dev.mac
                ORDER BY d.id DESC LIMIT ?
            """,
                (limit,),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_stats(self) -> dict[str, int]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) as total FROM devices")
            total = cursor.fetchone()["total"]
            cursor.execute("SELECT COUNT(*) as online FROM devices WHERE is_online = 1")
            online = cursor.fetchone()["online"]
            cursor.execute("SELECT COUNT(*) as new_dev FROM devices WHERE is_new = 1")
            new_dev = cursor.fetchone()["new_dev"]
            return {
                "total": total,
                "online": online,
                "offline": total - online,
                "new": new_dev,
            }
