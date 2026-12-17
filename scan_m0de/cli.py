"""CLI entry point for scan-m0de: TUI launcher, headless scanner, and exporter."""

from __future__ import annotations

import argparse
import contextlib
import csv
import json
import os
import sys
from pathlib import Path
from typing import Any

from scan_m0de.app import run_app
from scan_m0de.db import DEFAULT_PRUNE_DAYS, DEFAULT_RANDOMIZED_PRUNE_DAYS, Database
from scan_m0de.scanner import NetworkScanner, ScanPermissionError, validate_subnet

# Characters that spreadsheet applications interpret as formula prefixes (CWE-1236)
CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    if (
        isinstance(value, str)
        and value
        and (
            value.startswith(CSV_FORMULA_TRIGGERS)
            or value.lstrip().startswith(CSV_FORMULA_TRIGGERS)
        )
    ):
        return f"'{value}"
    return value


def sanitize_csv_row(row: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a device dict with all cell values sanitized for CSV export."""
    return {k: sanitize_csv_cell(v) for k, v in row.items()}


def _open_secure_export(path: Path, newline: str | None = None):
    """Open an export file for writing with owner-only (0600) permissions."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except (AttributeError, OSError):
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8", newline=newline)


def main():
    parser = argparse.ArgumentParser(
        description="scan-m0de: Local network scanner, cataloger, and TUI device manager."
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Path to SQLite database file (default: ~/.local/share/scan-m0de/devices.db)",
    )
    parser.add_argument("--subnet", type=str, help="Target IPv4 subnet CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Run scan headlessly in background without launching TUI",
    )
    parser.add_argument(
        "--export-json", type=Path, help="Export device catalog to JSON file and exit"
    )
    parser.add_argument(
        "--export-csv", type=Path, help="Export device catalog to CSV file and exit"
    )
    parser.add_argument(
        "--update-oui",
        action="store_true",
        help="Download/update the IEEE OUI vendor database and exit",
    )
    parser.add_argument("--oui-stats", action="store_true", help="Show OUI database stats and exit")
    parser.add_argument(
        "--prune-days",
        type=int,
        default=DEFAULT_PRUNE_DAYS,
        help=f"Auto-prune unlabeled offline devices not seen for N days (default: {DEFAULT_PRUNE_DAYS}; 0 to disable)",
    )
    parser.add_argument(
        "--randomized-prune-days",
        type=int,
        default=DEFAULT_RANDOMIZED_PRUNE_DAYS,
        help=f"Auto-prune unlabeled offline randomized-MAC devices not seen for N days (default: {DEFAULT_RANDOMIZED_PRUNE_DAYS}; 0 to disable)",
    )
    parser.add_argument(
        "--no-prune",
        action="store_true",
        help="Disable automatic pruning of stale unlabeled offline devices",
    )

    args = parser.parse_args()

    if args.prune_days < 0 or args.randomized_prune_days < 0:
        print("❌ Prune day thresholds must be >= 0.", file=sys.stderr)
        sys.exit(1)

    prune_days = 0 if args.no_prune else args.prune_days
    randomized_prune_days = 0 if args.no_prune else args.randomized_prune_days

    # Validate subnet early if provided
    if args.subnet:
        try:
            args.subnet = validate_subnet(args.subnet)
        except ValueError as e:
            print(f"❌ {e}", file=sys.stderr)
            sys.exit(1)

    # Handle OUI database commands (no DB needed)
    if args.update_oui:
        from scan_m0de.oui import get_oui_stats, update_ieee_db

        print("📡 Downloading IEEE OUI vendor database...")
        if update_ieee_db():
            stats = get_oui_stats()
            print(
                f"✅ OUI database updated! {stats['ieee_count']:,} IEEE entries + {stats['friendly_count']} curated friendly names"
            )
        else:
            print(
                "❌ Failed to download OUI database. Check your internet connection.",
                file=sys.stderr,
            )
            sys.exit(1)
        sys.exit(0)

    if args.oui_stats:
        from scan_m0de.oui import CACHE_FILE, get_oui_stats

        stats = get_oui_stats()
        print("📊 OUI Database Stats:")
        print(f"   Curated friendly names:  {stats['friendly_count']}")
        print(f"   IEEE registry entries:   {stats['ieee_count']:,}")
        print(f"   Total vendor coverage:   {stats['total_count']:,}")
        if stats["cache_age_days"] >= 0:
            print(
                f"   Cache age:               {stats['cache_age_days']} days {'(stale — run --update-oui)' if stats['is_stale'] else '(fresh)'}"
            )
            print(f"   Cache location:          {CACHE_FILE}")
        else:
            print("   Cache:                   Not downloaded yet (run --update-oui)")
        sys.exit(0)

    db = Database(args.db)

    if args.export_json:
        devices = db.get_all_devices()
        if str(args.export_json) == "-":
            json.dump(devices, sys.stdout, indent=2)
            sys.stdout.write("\n")
        else:
            with _open_secure_export(args.export_json) as f:
                json.dump(devices, f, indent=2)
            print(f"✅ Exported {len(devices)} cataloged devices to {args.export_json}")
        sys.exit(0)

    if args.export_csv:
        devices = db.get_all_devices()
        if devices:
            fieldnames = list(devices[0].keys())
            safe_rows = [sanitize_csv_row(dev) for dev in devices]
            if str(args.export_csv) == "-":
                writer = csv.DictWriter(sys.stdout, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(safe_rows)
            else:
                with _open_secure_export(args.export_csv, newline="") as f:
                    writer = csv.DictWriter(f, fieldnames=fieldnames)
                    writer.writeheader()
                    writer.writerows(safe_rows)
                print(f"✅ Exported {len(devices)} cataloged devices to {args.export_csv}")
        sys.exit(0)

    if args.scan_only:
        print("⚡ Running headless network scan...")
        scanner = NetworkScanner(args.subnet)
        try:
            devices = scanner.scan()
        except ScanPermissionError as e:
            print(f"❌ {e}", file=sys.stderr)
            sys.exit(1)
        summary = db.sync_scan_results(
            devices,
            scanner.subnet,
            prune_days=prune_days,
            randomized_prune_days=randomized_prune_days,
        )
        pruned_note = f", {summary['pruned_count']} pruned" if summary.get("pruned_count") else ""
        print(
            f"✅ Headless scan complete! Found {summary['total_found']} devices ({summary['new_count']} NEW, {summary['diff_count']} diff events{pruned_note})."
        )
        sys.exit(0)

    # Launch Textual TUI
    run_app(
        db_path=args.db,
        subnet=args.subnet,
        prune_days=prune_days,
        randomized_prune_days=randomized_prune_days,
    )


if __name__ == "__main__":
    main()
