"""
packet_logger.py
================
Handles persistent logging of captured packet data to a plain-text log file.
Supports structured entries, retrieval of recent logs, CSV export, and
intelligence statistics (top IPs, top ports, data usage per IP).
"""

import csv
import os
import threading
from collections import deque, defaultdict
from datetime import datetime


LOG_FILE_DEFAULT = "packet_log.txt"
MAX_MEMORY_ENTRIES = 10_000  # Entries kept in-memory for fast GUI retrieval


class PacketLogger:
    """
    Thread-safe packet logger that writes entries to a log file, maintains
    an in-memory buffer, and tracks intelligence statistics.
    """

    def __init__(self, log_file: str = LOG_FILE_DEFAULT):
        self.log_file = log_file
        self._lock = threading.Lock()
        self._memory_log: deque = deque(maxlen=MAX_MEMORY_ENTRIES)
        # Raw packet dicts for CSV export and intelligence
        self._packets: deque = deque(maxlen=MAX_MEMORY_ENTRIES)

        # Intelligence counters
        self._ip_packet_count: dict = defaultdict(int)   # ip → packet count
        self._port_count: dict = defaultdict(int)        # port → hit count
        self._ip_bytes: dict = defaultdict(int)          # ip → total bytes sent

        self._init_log_file()

    # ------------------------------------------------------------------
    # Public API – Logging
    # ------------------------------------------------------------------

    def log_packet(self, entry: dict) -> None:
        """
        Log a packet entry to both the file and in-memory buffer.

        Expected *entry* keys:
            timestamp, src_ip, dst_ip, protocol, src_port, dst_port, size
        """
        line = self._format_entry(entry)
        with self._lock:
            self._memory_log.append(line)
            self._packets.append(entry)
            self._write_to_file(line)
            # Update intelligence stats
            src_ip   = entry.get("src_ip", "N/A")
            dst_port = entry.get("dst_port", "N/A")
            size     = entry.get("size", 0)
            self._ip_packet_count[src_ip] += 1
            if dst_port != "N/A":
                self._port_count[str(dst_port)] += 1
            self._ip_bytes[src_ip] += size

    def log_alert(self, alert_msg: str) -> None:
        """Write a suspicious-activity alert to the log file."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[ALERT] {timestamp} | {alert_msg}"
        with self._lock:
            self._memory_log.append(line)
            self._write_to_file(line)

    def get_recent_logs(self, n: int = 100) -> list:
        """Return the last *n* log lines (newest last) for GUI display."""
        with self._lock:
            log_list = list(self._memory_log)
        return log_list[-n:]

    def clear_memory(self) -> None:
        """Clear the in-memory log buffer (file is NOT cleared)."""
        with self._lock:
            self._memory_log.clear()
            self._packets.clear()
            self._ip_packet_count.clear()
            self._port_count.clear()
            self._ip_bytes.clear()

    def get_total_count(self) -> int:
        """Return the number of entries currently in the in-memory buffer."""
        with self._lock:
            return len(self._memory_log)

    # ------------------------------------------------------------------
    # Public API – Intelligence
    # ------------------------------------------------------------------

    def get_intelligence(self, top_n: int = 5) -> dict:
        """
        Return intelligence summary.

        Returns
        -------
        dict with keys:
            top_ips   : [(ip, count), ...]   – most active source IPs
            top_ports : [(port, count), ...]  – most targeted ports
            ip_bytes  : [(ip, bytes), ...]   – data sent per source IP
        """
        with self._lock:
            top_ips = sorted(
                self._ip_packet_count.items(), key=lambda x: x[1], reverse=True
            )[:top_n]
            top_ports = sorted(
                self._port_count.items(), key=lambda x: x[1], reverse=True
            )[:top_n]
            ip_bytes = sorted(
                self._ip_bytes.items(), key=lambda x: x[1], reverse=True
            )[:top_n]
        return {
            "top_ips":   top_ips,
            "top_ports": top_ports,
            "ip_bytes":  ip_bytes,
        }

    # ------------------------------------------------------------------
    # Public API – Export
    # ------------------------------------------------------------------

    def export_csv(self, filepath: str) -> int:
        """
        Export captured packets to a CSV file with requested fields.

        Returns the number of rows written.
        """
        headers = ["Timestamp", "Source IP", "Destination IP", "Protocol", "Packet Size"]
        
        with self._lock:
            packets_snapshot = list(self._packets)

        count = 0
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(headers)
            for p in packets_snapshot:
                writer.writerow([
                    p.get("timestamp", ""),
                    p.get("src_ip", ""),
                    p.get("dst_ip", ""),
                    p.get("protocol", ""),
                    p.get("size", 0)
                ])
                count += 1
        return count

    def save_alerts(self, filepath: str, alerts: list) -> int:
        """Write a list of alert strings to a plain-text file."""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write("=" * 70 + "\n")
            f.write(f"  NETWORK MONITOR – Alert Log\n")
            f.write(f"  Exported: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 70 + "\n\n")
            for i, alert in enumerate(alerts, 1):
                f.write(f"{i:>4}. {alert}\n")
        return len(alerts)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _init_log_file(self) -> None:
        """Create the log file with a header if it does not already exist."""
        if not os.path.exists(self.log_file):
            with open(self.log_file, "w", encoding="utf-8") as f:
                f.write("=" * 80 + "\n")
                f.write("  INTRUSION DETECTION THROUGH ETHICAL PACKET MONITORING – Packet Log\n")
                f.write(f"  Created: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("=" * 80 + "\n")

    def _write_to_file(self, line: str) -> None:
        """Append a single line to the log file (called within lock)."""
        try:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError as exc:
            print(f"[Logger Error] Cannot write to log file: {exc}")

    @staticmethod
    def _format_entry(entry: dict) -> str:
        """Format a packet entry dict into a human-readable log line."""
        return (
            f"[PACKET] {entry.get('timestamp', 'N/A')} | "
            f"SRC: {entry.get('src_ip', 'N/A')}:{entry.get('src_port', 'N/A')} → "
            f"DST: {entry.get('dst_ip', 'N/A')}:{entry.get('dst_port', 'N/A')} | "
            f"Proto: {entry.get('protocol', 'N/A')} | "
            f"Size: {entry.get('size', 0)} bytes"
        )
