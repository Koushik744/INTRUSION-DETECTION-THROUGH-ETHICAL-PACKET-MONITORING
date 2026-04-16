"""
alert_system.py
===============
Suspicious activity detection engine for the Ethical Network Traffic
Monitoring System.  Detects:

    1. High-volume traffic from a single IP (flood / DoS indicator)
    2. Port scanning – one source IP hitting many distinct destination ports
    3. Repeated connections – same src/dst pair firing at high rate
    4. Brute force attempts – same src IP → same dst port, rapid repetition
    5. Data exfiltration pattern – single src IP sending unusual byte volume
    6. Unknown/external IP communication – src/dst outside RFC-1918

All counts are tracked in rolling time windows to avoid false positives
from legitimate long-running sessions.
"""

from __future__ import annotations

import ipaddress
import time
import threading
from collections import defaultdict

# ------------------------------------------------------------------
# Detection thresholds (tune these as needed)
# ------------------------------------------------------------------
HIGH_TRAFFIC_THRESHOLD    = 100    # packets from one IP within window
PORT_SCAN_THRESHOLD       = 20     # distinct dst ports from one IP
REPEAT_CONN_THRESHOLD     = 50     # same src→dst pair within window
BRUTE_FORCE_THRESHOLD     = 30     # repeated hits to same dst port (auth ports)
EXFIL_BYTES_THRESHOLD     = 500_000  # bytes sent by one IP per window
WINDOW_SECONDS            = 60     # rolling window duration
MAX_ALERT_HISTORY         = 500    # maximum alerts in memory

# Commonly brute-forced ports
BRUTE_FORCE_PORTS = {22, 23, 21, 3389, 5900, 445, 143, 110, 25, 80, 443, 8080}

# RFC-1918 private ranges
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]


def _is_private(ip_str: str) -> bool:
    """Return True if *ip_str* is an RFC-1918 / loopback / link-local address."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return True  # If parse fails, treat as private (safe default)


# Category tags for each alert type
ALERT_CATEGORIES = {
    "HIGH TRAFFIC":         "🟡",
    "PORT SCAN":            "🔴",
    "REPEATED CONNECTIONS": "🟠",
    "BRUTE FORCE":          "🔴",
    "DATA EXFIL":           "🔵",
    "UNKNOWN IP":           "⚪",
}


class AlertSystem:
    """
    Stateful, thread-safe suspicious activity detector.

    Call ``analyze(packet_info)`` for every captured packet.  The method
    returns an alert string when suspicious behaviour is detected, or
    ``None`` when traffic looks normal.
    """

    def __init__(
        self,
        high_traffic_threshold: int = HIGH_TRAFFIC_THRESHOLD,
        port_scan_threshold: int = PORT_SCAN_THRESHOLD,
        repeat_conn_threshold: int = REPEAT_CONN_THRESHOLD,
        brute_force_threshold: int = BRUTE_FORCE_THRESHOLD,
        exfil_bytes_threshold: int = EXFIL_BYTES_THRESHOLD,
        window_seconds: int = WINDOW_SECONDS,
    ):
        self.high_traffic_threshold = high_traffic_threshold
        self.port_scan_threshold = port_scan_threshold
        self.repeat_conn_threshold = repeat_conn_threshold
        self.brute_force_threshold = brute_force_threshold
        self.exfil_bytes_threshold = exfil_bytes_threshold
        self.window_seconds = window_seconds

        self._lock = threading.Lock()
        self._alerts: list = []

        # Sliding-window counters
        self._ip_packet_times: dict   = defaultdict(list)    # [timestamp, ...]
        self._ip_dst_ports: dict      = defaultdict(list)    # [(ts, port), ...]
        self._conn_pair_times: dict   = defaultdict(list)    # [timestamp, ...]
        self._port_hit_times: dict    = defaultdict(list)    # [(ts, src_ip), ...] keyed by (src_ip, dst_port)
        self._ip_byte_times: dict     = defaultdict(list)    # [(ts, bytes), ...] keyed by src_ip
        self._alerted: set            = set()                # avoid spam per (src, type)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(self, packet_info: dict) -> str | None:
        """
        Analyse a packet for suspicious behaviour.

        Returns an alert message string, or ``None`` if traffic is normal.
        """
        src_ip   = packet_info.get("src_ip", "")
        dst_ip   = packet_info.get("dst_ip", "")
        dst_port = packet_info.get("dst_port", "N/A")
        size     = packet_info.get("size", 0)

        if not src_ip or src_ip == "N/A":
            return None

        now = time.monotonic()
        alert = None

        with self._lock:
            self._purge_old_entries(now)

            # ----------------------------------------------------------
            # Check 1: High-volume traffic from one IP
            # ----------------------------------------------------------
            self._ip_packet_times[src_ip].append(now)
            count = len(self._ip_packet_times[src_ip])
            if count >= self.high_traffic_threshold and (src_ip, "HIGH_TRAFFIC") not in self._alerted:
                self._alerted.add((src_ip, "HIGH_TRAFFIC"))
                alert = (
                    f"🟡 HIGH TRAFFIC: {src_ip} sent {count}+ packets "
                    f"in {self.window_seconds}s – possible flood/DoS"
                )

            # ----------------------------------------------------------
            # Check 2: Port scanning
            # ----------------------------------------------------------
            if dst_port != "N/A":
                self._ip_dst_ports[src_ip].append((now, dst_port))
                unique_ports = {p for _, p in self._ip_dst_ports[src_ip]}
                if len(unique_ports) >= self.port_scan_threshold and (src_ip, "PORT_SCAN") not in self._alerted:
                    self._alerted.add((src_ip, "PORT_SCAN"))
                    alert = (
                        f"🔴 PORT SCAN: {src_ip} probed {len(unique_ports)} distinct "
                        f"ports in {self.window_seconds}s"
                    )

            # ----------------------------------------------------------
            # Check 3: Repeated connections
            # ----------------------------------------------------------
            pair = (src_ip, dst_ip)
            self._conn_pair_times[pair].append(now)
            pair_count = len(self._conn_pair_times[pair])
            if pair_count >= self.repeat_conn_threshold and (pair, "REPEAT_CONN") not in self._alerted:
                self._alerted.add((pair, "REPEAT_CONN"))
                alert = (
                    f"🟠 REPEATED CONNECTIONS: {src_ip} → {dst_ip} "
                    f"({pair_count}+ times in {self.window_seconds}s)"
                )

            # ----------------------------------------------------------
            # Check 4: Brute force (rapid hits to auth ports)
            # ----------------------------------------------------------
            if isinstance(dst_port, int) and dst_port in BRUTE_FORCE_PORTS:
                bf_key = (src_ip, dst_port)
                self._port_hit_times[bf_key].append(now)
                bf_count = len(self._port_hit_times[bf_key])
                if bf_count >= self.brute_force_threshold and (bf_key, "BRUTE_FORCE") not in self._alerted:
                    self._alerted.add((bf_key, "BRUTE_FORCE"))
                    alert = (
                        f"🔴 BRUTE FORCE: {src_ip} → port {dst_port} "
                        f"({bf_count}+ attempts in {self.window_seconds}s)"
                    )

            # ----------------------------------------------------------
            # Check 5: Data exfiltration pattern
            # ----------------------------------------------------------
            self._ip_byte_times[src_ip].append((now, size))
            total_bytes = sum(b for _, b in self._ip_byte_times[src_ip])
            exfil_key = (src_ip, "EXFIL")
            if total_bytes >= self.exfil_bytes_threshold and exfil_key not in self._alerted:
                self._alerted.add(exfil_key)
                alert = (
                    f"🔵 DATA EXFIL: {src_ip} has sent {total_bytes // 1024} KB "
                    f"in {self.window_seconds}s – possible data exfiltration"
                )

            # ----------------------------------------------------------
            # Check 6: External / unknown IP communication
            # ----------------------------------------------------------
            unknown_key = (src_ip, "UNKNOWN_IP")
            if (
                not _is_private(src_ip)
                and not _is_private(dst_ip)
                and unknown_key not in self._alerted
            ):
                self._alerted.add(unknown_key)
                alert = alert or (
                    f"⚪ UNKNOWN IP: External communication {src_ip} → {dst_ip}"
                )

            if alert:
                self._alerts.append(alert)
                if len(self._alerts) > MAX_ALERT_HISTORY:
                    self._alerts.pop(0)

        return alert

    def get_alerts(self) -> list:
        """Return a copy of all alerts raised so far (newest last)."""
        with self._lock:
            return list(self._alerts)

    def get_alert_count(self) -> int:
        """Return the total number of alerts raised."""
        with self._lock:
            return len(self._alerts)

    def reset(self) -> None:
        """Clear all counters and alert history."""
        with self._lock:
            self._alerts.clear()
            self._ip_packet_times.clear()
            self._ip_dst_ports.clear()
            self._conn_pair_times.clear()
            self._port_hit_times.clear()
            self._ip_byte_times.clear()
            self._alerted.clear()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _purge_old_entries(self, now: float) -> None:
        """Remove entries older than *window_seconds*. Must hold _lock."""
        cutoff = now - self.window_seconds

        for ip in list(self._ip_packet_times):
            self._ip_packet_times[ip] = [
                t for t in self._ip_packet_times[ip] if t > cutoff
            ]
            if not self._ip_packet_times[ip]:
                del self._ip_packet_times[ip]

        for ip in list(self._ip_dst_ports):
            self._ip_dst_ports[ip] = [
                (t, p) for t, p in self._ip_dst_ports[ip] if t > cutoff
            ]
            if not self._ip_dst_ports[ip]:
                del self._ip_dst_ports[ip]

        for pair in list(self._conn_pair_times):
            self._conn_pair_times[pair] = [
                t for t in self._conn_pair_times[pair] if t > cutoff
            ]
            if not self._conn_pair_times[pair]:
                del self._conn_pair_times[pair]

        for key in list(self._port_hit_times):
            self._port_hit_times[key] = [
                t for t in self._port_hit_times[key] if t > cutoff
            ]
            if not self._port_hit_times[key]:
                del self._port_hit_times[key]

        for ip in list(self._ip_byte_times):
            self._ip_byte_times[ip] = [
                (t, b) for t, b in self._ip_byte_times[ip] if t > cutoff
            ]
            if not self._ip_byte_times[ip]:
                del self._ip_byte_times[ip]
