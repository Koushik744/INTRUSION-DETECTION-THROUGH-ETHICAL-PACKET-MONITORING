"""
network_monitor.py
==================
Main packet capture and analysis engine for the Ethical Network Traffic
Monitoring System.

Responsibilities
----------------
* Start / stop live packet sniffing via Scapy in a background thread.
* Extract src/dst IPs, protocol, ports, TCP flags, TTL, window size,
  MAC addresses, and payload size from each captured packet.
* Route each packet through the filter, alert, and logger pipelines.
* Track protocol distribution and sent/received counts.
* Fire optional callbacks so the GUI (or any observer) receives results.

Usage
-----
    monitor = NetworkMonitor()
    monitor.start_capture(
        filters_config={"ip": "", "protocol": "TCP", "port": ""},
        packet_callback=my_gui_update_fn,
        alert_callback=my_alert_fn,
    )
    ...
    monitor.stop_capture()
"""

from __future__ import annotations

import socket
import threading
from collections import defaultdict
from datetime import datetime

from scapy.sendrecv import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether

from filters import apply_filters
from alert_system import AlertSystem
from packet_logger import PacketLogger
from connection_tracker import ConnectionTracker


# Detect local IP once at import time for sent/received classification
def _get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return ""


LOCAL_IP = _get_local_ip()


class NetworkMonitor:
    """
    Core monitoring engine.  One instance per monitoring session.
    Designed to be restarted (stop → start) without creating a new object.
    """

    def __init__(self, log_file: str = "packet_log.txt"):
        self.logger = PacketLogger(log_file=log_file)
        self.alert_system = AlertSystem()
        self.connection_tracker = ConnectionTracker()

        self._sniff_thread: threading.Thread | None = None
        self._stop_event = threading.Event()

        # Callbacks set by the GUI / caller
        self._packet_callback = None   # fn(packet_info: dict) → None
        self._alert_callback = None    # fn(alert_msg: str) → None

        # Runtime state
        self._filters_config: dict = {}
        self._lock = threading.Lock()

        # Statistics
        self._packet_count:   int = 0
        self._packets_sent:   int = 0
        self._packets_recv:   int = 0
        self._proto_counts:   dict = defaultdict(int)  # {proto: count}
        self._suspicious_count: int = 0

        # Packets-per-second ring buffer (last 60 seconds)
        self._pps_ring: list = [0] * 60          # index = second bucket
        self._pps_current_second: int = 0
        self._pps_bucket: int = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start_capture(
        self,
        filters_config: dict = None,
        packet_callback=None,
        alert_callback=None,
    ) -> None:
        """
        Begin packet sniffing in a daemon background thread.

        Parameters
        ----------
        filters_config : dict
            Keys: "ip", "protocol", "port"  (all optional, "" = no filter)
        packet_callback : callable(dict) | None
            Called on the sniff thread for every accepted packet.
        alert_callback : callable(str) | None
            Called on the sniff thread when suspicious activity is detected.
        """
        if self.is_running():
            return

        self._filters_config = filters_config or {}
        self._packet_callback = packet_callback
        self._alert_callback = alert_callback
        self._stop_event.clear()
        self.alert_system.reset()
        self.connection_tracker.reset()

        with self._lock:
            self._packet_count = 0
            self._packets_sent = 0
            self._packets_recv = 0
            self._proto_counts.clear()
            self._suspicious_count = 0
            self._pps_ring = [0] * 60
            self._pps_current_second = int(datetime.now().timestamp())
            self._pps_bucket = 0

        self._sniff_thread = threading.Thread(
            target=self._sniff_loop,
            daemon=True,
            name="PacketSnifferThread",
        )
        self._sniff_thread.start()

    def update_filters(self, filters_config: dict) -> None:
        """Update the active filters without restarting the capture."""
        with self._lock:
            self._filters_config = filters_config or {}

    def stop_capture(self) -> None:
        """Signal the sniffer thread to stop and wait for it to finish."""
        self._stop_event.set()
        if self._sniff_thread and self._sniff_thread.is_alive():
            self._sniff_thread.join(timeout=5)
        self._sniff_thread = None

    def is_running(self) -> bool:
        """Return True if the sniffer is currently active."""
        return self._sniff_thread is not None and self._sniff_thread.is_alive()

    def get_packet_count(self) -> int:
        with self._lock:
            return self._packet_count

    def get_alerts(self) -> list:
        return self.alert_system.get_alerts()

    def get_stats(self) -> dict:
        """
        Return a snapshot of current traffic statistics.

        Returns
        -------
        dict with keys:
            packets_sent, packets_recv, proto_counts (dict),
            suspicious_count, active_connections, pps_ring (list[60])
        """
        with self._lock:
            return {
                "packets_sent":        self._packets_sent,
                "packets_recv":        self._packets_recv,
                "proto_counts":        dict(self._proto_counts),
                "suspicious_count":    self._suspicious_count,
                "active_connections":  self.connection_tracker.get_session_count(),
                "pps_ring":            list(self._pps_ring),
            }

    # ------------------------------------------------------------------
    # Internal – sniff loop
    # ------------------------------------------------------------------

    def _sniff_loop(self) -> None:
        """Runs on the background thread; drives Scapy's sniff() call."""
        sniff(
            prn=self._process_packet,
            store=False,
            stop_filter=lambda _: self._stop_event.is_set(),
        )

    def _process_packet(self, packet) -> None:
        """
        Called by Scapy for every captured packet.

        Steps:
            1. Extract metadata (IPs, protocol, ports, flags, size, …).
            2. Run alert analysis (on ALL packets).
            3. Apply active filters – drop packet if it doesn't match GUI view.
            4. Update connection tracker.
            5. Update stats counters.
            6. Log the packet.
            7. Fire the GUI / caller callback.
        """
        # --- 1. Extract metadata ---
        packet_info = self._extract_info(packet)

        # --- 2. Alert analysis (Global) ---
        alert = self.alert_system.analyze(packet_info)
        if alert:
            self.logger.log_alert(alert)
            with self._lock:
                self._suspicious_count += 1
            if self._alert_callback:
                try:
                    self._alert_callback(alert)
                except Exception:
                    pass

        # --- 3. Connection tracker (Global) ---
        self.connection_tracker.process_packet(packet_info)

        # --- 4. Stats (Global) ---
        with self._lock:
            self._packet_count += 1
            proto = packet_info.get("protocol", "Other")
            self._proto_counts[proto] += 1

            src_ip = packet_info.get("src_ip", "")
            if src_ip == LOCAL_IP:
                self._packets_sent += 1
            else:
                self._packets_recv += 1

            # PPS ring update
            now_sec = int(datetime.now().timestamp())
            diff = now_sec - self._pps_current_second
            if diff > 0:
                # Clear buckets between last update and now
                for i in range(1, min(diff, 60) + 1):
                    self._pps_ring[(self._pps_current_second + i) % 60] = 0
                self._pps_current_second = now_sec
            
            self._pps_ring[now_sec % 60] += 1

        # --- 5. Log (Global) ---
        self.logger.log_packet(packet_info)

        # --- 6. Filter (for GUI Display) ---
        if not apply_filters(packet, self._filters_config):
            return

        # --- 7. GUI callback (Filtered) ---
        if self._packet_callback:
            try:
                self._packet_callback(packet_info)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Internal – packet info extraction
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_info(packet) -> dict:
        """
        Extract a structured info dict from a Scapy packet.

        Returns
        -------
        dict with keys:
            timestamp, src_ip, dst_ip, protocol, src_port, dst_port,
            size, ttl, window_size, payload_size, src_mac, dst_mac,
            tcp_flags (dict: SYN/ACK/FIN/RST/PSH/URG → bool)
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        size = len(packet)

        src_ip = dst_ip = "N/A"
        src_port = dst_port = "N/A"
        protocol = "Other"
        ttl = "N/A"
        window_size = "N/A"
        payload_size: int = 0
        src_mac = dst_mac = "N/A"
        tcp_flags: dict = {}

        # Ethernet layer (MAC addresses)
        if packet.haslayer(Ether):
            src_mac = packet[Ether].src
            dst_mac = packet[Ether].dst

        # IP layer (IPv4 and IPv6)
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            ttl = packet[IP].ttl
        elif packet.haslayer("IPv6"):
            src_ip = packet["IPv6"].src
            dst_ip = packet["IPv6"].dst
            ttl = packet["IPv6"].hlim  # IPv6 has Hop Limit instead of TTL

        # Transport layer
        if packet.haslayer(TCP):
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            window_size = packet[TCP].window
            flags_int = int(packet[TCP].flags)
            tcp_flags = {
                "FIN": bool(flags_int & 0x01),
                "SYN": bool(flags_int & 0x02),
                "RST": bool(flags_int & 0x04),
                "PSH": bool(flags_int & 0x08),
                "ACK": bool(flags_int & 0x10),
                "URG": bool(flags_int & 0x20),
            }
            payload = packet[TCP].payload
            payload_size = len(bytes(payload))

        elif packet.haslayer(UDP):
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            payload = packet[UDP].payload
            payload_size = len(bytes(payload))

        elif packet.haslayer(ICMP) or packet.haslayer("ICMPv6"):
            protocol = "ICMP"

        return {
            "timestamp":    timestamp,
            "src_ip":       src_ip,
            "dst_ip":       dst_ip,
            "protocol":     protocol,
            "src_port":     src_port,
            "dst_port":     dst_port,
            "size":         size,
            "ttl":          ttl,
            "window_size":  window_size,
            "payload_size": payload_size,
            "src_mac":      src_mac,
            "dst_mac":      dst_mac,
            "tcp_flags":    tcp_flags,
        }
