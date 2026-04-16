"""
connection_tracker.py
=====================
TCP handshake state-machine and active-session tracker for the Ethical
Network Traffic Monitoring System.

States per flow (src_ip, src_port, dst_ip, dst_port):
    SYN_SENT        → SYN flag seen from src
    SYN_ACK_RECV    → SYN-ACK reply seen
    ESTABLISHED     → Final ACK seen (3-way handshake complete)
    FIN_WAIT        → FIN flag seen (graceful teardown)
    CLOSED          → RST or both FINs seen

Usage
-----
    tracker = ConnectionTracker()
    tracker.process_packet(packet_info)          # call for every packet
    sessions = tracker.get_active_sessions()     # list of session dicts
    events   = tracker.get_handshake_events(20)  # last N handshake events
"""

from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime

# Sessions older than this (seconds) with no update are pruned
SESSION_TIMEOUT = 120
MAX_HANDSHAKE_EVENTS = 200


class ConnectionTracker:
    """Thread-safe TCP connection and handshake tracker."""

    def __init__(self, session_timeout: int = SESSION_TIMEOUT):
        self.session_timeout = session_timeout
        self._lock = threading.Lock()

        # Key: (src_ip, src_port, dst_ip, dst_port) – canonical form
        # Value: { state, start_time, last_seen, src_ip, dst_ip, src_port, dst_port }
        self._sessions: dict = {}

        # Circular buffer of handshake events
        self._handshake_events: deque = deque(maxlen=MAX_HANDSHAKE_EVENTS)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def process_packet(self, packet_info: dict) -> None:
        """
        Update session state from a packet_info dict produced by NetworkMonitor.

        Required keys in packet_info:
            src_ip, dst_ip, src_port, dst_port, protocol, tcp_flags
        """
        if packet_info.get("protocol") != "TCP":
            return

        src_ip   = packet_info.get("src_ip", "")
        dst_ip   = packet_info.get("dst_ip", "")
        src_port = packet_info.get("src_port", 0)
        dst_port = packet_info.get("dst_port", 0)
        flags    = packet_info.get("tcp_flags", {})

        if not src_ip or src_ip == "N/A":
            return

        syn = flags.get("SYN", False)
        ack = flags.get("ACK", False)
        fin = flags.get("FIN", False)
        rst = flags.get("RST", False)

        now = time.monotonic()
        ts_str = datetime.now().strftime("%H:%M:%S")

        with self._lock:
            self._prune_old_sessions(now)

            # Canonical key: lower tuple first so both directions map to same session
            key_fwd = (src_ip, src_port, dst_ip, dst_port)
            key_rev = (dst_ip, dst_port, src_ip, src_port)
            key = key_fwd if key_fwd in self._sessions else (
                key_rev if key_rev in self._sessions else key_fwd
            )

            session = self._sessions.get(key)

            if rst:
                if session:
                    session["state"] = "CLOSED"
                    session["last_seen"] = now
                return

            if syn and not ack:
                # SYN → new connection attempt
                self._sessions[key] = {
                    "state": "SYN_SENT",
                    "start_time": now,
                    "last_seen": now,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                }
                self._handshake_events.append({
                    "time": ts_str,
                    "type": "SYN",
                    "src": f"{src_ip}:{src_port}",
                    "dst": f"{dst_ip}:{dst_port}",
                })
                return

            if session is None:
                # Packet mid-stream; create as ESTABLISHED
                self._sessions[key] = {
                    "state": "ESTABLISHED",
                    "start_time": now,
                    "last_seen": now,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                }
                return

            session["last_seen"] = now

            if syn and ack:
                if session["state"] == "SYN_SENT":
                    session["state"] = "SYN_ACK_RECV"
                    self._handshake_events.append({
                        "time": ts_str,
                        "type": "SYN-ACK",
                        "src": f"{src_ip}:{src_port}",
                        "dst": f"{dst_ip}:{dst_port}",
                    })

            elif ack and not fin:
                if session["state"] == "SYN_ACK_RECV":
                    session["state"] = "ESTABLISHED"
                    self._handshake_events.append({
                        "time": ts_str,
                        "type": "ACK (ESTABLISHED)",
                        "src": f"{src_ip}:{src_port}",
                        "dst": f"{dst_ip}:{dst_port}",
                    })
                    self._handshake_events.append({
                        "time": ts_str,
                        "type": "✅ Connection Established",
                        "src": f"{src_ip}",
                        "dst": f"{dst_ip}",
                    })

            if fin:
                if session["state"] in ("ESTABLISHED", "SYN_ACK_RECV"):
                    session["state"] = "FIN_WAIT"

    def get_active_sessions(self) -> list:
        """Return list of sessions that are not CLOSED, newest-last."""
        with self._lock:
            result = []
            for s in self._sessions.values():
                if s["state"] != "CLOSED":
                    result.append(dict(s))
            return result

    def get_all_sessions(self) -> list:
        """Return all tracked sessions including closed ones."""
        with self._lock:
            return [dict(s) for s in self._sessions.values()]

    def get_session_count(self) -> int:
        """Return the count of non-CLOSED sessions."""
        with self._lock:
            return sum(
                1 for s in self._sessions.values() if s["state"] != "CLOSED"
            )

    def get_handshake_events(self, n: int = 50) -> list:
        """Return the last *n* handshake events (newest last)."""
        with self._lock:
            events = list(self._handshake_events)
        return events[-n:]

    def reset(self) -> None:
        """Clear all sessions and handshake event history."""
        with self._lock:
            self._sessions.clear()
            self._handshake_events.clear()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _prune_old_sessions(self, now: float) -> None:
        """Remove sessions older than session_timeout. Must hold _lock."""
        cutoff = now - self.session_timeout
        stale = [
            k for k, s in self._sessions.items()
            if s["last_seen"] < cutoff
        ]
        for k in stale:
            del self._sessions[k]
