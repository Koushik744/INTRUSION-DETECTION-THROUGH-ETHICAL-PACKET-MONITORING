<<<<<<< HEAD
# INTRUSION-DETECTION-THROUGH-ETHICAL-PACKET-MONITORING
=======
# Intrusion Detection through Ethical Packet Monitoring

> **⚠ Ethical Notice:** This tool is designed **exclusively** for authorised,  
> educational, and research purposes. Only monitor networks you own or have  
> explicit written permission to monitor. Unauthorised packet sniffing is  
> illegal and unethical.

---

## 📌 Overview

A Python-based real-time network traffic monitoring system for cybersecurity education. It captures, analyses, filters, and alerts on live network traffic through a clean GUI interface.

---

## 🗂 Project Structure

```
Ethical-Network-Traffic-Monitoring/
├── network_monitor.py       → Main packet capture & analysis engine
├── gui_network_monitor.py   → Tkinter GUI interface (entry point)
├── alert_system.py          → Suspicious activity detection
├── packet_logger.py         → Log file management
├── filters.py               → IP / Protocol / Port filtering
├── requirements.txt         → Python dependencies
├── README.md                → This file
└── packet_log.txt           → Auto-generated packet log
```

---

## ⚙ Requirements

| Requirement | Version |
|---|---|
| Python | 3.10+ |
| Scapy | 2.6.1+ |
| Npcap (Windows) | Latest |
| OS Privileges | **Administrator / root** |

> **Windows users:** Install [Npcap](https://npcap.com/#download) before running.  
> Run your terminal or IDE **as Administrator**.

---

## 🚀 Installation & Running

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Launch the GUI (must be run as Administrator)

```

---

## 🔍 Features

### 1️⃣ Packet Capture
Real-time sniffing via Scapy on a background daemon thread. Runs continuously until stopped.

### 2️⃣ Packet Analysis
Extracts: **Source IP**, **Destination IP**, **Protocol** (TCP/UDP/ICMP/Other), **Ports**, **Packet size**.

### 3️⃣ Filtering (`filters.py`)
Combine any of three independent filters:
- **IP Filter** – match source or destination IP
- **Protocol Filter** – TCP / UDP / ICMP / OTHER
- **Port Filter** – match source or destination port

### 4️⃣ Suspicious Activity Detection (`alert_system.py`)
Rolling 60-second window detection for:

| Behaviour | Threshold | Alert |
|---|---|---|
| Traffic flood | > 100 packets/min from one IP | High-traffic / DoS warning |
| Port scan | > 20 distinct ports from one IP | Port scan warning |
| Repeated connections | > 50 same src→dst pairs/min | Repeated connection warning |

### 5️⃣ Logging (`packet_logger.py`)
All packets and alerts are appended to `packet_log.txt` with timestamps for forensic review.

### 6️⃣ GUI (`gui_network_monitor.py`)
| Component | Description |
|---|---|
| Filter Panel | IP, Protocol, Port inputs |
| Live Traffic Table | Real-time scrollable packet display with per-protocol colour coding |
| Alert Panel | Red-highlighted suspicious activity warnings |
| Status Bar | Packet count, alert count, monitoring state |
| Start / Stop Buttons | One-click monitoring control |

---

## 🔄 Data Flow

```
Network Traffic
      ↓
Packet Capture (Scapy sniff thread)
      ↓
Filter Engine (filters.py)
      ↓
Alert Analyser (alert_system.py)
      ↓
Logger (packet_logger.py) + GUI Display
```

---


## 📄 Log File Format

```
[PACKET] 2026-02-24 14:20:01 | SRC: 192.168.1.5:54321 → DST: 8.8.8.8:53 | Proto: UDP | Size: 68 bytes
[ALERT]  2026-02-24 14:20:45 | ⚠ PORT SCAN: 10.0.0.2 probed 20 distinct ports in 60s
```

---

## 🚀 Future Enhancements

- AI-based anomaly detection (ML models for traffic classification)
- Visualization graphs (matplotlib / plotly dashboards)
- Database logging (SQLite / PostgreSQL)
- Automated intrusion response (block suspicious IPs via firewall rules)
- Web-based interface (Flask / FastAPI dashboard)
- Cloud monitoring integration

---

## 📝 Modules Reference

| File | Class / Functions | Role |
|---|---|---|
| `filters.py` | `apply_filters()`, `filter_by_ip/protocol/port()` | Packet filtering |
| `packet_logger.py` | `PacketLogger` | Log file I/O |
| `alert_system.py` | `AlertSystem` | Threat detection |
| `network_monitor.py` | `NetworkMonitor` | Capture engine |
| `gui_network_monitor.py` | `NetworkMonitorApp` | Tkinter GUI |

---

*Built with Python · Scapy · Tkinter — Academic Cybersecurity Project*
>>>>>>> 3f0beaf (Initial commit)
