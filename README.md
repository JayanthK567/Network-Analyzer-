# OS Raw Packet Sniffer & Network Analyzer

A real-time, OS-level network packet sniffer and traffic analyzer built with a **Python (`scapy`)** raw-socket capture daemon and a **React + TypeScript** WebSocket dashboard.

It captures live frames directly from your Network Interface Card (NIC), dissects Layer 2–7 headers, flags network anomalies (TCP `RST`/`FIN`, DNS errors, ICMP unreachable), plots real-time throughput, and provides a Wireshark-style Hex/ASCII payload inspector.

---

## Screenshots

> **How to add your screenshots:** Create a `screenshots/` folder in the root of this repository, save your PNG/JPG captures with the filenames below (or update the paths), and commit them to GitHub.

### 1. Live Capture Dashboard & Bandwidth Telemetry
![Live Packet Capture Dashboard](screenshots/dashboard-overview.png)
*Real-time NIC throughput graph (KB/s & packets/sec), protocol distribution breakdown, and live packet stream.*

### 2. Deep Packet & Hex/ASCII Payload Inspector
![Frame Header and Hex Dump Inspector](screenshots/packet-inspector.png)
*Decoded IP/TCP/UDP/DNS header fields alongside raw hexadecimal and ASCII byte inspection.*

### 3. Protocol & Anomaly Filtering
![Protocol and Severity Filtering](screenshots/traffic-filtering.png)
*Filtering captured traffic by IP address, port, protocol (`HTTPS`, `QUIC`, `TCP`, `UDP`, `DNS`, `ICMP`, `ARP`), and severity.*

---

## Architecture

```text
┌─────────────────────┐      Raw Sockets      ┌──────────────────────────────┐
│  OS Network Card    │ ────────────────────▶ │  backend/sniffer.py (Scapy)  │
│  (Wi-Fi / Ethernet) │                       │  Dissects L2–L7 & Hex Bytes  │
└─────────────────────┘                       └──────────────┬───────────────┘
                                                             │ WebSocket
                                                             │ ws://127.0.0.1:8765
                                                             ▼
┌─────────────────────┐      JSON Export      ┌──────────────────────────────┐
│  Local Capture File │ ◀──────────────────── │  React + TypeScript UI       │
│  (os-capture.json)  │                       │  Live Table, Graphs & Hex    │
└─────────────────────┘                       └──────────────────────────────┘
```

---

## Key Features

- **OS-Level Live Packet Capture:** Uses `scapy`'s `AsyncSniffer` to capture raw packets directly from system network interfaces.
- **Multi-Protocol Dissection:** Parses **ARP**, **IPv4/IPv6**, **TCP**, **UDP**, **HTTPS**, **QUIC**, **DNS**, and **ICMP** frames.
- **Real-Time Telemetry:** Tracks live bandwidth (`KB/s`), packet rate (`pps`), total capture volume, and protocol distribution over a 40-second rolling window.
- **Anomaly Highlighting:** Automatically flags TCP `RST`/`FIN` packets, zero-window events, non-zero DNS response codes, and ICMP destination unreachable errors.
- **Frame & Hex Dissector:** Inspect decoded header metadata or view raw packet bytes formatted in standard 16-byte offset Hex + ASCII columns.
- **Stream Controls & Export:** Pause/resume live capture, filter by IP/port/keyword/protocol, and export filtered captures to JSON.

---

## Project Structure

```text
network-analyzer/
├── backend/
│   ├── sniffer.py          # Scapy packet capture daemon & WebSocket server
│   └── requirements.txt    # Python dependencies (scapy, websockets)
├── screenshots/            # Project screenshots for README
├── src/
│   ├── App.tsx             # Main React analyzer UI & WebSocket client
│   └── main.tsx            # React entry point
├── index.html              # HTML entry point (includes Tailwind CSS)
├── package.json
└── README.md
```

---

## Getting Started

### Prerequisites

- **Python 3.10+**
- **Node.js 18+** and **npm**
- **Root / Administrator privileges** (required by the OS kernel to open raw network sockets)
- **Windows Users Only:** Install [Npcap](https://npcap.com/) with *"Install Npcap in WinPcap API-compatible Mode"* checked.

---

### 1. Backend Setup (Python Packet Sniffer)

Create an isolated virtual environment and install the required Python packages:

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
```

---

### 2. Frontend Setup (React Dashboard)

Install the Node.js dependencies:

```bash
npm install
```

---

## Running the Application

You need **two terminals** running simultaneously: one for the privileged packet capture daemon and one for the React frontend.

### Terminal 1 — Start the OS Packet Sniffer

**Linux / macOS:**
```bash
sudo .venv/bin/python backend/sniffer.py
```

**Windows (run Command Prompt or PowerShell as Administrator):**
```powershell
.venv\Scripts\python backend\sniffer.py
```

You should see:
```text
[*] OS Packet Sniffer active -> ws://127.0.0.1:8765
```

*(Optional: To capture on a specific network adapter instead of all interfaces, pass `iface="eth0"` or `iface="wlan0"` to `AsyncSniffer(...)` in `backend/sniffer.py`.)*

---

### Terminal 2 — Start the React UI

```bash
npm run dev
```

Open the local URL printed by Vite (typically `http://localhost:5173`) in your browser. The header badge will switch to **`CONNECTED`** and start streaming live packets.

---

## Troubleshooting

- **`ModuleNotFoundError: No module named 'scapy'` when running with `sudo`:**  
  `sudo` resets environment paths and ignores user-installed packages (`~/.local`). Always invoke the virtual environment's Python binary directly (`sudo .venv/bin/python backend/sniffer.py`).
- **UI shows `DISCONNECTED`:**  
  Confirm `sniffer.py` is running with `sudo`/Administrator rights on port `8765` and is not blocked by a local firewall. The frontend will automatically retry connecting every 3 seconds.

---

## Disclaimer

This tool is intended for **educational purposes, network diagnostics, and authorized traffic analysis** on networks and machines you own or have explicit permission to monitor.
