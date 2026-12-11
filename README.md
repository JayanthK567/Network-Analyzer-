# OS Raw Packet Sniffer & Network Analyzer

A real-time, OS-level network packet sniffer and diagnostic dashboard powered by a **Python (`scapy`)** raw-socket capture daemon and a zero-dependency **React + TypeScript** WebSocket UI.

It captures live frames directly from your Network Interface Card (NIC), dissects Layer 2–7 protocol headers, plots real-time bandwidth telemetry, inspects raw hexadecimal/ASCII payloads, and provides **automatic root-cause suggestions** whenever network errors or warnings occur.

---

## Key Features

- **Automatic Error & Warning Root-Cause Suggestions:** Detects abnormal packets (TCP `RST`/`FIN`, zero-window stalls, DNS failures, ICMP unreachable messages, unencrypted HTTP, ARP anomalies) and displays a diagnostic card in the Frame Inspector explaining the **Usual Cause** and a recommended **Next Check**.
- **OS-Level Live Packet Capture:** Uses `scapy`'s non-storing `AsyncSniffer` to capture raw Layer 2/3 frames directly from system network interfaces and stream them over `ws://127.0.0.1:8765`.
- **Real-Time NIC Bandwidth & Packet Rate Telemetry:** Tracks live throughput (`KB/s`), packet rate (`pps`), cumulative data volume, and a 40-second sliding bandwidth graph.
- **Interactive Protocol Distribution Breakdown:** Calculates live packet counts and percentage shares across protocols; click any protocol bar to isolate that traffic.
- **Multi-Criteria Search & Filtering:** Filter packets in real time by IP address, port number, frame ID, protocol (`HTTPS`, `QUIC`, `TCP`, `UDP`, `DNS`, `ICMP`, `ARP`), severity (`normal`, `warning`, `error`), or diagnostic cause keywords.
- **Dual-Mode Frame Inspector (Headers & Hex/ASCII Dump):** Inspect decoded Layer 2–7 header metadata or switch to a 16-byte offset Hex + ASCII payload dump (up to 512 bytes per frame).
- **Stream Playback & JSON Export:** Pause or resume the live feed without stopping backend capture, clear the 1,000-frame ring buffer, or export filtered packets to a local JSON file (`os-capture-<timestamp>.json`).
- **Auto-Reconnecting Socket Client:** Displays live connection status (`CONNECTED`, `CONNECTING`, `DISCONNECTED`) and retries connecting every 3 seconds if the daemon restarts.

---

## Screenshots

### 1. Full Dashboard Overview & Live Packet Stream
![Full Dashboard Overview](screenshots/dashboard-overview.png)
*Main analyzer interface showing live capture status, KPI summary cards, 40-second NIC bandwidth graph, protocol distribution breakdown, and color-coded packet stream.*

### 2. Automatic Error & Warning Root-Cause Suggestions
![Automatic Error Cause Suggestions](screenshots/error-cause-suggestions.png)
*Diagnostic callout inside the Frame Inspector explaining why a flagged error or warning likely occurred (Usual Cause) and how to troubleshoot it (Next Check).*

### 3. Multi-Criteria Search, Protocol & Severity Filtering
![Traffic Search and Filtering](screenshots/traffic-filtering.png)
*Search and filter toolbar for isolating captured frames by IP, port, keyword, protocol badges, and `normal` / `warning` / `error` severity toggles.*

### 4. Raw Hexadecimal & ASCII Payload Dump
![Hex and ASCII Dump](screenshots/hex-dumps.png)
*Wireshark-style 16-byte offset hex viewer alongside printable ASCII characters for raw packet inspection.*

---

## Automatic Error & Warning Root-Cause Suggestions

Whenever the backend dissector detects an anomalous frame, it highlights the row in the packet table, attaches a hover tooltip, and opens a diagnostic callout in the **Frame Inspector**. The explanations below reflect typical network causes and troubleshooting steps (exact causes vary by local topology and firewall configuration):

### Errors (Highlighted in Red)

| Detected Error | Typical Cause Explained by App | Suggested Next Check |
| :--- | :--- | :--- |
| **TCP Connection Reset (`RST`)** | Abrupt session termination typically caused by connecting to a closed port, an application crash, or a stateful firewall/NAT dropping an idle or blocked flow. | Check if the target service is listening on the destination port or if a firewall is rejecting packets. |
| **DNS FormErr (`RCODE 1`)** | The DNS server could not parse the query, usually due to a malformed packet, buggy DNS client, or incompatible EDNS extension. | Inspect the query payload or test the domain using `dig` / `nslookup`. |
| **DNS ServFail (`RCODE 2`)** | The recursive resolver failed to get a valid answer, typically due to upstream authoritative server timeouts, broken delegation, or DNSSEC validation failure. | Query an alternate resolver (e.g., `1.1.1.1` or `8.8.8.8`) to isolate upstream vs. local DNS issues. |
| **DNS NXDOMAIN (`RCODE 3`)** | The queried domain does not exist—usually caused by a hostname typo, an expired/unconfigured DNS record, or a private internal domain sent to a public resolver. | Verify hostname spelling and check `/etc/hosts` or internal split-DNS settings. |
| **DNS Refused (`RCODE 5`)** | The DNS server explicitly rejected the request, generally due to server access-control lists (ACLs) or firewall policies blocking recursion. | Check configured DNS server settings or VPN split-tunnel DNS rules. |
| **ICMP Network Unreachable (`Type 3, Code 0`)** | An intermediate router has no route to the destination network, typically due to missing routes or a disconnected upstream gateway. | Run `traceroute` to see which hop is dropping the route. |
| **ICMP Host Unreachable (`Type 3, Code 1`)** | The local router cannot reach the target IP, usually because the destination machine is offline or failing ARP resolution on its subnet. | Verify the target host is powered on and connected to the network. |
| **ICMP Port Unreachable (`Type 3, Code 3`)** | The target host received the packet, but no process is listening on that UDP port (common with closed QUIC/DNS/VoIP ports or `traceroute` probes). | Confirm the target service is running and bound to the expected UDP port. |
| **ICMP Fragmentation Needed (`Type 3, Code 4`)** | A packet with the Don't Fragment (`DF`) bit exceeded a link's MTU (commonly caused by VPN tunnels, PPPoE, or overlay networks). | Check interface MTU settings (`ip link`) or enable TCP MSS clamping. |
| **ICMP Admin Prohibited (`Type 3, Code 13`)** | A router ACL or host firewall actively blocked the traffic and returned an administrative rejection. | Review host firewall rules (`ufw`/`iptables`) or upstream security group policies. |

### Warnings (Highlighted in Amber)

| Detected Warning | Typical Cause Explained by App | Suggested Next Check |
| :--- | :--- | :--- |
| **TCP Zero Window Stall (`Win=0`)** | The receiver advertised zero buffer space, typically because the receiving application is overloaded and cannot read socket data fast enough. | Inspect CPU, disk I/O, or application thread saturation on the receiving host. |
| **Low TCP Receive Window (`Win < 1024`)** | The receiver's TCP buffer is nearly full due to temporary receiver congestion or slow application consumption. | Monitor whether this precedes a full Zero Window stall. |
| **TCP Connection Teardown (`FIN`)** | Graceful stream closure—normal when a request finishes, or indicative of short server keep-alive / proxy idle timeouts when occurring prematurely. | Correlate with upstream HTTP status codes or proxy idle timeout settings. |
| **Unencrypted HTTP (`Port 80`)** | Cleartext payload crossing the network without TLS encryption (such as legacy endpoints, captive portals, or HTTP-to-HTTPS redirects). | Ensure sensitive API calls use HTTPS (port `443`). |
| **ICMP Time Exceeded (`Type 11`)** | Packet `TTL` reached zero in transit, usually due to a routing loop or normal `traceroute` diagnostic probes. | Run `traceroute` to check for repeating router hops. |
| **ICMP Route Redirect (`Type 5`)** | A gateway router advised using a shorter local route (legitimate on multi-router LANs, or potential MITM route spoofing on untrusted networks). | Verify the sender IP matches your legitimate default gateway. |
| **Gratuitous ARP Announcement** | A host broadcast its own IP-to-MAC mapping (normal during DHCP/interface startup, or indicative of duplicate IP conflicts / ARP spoofing). | Verify no duplicate IP addresses exist on the local subnet. |

---

## Observable Network Details

### 1. Dashboard KPIs & Telemetry
- **Captured Frames:** Total packets stored in the 1,000-frame rolling buffer + count matching active filters.
- **Live Throughput:** Real-time ingress/egress bandwidth in `KB/s` and packet rate in `pps` (packets/sec).
- **Total Capture Volume:** Cumulative captured bytes formatted dynamically (`B`, `KB`, `MB`, `GB`).
- **Flagged Events:** Total warnings and errors detected in the current session.

### 2. Decoded Layer 2–7 Packet Fields
- **Frame Metadata:** Frame sequence number, millisecond capture timestamp (`HH:MM:SS.mmm`), total frame byte length, and raw bytes (up to 512B).
- **ARP (Layer 2):** Sender IP, target IP, `Hardware-Src` MAC, `Hardware-Dst` MAC, and operation (`Who has` / `Is at`).
- **IPv4 / IPv6 (Layer 3):** Source IP, destination IP, `IP-Version`, `TTL` (IPv4) or `Hop-Limit` (IPv6), and `IP-ID`.
- **TCP / HTTPS (Layer 4):** Source/destination ports (auto-labeled `HTTPS` on port `443`), `TCP-Flags` (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`), `Seq / Ack` numbers, Receive `Window` size, and payload byte length.
- **UDP / QUIC (Layer 4):** Source/destination ports (auto-labeled `QUIC` on UDP port `443`) and `UDP-Length`.
- **ICMP (Layer 4):** Message `Type` and `Code` (`ICMP-Type`).
- **DNS (Layer 7):** Hex transaction ID (`DNS-ID`), `Query` vs. `Response` direction, queried domain name, and `DNS-RCode`.

---

## System Architecture

```text
┌─────────────────────┐      Raw Sockets      ┌──────────────────────────────┐
│  OS Network Card    │ ────────────────────▶ │  backend/sniffer.py (Scapy)  │
│  (Wi-Fi / Ethernet) │                       │  Dissects L2–L7 & Diagnostics│
└─────────────────────┘                       └──────────────┬───────────────┘
                                                             │ WebSocket
                                                             │ ws://127.0.0.1:8765
                                                             ▼
┌─────────────────────┐      JSON Export      ┌──────────────────────────────┐
│  Local Capture File │ ◀──────────────────── │  React + TypeScript UI       │
│  (os-capture.json)  │                       │  Charts, Filters & Hex Dump  │
└─────────────────────┘                       └──────────────────────────────┘
```

---

## Required Dependencies

### System & OS Prerequisites
- **Python 3.10+**
- **Node.js 18+** and **npm**
- **Root / Administrator Privileges:** Required by the OS kernel to open raw Layer 2/3 network sockets.
- **Windows Only:** [Npcap](https://npcap.com/) installed with *"Install Npcap in WinPcap API-compatible Mode"* enabled.

### Backend Python Packages (`backend/requirements.txt`)
- **`scapy` (`>=2.8.0`):** Raw packet capture, Layer 2–7 protocol dissection, and asynchronous NIC sniffing.
- **`websockets` (`>=17.4`):** `asyncio` WebSocket server streaming JSON packet frames to the React frontend.

### Frontend Packages (`package.json`)
- **`react` & `react-dom` (`^18` or `^19`):** UI state management, ring buffer handling, and live table/inspector rendering.
- **`typescript` & `vite`:** Type-safe development server and bundler.
- **Tailwind CSS v4:** Utility-first styling loaded via `@tailwindcss/browser@4` in `index.html`.
- *Note: Charts and icons use native SVG and Unicode symbols—no external icon or charting libraries are required.*

---

## Installation & Usage

### 1. Clone the Repository
```bash
git clone https://github.com/JayanthK567/Network-Analyzer-
cd network-analyzer
```

### 2. Set Up the Python Backend
Create a project virtual environment so `scapy` and `websockets` remain accessible when running with `sudo`:

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
```

### 3. Install Frontend Dependencies
```bash
npm install
```

### 4. Run the Application (Two Terminals)

**Terminal 1 — Start the OS Packet Sniffer Daemon:**

On **Linux / macOS**:
```bash
sudo .venv/bin/python backend/sniffer.py
```

On **Windows** (run Command Prompt or PowerShell as **Administrator**):
```powershell
.venv\Scripts\python backend\sniffer.py
```

Expected output:
```text
[*] OS Packet Sniffer active -> ws://127.0.0.1:8765
```

*(Optional: To sniff a single specific adapter instead of all interfaces, pass `iface="eth0"` or `iface="wlan0"` to `AsyncSniffer(...)` in `backend/sniffer.py`.)*

**Terminal 2 — Start the React Dashboard:**
```bash
npm run dev
```

Open the local URL printed by Vite (typically `http://localhost:5173`) in your browser. Once connected, the header badge switches to **`CONNECTED`** and live frames begin streaming immediately.

---

## Troubleshooting

- **`ModuleNotFoundError: No module named 'scapy'` when running with `sudo`:**  
  `sudo` resets environment variables and ignores user-level `site-packages` (`~/.local`). Invoke the virtual environment's Python binary directly (`sudo .venv/bin/python backend/sniffer.py`).
- **UI displays `DISCONNECTED` banner:**  
  Verify `sniffer.py` is running with root/Administrator rights on `127.0.0.1:8765` and not blocked by a local firewall. Use Chrome, Brave, Edge, or Firefox.
- **TypeScript build error (`TS6133: 'React' is declared but its value is never read`):**  
  Ensure `src/App.tsx` imports only the used React hooks (`import { useState, ... } from 'react';`) without an unused default `React` import.

---

## Disclaimer

This tool is intended strictly for **educational purposes, network troubleshooting, and authorized traffic analysis** on machines and networks you own or have explicit permission to monitor.
