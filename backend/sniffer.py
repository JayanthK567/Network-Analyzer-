import asyncio
import json
import time
from datetime import datetime
from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP, ICMP, DNS, ARP
import websockets

CONNECTED_CLIENTS = set()
PACKET_ID = 0

DNS_RCODE_DIAGNOSTICS = {
    1: (
        "DNS Format Error (FORMERR)",
        "The DNS server could not parse the query. Usually caused by a malformed packet, buggy DNS client, or incompatible EDNS extension.",
        "Inspect the query payload or test the domain using `dig` / `nslookup`.",
    ),
    2: (
        "DNS Server Failure (SERVFAIL)",
        "The recursive resolver failed to get a valid answer. Usually caused by upstream authoritative server timeouts, broken delegation, or DNSSEC validation failure.",
        "Try querying an alternate resolver (e.g., 1.1.1.1 or 8.8.8.8) to isolate upstream vs. local DNS issues.",
    ),
    3: (
        "DNS Non-Existent Domain (NXDOMAIN)",
        "The queried domain does not exist. Usually caused by a typo in the hostname, an expired/unconfigured DNS record, or a private internal domain sent to a public resolver.",
        "Verify the hostname spelling and check `/etc/hosts` or internal split-DNS settings.",
    ),
    5: (
        "DNS Query Refused (REFUSED)",
        "The DNS server explicitly rejected the request. Usually caused by server access-control lists (ACLs) or firewall policies blocking recursion from your IP.",
        "Check your configured DNS server settings or VPN split-tunnel DNS rules.",
    ),
}

ICMP_UNREACHABLE_CODES = {
    0: (
        "ICMP Network Unreachable",
        "An intermediate router has no route to the destination network. Usually caused by missing static/dynamic routes or a disconnected upstream gateway.",
        "Run `traceroute` to see which hop is dropping the route.",
    ),
    1: (
        "ICMP Host Unreachable",
        "The local router cannot reach the target IP. Usually caused by the destination machine being offline or failing ARP resolution on its subnet.",
        "Verify the target host is powered on and connected to the network.",
    ),
    3: (
        "ICMP Port Unreachable",
        "The target host received the packet but no process is listening on that UDP port. Commonly triggered by closed QUIC/DNS/VoIP ports or `traceroute` probes.",
        "Confirm the target service is running and bound to the expected UDP port.",
    ),
    4: (
        "ICMP Fragmentation Needed (PMTU Issue)",
        "A packet with the Don't Fragment (DF) bit set exceeded a link's MTU. Usually caused by VPN tunnels, PPPoE links, or overlay networks with smaller MTU sizes.",
        "Check interface MTU settings (`ip link`) or enable TCP MSS clamping.",
    ),
    13: (
        "ICMP Administratively Prohibited",
        "A router ACL or firewall actively blocked the traffic and returned an administrative rejection.",
        "Review host firewall rules (`ufw`/`iptables`) or upstream security group policies.",
    ),
}


def set_diagnostic(
    current_severity: str,
    current_diag: dict | None,
    new_severity: str,
    title: str,
    cause: str,
    hint: str,
) -> tuple[str, dict]:
    """Upgrade severity (error > warning > normal) and attach diagnostic context."""
    rank = {"normal": 0, "warning": 1, "error": 2}
    if rank[new_severity] >= rank[current_severity]:
        return new_severity, {"title": title, "cause": cause, "hint": hint}
    return current_severity, current_diag  # type: ignore


def dissect_packet(pkt) -> dict | None:
    global PACKET_ID
    PACKET_ID += 1

    now = datetime.now()
    timestamp = now.strftime("%H:%M:%S.") + f"{now.microsecond // 1000:03d}"
    length = len(pkt)

    src = "0.0.0.0"
    dst = "0.0.0.0"
    src_port = 0
    dst_port = 0
    protocol = "OTHER"
    severity = "normal"
    diagnostic: dict | None = None
    info = pkt.summary()
    headers = {
        "Frame-Length": f"{length} bytes",
        "Capture-Time": now.isoformat(),
    }

    # Layer 2 / ARP
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        protocol = "ARP"
        src = arp.psrc
        dst = arp.pdst
        op = "Who has" if arp.op == 1 else "Is at"
        info = f"{op} {arp.pdst}? Tell {arp.psrc}"
        headers["Hardware-Src"] = arp.hwsrc
        headers["Hardware-Dst"] = arp.hwdst

        if arp.op == 2 and arp.psrc == arp.pdst:
            severity, diagnostic = set_diagnostic(
                severity,
                diagnostic,
                "warning",
                "Gratuitous ARP Announcement",
                "A host is broadcasting its own IP-to-MAC mapping. Usually normal during DHCP/interface startup, though repeated unsolicited replies can indicate IP conflicts or ARP spoofing.",
                "Verify no duplicate IP addresses exist on the local subnet.",
            )

    # Layer 3: IPv4 / IPv6
    elif pkt.haslayer(IP):
        ip = pkt[IP]
        src = ip.src
        dst = ip.dst
        headers["IP-Version"] = "IPv4"
        headers["TTL"] = str(ip.ttl)
        headers["IP-ID"] = str(ip.id)
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src = ip6.src
        dst = ip6.dst
        headers["IP-Version"] = "IPv6"
        headers["Hop-Limit"] = str(ip6.hlim)

    # Layer 4: TCP / UDP / ICMP
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        if src_port == 443 or dst_port == 443:
            protocol = "HTTPS"
        else:
            protocol = "TCP"

        flags = str(tcp.flags)
        payload_len = len(tcp.payload)
        headers["TCP-Flags"] = flags
        headers["Seq / Ack"] = f"{tcp.seq} / {tcp.ack}"
        headers["Window"] = str(tcp.window)

        if "R" in flags:
            severity, diagnostic = set_diagnostic(
                severity,
                diagnostic,
                "error",
                "TCP Connection Reset (RST)",
                "The connection was abruptly terminated without a graceful handshake. Usually caused by connecting to a closed port, an application crash, or a stateful firewall/NAT dropping an idle or blocked session.",
                "Check if the target service is listening on the destination port or if a firewall is rejecting packets.",
            )
        elif tcp.window == 0 and "F" not in flags:
            severity, diagnostic = set_diagnostic(
                severity,
                diagnostic,
                "warning",
                "TCP Zero Window Stall (Win=0)",
                "The receiver advertised zero available buffer space. Typically caused by the receiving application being overloaded and unable to read socket data as fast as it arrives.",
                "Inspect CPU, disk I/O, or application thread saturation on the receiving host.",
            )
        elif "F" in flags:
            severity, diagnostic = set_diagnostic(
                severity,
                diagnostic,
                "warning",
                "TCP Connection Teardown (FIN)",
                "One side initiated a graceful connection close. Normal at the end of a request, though frequent unexpected FINs often point to short server keep-alive timeouts or proxy resets.",
                "Correlate with upstream HTTP status codes or proxy idle timeout settings.",
            )
        elif tcp.window < 1024 and "S" not in flags:
            severity, diagnostic = set_diagnostic(
                severity,
                diagnostic,
                "warning",
                f"Low TCP Receive Window ({tcp.window}B)",
                "The receiver's TCP buffer is nearly full. Usually caused by temporary receiver congestion or slow application consumption.",
                "Monitor if this precedes a full Zero Window stall.",
            )

        if (src_port == 80 or dst_port == 80) and payload_len > 0:
            severity, diagnostic = set_diagnostic(
                severity,
                diagnostic,
                "warning",
                "Unencrypted HTTP Traffic (Port 80)",
                "Payload data is crossing the network in plaintext without TLS encryption. Usually triggered by legacy endpoints, captive portals, or initial HTTP-to-HTTPS redirects.",
                "Ensure sensitive API calls use HTTPS (port 443).",
            )

        info = f"{src_port} -> {dst_port} [{flags}] Seq={tcp.seq} Win={tcp.window} Len={payload_len}"

    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        protocol = "QUIC" if (src_port == 443 or dst_port == 443) else "UDP"
        headers["UDP-Length"] = str(udp.len)
        info = f"{src_port} -> {dst_port} Len={udp.len}"

    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        protocol = "ICMP"
        headers["ICMP-Type"] = f"{icmp.type} (Code {icmp.code})"
        info = f"ICMP Type={icmp.type} Code={icmp.code}"

        if icmp.type == 3:
            title, cause, hint = ICMP_UNREACHABLE_CODES.get(
                icmp.code,
                (
                    f"ICMP Destination Unreachable (Code {icmp.code})",
                    "A router or host reported that the packet could not be delivered to its destination.",
                    "Inspect the embedded IP header inside the ICMP payload to see which flow failed.",
                ),
            )
            severity, diagnostic = set_diagnostic(severity, diagnostic, "error", title, cause, hint)
        elif icmp.type == 11:
            severity, diagnostic = set_diagnostic(
                severity,
                diagnostic,
                "warning",
                "ICMP Time Exceeded (TTL Expired)",
                "The packet's Time-To-Live counter hit zero in transit. Usually caused by a network routing loop or normal `traceroute` diagnostic probes.",
                "Run `traceroute` to check for repeating router hops.",
            )
        elif icmp.type == 5:
            severity, diagnostic = set_diagnostic(
                severity,
                diagnostic,
                "warning",
                "ICMP Route Redirect",
                "A gateway router advised the host to use a shorter route on the same subnet. Can occur legitimately on multi-router LANs, or indicate MITM route spoofing on untrusted networks.",
                "Verify the sender IP matches your legitimate default gateway.",
            )

    # Layer 7: DNS
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        protocol = "DNS"
        qname = dns.qd.qname.decode(errors="ignore").rstrip(".") if dns.qd else "query"
        qr = "Response" if dns.qr == 1 else "Query"
        info = f"Standard {qr} 0x{dns.id:04x} {qname}"
        headers["DNS-ID"] = f"0x{dns.id:04x}"
        headers["DNS-RCode"] = str(dns.rcode)

        if dns.rcode != 0:
            title, cause, hint = DNS_RCODE_DIAGNOSTICS.get(
                dns.rcode,
                (
                    f"DNS Error Response (RCODE {dns.rcode})",
                    "The DNS resolver returned a non-zero error code indicating the query could not be completed normally.",
                    "Check resolver logs and query parameters.",
                ),
            )
            severity, diagnostic = set_diagnostic(severity, diagnostic, "error", title, cause, hint)

    if diagnostic:
        headers["Diagnostic-Cause"] = diagnostic["title"]

    raw_bytes = bytes(pkt)[:512]
    hex_bytes = list(raw_bytes)

    return {
        "id": PACKET_ID,
        "timestamp": timestamp,
        "epoch": int(time.time() * 1000),
        "source": src,
        "destination": dst,
        "srcPort": src_port,
        "dstPort": dst_port,
        "protocol": protocol,
        "length": length,
        "severity": severity,
        "diagnostic": diagnostic,
        "info": info,
        "headers": headers,
        "rawBytes": hex_bytes,
    }


async def ws_handler(websocket):
    CONNECTED_CLIENTS.add(websocket)
    try:
        await websocket.wait_closed()
    finally:
        CONNECTED_CLIENTS.discard(websocket)


async def broadcast_loop(queue: asyncio.Queue):
    while True:
        packet_data = await queue.get()
        if not CONNECTED_CLIENTS:
            continue
        payload = json.dumps(packet_data)
        await asyncio.gather(
            *(client.send(payload) for client in list(CONNECTED_CLIENTS)),
            return_exceptions=True,
        )


async def main():
    loop = asyncio.get_running_loop()
    packet_queue: asyncio.Queue = asyncio.Queue(maxsize=2000)

    def on_packet(pkt):
        parsed = dissect_packet(pkt)
        if parsed and not packet_queue.full():
            loop.call_soon_threadsafe(packet_queue.put_nowait, parsed)

    sniffer = AsyncSniffer(prn=on_packet, store=False)
    sniffer.start()
    print("[*] OS Packet Sniffer active -> ws://127.0.0.1:8765")

    try:
        async with websockets.serve(ws_handler, "127.0.0.1", 8765):
            await broadcast_loop(packet_queue)
    finally:
        sniffer.stop()


if __name__ == "__main__":
    asyncio.run(main())
