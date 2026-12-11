import asyncio
import json
import time
from datetime import datetime
from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP, ICMP, DNS, ARP, Raw
import websockets

CONNECTED_CLIENTS = set()
PACKET_ID = 0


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
        protocol = "HTTPS" if (tcp.sport == 443 or tcp.dport == 443) else "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        flags = str(tcp.flags)
        headers["TCP-Flags"] = flags
        headers["Seq / Ack"] = f"{tcp.seq} / {tcp.ack}"
        headers["Window"] = str(tcp.window)

        if "R" in flags:
            severity = "error"
        elif "F" in flags or tcp.window == 0:
            severity = "warning"

        info = f"{src_port} -> {dst_port} [{flags}] Seq={tcp.seq} Win={tcp.window} Len={len(tcp.payload)}"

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
            severity = "error"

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
            severity = "error"

    # Extract raw bytes (capped at 512 bytes for UI performance)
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

    # Set iface="eth0" or iface="en0" if you want to pin a specific NIC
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
