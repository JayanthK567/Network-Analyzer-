import { useState, useEffect, useMemo, useRef, useCallback } from 'react';

type ProtocolType = 'HTTPS' | 'QUIC' | 'TCP' | 'UDP' | 'DNS' | 'ICMP' | 'ARP' | 'OTHER';
type Severity = 'normal' | 'warning' | 'error';
type ConnectionState = 'connecting' | 'connected' | 'disconnected';

interface DiagnosticInfo {
  title: string;
  cause: string;
  hint: string;
}

interface Packet {
  id: number;
  timestamp: string;
  epoch: number;
  source: string;
  destination: string;
  srcPort: number;
  dstPort: number;
  protocol: ProtocolType;
  length: number;
  severity: Severity;
  diagnostic?: DiagnosticInfo | null;
  info: string;
  headers: Record<string, string>;
  rawBytes: number[];
}

interface ThroughputPoint {
  time: string;
  kbps: number;
  pps: number;
}

const WS_URL = 'ws://127.0.0.1:8765';
const MAX_BUFFER = 1000;

const formatBytes = (bytes: number): string => {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const units = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${(bytes / Math.pow(k, i)).toFixed(2)} ${units[i]}`;
};

const formatHexLines = (bytes: number[]): string[] => {
  if (!bytes || bytes.length === 0) return ['0000   (no payload bytes captured)'];
  const lines: string[] = [];

  for (let offset = 0; offset < bytes.length; offset += 16) {
    const chunk = bytes.slice(offset, offset + 16);
    const hexPart = chunk
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(' ')
      .padEnd(47, ' ');
    const asciiPart = chunk
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
      .join('');
    lines.push(`${offset.toString(16).padStart(4, '0')}   ${hexPart}   ${asciiPart}`);
  }
  return lines;
};

export default function App() {
  const [packets, setPackets] = useState<Packet[]>([]);
  const [connState, setConnState] = useState<ConnectionState>('disconnected');
  const [isPaused, setIsPaused] = useState<boolean>(false);
  const [selectedPacketId, setSelectedPacketId] = useState<number | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [protocolFilter, setProtocolFilter] = useState<ProtocolType | 'ALL'>('ALL');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [inspectorTab, setInspectorTab] = useState<'headers' | 'hex'>('headers');
  const [throughput, setThroughput] = useState<ThroughputPoint[]>([]);

  const wsRef = useRef<WebSocket | null>(null);
  const isPausedRef = useRef<boolean>(isPaused);
  const secondBytesRef = useRef<number>(0);
  const secondPacketsRef = useRef<number>(0);

  useEffect(() => {
    isPausedRef.current = isPaused;
  }, [isPaused]);

  const connectWebSocket = useCallback(() => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) return;

    setConnState('connecting');
    const ws = new WebSocket(WS_URL);
    wsRef.current = ws;

    ws.onopen = () => {
      setConnState('connected');
    };

    ws.onmessage = (event) => {
      if (isPausedRef.current) return;
      try {
        const pkt: Packet = JSON.parse(event.data);
        secondBytesRef.current += pkt.length;
        secondPacketsRef.current += 1;

        setPackets((prev) => [pkt, ...prev.slice(0, MAX_BUFFER - 1)]);
      } catch {
        // Ignore malformed frames
      }
    };

    ws.onclose = () => {
      setConnState('disconnected');
    };

    ws.onerror = () => {
      ws.close();
    };
  }, []);

  useEffect(() => {
    connectWebSocket();
    const reconnectTimer = setInterval(() => {
      if (!wsRef.current || wsRef.current.readyState === WebSocket.CLOSED) {
        connectWebSocket();
      }
    }, 3000);

    return () => {
      clearInterval(reconnectTimer);
      wsRef.current?.close();
    };
  }, [connectWebSocket]);

  useEffect(() => {
    const ticker = setInterval(() => {
      const kbps = Number((secondBytesRef.current / 1024).toFixed(2));
      const pps = secondPacketsRef.current;
      secondBytesRef.current = 0;
      secondPacketsRef.current = 0;

      setThroughput((prev) => [
        ...prev.slice(-39),
        {
          time: new Date().toTimeString().split(' ')[0],
          kbps,
          pps,
        },
      ]);
    }, 1000);

    return () => clearInterval(ticker);
  }, []);

  const filteredPackets = useMemo(() => {
    return packets.filter((pkt) => {
      if (protocolFilter !== 'ALL' && pkt.protocol !== protocolFilter) return false;
      if (severityFilter !== 'ALL' && pkt.severity !== severityFilter) return false;
      if (searchQuery.trim() !== '') {
        const q = searchQuery.toLowerCase();
        return (
          pkt.source.toLowerCase().includes(q) ||
          pkt.destination.toLowerCase().includes(q) ||
          pkt.info.toLowerCase().includes(q) ||
          pkt.protocol.toLowerCase().includes(q) ||
          (pkt.diagnostic?.title.toLowerCase().includes(q) ?? false) ||
          (pkt.diagnostic?.cause.toLowerCase().includes(q) ?? false) ||
          String(pkt.srcPort).includes(q) ||
          String(pkt.dstPort).includes(q) ||
          String(pkt.id).includes(q)
        );
      }
      return true;
    });
  }, [packets, protocolFilter, severityFilter, searchQuery]);

  const stats = useMemo(() => {
    const totalBytes = packets.reduce((sum, p) => sum + p.length, 0);
    const anomalies = packets.filter((p) => p.severity !== 'normal').length;
    const counts: Record<string, number> = {};

    packets.forEach((p) => {
      counts[p.protocol] = (counts[p.protocol] || 0) + 1;
    });

    return { totalBytes, anomalies, counts };
  }, [packets]);

  const selectedPacket = useMemo(
    () => packets.find((p) => p.id === selectedPacketId) || filteredPackets[0] || null,
    [packets, selectedPacketId, filteredPackets]
  );

  const handleExportJSON = () => {
    const blob = new Blob([JSON.stringify(filteredPackets, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `os-capture-${new Date().toISOString().slice(0, 19)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const maxKbps = Math.max(10, ...throughput.map((t) => t.kbps));
  const polylinePoints =
    throughput.length > 1
      ? throughput
          .map((pt, i) => {
            const x = (i / (throughput.length - 1)) * 600;
            const y = 105 - (pt.kbps / maxKbps) * 90;
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(' ')
      : '';

  const protocolColors: Record<string, string> = {
    HTTPS: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    QUIC: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
    TCP: 'bg-blue-500/15 text-blue-400 border-blue-500/30',
    UDP: 'bg-purple-500/15 text-purple-400 border-purple-500/30',
    DNS: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    ICMP: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    ARP: 'bg-pink-500/15 text-pink-400 border-pink-500/30',
    OTHER: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
  };

  const latestSample = throughput[throughput.length - 1] || { kbps: 0, pps: 0 };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans flex flex-col">
      {/* Header */}
      <header className="border-b border-slate-800 bg-slate-900/90 px-6 py-3.5 flex flex-wrap items-center justify-between gap-4 sticky top-0 z-20">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="font-semibold text-base tracking-tight text-white">
              OS Raw Packet Sniffer
            </h1>
            <span
              className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-0.5 rounded-full font-mono border ${
                connState === 'connected'
                  ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                  : connState === 'connecting'
                  ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                  : 'bg-rose-500/10 text-rose-400 border-rose-500/30'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  connState === 'connected'
                    ? 'bg-emerald-400 animate-pulse'
                    : connState === 'connecting'
                    ? 'bg-amber-400'
                    : 'bg-rose-400'
                }`}
              />
              {connState.toUpperCase()}
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono mt-0.5">
            Socket Stream: {WS_URL} | Buffer: {packets.length}/{MAX_BUFFER} frames
          </p>
        </div>

        <div className="flex items-center gap-2 text-xs">
          {connState !== 'connected' && (
            <button
              onClick={connectWebSocket}
              className="px-3 py-1.5 rounded-lg font-medium bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/25 transition"
            >
              Reconnect
            </button>
          )}

          <button
            onClick={() => setIsPaused((p) => !p)}
            className={`px-3 py-1.5 rounded-lg font-medium border transition ${
              isPaused
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 hover:bg-emerald-500/25'
                : 'bg-amber-500/10 text-amber-300 border-amber-500/30 hover:bg-amber-500/20'
            }`}
          >
            {isPaused ? '▶ Resume Stream' : '❚❚ Pause Stream'}
          </button>

          <button
            onClick={handleExportJSON}
            className="px-3 py-1.5 rounded-lg font-medium bg-slate-800 text-slate-200 border border-slate-700 hover:bg-slate-700 transition"
          >
            ↓ Export JSON
          </button>

          <button
            onClick={() => {
              setPackets([]);
              setSelectedPacketId(null);
            }}
            className="px-3 py-1.5 rounded-lg font-medium bg-rose-500/10 text-rose-300 border border-rose-500/30 hover:bg-rose-500/20 transition"
          >
            ✕ Clear
          </button>
        </div>
      </header>

      {/* Disconnected Banner */}
      {connState === 'disconnected' && (
        <div className="bg-rose-950/50 border-b border-rose-800/60 px-6 py-2.5 text-xs text-rose-200 flex items-center justify-between">
          <span>
            Sniffer daemon unreachable at <code className="font-mono text-rose-100">{WS_URL}</code>.
            Start <code className="font-mono text-rose-100">sudo .venv/bin/python backend/sniffer.py</code> to begin
            capturing NIC frames.
          </span>
          <span className="font-mono text-rose-400">Auto-retrying...</span>
        </div>
      )}

      <main className="flex-1 p-6 max-w-[1600px] w-full mx-auto space-y-5">
        {/* KPI Row */}
        <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-xs text-slate-400 mb-1">CAPTURED FRAMES</div>
            <div className="text-2xl font-bold font-mono text-white">
              {packets.length.toLocaleString()}
            </div>
            <div className="text-xs text-slate-400 mt-1">
              Filtered view: <span className="text-slate-200 font-mono">{filteredPackets.length}</span>
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-xs text-slate-400 mb-1">LIVE THROUGHPUT</div>
            <div className="text-2xl font-bold font-mono text-cyan-400">
              {latestSample.kbps} <span className="text-sm font-normal text-slate-400">KB/s</span>
            </div>
            <div className="text-xs text-slate-400 mt-1 font-mono">
              {latestSample.pps} packets/sec
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-xs text-slate-400 mb-1">TOTAL CAPTURE VOLUME</div>
            <div className="text-2xl font-bold font-mono text-white">
              {formatBytes(stats.totalBytes)}
            </div>
            <div className="text-xs text-slate-400 mt-1">In-memory ring buffer</div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-xs text-slate-400 mb-1">FLAGGED EVENTS</div>
            <div className="text-2xl font-bold font-mono text-rose-400">{stats.anomalies}</div>
            <div className="text-xs text-slate-400 mt-1">Click any highlighted row for cause</div>
          </div>
        </section>

        {/* Throughput Graph + Protocol Breakdown */}
        <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between">
            <div className="flex items-center justify-between mb-2">
              <div>
                <h2 className="text-sm font-semibold text-white">NIC Bandwidth Telemetry (KB/s)</h2>
                <p className="text-xs text-slate-400">40-second sliding capture window</p>
              </div>
              <span className="text-xs font-mono text-slate-400">Peak: {maxKbps.toFixed(1)} KB/s</span>
            </div>

            <div className="w-full h-32 bg-slate-950 rounded-lg border border-slate-800 p-2">
              <svg viewBox="0 0 600 115" className="w-full h-full">
                {[25, 55, 85, 105].map((y) => (
                  <line
                    key={y}
                    x1="0"
                    y1={y}
                    x2="600"
                    y2={y}
                    stroke="#1e293b"
                    strokeDasharray="4 4"
                    strokeWidth="1"
                  />
                ))}
                {polylinePoints && (
                  <polyline
                    fill="none"
                    stroke="#22d3ee"
                    strokeWidth="2.2"
                    points={polylinePoints}
                  />
                )}
              </svg>
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <h2 className="text-sm font-semibold text-white mb-1">Captured Protocols</h2>
            <p className="text-xs text-slate-400 mb-3">Select a layer to filter table</p>
            <div className="space-y-2 max-h-36 overflow-y-auto pr-1">
              {Object.entries(stats.counts).length === 0 ? (
                <div className="text-xs text-slate-500 py-6 text-center">
                  Waiting for packets...
                </div>
              ) : (
                Object.entries(stats.counts)
                  .sort((a, b) => b[1] - a[1])
                  .map(([proto, count]) => {
                    const pct = packets.length ? Math.round((count / packets.length) * 100) : 0;
                    const active = protocolFilter === proto;
                    return (
                      <button
                        key={proto}
                        onClick={() =>
                          setProtocolFilter(active ? 'ALL' : (proto as ProtocolType))
                        }
                        className={`w-full text-left p-1.5 rounded-lg transition ${
                          active ? 'bg-slate-800 ring-1 ring-cyan-500/40' : 'hover:bg-slate-800/50'
                        }`}
                      >
                        <div className="flex justify-between text-xs font-mono mb-1">
                          <span className="text-slate-200">{proto}</span>
                          <span className="text-slate-400">
                            {count} ({pct}%)
                          </span>
                        </div>
                        <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div className="h-full bg-cyan-500" style={{ width: `${pct}%` }} />
                        </div>
                      </button>
                    );
                  })
              )}
            </div>
          </div>
        </section>

        {/* Filter Bar */}
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-3 flex flex-wrap items-center justify-between gap-3">
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by IP, port, protocol, error cause, or summary (e.g., RST, NXDOMAIN, 443)..."
            className="flex-1 min-w-[240px] bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />

          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            {(['ALL', 'HTTPS', 'QUIC', 'TCP', 'UDP', 'DNS', 'ICMP', 'ARP'] as const).map((proto) => (
              <button
                key={proto}
                onClick={() => setProtocolFilter(proto)}
                className={`px-2.5 py-1 rounded-md font-mono transition ${
                  protocolFilter === proto
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                }`}
              >
                {proto}
              </button>
            ))}

            <span className="text-slate-700 mx-1">|</span>

            {(['ALL', 'normal', 'warning', 'error'] as const).map((sev) => (
              <button
                key={sev}
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 rounded-md capitalize transition ${
                  severityFilter === sev
                    ? 'bg-slate-200 text-slate-950 font-semibold'
                    : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
        </section>

        {/* Packet Table + Frame Dissector */}
        <section className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <div className="xl:col-span-2 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="overflow-x-auto max-h-[480px] overflow-y-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-slate-950 text-slate-400 font-mono uppercase sticky top-0 z-10 border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 px-3">No.</th>
                    <th className="py-2.5 px-3">Time</th>
                    <th className="py-2.5 px-3">Source</th>
                    <th className="py-2.5 px-3">Destination</th>
                    <th className="py-2.5 px-3">Protocol</th>
                    <th className="py-2.5 px-3 text-right">Bytes</th>
                    <th className="py-2.5 px-3">Info & Diagnostics</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {filteredPackets.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-14 text-center text-slate-500 font-sans">
                        No captured frames match current filters.
                      </td>
                    </tr>
                  ) : (
                    filteredPackets.map((pkt) => {
                      const isSelected = selectedPacket?.id === pkt.id;
                      const rowClass = isSelected
                        ? 'bg-cyan-500/15'
                        : pkt.severity === 'error'
                        ? 'bg-rose-950/35 hover:bg-rose-950/55'
                        : pkt.severity === 'warning'
                        ? 'bg-amber-950/25 hover:bg-amber-950/45'
                        : 'hover:bg-slate-800/50';

                      return (
                        <tr
                          key={pkt.id}
                          onClick={() => setSelectedPacketId(pkt.id)}
                          title={
                            pkt.diagnostic
                              ? `${pkt.diagnostic.title}: ${pkt.diagnostic.cause}`
                              : undefined
                          }
                          className={`cursor-pointer transition-colors ${rowClass}`}
                        >
                          <td className="py-2 px-3 text-slate-400">{pkt.id}</td>
                          <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                            {pkt.timestamp}
                          </td>
                          <td className="py-2 px-3 text-slate-200 whitespace-nowrap">
                            {pkt.source}
                            {pkt.srcPort ? `:${pkt.srcPort}` : ''}
                          </td>
                          <td className="py-2 px-3 text-slate-200 whitespace-nowrap">
                            {pkt.destination}
                            {pkt.dstPort ? `:${pkt.dstPort}` : ''}
                          </td>
                          <td className="py-2 px-3">
                            <span
                              className={`px-1.5 py-0.5 rounded text-[11px] border ${
                                protocolColors[pkt.protocol] || protocolColors.OTHER
                              }`}
                            >
                              {pkt.protocol}
                            </span>
                          </td>
                          <td className="py-2 px-3 text-right text-slate-300">{pkt.length}</td>
                          <td className="py-2 px-3 text-slate-300 max-w-[300px]">
                            <div className="truncate">{pkt.info}</div>
                            {pkt.diagnostic && (
                              <div
                                className={`text-[11px] font-sans truncate mt-0.5 ${
                                  pkt.severity === 'error' ? 'text-rose-300' : 'text-amber-300'
                                }`}
                              >
                                {pkt.severity === 'error' ? '✕' : '⚠'} {pkt.diagnostic.title}
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Inspector */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between">
            {selectedPacket ? (
              <div className="space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <h3 className="text-sm font-semibold text-white font-mono">
                    Frame #{selectedPacket.id}
                  </h3>
                  <div className="flex rounded-lg bg-slate-950 p-0.5 border border-slate-800 text-xs">
                    <button
                      onClick={() => setInspectorTab('headers')}
                      className={`px-2.5 py-1 rounded-md transition ${
                        inspectorTab === 'headers'
                          ? 'bg-slate-800 text-white font-medium'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Headers
                    </button>
                    <button
                      onClick={() => setInspectorTab('hex')}
                      className={`px-2.5 py-1 rounded-md transition ${
                        inspectorTab === 'hex'
                          ? 'bg-slate-800 text-white font-medium'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Hex Dump
                    </button>
                  </div>
                </div>

                {/* Diagnostic Root-Cause Callout for Warnings & Errors */}
                {selectedPacket.diagnostic && (
                  <div
                    className={`rounded-lg border p-3 text-xs space-y-1.5 ${
                      selectedPacket.severity === 'error'
                        ? 'bg-rose-950/40 border-rose-500/40 text-rose-100'
                        : 'bg-amber-950/35 border-amber-500/40 text-amber-100'
                    }`}
                  >
                    <div
                      className={`font-semibold flex items-center gap-1.5 ${
                        selectedPacket.severity === 'error' ? 'text-rose-300' : 'text-amber-300'
                      }`}
                    >
                      <span>{selectedPacket.severity === 'error' ? '✕ ERROR:' : '⚠ WARNING:'}</span>
                      <span>{selectedPacket.diagnostic.title}</span>
                    </div>
                    <p className="leading-relaxed text-slate-200">
                      <span className="font-semibold text-white">Usual Cause: </span>
                      {selectedPacket.diagnostic.cause}
                    </p>
                    <p className="leading-relaxed text-slate-300 text-[11px] pt-0.5 border-t border-white/10">
                      <span className="font-semibold text-slate-200">Next Check: </span>
                      {selectedPacket.diagnostic.hint}
                    </p>
                  </div>
                )}

                {inspectorTab === 'headers' ? (
                  <div className="space-y-3 text-xs font-mono">
                    <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
                      <div className="text-cyan-400 font-semibold mb-1">Endpoints</div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Source:</span>
                        <span className="text-slate-100">
                          {selectedPacket.source}
                          {selectedPacket.srcPort ? `:${selectedPacket.srcPort}` : ''}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Destination:</span>
                        <span className="text-slate-100">
                          {selectedPacket.destination}
                          {selectedPacket.dstPort ? `:${selectedPacket.dstPort}` : ''}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Protocol:</span>
                        <span className="text-emerald-400">{selectedPacket.protocol}</span>
                      </div>
                    </div>

                    <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
                      <div className="text-purple-400 font-semibold mb-1">Decoded Layers</div>
                      {Object.entries(selectedPacket.headers).map(([key, val]) => (
                        <div key={key} className="flex justify-between gap-2">
                          <span className="text-slate-400 shrink-0">{key}:</span>
                          <span className="text-slate-200 text-right truncate">{val}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 font-mono text-[11px] leading-relaxed text-slate-300 overflow-x-auto max-h-[300px]">
                    {formatHexLines(selectedPacket.rawBytes).map((line, i) => (
                      <div key={i} className="whitespace-pre">
                        {line}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 py-16">
                Select any frame from the table to inspect decoded headers and diagnostics.
              </div>
            )}

            <div className="mt-4 pt-3 border-t border-slate-800 text-[11px] text-slate-500 flex justify-between font-mono">
              <span>Zero-dep UI</span>
              <span>Max payload preview: 512B</span>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
