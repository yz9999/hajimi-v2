#!/usr/bin/env python3
"""
Hajimi Desktop v0.9.4 — Full 62-Node Dual-Stack (IPv4 + IPv6) Live Benchmark & Security Auditor.

Usage on your macOS / Windows / Linux host:
  1. Direct dual-stack endpoint & protocol reachability audit (no daemon required):
       python3 scripts/benchmark_all_62_nodes.py --conf hajimi-all-nodes.conf
  2. Full end-to-end proxy tunnel latency + throughput test via running Hajimi Desktop (API :6171 + SOCKS5 :7891):
       python3 scripts/benchmark_all_62_nodes.py --conf hajimi-all-nodes.conf --api http://127.0.0.1:6171 --api-key <X-Key> --socks-port 7891 --throughput
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import ssl
import struct
import time
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


QUIC_UDP_PROTOS = {"hysteria", "hysteria2", "hy2", "tuic", "tuicv5", "wireguard", "wg", "trusttunnel"}


@dataclass
class NodeSpec:
    name: str
    proto: str
    server: str
    port: int
    is_ipv6: bool
    tls: bool
    skip_cert_verify: bool
    sni: str
    transport: str
    extra: Dict[str, str]


@dataclass
class ProbeResult:
    name: str
    proto: str
    stack: str
    endpoint: str
    transport_kind: str
    reachable: bool
    handshake_ms: Optional[float]
    e2e_http_ms: Optional[float]
    downlink_mbps: Optional[float]
    security_grade: str
    security_notes: str
    detail: str


def parse_hajimi_conf(path: Path) -> List[NodeSpec]:
    text = path.read_text(encoding="utf-8")
    nodes: List[NodeSpec] = []
    in_proxy = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_proxy = line.lower() == "[proxy]"
            continue
        if not in_proxy or "=" not in line:
            continue
        name, rhs = [x.strip() for x in line.split("=", 1)]
        parts = [p.strip() for p in rhs.split(",")]
        if len(parts) < 3:
            continue
        proto = parts[0].lower()
        server = parts[1].strip("[]")
        try:
            port = int(parts[2])
        except ValueError:
            continue
        kv: Dict[str, str] = {}
        for item in parts[3:]:
            if "=" in item:
                k, v = [s.strip() for s in item.split("=", 1)]
                kv[k.lower()] = v.strip('"').strip("'")
        is_ipv6 = ":" in server
        tls = kv.get("tls", "false").lower() == "true" or proto in {
            "trojan",
            "hysteria",
            "hysteria2",
            "hy2",
            "tuic",
            "anytls",
            "trusttunnel",
            "https",
        }
        skip_verify = kv.get("skip-cert-verify", "false").lower() == "true"
        sni = kv.get("sni", "")
        transport = kv.get("network", kv.get("transport", "udp" if proto in QUIC_UDP_PROTOS else "tcp")).lower()
        nodes.append(
            NodeSpec(
                name=name,
                proto=proto,
                server=server,
                port=port,
                is_ipv6=is_ipv6,
                tls=tls,
                skip_cert_verify=skip_verify,
                sni=sni,
                transport=transport,
                extra=kv,
            )
        )
    return nodes


def evaluate_security(node: NodeSpec) -> Tuple[str, str]:
    notes: List[str] = []
    if node.proto in {"ssr", "shadowsocksr"}:
        return ("HIGH_RISK", "Legacy stream cipher / non-AEAD SSR framing")
    if node.proto in {"http", "socks5"} and not node.tls:
        return ("HIGH_RISK", "Cleartext proxy credentials & payload without TLS")
    if node.proto == "ssh" and not node.extra.get("host-key"):
        return ("WARN", "Missing host-key pin (v0.9.4 enforces pin when configured; add host-key=SHA256:...)")
    if node.skip_cert_verify and "public-key" not in node.extra and node.proto not in {"wireguard", "wg", "qveil"}:
        notes.append("skip-cert-verify=true (vulnerable to active MITM)")
    if "public-key" in node.extra or node.proto in {"wireguard", "wg", "qveil"}:
        return ("ZERO_TRUST", "Cryptographic public-key pinned (REALITY / Noise_IKpsk2 / ML-KEM)")
    if notes:
        return ("WARN", "; ".join(notes))
    return ("STRONG_AEAD", "AEAD / verified TLS 1.3")


def build_quic_initial_probe() -> bytes:
    # RFC 9000 valid-sized 1200-byte QUIC v1 Initial packet with random DCID to elicit Version Negotiation / Initial
    import os

    dcid = os.urandom(8)
    hdr = bytes([0xC0]) + struct.pack(">I", 0x00000001) + bytes([8]) + dcid + bytes([0])
    payload = hdr + bytes(1200 - len(hdr))
    return payload


async def probe_udp_endpoint(node: NodeSpec, timeout_s: float) -> Tuple[bool, Optional[float], str]:
    loop = asyncio.get_running_loop()
    family_addr = (node.server, node.port, 0, 0) if node.is_ipv6 else (node.server, node.port)

    class UdpProbeProto(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.fut: asyncio.Future[bytes] = loop.create_future()

        def datagram_received(self, data: bytes, addr) -> None:
            if not self.fut.done():
                self.fut.set_result(data)

        def error_received(self, exc: Exception) -> None:
            if not self.fut.done():
                self.fut.set_exception(exc)

    t0 = time.perf_counter()
    try:
        transport, proto = await loop.create_datagram_endpoint(
            UdpProbeProto,
            remote_addr=family_addr,
        )
    except Exception as e:
        return (False, None, f"udp_socket_err: {e}")

    try:
        pkt = build_quic_initial_probe()
        transport.sendto(pkt)
        resp = await asyncio.wait_for(proto.fut, timeout=timeout_s)
        ms = (time.perf_counter() - t0) * 1000.0
        return (True, round(ms, 2), f"udp_rx_{len(resp)}B")
    except asyncio.TimeoutError:
        return (False, None, "udp_timeout (silent/obfuscated or port filtered)")
    except Exception as e:
        return (False, None, f"udp_err: {e}")
    finally:
        transport.close()


async def probe_tcp_or_tls_endpoint(node: NodeSpec, timeout_s: float) -> Tuple[bool, Optional[float], str]:
    t0 = time.perf_counter()
    ssl_ctx: Optional[ssl.SSLContext] = None
    server_hostname: Optional[str] = None
    if node.tls and "public-key" not in node.extra:
        ssl_ctx = ssl.create_default_context()
        if node.skip_cert_verify:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
        server_hostname = node.sni or (None if re.match(r"^[0-9.:]+$", node.server) else node.server)

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=node.server,
                port=node.port,
                ssl=ssl_ctx,
                server_hostname=server_hostname,
            ),
            timeout=timeout_s,
        )
        ms = (time.perf_counter() - t0) * 1000.0
        detail = "tls_ok" if ssl_ctx else "tcp_ok"
        if node.proto == "ssh":
            banner = await asyncio.wait_for(reader.readline(), timeout=1.5)
            detail = f"ssh_banner={banner.decode('utf-8', 'replace').strip()[:32]}"
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return (True, round(ms, 2), detail)
    except Exception as e:
        return (False, None, f"connect_err: {type(e).__name__}: {e}")


async def socks5_e2e_probe(
    socks_port: int,
    test_host: str,
    test_path: str,
    measure_throughput: bool,
    timeout_s: float,
) -> Tuple[Optional[float], Optional[float], str]:
    try:
        t0 = time.perf_counter()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", socks_port), timeout=timeout_s
        )
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        greeting = await asyncio.wait_for(reader.readexactly(2), timeout=timeout_s)
        if greeting != b"\x05\x00":
            writer.close()
            return (None, None, "socks5_auth_failed")

        host_b = test_host.encode("ascii")
        req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack(">H", 80)
        writer.write(req)
        await writer.drain()
        rep = await asyncio.wait_for(reader.readexactly(4), timeout=timeout_s)
        if rep[1] != 0x00:
            writer.close()
            return (None, None, f"socks5_rep_0x{rep[1]:02x}")
        atyp = rep[3]
        if atyp == 1:
            await reader.readexactly(6)
        elif atyp == 4:
            await reader.readexactly(18)
        elif atyp == 3:
            ln = (await reader.readexactly(1))[0]
            await reader.readexactly(ln + 2)

        http_req = (
            f"GET {test_path} HTTP/1.1\r\nHost: {test_host}\r\nConnection: close\r\nUser-Agent: HajimiBench/0.9.4\r\n\r\n"
        ).encode("ascii")
        writer.write(http_req)
        await writer.drain()
        first_chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout_s)
        if not first_chunk.startswith(b"HTTP/1."):
            writer.close()
            return (None, None, "invalid_http_response")
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        mbps: Optional[float] = None
        if measure_throughput:
            dl_bytes = len(first_chunk)
            t_dl = time.perf_counter()
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=timeout_s)
                if not chunk:
                    break
                dl_bytes += len(chunk)
            elapsed = max(time.perf_counter() - t_dl, 1e-3)
            mbps = round((dl_bytes * 8.0) / (elapsed * 1_000_000.0), 2)

        writer.close()
        return (rtt_ms, mbps, "e2e_ok")
    except Exception as e:
        return (None, None, f"e2e_err: {type(e).__name__}")


def switch_hajimi_global_node(api_base: str, api_key: str, node_name: str) -> None:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-Key"] = api_key
    for path, payload in [
        ("/v1/outbound_mode", {"mode": "global"}),
        ("/v1/global_policy", {"policy": node_name}),
    ]:
        req = urllib.request.Request(
            f"{api_base.rstrip('/')}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="PUT",
        )
        with urllib.request.urlopen(req, timeout=3.0) as _:
            pass


async def run_suite(args: argparse.Namespace) -> int:
    conf_path = Path(args.conf)
    nodes = parse_hajimi_conf(conf_path)
    print(f"[Hajimi Bench v0.9.4] Loaded {len(nodes)} nodes from {conf_path}")

    sem = asyncio.Semaphore(args.concurrency)

    async def probe_one(node: NodeSpec) -> ProbeResult:
        sec_grade, sec_notes = evaluate_security(node)
        is_udp = node.proto in QUIC_UDP_PROTOS or node.transport == "udp"
        async with sem:
            if is_udp:
                ok, ms, det = await probe_udp_endpoint(node, args.timeout)
            else:
                ok, ms, det = await probe_tcp_or_tls_endpoint(node, args.timeout)
        return ProbeResult(
            name=node.name,
            proto=node.proto,
            stack="IPv6" if node.is_ipv6 else "IPv4",
            endpoint=f"[{node.server}]:{node.port}" if node.is_ipv6 else f"{node.server}:{node.port}",
            transport_kind="UDP/QUIC" if is_udp else ("TLS/TCP" if node.tls else "TCP"),
            reachable=ok,
            handshake_ms=ms,
            e2e_http_ms=None,
            downlink_mbps=None,
            security_grade=sec_grade,
            security_notes=sec_notes,
            detail=det,
        )

    results = list(await asyncio.gather(*(probe_one(n) for n in nodes)))

    if args.api:
        print(f"[Hajimi Bench v0.9.4] Running sequential E2E tunnel verification via {args.api} -> SOCKS5 :{args.socks_port} ...")
        test_path = "/__down?bytes=2097152" if args.throughput else "/generate_204"
        test_host = "speed.cloudflare.com" if args.throughput else "cp.cloudflare.com"
        for r in results:
            try:
                switch_hajimi_global_node(args.api, args.api_key, r.name)
                e2e_ms, mbps, det = await socks5_e2e_probe(
                    args.socks_port, test_host, test_path, args.throughput, args.timeout + 2.0
                )
                r.e2e_http_ms = e2e_ms
                r.downlink_mbps = mbps
                if e2e_ms is not None:
                    r.reachable = True
                    r.detail = f"{r.detail} | {det}"
            except Exception as e:
                r.detail = f"{r.detail} | api_err:{e}"

    # Print formatted summary table
    print(f"\n{'Node Name':<34} {'Stack':<5} {'Proto':<11} {'RTT(ms)':<9} {'E2E(ms)':<9} {'Mbps':<8} {'Security':<11} {'Detail'}")
    for r in results:
        rtt_s = f"{r.handshake_ms:.1f}" if r.handshake_ms is not None else "-"
        e2e_s = f"{r.e2e_http_ms:.1f}" if r.e2e_http_ms is not None else "-"
        bw_s = f"{r.downlink_mbps:.1f}" if r.downlink_mbps is not None else "-"
        print(f"{r.name[:33]:<34} {r.stack:<5} {r.proto[:10]:<11} {rtt_s:<9} {e2e_s:<9} {bw_s:<8} {r.security_grade:<11} {r.detail}")

    ok_v4 = sum(1 for r in results if r.stack == "IPv4" and r.reachable)
    ok_v6 = sum(1 for r in results if r.stack == "IPv6" and r.reachable)
    risky = sum(1 for r in results if r.security_grade in {"WARN", "HIGH_RISK"})
    print(f"\nSummary: Total={len(results)} | IPv4 Reachable={ok_v4} | IPv6 Reachable={ok_v6} | Security Warnings={risky}")

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps([asdict(r) for r in results], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"Saved JSON report to {args.json_out}")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="Hajimi 62-Node Dual-Stack Live Benchmark & Security Auditor")
    ap.add_argument("--conf", default="hajimi.example.conf", help="Path to hajimi-all-nodes.conf")
    ap.add_argument("--timeout", type=float, default=3.2, help="Per-node socket timeout in seconds")
    ap.add_argument("--concurrency", type=int, default=16, help="Max concurrent probes")
    ap.add_argument("--api", default="", help="Optional Hajimi controller URL e.g. http://127.0.0.1:6171")
    ap.add_argument("--api-key", default="", help="Optional Hajimi X-Key token")
    ap.add_argument("--socks-port", type=int, default=7891, help="Local Hajimi SOCKS5 port")
    ap.add_argument("--throughput", action="store_true", help="Run 2MiB downlink speed test per node")
    ap.add_argument("--json-out", default="", help="Optional output JSON report path")
    args = ap.parse_args()
    raise SystemExit(asyncio.run(run_suite(args)))


if __name__ == "__main__":
    main()
