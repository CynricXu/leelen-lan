"""网关自动发现：mDNS + 云端 DID + 局域网端口扫描。

HA Core 常在 Docker 网桥内，收不到立林非标准组播 53530。
此时用云端按房屋拿到网关 DID，再扫主机真实局域网段的 TLS 端口，
用 bind 校验身份，用户无需手填 IP/端口。
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Iterable, Optional

from .client import discover_mdns
from .protocol import build_request, encode_frame, try_decode_frames

_LOGGER = logging.getLogger(__name__)

LAN_GATEWAY_DID_PREFIXES = ("2004", "2027", "1002", "1016")
# 快路径：仅局域网控制常见口（443 是普通 HTTPS，不是 IoT LAN 控制口）
DEFAULT_TLS_PORTS = (49853,)
# 宽扫：TLS 端口由 mDNS SRV 下发，固件可变（49851/49520/...）。
# 仅对存活主机扫这些段，避免 /24 × 全端口过慢。
WIDE_PORT_RANGES = (
    (49000, 50000),  # 覆盖 49853/49851/49520 一带
    (55000, 55500),  # 靠近 App SKU_TCP 55345
)
# 存活探测可含 80/443 等，只用来判断主机是否在线，不作为控制口候选
ALIVE_PROBE_PORTS = (80, 443, 22, 8080, 49853, 55345)
DOCKER_LIKE_PREFIXES = ("172.17.", "172.18.", "172.19.", "172.30.", "172.31.")


def is_lan_gateway_did(did: str) -> bool:
    d = (did or "").strip().lower()
    return len(d) >= 8 and d[4:8] in LAN_GATEWAY_DID_PREFIXES


def gateway_candidates_from_physics(devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """从 getPhysicsDeviceList / getDevices 结果提取可局域网连接的网关。"""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in devices:
        phys = item.get("physicDevice") if isinstance(item.get("physicDevice"), dict) else item
        if not isinstance(phys, dict):
            continue
        did = str(phys.get("did") or "").strip()
        if not did or did in seen or not is_lan_gateway_did(did):
            continue
        seen.add(did)
        ip = phys.get("ip")
        out.append(
            {
                "did": did,
                "name": str(phys.get("name") or phys.get("directDidName") or did),
                "model": str(phys.get("softModel") or phys.get("model") or ""),
                "mac": str(phys.get("mac") or ""),
                "host": str(ip).strip() if ip else "",
                "port": 0,
                "source": "cloud",
            }
        )
    return out


def gateway_candidates_from_topology(params: Any) -> list[dict[str, Any]]:
    """解析 getGatewayTopology 的 params。"""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    rows = params if isinstance(params, list) else ([params] if params else [])
    for row in rows:
        if not isinstance(row, dict):
            continue
        for gw in row.get("gwList") or []:
            if not isinstance(gw, dict):
                continue
            did = str(gw.get("did") or "").strip()
            if not did or did in seen or not is_lan_gateway_did(did):
                continue
            seen.add(did)
            ip = gw.get("ip")
            out.append(
                {
                    "did": did,
                    "name": str(gw.get("deviceName") or did),
                    "model": str(gw.get("type") or ""),
                    "mac": "",
                    "host": str(ip).strip() if ip else "",
                    "port": 0,
                    "role": str(gw.get("role") or ""),
                    "source": "topology",
                }
            )
    return out


def _tcp_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_bind(
    host: str,
    port: int,
    did: str,
    group_id: str,
    *,
    timeout: float = 2.5,
) -> bool:
    """仅做 TLS + bind，用于扫描时快速确认 DID。"""
    sock: Optional[ssl.SSLSocket] = None
    try:
        raw = socket.create_connection((host, int(port)), timeout=timeout)
        ctx = ssl._create_unverified_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
        sock.settimeout(timeout)
        req = build_request(
            "bind",
            {"src": str(group_id), "dst": did, "groupId": str(group_id)},
            1,
        )
        payload = json.dumps(req, separators=(",", ":"), ensure_ascii=False)
        sock.sendall(encode_frame(payload, enc=0, key=None))
        buf = bytearray()
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                break
            buf.extend(chunk)
            msgs, buf = try_decode_frames(buf, None)
            for msg in msgs:
                if msg.get("ack") == 1:
                    return True
                if msg.get("ack") == 0:
                    return False
        return False
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def supervisor_host_cidrs() -> list[str]:
    """HAOS：从 Supervisor 读取主机真实网段（非 Docker 网桥）。"""
    token = os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        return []
    try:
        req = urllib.request.Request(
            "http://supervisor/network/info",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as err:
        _LOGGER.debug("supervisor network info failed: %s", err)
        return []
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return []
    cidrs: list[str] = []
    for iface in data.get("interfaces") or []:
        if not isinstance(iface, dict) or not iface.get("connected"):
            continue
        ipv4 = iface.get("ipv4") or {}
        for addr in ipv4.get("address") or []:
            if isinstance(addr, str) and "/" in addr:
                cidrs.append(addr)
    return cidrs


def _local_cidrs_fallback() -> list[str]:
    """非 HA / Supervisor 不可用时，用本机 IPv4 估 /24。"""
    from .client import _local_ipv4_addresses

    cidrs: list[str] = []
    for ip in _local_ipv4_addresses():
        if any(ip.startswith(p) for p in DOCKER_LIKE_PREFIXES):
            continue
        try:
            iface = ipaddress.ip_interface(f"{ip}/24")
            if iface.ip.is_private and not iface.ip.is_loopback:
                cidrs.append(str(iface.network))
        except ValueError:
            continue
    return cidrs


def discovery_cidrs(extra: Optional[Iterable[str]] = None) -> list[str]:
    raw: list[str] = []
    raw.extend(supervisor_host_cidrs())
    raw.extend(_local_cidrs_fallback())
    if extra:
        raw.extend(extra)

    networks: list[ipaddress.IPv4Network] = []
    for item in raw:
        try:
            if "/" in item:
                net = ipaddress.ip_network(item, strict=False)
            else:
                net = ipaddress.ip_network(f"{item}/24", strict=False)
        except ValueError:
            continue
        if not isinstance(net, ipaddress.IPv4Network):
            continue
        # 跳过过大网段与 Docker 典型网段
        if net.num_addresses > 512:
            continue
        if str(net.network_address).startswith(DOCKER_LIKE_PREFIXES):
            continue
        networks.append(net)

    # 去重
    uniq: list[str] = []
    seen: set[str] = set()
    for net in networks:
        key = str(net)
        if key not in seen:
            seen.add(key)
            uniq.append(key)
    return uniq


def _hosts_in_cidrs(cidrs: list[str]) -> list[str]:
    hosts: list[str] = []
    for c in cidrs:
        net = ipaddress.ip_network(c, strict=False)
        for host in net.hosts():
            hosts.append(str(host))
    return hosts


def _ports_from_ranges(ranges: tuple[tuple[int, int], ...]) -> list[int]:
    ports: list[int] = []
    for start, end in ranges:
        if start > end:
            continue
        ports.extend(range(int(start), int(end) + 1))
    return ports


def _scan_open_ports(
    hosts: list[str],
    ports: list[int],
    *,
    connect_timeout: float,
    max_workers: int,
) -> list[tuple[str, int]]:
    if not hosts or not ports:
        return []
    open_endpoints: list[tuple[str, int]] = []

    def _check(pair: tuple[str, int]) -> Optional[tuple[str, int]]:
        host, port = pair
        return (host, port) if _tcp_open(host, port, connect_timeout) else None

    jobs = [(h, p) for h in hosts for p in ports]
    workers = min(max_workers, max(1, len(jobs)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_check, job) for job in jobs]
        for fut in as_completed(futs):
            try:
                hit = fut.result()
            except Exception:  # noqa: BLE001
                continue
            if hit:
                open_endpoints.append(hit)
    return open_endpoints


def _find_alive_hosts(
    hosts: list[str],
    *,
    connect_timeout: float = 0.2,
    max_workers: int = 128,
) -> list[str]:
    """快速探测可能在线的主机，供后续宽端口扫描缩小范围。"""
    alive: set[str] = set()
    probe_ports = list(ALIVE_PROBE_PORTS)

    def _one(host: str) -> Optional[str]:
        for port in probe_ports:
            if _tcp_open(host, port, connect_timeout):
                return host
        return None

    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(hosts)))) as pool:
        futs = {pool.submit(_one, h): h for h in hosts}
        for fut in as_completed(futs):
            try:
                hit = fut.result()
            except Exception:  # noqa: BLE001
                continue
            if hit:
                alive.add(hit)
    return list(alive)


def _looks_like_tls(host: str, port: int, timeout: float = 0.8) -> bool:
    """TCP 通后再试 TLS 握手，过滤掉明文开端口。"""
    sock: Optional[ssl.SSLSocket] = None
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        ctx = ssl._create_unverified_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _match_dids_on_endpoints(
    group_id: str,
    dids: set[str],
    endpoints: list[tuple[str, int]],
    *,
    bind_timeout: float,
    require_tls: bool = False,
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    remaining = set(dids)
    for host, port in endpoints:
        if not remaining:
            break
        if require_tls and not _looks_like_tls(host, port, timeout=min(1.0, bind_timeout)):
            continue
        for did in list(remaining):
            if probe_bind(host, port, did, group_id, timeout=bind_timeout):
                found.append(
                    {
                        "did": did,
                        "host": host,
                        "port": port,
                        "name": did,
                        "model": "",
                        "txt": {},
                        "source": "scan",
                    }
                )
                remaining.discard(did)
                break
    return found


def scan_gateways(
    group_id: str,
    dids: list[str],
    *,
    cidrs: Optional[list[str]] = None,
    ports: tuple[int, ...] = DEFAULT_TLS_PORTS,
    connect_timeout: float = 0.35,
    bind_timeout: float = 2.5,
    max_workers: int = 128,
    hint_hosts: Optional[list[str]] = None,
    wide_scan: bool = True,
) -> list[dict[str, Any]]:
    """扫局域网 TLS 端口并用 bind 匹配 DID。

    1) 快路径：全网段扫常见控制口（默认 49853）
    2) 宽路径：先找存活主机，再扫高位端口段（覆盖任意 SRV 端口）
    """
    targets = [d.strip() for d in dids if d and is_lan_gateway_did(d)]
    if not targets:
        return []

    nets = cidrs if cidrs is not None else discovery_cidrs()
    hosts = list(dict.fromkeys([*(hint_hosts or []), *_hosts_in_cidrs(nets)]))
    if not hosts:
        _LOGGER.warning("no LAN cidrs/hosts available for gateway scan")
        return []

    _LOGGER.info(
        "fast-scan %s host(s) ports=%s for %s gateway did(s)",
        len(hosts),
        ports,
        len(targets),
    )
    open_endpoints = _scan_open_ports(
        hosts,
        list(ports),
        connect_timeout=connect_timeout,
        max_workers=max_workers,
    )
    found = _match_dids_on_endpoints(
        group_id, set(targets), open_endpoints, bind_timeout=bind_timeout
    )
    remaining = set(targets) - {g["did"] for g in found}
    if not remaining or not wide_scan:
        return found

    # 宽扫：优先 hint + 快扫已开口的主机；否则做存活探测
    seed_hosts = list(
        dict.fromkeys(
            [
                *(hint_hosts or []),
                *[h for h, _p in open_endpoints],
            ]
        )
    )
    alive = seed_hosts or _find_alive_hosts(
        hosts, connect_timeout=min(0.25, connect_timeout), max_workers=max_workers
    )
    if not alive:
        # 网关可能只监听非常见高位端口（存活探测会漏），退化为整网段宽扫
        _LOGGER.info("wide-scan falling back to full subnet (%s hosts)", len(hosts))
        alive = hosts

    wide_ports = _ports_from_ranges(WIDE_PORT_RANGES)
    # 去掉快路径已试过的端口
    preferred = set(ports)
    wide_ports = [p for p in wide_ports if p not in preferred]
    _LOGGER.info(
        "wide-scan %s alive host(s) x %s ports for remaining dids=%s",
        len(alive),
        len(wide_ports),
        sorted(remaining),
    )
    wide_open = _scan_open_ports(
        alive,
        wide_ports,
        connect_timeout=min(0.25, connect_timeout),
        max_workers=max_workers,
    )
    more = _match_dids_on_endpoints(
        group_id,
        remaining,
        wide_open,
        bind_timeout=bind_timeout,
        require_tls=True,
    )
    found.extend(more)
    return found


def merge_gateway_results(
    *groups: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """按 DID 合并；优先保留已有 host/port 的结果，补充名称/型号。"""
    by_did: dict[str, dict[str, Any]] = {}
    for group in groups:
        for item in group:
            did = str(item.get("did") or "").strip()
            if not did:
                continue
            cur = by_did.get(did)
            if cur is None:
                by_did[did] = dict(item)
                continue
            # 补全空字段；host/port 以非空为准（后写不覆盖已有有效地址，除非当前为空）
            for key in ("name", "model", "mac", "role", "source"):
                if not cur.get(key) and item.get(key):
                    cur[key] = item[key]
            if item.get("host") and item.get("port"):
                if not (cur.get("host") and cur.get("port")):
                    cur["host"] = item["host"]
                    cur["port"] = item["port"]
                    if item.get("source"):
                        cur["source"] = item["source"]
            elif item.get("host") and not cur.get("host"):
                cur["host"] = item["host"]
    # 只返回已解析到地址的
    return [
        g
        for g in by_did.values()
        if g.get("host") and g.get("port")
    ]


def discover_gateways(
    group_id: str,
    cloud_candidates: list[dict[str, Any]],
    *,
    mdns_timeout: float = 6.0,
    allow_scan: bool = True,
) -> list[dict[str, Any]]:
    """完整发现流水线：mDNS → 云端提示 IP → 端口扫描。"""
    mdns: list[dict[str, Any]] = []
    try:
        mdns = discover_mdns(mdns_timeout, quiet=True)
    except OSError as err:
        _LOGGER.info("mdns discover unavailable: %s", err)

    # 先合并云端候选与 mDNS（mDNS 带地址）
    located = merge_gateway_results(mdns, [])
    meta = {c["did"]: c for c in cloud_candidates if c.get("did")}
    for item in located:
        m = meta.get(item["did"])
        if m:
            if m.get("name"):
                item["name"] = m["name"]
            if m.get("model") and not item.get("model"):
                item["model"] = m["model"]

    have = {g["did"] for g in located}
    missing = [c for c in cloud_candidates if c["did"] not in have]

    # 云端若偶发带 IP：先常见口，再对该 IP 做高位端口宽扫
    hint_hosts: list[str] = []
    for c in missing:
        host = (c.get("host") or "").strip()
        if not host:
            continue
        hint_hosts.append(host)
        matched_port: Optional[int] = None
        for port in DEFAULT_TLS_PORTS:
            if probe_bind(host, port, c["did"], group_id):
                matched_port = port
                break
        if matched_port is None:
            # 已知 IP：只对该主机宽扫高位端口
            hit = scan_gateways(
                group_id,
                [c["did"]],
                cidrs=[],
                hint_hosts=[host],
                wide_scan=True,
            )
            if hit:
                matched_port = int(hit[0]["port"])
                host = hit[0]["host"]
        if matched_port is not None:
            located.append(
                {
                    "did": c["did"],
                    "host": host,
                    "port": matched_port,
                    "name": c.get("name") or c["did"],
                    "model": c.get("model") or "",
                    "source": "cloud-ip",
                }
            )
            have.add(c["did"])

    missing = [c for c in cloud_candidates if c["did"] not in have]
    if allow_scan and missing:
        scanned = scan_gateways(
            group_id,
            [c["did"] for c in missing],
            hint_hosts=hint_hosts,
            wide_scan=True,
        )
        for item in scanned:
            m = meta.get(item["did"])
            if m:
                item["name"] = m.get("name") or item["name"]
                item["model"] = m.get("model") or item.get("model") or ""
        located = merge_gateway_results(located, scanned)

    # 无云端候选时：mDNS 已覆盖；若仍空且允许扫描，无法在不知 DID 时确认身份
    if not located and not cloud_candidates and mdns:
        located = mdns

    return located
