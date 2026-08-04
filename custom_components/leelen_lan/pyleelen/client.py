"""立林 2004 等新网关局域网控制客户端。

用法示例:
  python -m leelen_lan --discover
  python -m leelen_lan --host 192.168.1.100 --port 49853 \\
      --did <网关DID> --group-id <房屋ID> \\
      --ctrl-did <设备DID> --siid 2 --fiid 49412 \\
      --on 1 --gear 2

详细说明见同目录文档。
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import struct
import sys
import time
from pathlib import Path
from typing import Any, Optional

from .protocol import (
    aes_decrypt,
    build_ctrl_fiids,
    build_read_dids_fiids,
    build_request,
    encode_frame,
    hmac_md5_hex,
    try_decode_frames,
)


class LeelenLanClient:
    def __init__(
        self,
        host: str,
        port: int,
        did: str,
        group_id: str,
        timeout: float = 10.0,
        *,
        quiet: bool = False,
    ):
        self.host = host
        self.port = port
        self.did = did
        self.group_id = str(group_id)
        self.timeout = timeout
        self.quiet = quiet
        self.sock: Optional[ssl.SSLSocket] = None
        self.buf = bytearray()
        self.seq = 1
        self.session_key: Optional[bytes] = None  # 登录后 16 字节 AES key

    def _log(self, msg: str) -> None:
        if not self.quiet:
            print(msg)

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        ctx = ssl._create_unverified_context()
        self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
        self.sock.settimeout(self.timeout)
        self._log(f"[+] TLS connected {self.host}:{self.port}")

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    def _next_seq(self) -> int:
        s = self.seq
        self.seq += 1
        if self.seq > 32767:
            self.seq = 1
        return s

    def _send_json(self, obj: dict, *, enc: int) -> None:
        assert self.sock is not None
        payload = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        key = self.session_key if enc == 1 else None
        frame = encode_frame(payload, enc=enc, key=key)
        self._log(
            f"[>] enc={enc} seq={obj.get('seq')} method={obj.get('method')} {payload[:200]}"
        )
        self.sock.sendall(frame)

    def _recv_until(self, pred, wait: float = 8.0) -> Optional[dict]:
        assert self.sock is not None
        deadline = time.time() + wait
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                raise ConnectionError("connection closed")
            self.buf.extend(chunk)
            msgs, self.buf = try_decode_frames(self.buf, self.session_key)
            for m in msgs:
                self._log(f"[<] {json.dumps(m, ensure_ascii=False)[:400]}")
                if pred(m):
                    return m
        return None

    def handshake(self) -> None:
        """bind -> random -> login（顺序由 App 实机日志确认）。"""
        # 1) bind (明文)
        seq = self._next_seq()
        bind = build_request(
            "bind",
            {"src": self.group_id, "dst": self.did, "groupId": self.group_id},
            seq,
        )
        self._send_json(bind, enc=0)
        bind_resp = self._recv_until(lambda m: True)
        if not bind_resp:
            raise RuntimeError("bind 超时")
        if bind_resp.get("ack") != 1:
            raise RuntimeError(f"bind 被网关拒绝: {bind_resp}")
        self._log("[+] bind resp ok")

        # 2) random (明文)
        seq = self._next_seq()
        req = build_request(
            "random",
            {"src": self.group_id, "dst": self.did},
            seq,
        )
        self._send_json(req, enc=0)
        resp = self._recv_until(lambda m: m.get("method") in ("random", None) or "params" in m or "result" in m)
        if not resp:
            raise RuntimeError("random 超时无响应")

        params = resp.get("params") or {}
        if isinstance(params, str):
            params = json.loads(params)
        random_str = params.get("random")
        # 有的应答把业务包在 data / 再包一层
        if not random_str and isinstance(resp.get("data"), dict):
            random_str = (resp["data"].get("params") or {}).get("random")
        if not random_str:
            # 兼容: 整个响应即 LanCtrlRandomBean
            random_str = resp.get("random")
        if not random_str:
            raise RuntimeError(f"未解析到 random 字段: {resp}")

        password = hmac_md5_hex(random_str, self.group_id)
        self.session_key = bytes.fromhex(password)
        self._log(f"[+] random={random_str}")
        self._log(f"[+] username={self.group_id}")
        self._log(f"[+] password={password}")
        self._log(f"[+] session_key={password}")

        # 3) login (密文)
        seq = self._next_seq()
        login = build_request(
            "login",
            {
                "src": self.group_id,
                "dst": self.did,
                "username": self.group_id,
                "password": password,
            },
            seq,
        )
        self._send_json(login, enc=1)
        login_resp = self._recv_until(lambda m: True)
        if not login_resp:
            raise RuntimeError("login 超时")
        if login_resp.get("ack") != 1:
            raise RuntimeError(f"login 被网关拒绝: {login_resp}")
        self._log("[+] login resp ok")

    def ctrl_fiids(
        self,
        *,
        device_did: str,
        siid: int,
        fiid: int,
        value: dict,
        direct_did: Optional[str] = None,
    ) -> Optional[dict]:
        """发送 dmgr.ctrlFIIDS，value 为 FIID 字段对象。"""
        gw = direct_did or self.did
        seq = self._next_seq()
        fiids = [{"fiid": fiid, "value": value}]
        req = build_ctrl_fiids(
            seq,
            did=device_did,
            direct_did=gw,
            siid=siid,
            fiids=fiids,
            src=self.group_id,
            dst=gw,
        )
        self._send_json(req, enc=1)
        return self._recv_until(lambda m: True, wait=5.0)

    def ctrl_switch(
        self,
        *,
        device_did: str,
        siid: int,
        fiid: int,
        on: Optional[int] = None,
        direct_did: Optional[str] = None,
        gear: Optional[int] = None,
        set_temp: Optional[int] = None,
        mode: Optional[int] = None,
        wind_speed: Optional[int] = None,
        extra: Optional[dict] = None,
    ) -> Optional[dict]:
        """发送 FIID 控制。可组合 onOff / gear / setTemp / mode / windSpeed。"""
        value: dict[str, Any] = {}
        if on is not None:
            value["onOff"] = int(on)
        if gear is not None:
            value["gear"] = int(gear)
        if set_temp is not None:
            value["setTemp"] = int(set_temp)
        if mode is not None:
            value["mode"] = int(mode)
        if wind_speed is not None:
            value["windSpeed"] = int(wind_speed)
        if extra:
            value.update(extra)
        if not value:
            raise ValueError("至少需要一个控制字段")
        return self.ctrl_fiids(
            device_did=device_did,
            siid=siid,
            fiid=fiid,
            value=value,
            direct_did=direct_did,
        )

    def read_fiids(
        self,
        *,
        device_did: str,
        siid: int,
        fiids: list[int],
        direct_did: Optional[str] = None,
    ) -> Optional[dict]:
        """主动读取设备 FIID 状态（dmgr.readDidsFIIDS）。"""
        gw = direct_did or self.did
        seq = self._next_seq()
        req = build_read_dids_fiids(
            seq,
            did=device_did,
            direct_did=gw,
            siid=siid,
            fiids=fiids,
            src=self.group_id,
            dst=gw,
        )
        self._send_json(req, enc=1)
        return self._recv_until(lambda m: True, wait=6.0)

    def heartbeat(self) -> None:
        seq = self._next_seq()
        req = build_request("heartbeat", {"interval": 7}, seq)
        self._send_json(req, enc=1)


MDNS_GROUP = "224.0.0.251"
LEELEN_MDNS_PORT = 53530
MDNS_QUERY = bytes(
    [
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        12, 95, 105, 111, 116, 45, 103, 97, 116, 101, 119, 97, 121,
        4, 95, 116, 99, 112, 5, 108, 111, 99, 97, 108, 0,
        0, 12, 128, 1,
    ]
)


def _dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """读取支持压缩指针的 DNS 名称。"""
    labels: list[str] = []
    end: Optional[int] = None
    seen: set[int] = set()
    while offset < len(packet):
        if offset in seen:
            raise ValueError("DNS compression pointer loop")
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            offset += 1
            return ".".join(labels) + ".", end or offset
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if end is None:
                end = offset + 2
            offset = pointer
            continue
        offset += 1
        labels.append(packet[offset : offset + length].decode("utf-8", "replace"))
        offset += length
    raise ValueError("truncated DNS name")


def _parse_mdns(packet: bytes) -> tuple[set[str], dict, dict, dict]:
    """返回 PTR 实例、SRV、TXT、A 记录。"""
    if len(packet) < 12:
        return set(), {}, {}, {}
    qd, an, ns, ar = struct.unpack_from("!HHHH", packet, 4)
    offset = 12
    for _ in range(qd):
        _, offset = _dns_name(packet, offset)
        offset += 4

    instances: set[str] = set()
    srv: dict[str, tuple[str, int]] = {}
    txt: dict[str, dict[str, str]] = {}
    addresses: dict[str, str] = {}
    for _ in range(an + ns + ar):
        name, offset = _dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        rstart, rend = offset, offset + rdlen
        if rend > len(packet):
            break
        if rtype == 12:  # PTR
            target, _ = _dns_name(packet, rstart)
            if name.lower() == "_iot-gateway._tcp.local.":
                instances.add(target)
        elif rtype == 33 and rdlen >= 6:  # SRV
            port = struct.unpack_from("!H", packet, rstart + 4)[0]
            target, _ = _dns_name(packet, rstart + 6)
            srv[name] = (target, port)
        elif rtype == 16:  # TXT
            values: dict[str, str] = {}
            pos = rstart
            while pos < rend:
                size = packet[pos]
                pos += 1
                item = packet[pos : pos + size].decode("utf-8", "replace")
                pos += size
                key, _, value = item.partition("=")
                values[key] = value
            txt[name] = values
        elif rtype == 1 and rdlen == 4:  # A
            addresses[name] = socket.inet_ntoa(packet[rstart:rend])
        offset = rend
    return instances, srv, txt, addresses


def _local_ipv4_addresses() -> list[str]:
    """枚举本机 IPv4。HA/Docker 上 gethostbyname_ex 经常为空，需多种兜底。"""
    found: list[str] = []

    try:
        found.extend(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass

    # 通过 UDP connect 推断出站网卡地址（Docker host / Linux 常用）
    for probe in ("8.8.8.8", "1.1.1.1", "192.168.1.1"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((probe, 80))
            found.append(s.getsockname()[0])
            s.close()
        except OSError:
            continue

    # Linux: 读主机路由/地址（不依赖额外库）
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        import subprocess

        r = subprocess.run(
            ["hostname", "-I"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if r.returncode == 0 and r.stdout:
            found.extend(r.stdout.split())
    except (OSError, FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # 排除回环、链路本地、部分虚拟网段噪音；保留局域网地址
    cleaned: list[str] = []
    for ip in dict.fromkeys(found):
        if not ip or ip.startswith(("127.", "169.254.", "198.18.")):
            continue
        cleaned.append(ip)
    return cleaned


def _join_multicast(sock: socket.socket, local_ips: list[str]) -> None:
    """加入 224.0.0.251 组播；始终尝试 INADDR_ANY，再按网卡加入。"""
    groups = ["0.0.0.0", *local_ips]
    for ip in dict.fromkeys(groups):
        try:
            membership = socket.inet_aton(MDNS_GROUP) + socket.inet_aton(ip)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        except OSError:
            continue


def _did_from_mdns_name(name: str) -> str:
    """实例名形如 <gatewayDid>._iot-gateway._tcp.local."""
    first = name.split(".", 1)[0]
    return first


def discover_mdns(timeout: float = 8.0, *, quiet: bool = False) -> list[dict[str, Any]]:
    """复刻 App 的非标准 mDNS：224.0.0.251:53530。

    返回字典列表: did, host, port, name, model, txt
    """
    local_ips = _local_ipv4_addresses()
    if not quiet:
        print(f"[*] interfaces: {', '.join(local_ips) or 'default'}")
        print(f"[*] query _iot-gateway._tcp.local -> {MDNS_GROUP}:{LEELEN_MDNS_PORT}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass
    try:
        sock.bind(("", LEELEN_MDNS_PORT))
    except OSError as exc:
        if not quiet:
            print(f"[!] bind :{LEELEN_MDNS_PORT} 失败: {exc}")
        raise
    sock.settimeout(0.5)
    _join_multicast(sock, local_ips)

    instances: set[str] = set()
    srv: dict[str, tuple[str, int]] = {}
    txt: dict[str, dict[str, str]] = {}
    addresses: dict[str, str] = {}
    deadline = time.time() + timeout
    next_send = 0.0
    send_ips = local_ips or ["0.0.0.0"]
    try:
        while time.time() < deadline:
            now = time.time()
            if now >= next_send:
                for ip in send_ips:
                    try:
                        if ip != "0.0.0.0":
                            sock.setsockopt(
                                socket.IPPROTO_IP,
                                socket.IP_MULTICAST_IF,
                                socket.inet_aton(ip),
                            )
                        sock.sendto(MDNS_QUERY, (MDNS_GROUP, LEELEN_MDNS_PORT))
                    except OSError:
                        pass
                next_send = now + 2.0
            try:
                packet, sender = sock.recvfrom(65535)
            except socket.timeout:
                continue
            try:
                p_instances, p_srv, p_txt, p_addresses = _parse_mdns(packet)
                instances.update(p_instances)
                srv.update(p_srv)
                txt.update(p_txt)
                addresses.update(p_addresses)
                if not quiet:
                    print(f"[udp] response {sender[0]}:{sender[1]} bytes={len(packet)}")
            except (ValueError, struct.error) as exc:
                if not quiet:
                    print(f"[udp] invalid response from {sender}: {exc}")
    finally:
        sock.close()

    found: list[dict[str, Any]] = []
    names = instances or set(srv)
    for name in sorted(names):
        target, port = srv.get(name, ("", 0))
        ip = addresses.get(target)
        if not ip and target:
            try:
                ip = socket.gethostbyname(target.rstrip("."))
            except OSError:
                pass
        if not ip:
            continue
        props = txt.get(name, {})
        did = _did_from_mdns_name(name)
        item = {
            "did": did,
            "host": ip,
            "port": int(port),
            "name": name,
            "model": props.get("md") or props.get("smd") or "",
            "txt": props,
        }
        if not quiet:
            print(f"[mdns] {did} -> {ip}:{port} model={item['model']} txt={props}")
        found.append(item)
    if not found and not quiet:
        print("[!] 未收到网关响应；确认电脑与网关同一二层网络，并检查 Windows 防火墙/访客网络隔离。")
    return found

def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Leelen LAN gateway client (2004 IoT)")
    p.add_argument("--discover", action="store_true", help="mDNS 发现网关后退出")
    p.add_argument("--host", help="网关 IP")
    p.add_argument("--port", type=int, default=49853, help="TLS 端口, 默认 49853 (以 mDNS 为准)")
    p.add_argument("--did", help="网关 DID")
    p.add_argument("--group-id", help="房屋 groupId / houseId")
    p.add_argument("--ctrl-did", help="要控制的子设备 DID")
    p.add_argument("--siid", type=int, default=2)
    p.add_argument("--fiid", type=int, help="功能 FIID, 需从 App/抓包确认")
    p.add_argument("--on", type=int, choices=[0, 1], help="开关 1开 0关")
    p.add_argument(
        "--gear",
        type=int,
        choices=[0, 1, 2],
        help="新风风速: 0低速 1中速 2高速",
    )
    p.add_argument("--set-temp", type=int, help="设定温度 setTemp（空调/地暖）")
    p.add_argument(
        "--mode",
        type=int,
        help="空调模式 mode：0制热 / 1制冷 / 2送风 / 3除湿",
    )
    p.add_argument(
        "--wind-speed",
        type=int,
        choices=[0, 1, 2],
        help="空调风速: 0低速 1中速 2高速",
    )
    p.add_argument(
        "--read",
        action="store_true",
        help="读取设备状态（dmgr.readDidsFIIDS），需配合 --ctrl-did/--siid/--fiid 或 --fiids",
    )
    p.add_argument(
        "--fiids",
        help="读取多个 FIID，逗号分隔，如 49411,49408；不传则用 --fiid",
    )
    p.add_argument(
        "--cloud-devices",
        action="store_true",
        help="云端拉取设备列表（getDevices），需 --token / --token-file / --token-from-adb",
    )
    p.add_argument("--token", help="云端 Bearer accessToken")
    p.add_argument(
        "--token-file",
        help="读取/写入 token 的 JSON 文件（默认 ~/.leelen_lan_tokens.json）",
    )
    p.add_argument(
        "--token-from-adb",
        action="store_true",
        help="从手机 App 日志自动提取 Bearer Token（需 USB 调试；推荐改用 --send-sms/--sms-login）",
    )
    p.add_argument(
        "--send-sms",
        action="store_true",
        help="发送登录短信验证码（需 --phone）",
    )
    p.add_argument(
        "--sms-login",
        action="store_true",
        help="短信验证码登录（需 --phone --code --verify-sign）",
    )
    p.add_argument("--phone", help="登录手机号")
    p.add_argument("--code", help="短信验证码")
    p.add_argument(
        "--verify-sign",
        help="getVerifyCode 返回的 verifyCodeSign（--send-sms 会打印）",
    )
    p.add_argument(
        "--cloud-homes",
        action="store_true",
        help="云端拉取房屋列表 getHomes（需 token）",
    )
    p.add_argument(
        "--refresh-token",
        action="store_true",
        help="用 refreshToken 刷新 accessToken（读 --token-file）",
    )
    p.add_argument(
        "--json-out",
        help="将云端设备列表原始 JSON 写到文件",
    )
    args = p.parse_args(argv)

    if args.discover:
        discover_mdns(8.0)
        return 0

    from .auth import DEFAULT_TOKEN_FILE, AuthClient, TokenBundle, format_homes

    token_path = Path(args.token_file) if args.token_file else DEFAULT_TOKEN_FILE

    def _resolve_access_token() -> str:
        if args.token:
            return args.token.strip().removeprefix("Bearer ").strip()
        if token_path.exists():
            bundle = TokenBundle.load(token_path)
            print(f"[*] 使用 token 文件: {token_path}")
            return bundle.access_token
        if args.token_from_adb:
            from .cloud import extract_token_from_adb

            print("[*] 从 adb 日志提取 Token…")
            tok = extract_token_from_adb()
            print(f"[+] token={tok[:8]}…{tok[-4:]}")
            return tok
        raise SystemExit("需要 --token 或已存在的 --token-file，或 --token-from-adb")

    if args.send_sms:
        if not args.phone:
            p.error("--send-sms 需要 --phone")
        auth = AuthClient()
        print("[*] 获取 RSA 公钥 (safe/getUuid)…")
        pub = auth.ensure_rsa_public_key()
        print(f"[+] 公钥长度={len(pub)}")
        print(f"[*] 发送登录验证码到 {args.phone}…")
        sign = auth.send_login_sms(args.phone)
        print("[+] 验证码已发送")
        print(f"[+] verifyCodeSign={sign}")
        print()
        print("下一步:")
        print(
            f"  python -m leelen_lan --sms-login --phone {args.phone} "
            f"--code <短信验证码> --verify-sign {sign}"
        )
        return 0

    if args.sms_login:
        if not args.phone or not args.code or not args.verify_sign:
            p.error("--sms-login 需要 --phone --code --verify-sign")
        auth = AuthClient()
        print("[*] 验证码登录…")
        bundle = auth.login_with_sms(args.phone, args.code, args.verify_sign)
        bundle.save(token_path)
        print(f"[+] 登录成功 accountId={bundle.account_id}")
        print(f"[+] accessToken={bundle.access_token[:8]}…{bundle.access_token[-4:]}")
        print(f"[+] 已写入 {token_path}")
        homes = auth.get_homes()
        print()
        print(format_homes(homes))
        return 0

    if args.refresh_token:
        if not token_path.exists():
            p.error(f"--refresh-token 需要已有 token 文件: {token_path}")
        auth = AuthClient()
        old = TokenBundle.load(token_path)
        print("[*] 刷新 token…")
        bundle = auth.refresh_token(old)
        bundle.save(token_path)
        print(f"[+] 已刷新并写入 {token_path}")
        print(f"[+] accessToken={bundle.access_token[:8]}…{bundle.access_token[-4:]}")
        return 0

    if args.cloud_homes:
        auth = AuthClient()
        token = _resolve_access_token()
        homes = auth.get_homes(token)
        print(format_homes(homes))
        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(homes, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            print(f"[+] 原始 JSON 已写入 {args.json_out}")
        return 0

    if args.cloud_devices:
        from .cloud import (
            SERVICE_TYPE_FIID_HINT,
            CloudClient,
            flatten_devices,
            format_devices_table,
        )

        token = _resolve_access_token()
        if not args.did:
            p.error("--cloud-devices 需要 --did（网关 DID）")
        client = CloudClient(token)
        devices = client.get_devices(gateway_did=args.did)
        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(devices, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            print(f"[+] 原始 JSON 已写入 {args.json_out}")
        rows = flatten_devices(devices)
        print(format_devices_table(rows))
        print()
        print("常用 FIID 提示（按 serviceType）:")
        for st, fiid in sorted(SERVICE_TYPE_FIID_HINT.items()):
            print(f"  serviceType {st} -> fiid {fiid}")
        print()
        print("局域网控制示例（抄一行改 --on/--set-temp 即可）:")
        for r in rows:
            name = r.get("logic_name") or ""
            st = r.get("service_type")
            fiid = SERVICE_TYPE_FIID_HINT.get(st) if st is not None else None
            if not fiid or r.get("siid") is None:
                continue
            if any(k in name for k in ("中央空调", "全屋新风", "地暖")) and "控制器" not in name:
                print(
                    f"  # {r.get('room')} {name}\n"
                    f"  python -m leelen_lan --host <IP> --port <PORT> "
                    f"--did {args.did} --group-id <GROUP> "
                    f"--ctrl-did {r.get('physic_did')} --siid {r.get('siid')} "
                    f"--fiid {fiid} --on 1"
                )
        return 0

    if not args.host or not args.did or not args.group_id:
        p.error("控制模式需要 --host --did --group-id")

    read_fiids: list[int] = []
    if args.fiids:
        read_fiids = [int(x.strip()) for x in args.fiids.split(",") if x.strip()]
    elif args.fiid is not None:
        read_fiids = [args.fiid]

    has_ctrl = args.ctrl_did and args.fiid is not None and any(
        x is not None
        for x in (args.on, args.gear, args.set_temp, args.mode, args.wind_speed)
    )
    has_read = args.read and args.ctrl_did and read_fiids

    client = LeelenLanClient(args.host, args.port, args.did, args.group_id)
    try:
        client.connect()
        client.handshake()
        if has_read:
            resp = client.read_fiids(
                device_did=args.ctrl_did,
                siid=args.siid,
                fiids=read_fiids,
            )
            print("[+] read result:")
            print(json.dumps(resp, ensure_ascii=False, indent=2))
        elif has_ctrl:
            client.ctrl_switch(
                device_did=args.ctrl_did,
                siid=args.siid,
                fiid=args.fiid,
                on=args.on,
                gear=args.gear,
                set_temp=args.set_temp,
                mode=args.mode,
                wind_speed=args.wind_speed,
            )
        else:
            print("[*] 握手完成。未指定控制/读取参数。")
            print("    控制: --ctrl-did ... --siid 2 --fiid 49412 --on 1")
            print("    读取: --read --ctrl-did ... --siid 4 --fiids 49411,49408")
            print("    云端列表: --cloud-devices --did <网关DID> --token-from-adb")
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
