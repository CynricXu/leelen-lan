"""长连接会话：subscribe + 接收 dmgr.notifyFIIDS 推送。"""

from __future__ import annotations

import json
import logging
import queue
import socket
import ssl
import threading
import time
from collections.abc import Callable
from typing import Any, Optional

from .pyleelen.protocol import (
    build_ctrl_fiids,
    build_read_dids_fiids,
    build_request,
    encode_frame,
    hmac_md5_hex,
    try_decode_frames,
)

_LOGGER = logging.getLogger(__name__)

NotifyCallback = Callable[[dict[str, Any]], None]


class LeelenLanSession:
    """保持 TLS 会话：握手、订阅、收推送、控制/读取。"""

    def __init__(
        self,
        host: str,
        port: int,
        gateway_did: str,
        group_id: str,
        *,
        timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.gateway_did = gateway_did
        self.group_id = str(group_id)
        self.timeout = timeout
        self.sock: Optional[ssl.SSLSocket] = None
        self.session_key: Optional[bytes] = None
        self.buf = bytearray()
        self._seq = 1
        self._seq_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._pending: dict[int, queue.Queue] = {}
        self._pending_lock = threading.Lock()
        self._reader: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._on_notify: Optional[NotifyCallback] = None
        self._connected = threading.Event()

    def _next_seq(self) -> int:
        with self._seq_lock:
            s = self._seq
            self._seq += 1
            if self._seq > 32767:
                self._seq = 1
            return s

    def connect_and_login(self) -> None:
        self.close()
        self._stop.clear()
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        ctx = ssl._create_unverified_context()
        self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
        self.sock.settimeout(1.0)
        self.buf = bytearray()
        self.session_key = None

        # bind
        seq = self._next_seq()
        self._send(
            build_request(
                "bind",
                {
                    "src": self.group_id,
                    "dst": self.gateway_did,
                    "groupId": self.group_id,
                },
                seq,
            ),
            enc=0,
        )
        bind_resp = self._wait_seq(seq, timeout=8.0)
        if not bind_resp or bind_resp.get("ack") != 1:
            raise RuntimeError(f"bind failed: {bind_resp}")

        # random
        seq = self._next_seq()
        self._send(
            build_request(
                "random",
                {"src": self.group_id, "dst": self.gateway_did},
                seq,
            ),
            enc=0,
        )
        rand_resp = self._wait_seq(seq, timeout=8.0)
        if not rand_resp:
            raise RuntimeError("random timeout")
        params = rand_resp.get("params") or {}
        if isinstance(params, str):
            params = json.loads(params)
        random_str = params.get("random")
        if not random_str and isinstance(rand_resp.get("data"), dict):
            random_str = (rand_resp["data"].get("params") or {}).get("random")
        if not random_str:
            raise RuntimeError(f"no random: {rand_resp}")
        password = hmac_md5_hex(random_str, self.group_id)
        self.session_key = bytes.fromhex(password)

        # login
        seq = self._next_seq()
        self._send(
            build_request(
                "login",
                {
                    "src": self.group_id,
                    "dst": self.gateway_did,
                    "username": self.group_id,
                    "password": password,
                },
                seq,
            ),
            enc=1,
        )
        login_resp = self._wait_seq(seq, timeout=8.0)
        if not login_resp or login_resp.get("ack") != 1:
            raise RuntimeError(f"login failed: {login_resp}")

        self._connected.set()
        self._reader = threading.Thread(
            target=self._read_loop, name="leelen-lan-reader", daemon=True
        )
        self._reader.start()

    def set_notify_callback(self, cb: Optional[NotifyCallback]) -> None:
        self._on_notify = cb

    def subscribe(self, items: list[dict[str, Any]]) -> None:
        """items: [{did, siid}, ...]"""
        if not items:
            return
        seq = self._next_seq()
        self._send(
            build_request("subscribe", {"list": items}, seq),
            enc=1,
        )
        resp = self._wait_seq(seq, timeout=8.0)
        if not resp or resp.get("ack") != 1:
            raise RuntimeError(f"subscribe failed: {resp}")

    def heartbeat(self) -> None:
        # App: params={"interval": HEART_BEAT_TIME}，默认 7 秒
        seq = self._next_seq()
        self._send(
            build_request("heartbeat", {"interval": 7}, seq),
            enc=1,
        )
        resp = self._wait_seq(seq, timeout=5.0)
        if not resp:
            raise ConnectionError("heartbeat timeout")

    def read_fiids(
        self, *, device_did: str, siid: int, fiids: list[int]
    ) -> Optional[dict]:
        seq = self._next_seq()
        req = build_read_dids_fiids(
            seq,
            did=device_did,
            direct_did=self.gateway_did,
            siid=siid,
            fiids=fiids,
            src=self.group_id,
            dst=self.gateway_did,
        )
        self._send(req, enc=1)
        return self._wait_seq(seq, timeout=8.0)

    def ctrl_switch(
        self,
        *,
        device_did: str,
        siid: int,
        fiid: int,
        on: Optional[int] = None,
        gear: Optional[int] = None,
        set_temp: Optional[int] = None,
        mode: Optional[int] = None,
        wind_speed: Optional[int] = None,
    ) -> Optional[dict]:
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
        if not value:
            raise ValueError("empty control")
        seq = self._next_seq()
        req = build_ctrl_fiids(
            seq,
            did=device_did,
            direct_did=self.gateway_did,
            siid=siid,
            fiids=[{"fiid": fiid, "value": value}],
            src=self.group_id,
            dst=self.gateway_did,
        )
        self._send(req, enc=1)
        return self._wait_seq(seq, timeout=8.0)

    def close(self) -> None:
        self._stop.set()
        self._connected.clear()
        sock = self.sock
        self.sock = None
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        if self._reader and self._reader.is_alive() and threading.current_thread() is not self._reader:
            self._reader.join(timeout=2.0)
        self._reader = None
        with self._pending_lock:
            for q in self._pending.values():
                try:
                    q.put_nowait(None)
                except Exception:  # noqa: BLE001
                    pass
            self._pending.clear()

    def _send(self, obj: dict, *, enc: int) -> None:
        if self.sock is None:
            # handshake phase before reader: allow send on connecting socket
            raise ConnectionError("not connected")
        key = self.session_key if enc == 1 else None
        payload = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        frame = encode_frame(payload, enc=enc, key=key)
        with self._send_lock:
            assert self.sock is not None
            self.sock.sendall(frame)

    def _wait_seq(self, seq: int, timeout: float) -> Optional[dict]:
        # Before reader starts, do inline recv (handshake)
        if self._reader is None or not self._reader.is_alive():
            return self._recv_until_seq_inline(seq, timeout)

        q: queue.Queue = queue.Queue(maxsize=1)
        with self._pending_lock:
            self._pending[seq] = q
        try:
            return q.get(timeout=timeout)
        except queue.Empty:
            return None
        finally:
            with self._pending_lock:
                self._pending.pop(seq, None)

    def _recv_until_seq_inline(self, seq: int, timeout: float) -> Optional[dict]:
        assert self.sock is not None
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(8192)
            except socket.timeout:
                continue
            if not chunk:
                raise ConnectionError("connection closed")
            self.buf.extend(chunk)
            msgs, self.buf = try_decode_frames(self.buf, self.session_key)
            for msg in msgs:
                if msg.get("seq") == seq or "ack" in msg:
                    if msg.get("seq") == seq:
                        return msg
        return None

    def _dispatch(self, msg: dict[str, Any]) -> None:
        seq = msg.get("seq")
        if isinstance(seq, int):
            with self._pending_lock:
                q = self._pending.get(seq)
            if q is not None:
                try:
                    q.put_nowait(msg)
                except Exception:  # noqa: BLE001
                    pass
                # 仍可能同时是 notify（ctrl 回包也是 notifyFIIDS）
        if self._is_notify(msg) and self._on_notify:
            try:
                self._on_notify(msg)
            except Exception:  # noqa: BLE001
                _LOGGER.exception("notify callback failed")

    @staticmethod
    def _is_notify(msg: dict[str, Any]) -> bool:
        if msg.get("method") != "transparent":
            return False
        params = msg.get("params") or {}
        payload = params.get("payload") if isinstance(params, dict) else None
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError:
                return False
        if not isinstance(payload, dict):
            return False
        return payload.get("method") == "dmgr.notifyFIIDS"

    def _read_loop(self) -> None:
        while not self._stop.is_set():
            sock = self.sock
            if sock is None:
                break
            try:
                chunk = sock.recv(8192)
            except socket.timeout:
                continue
            except OSError as err:
                if not self._stop.is_set():
                    _LOGGER.warning("lan reader socket error: %s", err)
                break
            if not chunk:
                if not self._stop.is_set():
                    _LOGGER.warning("lan reader connection closed")
                break
            self.buf.extend(chunk)
            msgs, self.buf = try_decode_frames(self.buf, self.session_key)
            for msg in msgs:
                self._dispatch(msg)
        self._connected.clear()
