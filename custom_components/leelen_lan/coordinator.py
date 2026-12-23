"""网关连接、设备列表、推送订阅与状态。"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Optional

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import (
    CONF_ACCESS_TOKEN,
    CONF_DEVICES_CACHE,
    CONF_GATEWAY_DID,
    CONF_GROUP_ID,
    CONF_GROUP_NAME,
    CONF_HOST,
    CONF_MODEL,
    CONF_PORT,
    CONF_REFRESH_TOKEN,
    DOMAIN,
    FIID_AC,
    FIID_FLOOR,
    FIID_FRESH,
    FIID_HUMIDITY,
    FIID_TEMP,
    REDISCOVER_BACKOFF_SECONDS,
    SERVICE_CENTRAL_AC,
    SERVICE_FLOOR_HEAT,
    SERVICE_FRESH_AIR,
    SERVICE_TEMP_HUMIDITY,
    UPDATE_INTERVAL,
)
from .pyleelen import AuthClient, TokenBundle
from .pyleelen.cloud import CloudClient
from .pyleelen.client import discover_mdns
from .session import LeelenLanSession

_LOGGER = logging.getLogger(__name__)

EntityAdder = Callable[[list["LogicEntity"]], Awaitable[None] | None]


@dataclass
class LogicEntity:
    """一个可映射到 HA 的逻辑服务。"""

    did: str
    direct_did: str
    siid: int
    service_type: int
    name: str
    room: str = ""
    model: str = ""
    physic_name: str = ""
    fiids: list[int] = field(default_factory=list)
    kind: str = ""  # climate_ac | climate_heat | fan | sensor


def _parse_fiid_map_from_list(fiids: list) -> dict[int, dict[str, Any]]:
    out: dict[int, dict[str, Any]] = {}
    for item in fiids or []:
        if not isinstance(item, dict):
            continue
        fiid = item.get("fiid")
        value = item.get("value")
        if fiid is None:
            continue
        if isinstance(value, dict):
            out[int(fiid)] = value
        else:
            out[int(fiid)] = {"value": value}
    return out


def _parse_fiid_map(resp: Optional[dict]) -> dict[int, dict[str, Any]]:
    """从 readDidsFIIDS / notifyFIIDS 回包提取 {fiid: value_dict}。"""
    if not resp:
        return {}
    params = resp.get("params") or {}
    payload = params.get("payload") if isinstance(params, dict) else None
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except json.JSONDecodeError:
            payload = None
    body = payload if isinstance(payload, dict) else resp

    # notify: params 是单个对象
    if isinstance(body, dict):
        inner = body.get("params")
        if isinstance(inner, dict) and "fiids" in inner:
            return _parse_fiid_map_from_list(inner.get("fiids") or [])
        if isinstance(inner, list):
            out: dict[int, dict[str, Any]] = {}
            for row in inner:
                if isinstance(row, dict):
                    out.update(_parse_fiid_map_from_list(row.get("fiids") or []))
            return out
    if isinstance(params, list):
        out = {}
        for row in params:
            if isinstance(row, dict):
                out.update(_parse_fiid_map_from_list(row.get("fiids") or []))
        return out
    return {}


def _read_resp_fiid_map(
    resp: Optional[dict], ent: "LogicEntity"
) -> dict[int, dict[str, Any]]:
    """read 回包是 list，需按 did/siid 过滤。"""
    fiid_map = _parse_fiid_map(resp)
    params = (resp or {}).get("params") or {}
    payload = params.get("payload") if isinstance(params, dict) else None
    if isinstance(payload, dict):
        rows = payload.get("params")
        if isinstance(rows, list):
            fiid_map = {}
            for row in rows:
                if (
                    isinstance(row, dict)
                    and row.get("did") == ent.did
                    and int(row.get("siid") or -1) == ent.siid
                ):
                    fiid_map.update(
                        _parse_fiid_map_from_list(row.get("fiids") or [])
                    )
    return fiid_map


def _notify_identity(msg: dict[str, Any]) -> tuple[str, int] | None:
    params = msg.get("params") or {}
    payload = params.get("payload") if isinstance(params, dict) else None
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except json.JSONDecodeError:
            return None
    if not isinstance(payload, dict):
        return None
    inner = payload.get("params")
    if not isinstance(inner, dict):
        return None
    did = str(inner.get("did") or "")
    siid = inner.get("siid")
    if not did or siid is None:
        return None
    return did, int(siid)


def logic_entities_from_devices(devices: list[dict[str, Any]]) -> list[LogicEntity]:
    """从 getDevices / 本地缓存提取 HA 实体（只含执行器/传感器，不含面板控制器）。"""
    result: list[LogicEntity] = []
    for item in devices:
        phys = item.get("physicDevice") or {}
        did = str(phys.get("did") or "")
        direct = str(phys.get("directDid") or did)
        room = str(phys.get("roomName") or "")
        model = str(phys.get("softModel") or phys.get("model") or "")
        physic_name = str(phys.get("name") or "")
        for ld in item.get("logicDevices") or []:
            st = ld.get("serviceType")
            try:
                st_i = int(st)
            except (TypeError, ValueError):
                continue
            siid = ld.get("siid")
            if siid is None:
                continue
            name = str(ld.get("logicName") or physic_name or did)
            base = dict(
                did=str(ld.get("did") or did),
                direct_did=str(ld.get("directDid") or direct),
                siid=int(siid),
                service_type=st_i,
                name=name,
                room=room,
                model=model,
                physic_name=physic_name,
            )
            if st_i == SERVICE_CENTRAL_AC:
                result.append(LogicEntity(**base, fiids=[FIID_AC], kind="climate_ac"))
            elif st_i == SERVICE_FRESH_AIR:
                result.append(LogicEntity(**base, fiids=[FIID_FRESH], kind="fan"))
            elif st_i == SERVICE_FLOOR_HEAT:
                result.append(LogicEntity(**base, fiids=[FIID_FLOOR], kind="climate_heat"))
            elif st_i == SERVICE_TEMP_HUMIDITY:
                result.append(
                    LogicEntity(
                        **base, fiids=[FIID_TEMP, FIID_HUMIDITY], kind="sensor"
                    )
                )
    return result


class LeelenLanCoordinator(DataUpdateCoordinator[dict[str, dict[str, Any]]]):
    """长连接订阅推送 + 低频轮询兜底。"""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=UPDATE_INTERVAL,
        )
        self.entry = entry
        self.group_id = str(entry.data[CONF_GROUP_ID])
        self.group_name = str(entry.data.get(CONF_GROUP_NAME) or self.group_id)
        self.gateway_did = str(entry.data[CONF_GATEWAY_DID])
        self.host = str(entry.data[CONF_HOST])
        self.port = int(entry.data[CONF_PORT])
        self.model = str(entry.data.get(CONF_MODEL) or "")
        self.entities: list[LogicEntity] = []
        self.present_keys: set[str] = set()
        self.created_keys: set[str] = set()
        self._adders: list[EntityAdder] = []
        self._session: Optional[LeelenLanSession] = None
        self._lock = threading.Lock()
        self._hb_stop = threading.Event()
        self._hb_thread: Optional[threading.Thread] = None
        self._rediscover_next_ts = 0.0
        self._rediscover_backoff_idx = 0
        self._rediscover_busy = False

    def state_key(self, ent: LogicEntity) -> str:
        return f"{ent.did}:{ent.siid}:{ent.service_type}"

    def is_present(self, ent: LogicEntity) -> bool:
        return self.state_key(ent) in self.present_keys

    def register_entity_adder(self, adder: EntityAdder) -> None:
        self._adders.append(adder)

    def ensure_client(self) -> LeelenLanSession:
        with self._lock:
            if self._session is not None:
                return self._session
            session = LeelenLanSession(
                self.host, self.port, self.gateway_did, self.group_id
            )
            session.set_notify_callback(self._on_notify)
            session.connect_and_login()
            self._session = session
            self._start_heartbeat()
            return session

    def _start_heartbeat(self) -> None:
        self._hb_stop.clear()
        if self._hb_thread and self._hb_thread.is_alive():
            return

        def _loop() -> None:
            while not self._hb_stop.wait(7.0):
                try:
                    with self._lock:
                        sess = self._session
                    # 断线后 session 可能被清空：持续重试，网络恢复即可拉起
                    if sess is None or not sess._connected.is_set():
                        self._reconnect()
                        continue
                    if sess._reader is None or not sess._reader.is_alive():
                        self._reconnect()
                        continue
                    sess.heartbeat()
                except Exception as err:  # noqa: BLE001
                    _LOGGER.warning("heartbeat failed: %s", err)
                    self._reconnect()

        self._hb_thread = threading.Thread(
            target=_loop, name="leelen-lan-heartbeat", daemon=True
        )
        self._hb_thread.start()

    def _reset_rediscover_backoff(self) -> None:
        self._rediscover_backoff_idx = 0
        self._rediscover_next_ts = 0.0

    def _schedule_rediscover_backoff(self) -> None:
        delays = REDISCOVER_BACKOFF_SECONDS
        idx = min(self._rediscover_backoff_idx, len(delays) - 1)
        delay = delays[idx]
        self._rediscover_backoff_idx = min(idx + 1, len(delays) - 1)
        self._rediscover_next_ts = time.monotonic() + delay
        _LOGGER.debug("gateway rediscover next attempt in %ss", delay)

    def _persist_gateway_endpoint(self, host: str, port: int) -> None:
        """更新内存与 config entry 中的 host/port（可从任意线程调用）。"""
        old_host, old_port = self.host, self.port
        self.host = host
        self.port = int(port)

        def _update() -> None:
            new_data = {**self.entry.data, CONF_HOST: host, CONF_PORT: int(port)}
            if new_data != dict(self.entry.data):
                self.hass.config_entries.async_update_entry(self.entry, data=new_data)

        try:
            self.hass.loop.call_soon_threadsafe(_update)
        except RuntimeError:
            _update()
        if old_host != host or int(old_port) != int(port):
            _LOGGER.info(
                "gateway endpoint updated %s:%s -> %s:%s (did=%s)",
                old_host,
                old_port,
                host,
                port,
                self.gateway_did,
            )

    def _find_gateway_on_lan(
        self,
        *,
        allow_scan: bool = True,
        hint_hosts: Optional[list[str]] = None,
    ) -> Optional[dict[str, Any]]:
        """按 DID 发现网关：先 mDNS，再可选子网扫描。"""
        import ipaddress

        from .pyleelen.discover import (
            GATEWAY_LAN_PORT,
            discovery_cidrs,
            probe_bind,
            scan_gateways,
        )

        did = self.gateway_did
        did_l = did.lower()
        hints = [
            h.strip()
            for h in [*(hint_hosts or []), self.host]
            if h and str(h).strip()
        ]
        hints = list(dict.fromkeys(hints))

        def _match(item: dict[str, Any]) -> bool:
            return (
                str(item.get("did") or "").lower() == did_l
                and bool(item.get("host"))
                and bool(item.get("port"))
            )

        # 已知 IP：先直接 probe，避免整网扫描被 Docker/网段探测拖死
        for host in hints:
            _LOGGER.info(
                "gateway rediscover probe %s:%s did=%s",
                host,
                GATEWAY_LAN_PORT,
                did,
            )
            try:
                if probe_bind(host, GATEWAY_LAN_PORT, did, self.group_id):
                    return {
                        "did": did,
                        "host": host,
                        "port": GATEWAY_LAN_PORT,
                        "source": "hint",
                    }
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("gateway probe %s failed: %s", host, err)

        try:
            for item in discover_mdns(6.0, quiet=True):
                if _match(item):
                    item = dict(item)
                    item["source"] = item.get("source") or "mdns"
                    _LOGGER.info(
                        "gateway rediscover via mdns %s:%s",
                        item.get("host"),
                        item.get("port"),
                    )
                    return item
        except OSError as err:
            _LOGGER.info("mdns rediscover unavailable: %s", err)

        if not allow_scan:
            return None

        # Docker 网桥上 discovery_cidrs() 可能为空：用已保存/提示 IP 推断 /24
        cidrs = discovery_cidrs()
        if not cidrs:
            for seed in hints:
                try:
                    cidrs.append(
                        str(ipaddress.ip_interface(f"{seed}/24").network)
                    )
                except ValueError:
                    continue
            cidrs = list(dict.fromkeys(cidrs))
        if not cidrs:
            _LOGGER.warning(
                "gateway rediscover: no LAN cidrs (host=%s), cannot scan", self.host
            )
            return None

        _LOGGER.info(
            "gateway rediscover scan cidrs=%s hints=%s did=%s",
            cidrs,
            hints,
            did,
        )
        try:
            located = scan_gateways(
                self.group_id,
                [did],
                cidrs=cidrs,
                hint_hosts=hints or None,
            )
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("gateway scan failed: %s", err)
            return None
        for item in located:
            if _match(item):
                _LOGGER.info(
                    "gateway rediscover via scan %s:%s",
                    item.get("host"),
                    item.get("port"),
                )
                return item
        _LOGGER.warning(
            "gateway rediscover not found did=%s cidrs=%s", did, cidrs
        )
        return None

    def _connect_session_locked(self) -> bool:
        """在已持有 _lock 且 _session 为空时尝试连接。成功返回 True。"""
        try:
            session = LeelenLanSession(
                self.host, self.port, self.gateway_did, self.group_id
            )
            session.set_notify_callback(self._on_notify)
            session.connect_and_login()
            self._session = session
            try:
                items = self._subscribe_payload()
                if items:
                    session.subscribe(items)
                _LOGGER.info("reconnected and resubscribed %s topics", len(items))
            except Exception as sub_err:  # noqa: BLE001
                _LOGGER.warning("subscribe after connect failed: %s", sub_err)
            self._reset_rediscover_backoff()
            return True
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("reconnect failed %s:%s: %s", self.host, self.port, err)
            self._session = None
            return False

    def _try_connect(self, *, retries: int = 3, delay: float = 1.5) -> bool:
        """关闭旧会话并重连；不在持锁时 sleep。"""
        for attempt in range(max(1, retries)):
            if attempt:
                time.sleep(delay)
            with self._lock:
                if self._session:
                    try:
                        self._session.close()
                    except Exception:  # noqa: BLE001
                        pass
                    self._session = None
                if self._connect_session_locked():
                    return True
        return False

    def _reconnect(self) -> None:
        if self._rediscover_busy:
            return
        with self._lock:
            if self._session:
                try:
                    self._session.close()
                except Exception:  # noqa: BLE001
                    pass
                self._session = None
            if self._connect_session_locked():
                return
            now = time.monotonic()
            if now < self._rediscover_next_ts:
                _LOGGER.debug(
                    "gateway rediscover deferred (%.0fs left)",
                    self._rediscover_next_ts - now,
                )
                return
            # 防止并发发现叠扫
            self._rediscover_next_ts = now + 3600

        hit = self._find_gateway_on_lan(allow_scan=True)
        with self._lock:
            if hit:
                self._persist_gateway_endpoint(str(hit["host"]), int(hit["port"]))
                if self._connect_session_locked():
                    return
            self._schedule_rediscover_backoff()

    def rediscover_gateway(
        self, *, hint_hosts: Optional[list[str]] = None
    ) -> dict[str, Any]:
        """手动立即重发现（忽略退避）。供选项调用。"""
        old_host, old_port = self.host, self.port
        self._rediscover_busy = True
        try:
            with self._lock:
                sess = self._session
                session_ok = bool(
                    sess is not None and sess._connected.is_set()
                )

            hit = self._find_gateway_on_lan(
                allow_scan=True, hint_hosts=hint_hosts
            )
            if not hit:
                if session_ok:
                    # 扫描偶发失败，但不拆掉现有可用连接
                    return {
                        "ok": True,
                        "host": old_host,
                        "port": old_port,
                        "changed": False,
                        "source": "session",
                        "reason": "session_kept",
                    }
                self._schedule_rediscover_backoff()
                return {
                    "ok": False,
                    "host": old_host,
                    "port": old_port,
                    "changed": False,
                    "reason": "not_found",
                }

            new_host = str(hit["host"])
            new_port = int(hit["port"])
            changed = new_host != old_host or new_port != int(old_port)

            # 地址未变且会话正常：不要先关再开（网关容易 Connection reset）
            if not changed and session_ok:
                self._reset_rediscover_backoff()
                return {
                    "ok": True,
                    "host": new_host,
                    "port": new_port,
                    "changed": False,
                    "source": hit.get("source") or "scan",
                    "reason": "unchanged",
                }

            # 扫描里的 probe_bind 刚碰过网关，稍等再正式登录
            time.sleep(1.2)
            self._persist_gateway_endpoint(new_host, new_port)
            ok = self._try_connect(retries=3, delay=1.5)
            if ok:
                return {
                    "ok": True,
                    "host": new_host,
                    "port": new_port,
                    "changed": changed,
                    "source": hit.get("source") or "scan",
                    "reason": "connected",
                }

            # 地址已写回时仍算成功：心跳会接着重连（你看到的可控多半是这种情况）
            if changed:
                self._reset_rediscover_backoff()
                _LOGGER.info(
                    "gateway endpoint saved %s:%s; connect pending via heartbeat",
                    new_host,
                    new_port,
                )
                return {
                    "ok": True,
                    "host": new_host,
                    "port": new_port,
                    "changed": True,
                    "source": hit.get("source") or "scan",
                    "reason": "endpoint_updated",
                    "pending": True,
                }

            self._schedule_rediscover_backoff()
            return {
                "ok": False,
                "host": new_host,
                "port": new_port,
                "changed": False,
                "reason": "connect_failed",
            }
        finally:
            self._rediscover_busy = False

    async def async_rediscover_gateway(
        self, *, hint_hosts: Optional[list[str]] = None
    ) -> dict[str, Any]:
        return await self.hass.async_add_executor_job(
            lambda: self.rediscover_gateway(hint_hosts=hint_hosts)
        )

    def close(self) -> None:
        self._hb_stop.set()
        with self._lock:
            if self._session:
                try:
                    self._session.close()
                except Exception:  # noqa: BLE001
                    pass
                self._session = None

    def load_devices(
        self, *, force_cloud: bool = False
    ) -> tuple[list[LogicEntity], Optional[TokenBundle], Optional[list]]:
        """默认只用本地缓存；force_cloud=True 时才拉云端（手动同步）。"""
        cached = self.entry.data.get(CONF_DEVICES_CACHE)
        if not force_cloud:
            if isinstance(cached, list) and cached:
                entities = logic_entities_from_devices(cached)
                if not entities:
                    _LOGGER.warning("cached device list has no supported entities")
                return entities, None, None
            raise RuntimeError("本地无设备缓存，请在集成选项中「同步设备列表」或重新登录")

        access = self.entry.data.get(CONF_ACCESS_TOKEN)
        refresh = self.entry.data.get(CONF_REFRESH_TOKEN)
        if not access:
            raise RuntimeError("缺少 access token，请重新登录")

        token = str(access)
        refreshed: Optional[TokenBundle] = None
        if refresh:
            try:
                auth = AuthClient()
                refreshed = auth.refresh_token(
                    TokenBundle(access_token=token, refresh_token=str(refresh))
                )
                token = refreshed.access_token
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("refresh token failed, use existing: %s", err)

        cloud = CloudClient(token)
        devices = cloud.get_devices(gateway_did=self.gateway_did)
        entities = logic_entities_from_devices(devices)
        if not entities:
            _LOGGER.warning("cloud returned no supported logic entities")
        return entities, refreshed, devices

    def _subscribe_payload(self) -> list[dict[str, Any]]:
        uniq: list[dict[str, Any]] = []
        seen: set[str] = set()
        for e in self.entities:
            if self.state_key(e) not in self.present_keys:
                continue
            key = f"{e.did}:{e.siid}"
            if key in seen:
                continue
            seen.add(key)
            uniq.append({"did": e.did, "siid": e.siid})
        return uniq

    def subscribe_entities(self) -> None:
        uniq = self._subscribe_payload()
        if not uniq:
            return
        with self._lock:
            sess = self._session
        if not sess:
            sess = self.ensure_client()
        sess.subscribe(uniq)
        _LOGGER.info("subscribed %s actuator/sensor topics (push)", len(uniq))

    def _apply_fiid_patches(self, patches: dict[str, dict[str, Any]]) -> None:
        """在事件循环中合并 fiid 状态。"""

        def _apply() -> None:
            data = dict(self.data or {})
            for key, fmap in patches.items():
                cur = dict(data.get(key) or {})
                old_fiids = dict(cur.get("_fiids") or {})
                old_fiids.update(fmap)
                merged = dict(cur)
                for _fid, val in fmap.items():
                    if isinstance(val, dict):
                        merged.update(val)
                merged["_fiids"] = old_fiids
                data[key] = merged
            self.async_set_updated_data(data)

        self.hass.loop.call_soon_threadsafe(_apply)

    def _on_notify(self, msg: dict[str, Any]) -> None:
        """只处理已订阅执行器/传感器的上报。"""
        ident = _notify_identity(msg)
        if not ident:
            return
        did, siid = ident
        fiid_map = _parse_fiid_map(msg)
        if not fiid_map:
            return
        _LOGGER.debug("notify %s siid=%s fiids=%s", did, siid, fiid_map)

        matched = [
            e
            for e in self.entities
            if e.did == did
            and e.siid == siid
            and self.state_key(e) in self.present_keys
        ]
        if not matched:
            return
        patches = {self.state_key(ent): fiid_map for ent in matched}
        self._apply_fiid_patches(patches)

    def read_entity_state(self, ent: LogicEntity) -> dict[str, Any]:
        with self._lock:
            sess = self._session
        if sess is None:
            sess = self.ensure_client()
        try:
            resp = sess.read_fiids(
                device_did=ent.did, siid=ent.siid, fiids=list(ent.fiids)
            )
        except Exception:
            self._reconnect()
            with self._lock:
                sess = self._session
            if sess is None:
                raise
            resp = sess.read_fiids(
                device_did=ent.did, siid=ent.siid, fiids=list(ent.fiids)
            )
        fiid_map = _read_resp_fiid_map(resp, ent)
        merged: dict[str, Any] = {}
        for fiid in ent.fiids:
            val = fiid_map.get(fiid) or {}
            merged.update(val)
        merged["_fiids"] = fiid_map
        return merged

    def read_optional_fiids(
        self, ent: LogicEntity, fiids: list[int]
    ) -> dict[int, dict[str, Any]]:
        """读取可能不被支持的 fiid；失败只返回空，不触发重连。"""
        with self._lock:
            sess = self._session
        if sess is None:
            return {}
        try:
            resp = sess.read_fiids(device_did=ent.did, siid=ent.siid, fiids=fiids)
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("optional read %s %s failed: %s", ent.did, fiids, err)
            return {}
        return _read_resp_fiid_map(resp, ent)

    def control(
        self,
        ent: LogicEntity,
        *,
        fiid: int,
        on: Optional[int] = None,
        gear: Optional[int] = None,
        set_temp: Optional[int] = None,
        mode: Optional[int] = None,
        wind_speed: Optional[int] = None,
    ) -> None:
        with self._lock:
            sess = self._session
        if sess is None:
            sess = self.ensure_client()
        try:
            sess.ctrl_switch(
                device_did=ent.did,
                siid=ent.siid,
                fiid=fiid,
                on=on,
                gear=gear,
                set_temp=set_temp,
                mode=mode,
                wind_speed=wind_speed,
            )
        except Exception:
            self._reconnect()
            with self._lock:
                sess = self._session
            if sess is None:
                raise
            sess.ctrl_switch(
                device_did=ent.did,
                siid=ent.siid,
                fiid=fiid,
                on=on,
                gear=gear,
                set_temp=set_temp,
                mode=mode,
                wind_speed=wind_speed,
            )

    async def async_config_load_devices(self, *, force_cloud: bool = False) -> None:
        entities, refreshed, devices = await self.hass.async_add_executor_job(
            lambda: self.load_devices(force_cloud=force_cloud)
        )
        self.entities = entities
        self.present_keys = {self.state_key(e) for e in entities}
        new_data = {**self.entry.data}
        if refreshed is not None:
            new_data[CONF_ACCESS_TOKEN] = refreshed.access_token
            new_data[CONF_REFRESH_TOKEN] = refreshed.refresh_token
        if devices is not None:
            new_data[CONF_DEVICES_CACHE] = devices
        if new_data != dict(self.entry.data):
            self.hass.config_entries.async_update_entry(self.entry, data=new_data)

    async def async_setup_session(self) -> None:
        await self.hass.async_add_executor_job(self.ensure_client)
        await self.hass.async_add_executor_job(self.subscribe_entities)

    async def async_manual_sync(self) -> dict[str, int]:
        entities, refreshed, devices = await self.hass.async_add_executor_job(
            lambda: self.load_devices(force_cloud=True)
        )
        self.entities = entities
        self.present_keys = {self.state_key(e) for e in entities}
        new_data = {**self.entry.data}
        if refreshed is not None:
            new_data[CONF_ACCESS_TOKEN] = refreshed.access_token
            new_data[CONF_REFRESH_TOKEN] = refreshed.refresh_token
        if devices is not None:
            new_data[CONF_DEVICES_CACHE] = devices
        if new_data != dict(self.entry.data):
            self.hass.config_entries.async_update_entry(self.entry, data=new_data)

        new_logic = [
            e for e in self.entities if self.state_key(e) not in self.created_keys
        ]
        if new_logic:
            for adder in self._adders:
                result = adder(new_logic)
                if hasattr(result, "__await__"):
                    await result  # type: ignore[misc]
        await self.hass.async_add_executor_job(self.subscribe_entities)

        missing = len(self.created_keys - self.present_keys)
        _LOGGER.info(
            "manual sync: cloud=%s created=%s added=%s missing=%s",
            len(self.entities),
            len(self.created_keys),
            len(new_logic),
            missing,
        )
        await self.async_request_refresh()
        self.async_update_listeners()
        return {
            "cloud": len(self.entities),
            "added": len(new_logic),
            "missing": missing,
        }

    async def _async_update_data(self) -> dict[str, dict[str, Any]]:
        """主动读取全部执行器/传感器状态。

        推送只在变化时到达；设备本来就开着时不会推，所以启动后和定期兜底都要 read。
        """
        if not self.entities:
            await self.async_config_load_devices()

        def _poll() -> dict[str, dict[str, Any]]:
            data: dict[str, dict[str, Any]] = dict(self.data or {})
            errors = 0
            active = [e for e in self.entities if self.state_key(e) in self.present_keys]
            if not active:
                return data
            for ent in active:
                key = self.state_key(ent)
                try:
                    new_state = self.read_entity_state(ent)
                    read_fiids = dict(new_state.get("_fiids") or {})
                    # 空调回风温度（16641）：部分机型可能不支持，单独读且失败不影响主状态
                    if ent.kind == "climate_ac":
                        time.sleep(0.03)
                        read_fiids.update(self.read_optional_fiids(ent, [FIID_TEMP]))
                    if not read_fiids:
                        # 读取无回包时保留已有状态，避免清空推送数据
                        _LOGGER.debug("read %s returned nothing; keep existing state", key)
                        continue
                    old = data.get(key) or {}
                    fiids = dict(old.get("_fiids") or {})
                    fiids.update(read_fiids)
                    state = dict(old)
                    for val in read_fiids.values():
                        if isinstance(val, dict):
                            state.update(val)
                    state["_fiids"] = fiids
                    data[key] = state
                    time.sleep(0.03)
                except Exception as err:  # noqa: BLE001
                    errors += 1
                    _LOGGER.warning("read %s failed: %s", key, err)
            if errors and errors == len(active) and not any(
                k for k in data if k in {self.state_key(e) for e in active}
            ):
                raise UpdateFailed("全部设备状态读取失败")
            _LOGGER.debug(
                "polled %s entities, errors=%s", len(active), errors
            )
            return data

        return await self.hass.async_add_executor_job(_poll)

    def get_state(self, ent: LogicEntity) -> dict[str, Any]:
        if not self.data:
            return {}
        return self.data.get(self.state_key(ent)) or {}
