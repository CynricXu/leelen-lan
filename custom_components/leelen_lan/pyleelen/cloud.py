"""立林云端 HTTPS API（iot.leelen.com）。

设备列表来自 App 同款接口:
  POST /rest/app/community/smartHome/getDevices
鉴权: Authorization: Bearer <accessToken>

Token 可从 App 日志提取（USB 调试）:
  adb pull .../com.leelen.community/log/log
  搜索 Authorization / Bearer
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

BASE_URL = "https://iot.leelen.com/rest/app/community"
DEFAULT_ADB = "adb"
PHONE_LOG = "/sdcard/Android/data/com.leelen.community/files/com.leelen.community/log/log"


class CloudClient:
    def __init__(self, token: str, timeout: float = 20.0):
        self.token = token.strip().removeprefix("Bearer ").strip()
        self.timeout = timeout
        self._seq = 1

    def _next_seq(self) -> int:
        s = self._seq
        self._seq += 1
        return s

    def post(self, path: str, params: Any, *, version: str = "V1.0") -> dict:
        url = f"{BASE_URL.rstrip('/')}/{path.lstrip('/')}"
        body = json.dumps(
            {"params": params, "seq": self._next_seq(), "version": version},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json;charset=UTF-8",
                "Authorization": f"Bearer {self.token}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")
            raise RuntimeError(f"HTTP {e.code} {url}: {detail[:500]}") from e
        if data.get("result") != 1:
            raise RuntimeError(f"云端业务失败: {json.dumps(data, ensure_ascii=False)[:500]}")
        return data

    def get_devices(self, *, gateway_did: str, direct_did: Optional[str] = None) -> list[dict]:
        """拉网关下物理设备 + 逻辑服务列表。"""
        did = gateway_did
        ddid = direct_did or gateway_did
        data = self.post(
            "smartHome/getDevices",
            {"did": did, "directDid": ddid},
        )
        return list(data.get("params") or [])

    def get_physics_device_list(self, group_id: str | int) -> list[dict]:
        """按房屋拉取物理设备列表（含网关 DID/MAC，不依赖已知网关 DID）。"""
        gid = int(group_id) if str(group_id).isdigit() else group_id
        data = self.post("smartHome/getPhysicsDeviceList", {"groupId": gid})
        params = data.get("params")
        if params is None:
            return []
        if isinstance(params, list):
            return list(params)
        return [params]

    def get_gateway_topology(self, group_id: str | int) -> list[dict]:
        """中控网关拓扑；可能含 did / ip（ip 常为空）。"""
        gid = int(group_id) if str(group_id).isdigit() else group_id
        data = self.post("smartHome/getGatewayTopology", {"groupId": gid})
        params = data.get("params")
        if params is None:
            return []
        if isinstance(params, list):
            return list(params)
        return [params]

    def get_group_gateways(self, group_id: str | int) -> list[dict]:
        """房屋网关列表（若云端支持）。失败时返回空列表。"""
        gid = int(group_id) if str(group_id).isdigit() else group_id
        try:
            data = self.post("smartHome/getGroupGateways", {"groupId": gid})
        except RuntimeError:
            return []
        params = data.get("params")
        if params is None:
            return []
        if isinstance(params, list):
            return list(params)
        return [params]

    def query_logic_service_detail(
        self,
        *,
        did: str,
        direct_did: str,
        siid: int,
        group_id: str | int,
    ) -> dict:
        data = self.post(
            "smartHome/queryLogicServiceDetail",
            {
                "did": did,
                "directDid": direct_did,
                "siid": int(siid),
                "groupId": int(group_id) if str(group_id).isdigit() else group_id,
            },
        )
        return data.get("params") or {}

    def read_dids_fiids(self, items: list[dict]) -> list[dict]:
        """云端读状态。items 元素: did, directDid, siid, fiids([int,...]), isRealDate?"""
        data = self.post("readDidsFIIDS", items)
        return list(data.get("params") or [])


def extract_token_from_text(text: str) -> Optional[str]:
    matches = re.findall(r"Bearer\s+([A-Za-z0-9._\-]+)", text)
    return matches[-1] if matches else None


def extract_token_from_adb(
    adb_path: str = DEFAULT_ADB,
    remote_log: str = PHONE_LOG,
    local_path: Optional[str] = None,
) -> str:
    import subprocess
    import tempfile

    out = local_path or str(Path(tempfile.gettempdir()) / "leelen_app_log.txt")
    r = subprocess.run(
        [adb_path, "pull", remote_log, out],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"adb pull 失败: {r.stderr or r.stdout}")
    text = Path(out).read_text(encoding="utf-8", errors="ignore")
    token = extract_token_from_text(text)
    if not token:
        raise RuntimeError("日志中未找到 Bearer Token，请先打开 App 刷新一下首页")
    return token


def flatten_devices(devices: list[dict]) -> list[dict]:
    """展开为便于查看的逻辑设备行。"""
    rows: list[dict] = []
    for item in devices:
        phys = item.get("physicDevice") or {}
        logics = item.get("logicDevices") or []
        if not logics:
            rows.append(
                {
                    "physic_name": phys.get("name"),
                    "physic_did": phys.get("did"),
                    "direct_did": phys.get("directDid"),
                    "room": phys.get("roomName"),
                    "model": phys.get("softModel") or phys.get("model"),
                    "logic_name": None,
                    "siid": None,
                    "service_type": None,
                    "purpose": None,
                    "profile_id": phys.get("profileId"),
                }
            )
            continue
        for ld in logics:
            rows.append(
                {
                    "physic_name": phys.get("name"),
                    "physic_did": phys.get("did") or ld.get("did"),
                    "direct_did": phys.get("directDid") or ld.get("directDid"),
                    "room": phys.get("roomName"),
                    "model": phys.get("softModel") or phys.get("model"),
                    "logic_name": ld.get("logicName"),
                    "siid": ld.get("siid"),
                    "service_type": ld.get("serviceType"),
                    "purpose": ld.get("purposeTypeName"),
                    "profile_id": ld.get("profileId") or phys.get("profileId"),
                    "sub_group_id": ld.get("subGroupId"),
                }
            )
    return rows


def format_devices_table(rows: list[dict]) -> str:
    lines: list[str] = []
    header = (
        f"{'房间':8s} | {'逻辑名':14s} | {'物理设备':14s} | "
        f"{'DID':26s} | {'SIID':>4s} | {'用途':8s} | serviceType"
    )
    lines.append(header)
    lines.append("-" * len(header))
    for r in rows:
        room = str(r.get("room") or "-")[:8]
        logic = str(r.get("logic_name") or "-")[:14]
        phys = str(r.get("physic_name") or "-")[:14]
        did = str(r.get("physic_did") or "-")
        siid = str(r.get("siid") if r.get("siid") is not None else "-")
        purpose = str(r.get("purpose") or "-")[:8]
        st = str(r.get("service_type") or "-")
        lines.append(
            f"{room:8s} | {logic:14s} | {phys:14s} | {did:26s} | {siid:>4s} | {purpose:8s} | {st}"
        )
    return "\n".join(lines)


# serviceType -> 常用控制 FIID（便于对照手册）
SERVICE_TYPE_FIID_HINT = {
    8259: 49411,  # 中央空调
    8254: 49411,  # 空调控制器
    8261: 49412,  # 新风
    8255: 49412,  # 新风控制器
    8268: 49415,  # 地暖
    8256: 49415,  # 地暖控制器
}
