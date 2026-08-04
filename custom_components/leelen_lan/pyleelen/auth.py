"""立林账号登录（手机号验证码）与房屋列表。

流程（对照 App）:
  1) POST safe/getUuid                 → RSA 公钥（字段名 uuid）
  2) POST security/getVerifyCode       → 短信；params 为 verifyCodeSign 字符串
  3) POST user/verifyCodeLogin         → 加密 params；返回 accessToken/refreshToken
  4) POST security/refreshToken        → 刷新
  5) POST mergeHomes/getHomes          → 房屋 groupId 列表
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib import error as urllib_error
from urllib import request as urllib_request

from .crypto_http import encrypt_params

BASE_URL = "https://iot.leelen.com/rest/app/community"
DEFAULT_TOKEN_FILE = Path.home() / ".leelen_lan_tokens.json"

# 登录短信验证码类型（App C7440）
VERIFY_CODE_TYPE_LOGIN = 12


@dataclass
class TokenBundle:
    access_token: str
    refresh_token: str
    expires_in: int = 0
    account_id: Optional[int] = None
    client_id: Optional[str] = None
    obtained_at: float = field(default_factory=time.time)

    def save(self, path: Path = DEFAULT_TOKEN_FILE) -> None:
        path.write_text(
            json.dumps(
                {
                    "accessToken": self.access_token,
                    "refreshToken": self.refresh_token,
                    "expiresIn": self.expires_in,
                    "accountId": self.account_id,
                    "clientId": self.client_id,
                    "obtainedAt": self.obtained_at,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: Path = DEFAULT_TOKEN_FILE) -> "TokenBundle":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            access_token=data["accessToken"],
            refresh_token=data["refreshToken"],
            expires_in=int(data.get("expiresIn") or 0),
            account_id=data.get("accountId"),
            client_id=data.get("clientId"),
            obtained_at=float(data.get("obtainedAt") or time.time()),
        )


class AuthClient:
    def __init__(self, timeout: float = 20.0):
        self.timeout = timeout
        self._seq = 1
        self.rsa_public_key: Optional[str] = None
        self.tokens: Optional[TokenBundle] = None

    def _next_seq(self) -> int:
        s = self._seq
        self._seq += 1
        return s

    def post(
        self,
        path: str,
        params: Any = None,
        *,
        token: Optional[str] = None,
        version: str = "V1.0",
        require_ok: bool = True,
    ) -> dict:
        url = f"{BASE_URL.rstrip('/')}/{path.lstrip('/')}"
        body = json.dumps(
            {"params": params, "seq": self._next_seq(), "version": version},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        headers = {"Content-Type": "application/json;charset=UTF-8"}
        if token:
            headers["Authorization"] = f"Bearer {token.strip().removeprefix('Bearer ').strip()}"
        req = urllib_request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib_request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib_error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")
            raise RuntimeError(f"HTTP {e.code} {url}: {detail[:500]}") from e
        if require_ok and data.get("result") != 1:
            raise RuntimeError(f"云端业务失败: {json.dumps(data, ensure_ascii=False)[:800]}")
        return data

    def ensure_rsa_public_key(self) -> str:
        if self.rsa_public_key:
            return self.rsa_public_key
        data = self.post("safe/getUuid", None)
        params = data.get("params") or {}
        key = params.get("uuid") if isinstance(params, dict) else None
        if not key:
            raise RuntimeError(f"getUuid 未返回公钥: {data}")
        self.rsa_public_key = str(key)
        return self.rsa_public_key

    def send_login_sms(self, phone: str, *, intl_phone_code: int = 86) -> str:
        """发送登录短信，返回 verifyCodeSign（登录时必须带回）。"""
        data = self.post(
            "security/getVerifyCode",
            {
                "username": phone,
                "verifyCodeType": VERIFY_CODE_TYPE_LOGIN,
                "verifyModel": 1,
                "intlPhoneCode": intl_phone_code,
                "language": "zh-CN",
            },
        )
        sign = data.get("params")
        if not isinstance(sign, str) or not sign:
            raise RuntimeError(f"getVerifyCode 未返回 verifyCodeSign: {data}")
        return sign

    def login_with_sms(
        self,
        phone: str,
        verify_code: str,
        verify_code_sign: str,
        *,
        intl_phone_code: int = 86,
        terminal_id: Optional[str] = None,
    ) -> TokenBundle:
        pub = self.ensure_rsa_public_key()
        tid = terminal_id or f"leelen-lan-{uuid.uuid4().hex[:16]}"
        plain = {
            "phone": phone,
            "Phone": phone,
            "username": phone,
            "verifyCode": verify_code,
            "verifyCodeSign": verify_code_sign,
            "accountType": 1,
            "appVersion": "7.2.09",
            "intlPhoneCode": intl_phone_code,
            "osType": 1,
            "osVersion": "Python-leelen_lan",
            "terminalId": tid,
            "terminalModel": "leelen_lan",
            "terminalName": "leelen_lan",
            "timestamp": int(time.time() * 1000),
            "uniqueCode": str(uuid.uuid4()),
        }
        enc = encrypt_params(plain, pub)
        data = self.post("user/verifyCodeLogin", enc)
        params = data.get("params") or {}
        access = params.get("accessToken")
        refresh = params.get("refreshToken")
        if not access or not refresh:
            raise RuntimeError(f"登录成功但未返回 token: {data}")
        self.tokens = TokenBundle(
            access_token=str(access),
            refresh_token=str(refresh),
            expires_in=int(params.get("expiresIn") or 0),
            account_id=params.get("accountId"),
            client_id=params.get("clientId"),
        )
        return self.tokens

    def refresh_token(self, bundle: Optional[TokenBundle] = None) -> TokenBundle:
        b = bundle or self.tokens
        if not b:
            raise RuntimeError("无 token 可刷新")
        data = self.post(
            "security/refreshToken",
            {"accessToken": b.access_token, "refreshToken": b.refresh_token},
        )
        params = data.get("params") or {}
        access = params.get("accessToken") or b.access_token
        refresh = params.get("refreshToken") or b.refresh_token
        self.tokens = TokenBundle(
            access_token=str(access),
            refresh_token=str(refresh),
            expires_in=int(params.get("expiresIn") or b.expires_in),
            account_id=b.account_id,
            client_id=params.get("clientId") or b.client_id,
        )
        return self.tokens

    def get_homes(self, token: Optional[str] = None) -> list[dict]:
        t = token or (self.tokens.access_token if self.tokens else None)
        if not t:
            raise RuntimeError("getHomes 需要 accessToken")
        data = self.post("mergeHomes/getHomes", None, token=t)
        params = data.get("params")
        if params is None:
            return []
        if isinstance(params, list):
            return list(params)
        return [params]


def format_homes(homes: list[dict]) -> str:
    lines = [f"{'房屋名':20s} | {'groupId':22s} | type | rooms"]
    lines.append("-" * 70)
    for h in homes:
        name = str(h.get("groupName") or h.get("address") or "-")[:20]
        gid = str(h.get("groupId") or "-")
        typ = str(h.get("type") if h.get("type") is not None else "-")
        rooms = str(h.get("roomNum") if h.get("roomNum") is not None else "-")
        lines.append(f"{name:20s} | {gid:22s} | {typ:4s} | {rooms}")
    return "\n".join(lines)
