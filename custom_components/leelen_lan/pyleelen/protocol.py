"""立林 IoT 网关局域网 LEEL 协议工具。

帧格式:
  LEEL | len_le(u32, 含后续全部) | version_le(u16) | enc(u8) | payload | crc8

登录流程 (以 App 实机日志确认):
  1) method=bind    明文 params={src,dst,groupId}
  2) method=random  明文 params={src:groupId, dst:did}
  3) 取响应 params.random
  4) password = HMAC-MD5(key=\"@9jHaGa]\"+random, msg=groupId) 的大写 hex
  5) AES 会话密钥 = password 的 hex 解码 (16 字节)
  6) method=login   密文 params={src,dst,username=groupId,password}

控制:
  method=transparent, enc=1
  params = {
    topic: \"lliot/fiids_report/...\",
    payload: {
      seq, version:\"v1.0\", method:\"dmgr.ctrlFIIDS\",
      params: {did, directDid, siid, fiids:[...]},
      dst, src
    }
  }
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
from typing import Any, Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

SYNC = b"LEEL"
IV = b"nwALi4=fjXM4nk#N"
HMAC_PREFIX = b"@9jHaGa]"
VERSION = 1  # encoded as little-endian u16: major/minor packing in app is special; App puts version=1.0 as bytes


def _crc8_table() -> list[int]:
    """与 App 一致: 反射 CRC, poly=0x81。"""
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x81
            else:
                crc >>= 1
        table.append(crc & 0xFF)
    return table


CRC8_TABLE = _crc8_table()


def crc8_cdma2000(data: bytes) -> int:
    c = 0
    for b in data:
        c = CRC8_TABLE[(c ^ b) & 0xFF]
    return c & 0xFF


def hmac_md5_hex(random_str: str, group_id: str) -> str:
    """App: HmacMD5Utils.hmacMd5Hex(random, groupId)."""
    key = HMAC_PREFIX + random_str.encode("utf-8")
    digest = hmac.new(key, group_id.encode("utf-8"), hashlib.md5).digest()
    return digest.hex().upper()


def aes_encrypt(plain: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(plain, 16))


def aes_decrypt(data: bytes, key: bytes) -> bytes:
    # App: 先 NoPadding, 再从中抠完整 JSON; 失败则 PKCS5
    try:
        cipher = AES.new(key, AES.MODE_CBC, IV)
        raw = cipher.decrypt(data)
        return _extract_json_bytes(raw)
    except Exception:
        cipher = AES.new(key, AES.MODE_CBC, IV)
        return unpad(cipher.decrypt(data), 16)


def _extract_json_bytes(data: bytes) -> bytes:
    depth = 0
    start = -1
    for i, b in enumerate(data):
        if b == ord("{"):
            if start < 0:
                start = i
            depth += 1
        elif b == ord("}"):
            depth -= 1
            if depth == 0 and start >= 0:
                return data[start : i + 1]
    raise ValueError("No complete JSON object found in decrypted payload")


def encode_frame(payload: bytes | str, *, enc: int = 0, key: Optional[bytes] = None, version: int = 1) -> bytes:
    """组装 LEEL 帧。enc=1 时用 AES-CBC/PKCS5 加密 payload。"""
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    body = payload
    if enc == 1:
        if not key or len(key) != 16:
            raise ValueError("enc=1 需要 16 字节 AES key")
        body = aes_encrypt(payload, key)

    # App: version 为 short LE; ProtocolUtils.encode 用 lanMessage.getVersion() 默认 1.0
    # getVersionToByteArray: "1.0" -> [0]=minor, [1]=major => bytes 00 01 for 1.0
    ver = struct.pack("<BB", 0, version)  # minor=0, major=1  => 1.0
    content = ver + bytes([enc & 0xFF]) + body
    length = struct.pack("<I", len(content) + 1)  # +1 for crc placed after content in length field accounting
    # App: putInt(array.length + 1) where array = version+enc+payload, then frame = header+len+array, then append crc
    # length field = content_len + 1 (crc byte included in length)
    frame_wo_crc = SYNC + length + content
    return frame_wo_crc + bytes([crc8_cdma2000(frame_wo_crc)])


def try_decode_frames(buf: bytearray, key: Optional[bytes] = None) -> Tuple[list[dict], bytearray]:
    """从缓冲解析完整帧, 返回 (messages, remain)。"""
    out: list[dict] = []
    while True:
        if len(buf) < 8:
            break
        if buf[0:4] != SYNC:
            # 丢弃到下一个可能的头
            idx = buf.find(SYNC, 1)
            if idx < 0:
                buf.clear()
                break
            del buf[:idx]
            continue
        length = struct.unpack_from("<I", buf, 4)[0]
        total = 4 + 4 + length  # header + len field + payload_incl_crc
        if len(buf) < total:
            break
        frame = bytes(buf[:total])
        del buf[:total]
        content_with_crc = frame[8:]
        content, crc = content_with_crc[:-1], content_with_crc[-1]
        expect = crc8_cdma2000(frame[:-1])
        if crc != expect:
            out.append({"_error": f"crc mismatch got={crc:02x} expect={expect:02x}"})
            continue
        if len(content) < 3:
            out.append({"_error": "short content"})
            continue
        # version 2 bytes + enc 1 + payload
        enc = content[2]
        payload = content[3:]
        if enc == 1:
            if not key:
                out.append({"_error": "encrypted but no key", "_raw": payload.hex()})
                continue
            try:
                payload = aes_decrypt(payload, key)
            except Exception as e:
                out.append({"_error": f"decrypt failed: {e}", "_raw": payload.hex()})
                continue
        try:
            text = payload.decode("utf-8")
            out.append(json.loads(text))
        except Exception:
            out.append({"_raw_text": payload.decode("utf-8", "replace")})
    return out, buf


def build_request(method: str, params: Any, seq: int) -> dict:
    return {"method": method, "params": params, "seq": seq}


def build_ctrl_fiids(
    seq: int,
    *,
    did: str,
    direct_did: str,
    siid: int,
    fiids: list,
    src: str,
    dst: str,
    topic: Optional[str] = None,
) -> dict:
    """构造 transparent / dmgr.ctrlFIIDS 请求 (外层 DevRequest JSON)。"""
    if topic is None:
        topic = f"lliot/fiids_report/{did}/{siid}"
    inner = {
        "seq": seq,
        "version": "v1.0",
        "method": "dmgr.ctrlFIIDS",
        "params": {
            "did": did,
            "directDid": direct_did,
            "siid": siid,
            "fiids": fiids,
        },
        "dst": dst,
        "src": src,
    }
    return build_request(
        "transparent",
        {"topic": topic, "payload": inner},
        seq,
    )


def build_read_dids_fiids(
    seq: int,
    *,
    did: str,
    direct_did: str,
    siid: int,
    fiids: list[int],
    src: str,
    dst: str,
    topic: Optional[str] = None,
    is_real_date: int = 1,
) -> dict:
    """构造 transparent / dmgr.readDidsFIIDS 请求，主动读取设备状态。"""
    if topic is None:
        topic = f"lliot/fiids_report/{did}/{siid}"
    inner = {
        "seq": seq,
        "version": "v1.0",
        "method": "dmgr.readDidsFIIDS",
        "params": [
            {
                "did": did,
                "directDid": direct_did,
                "siid": siid,
                "fiids": list(fiids),
                "isRealDate": int(is_real_date),
            }
        ],
        "dst": dst,
        "src": src,
    }
    return build_request(
        "transparent",
        {"topic": topic, "payload": inner},
        seq,
    )
