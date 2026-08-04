"""立林云端账号接口用的 HTTP 参数加密（对照 App EncryptDecryptUtils / AesCoder / RSAEncrypt）。"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import string
from typing import Any

from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA


_ALPHABET = string.ascii_letters + string.digits


def random_secret(length: int = 16) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def aes_ecb_encrypt_b64(plaintext: str, key: str) -> str:
    """AES/ECB/NoPadding，明文按块大小补 0x00（与 App AesCoder.httpEncrypt 一致）。"""
    raw_key = key.encode("utf-8")
    if len(raw_key) not in (16, 24, 32):
        raise ValueError(f"AES key 长度无效: {len(raw_key)}")
    data = plaintext.encode("utf-8")
    block = AES.block_size
    if len(data) % block:
        data = data + b"\x00" * (block - (len(data) % block))
    cipher = AES.new(raw_key, AES.MODE_ECB)
    return base64.b64encode(cipher.encrypt(data)).decode("ascii")


def aes_ecb_decrypt_b64(ciphertext_b64: str, key: str) -> str:
    raw_key = key.encode("utf-8")
    cipher = AES.new(raw_key, AES.MODE_ECB)
    raw = base64.b64decode(ciphertext_b64)
    pt = cipher.decrypt(raw).rstrip(b"\x00")
    return pt.decode("utf-8", errors="replace")


def _load_rsa_public_key(public_key_b64: str) -> RSA.RsaKey:
    text = public_key_b64.strip()
    if "BEGIN" in text:
        return RSA.import_key(text)
    # App 存的是 X509 SubjectPublicKeyInfo 的 Base64
    der = base64.b64decode(text)
    return RSA.import_key(der)


def rsa_encrypt_b64(plaintext: str, public_key_b64: str) -> str:
    """RSA/ECB/PKCS1Padding，输出 Base64。"""
    key = _load_rsa_public_key(public_key_b64)
    cipher = PKCS1_v1_5.new(key)
    encrypted = cipher.encrypt(plaintext.encode("utf-8"))
    return base64.b64encode(encrypted).decode("ascii")


def encrypt_params(obj: Any, rsa_public_key_b64: str) -> dict[str, str]:
    """
    对应 EncryptDecryptUtils.encryptParams:
      data  = AES_ECB(JSON(obj), random16)
      value = RSA_PKCS1(random16, serverPublicKey)
      hash  = SHA256_hex(JSON(obj))
    """
    payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    secret = random_secret(16)
    return {
        "data": aes_ecb_encrypt_b64(payload, secret),
        "value": rsa_encrypt_b64(secret, rsa_public_key_b64),
        "hash": sha256_hex(payload),
    }
