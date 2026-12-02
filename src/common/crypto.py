"""控制面安全：HKDF 派生密钥、HMAC-SHA256 签名、信封编解码与 128B 预算校验。

密钥轮换：节点同时保留当前 epoch 与上一 epoch 的派生密钥，
轮换窗口内双接受；Demo 默认 epoch=1。
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.proto import agent_pb2

MAX_CONTROL_BYTES = 128
KEY_SALT = b"dns-mas-control-key"
EVIDENCE_SALT = b"dns-mas-evidence-key"


def _as_bytes(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value


def derive_key(master: str | bytes, epoch: int, salt: bytes = KEY_SALT) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=f"epoch-{epoch}".encode("utf-8"),
    )
    return hkdf.derive(_as_bytes(master))


class ControlCrypto:
    """控制面信封签名/验签器。"""

    def __init__(
        self,
        master_key: str | bytes,
        epoch: int = 1,
        max_bytes: int = MAX_CONTROL_BYTES,
        accept_previous: bool = True,
    ):
        self.epoch = int(epoch)
        self.max_bytes = int(max_bytes)
        self._keys: dict[int, bytes] = {self.epoch: derive_key(master_key, self.epoch)}
        if accept_previous and self.epoch > 1:
            self._keys[self.epoch - 1] = derive_key(master_key, self.epoch - 1)
        self._current_key = self._keys[self.epoch]

    def new_nonce(self) -> bytes:
        return secrets.token_bytes(8)

    @staticmethod
    def _signing_bytes(env: agent_pb2.Envelope) -> bytes:
        clone = agent_pb2.Envelope()
        clone.CopyFrom(env)
        clone.hmac = b""
        return clone.SerializeToString(deterministic=True)

    def sign_envelope(self, env: agent_pb2.Envelope) -> agent_pb2.Envelope:
        env.hmac = b""
        env.hmac = hmac.new(self._current_key, self._signing_bytes(env), hashlib.sha256).digest()
        return env

    def verify_envelope(self, env: agent_pb2.Envelope) -> bool:
        if not env.hmac or len(env.hmac) != 32:
            return False
        signing = self._signing_bytes(env)
        for key in self._keys.values():
            expected = hmac.new(key, signing, hashlib.sha256).digest()
            if hmac.compare_digest(expected, env.hmac):
                return True
        return False

    def make_envelope(
        self,
        msg_type: int,
        node_id: int,
        payload: bytes = b"",
        nonce: bytes | None = None,
        ts_ms: int | None = None,
    ) -> agent_pb2.Envelope:
        from .clock import now_ms

        env = agent_pb2.Envelope(
            version=1,
            type=int(msg_type),
            node_id=int(node_id),
            ts_ms=int(ts_ms if ts_ms is not None else now_ms()),
            nonce=nonce or self.new_nonce(),
            payload=payload,
        )
        return self.sign_envelope(env)

    def encode(self, env: agent_pb2.Envelope) -> bytes:
        data = env.SerializeToString(deterministic=True)
        if len(data) > self.max_bytes:
            raise ValueError(
                f"控制面消息 {len(data)}B 超过 {self.max_bytes}B 预算：type={env.type}"
            )
        return data

    def decode(self, data: bytes) -> agent_pb2.Envelope | None:
        try:
            env = agent_pb2.Envelope()
            env.ParseFromString(data)
        except Exception:
            return None
        if env.version != 1 or len(env.nonce) != 8:
            return None
        if not self.verify_envelope(env):
            return None
        return env

    def envelope_size(self, env: agent_pb2.Envelope) -> int:
        return len(env.SerializeToString(deterministic=True))


class EvidenceSigner:
    """证据根签名；与联邦模型参数一样属于批量/摘要通道。"""

    def __init__(self, key: str | bytes, epoch: int = 1):
        self.key = derive_key(key, epoch, salt=EVIDENCE_SALT)

    def sign(self, data: bytes) -> bytes:
        return hmac.new(self.key, data, hashlib.sha256).digest()

    def verify(self, data: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign(data), signature)


def load_control_crypto(config: Any) -> ControlCrypto:
    cfg = config["control"]
    return ControlCrypto(
        master_key=cfg["master_key"],
        epoch=int(cfg.get("epoch", 1)),
        accept_previous=True,
    )


def load_evidence_signer(config: Any) -> EvidenceSigner:
    cfg = config["control"]
    return EvidenceSigner(cfg.get("evidence_key", cfg["master_key"]), int(cfg.get("epoch", 1)))
