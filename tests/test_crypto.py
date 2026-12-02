"""控制面信封：128B 预算、签名验签与篡改检测。"""

from __future__ import annotations

import pytest

from src.common.crypto import MAX_CONTROL_BYTES, ControlCrypto
from src.proto import agent_pb2

MASTER = "demo-test-master-key"


def _crypto(epoch: int = 1) -> ControlCrypto:
    return ControlCrypto(MASTER, epoch=epoch)


def test_control_budget_constant():
    assert MAX_CONTROL_BYTES == 128


def test_health_summary_envelope_fits_budget():
    """真实健康摘要（14 个字段）必须落在 128B 控制面预算内。"""
    summary = agent_pb2.HealthSummary(
        root_id=2,
        health_milli=987,
        avail_milli=999,
        correct_milli=1000,
        p95_ms=36,
        delay_pub_s=1,
        level=0,
        event_id=1234567890123456789,
        probe_id=11,
        region_id=1,
        operator_id=2,
        deviation_milli=-12,
        sigma_milli=20,
        fault_type=5,
    )
    crypto = _crypto()
    env = crypto.make_envelope(
        agent_pb2.MSG_HEALTH,
        11,
        summary.SerializeToString(deterministic=True),
    )
    assert crypto.envelope_size(env) <= MAX_CONTROL_BYTES
    assert crypto.encode(env)


def test_sign_verify_roundtrip():
    crypto = _crypto()
    env = crypto.make_envelope(agent_pb2.MSG_TRUSTED_REQ, 31, b"payload")
    assert crypto.verify_envelope(env)
    decoded = crypto.decode(crypto.encode(env))
    assert decoded is not None
    assert decoded.node_id == 31
    assert decoded.payload == b"payload"


def test_tamper_detected():
    crypto = _crypto()
    env = crypto.make_envelope(agent_pb2.MSG_TRUSTED_REQ, 31, b"payload")
    env.payload = b"tampered"
    assert not crypto.verify_envelope(env)
    assert crypto.decode(crypto.encode(env)) is None


def test_oversize_payload_rejected():
    crypto = _crypto()
    env = crypto.make_envelope(agent_pb2.MSG_TRUSTED_REQ, 31, b"x" * 200)
    with pytest.raises(ValueError, match="超过"):
        crypto.encode(env)


def test_previous_epoch_accepted_during_rotation():
    old = ControlCrypto(MASTER, epoch=1)
    new = ControlCrypto(MASTER, epoch=2)
    env = old.make_envelope(agent_pb2.MSG_TRUSTED_REQ, 31, b"payload")
    # epoch=2 的节点同时保留 epoch=1 密钥，轮换窗口内双接受
    assert new.verify_envelope(env)


def test_bad_nonce_rejected():
    crypto = _crypto()
    env = crypto.make_envelope(agent_pb2.MSG_TRUSTED_REQ, 31, b"payload")
    env.nonce = b"short"
    assert crypto.decode(crypto.encode(env)) is None
