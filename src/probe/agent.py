"""单个探针智能体：18 步探测、四指标、健康评分、告警、存证与信誉。"""

from __future__ import annotations

import asyncio
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import dns.asyncquery
import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype

from src.common.clock import bucket, mono_ms, now_ms
from src.common.crypto import ControlCrypto
from src.common.grading import FAULT_AVAIL, HealthBaseline, event_id
from src.common.health import root_health
from src.common.logging import JsonlLogger
from src.common.merkle import canonical_json, merkle_root
from src.common.metrics import RollingWindow
from src.common.nodes import ProbeNode, Registry, RootNode
from src.common.reputation import ReputationStore
from src.fedlearn.learner import FederatedLearner
from src.probe.query_plan import QueryStep, build_plan
from src.probe.reporter import Reporter
from src.proto import agent_pb2

RecordKey = tuple[str, str]


@dataclass
class QueryResult:
    root_key: str
    success: bool
    rtt_ms: float
    rcode: int
    records: dict[RecordKey, str] = field(default_factory=dict)
    serial: int | None = None
    error: str = ""


class SerialTracker:
    """按根跟踪 SOA 序列号发布延迟。

    以其余可信根中 ≥2 个报告的新序列号作为 T_std，
    被测根首次返回该序列号作为 T_test。
    """

    def __init__(self, target_key: str, trusted_keys: list[str]):
        self.target_key = target_key
        self.trusted_keys = [k for k in trusted_keys if k != target_key]
        self.std_serial: int | None = None
        self.t_std_ms: int | None = None
        self.t_test_ms: int | None = None
        self.delay_s: float = 0.0

    def update(self, results: list[QueryResult]) -> float:
        by_key = {r.root_key: r for r in results}
        serials: dict[int, list[str]] = {}
        for key in self.trusted_keys:
            res = by_key.get(key)
            if res and res.success and res.serial is not None:
                serials.setdefault(int(res.serial), []).append(key)

        if serials:
            serial, roots = max(serials.items(), key=lambda kv: len(kv[1]))
            need = 2 if len(self.trusted_keys) >= 2 else 1
            if len(roots) >= need and serial != self.std_serial:
                self.std_serial = serial
                self.t_std_ms = now_ms()
                self.t_test_ms = None

        target = by_key.get(self.target_key)
        if (
            target is not None
            and target.success
            and target.serial is not None
            and self.std_serial is not None
            and int(target.serial) == self.std_serial
            and self.t_test_ms is None
        ):
            self.t_test_ms = now_ms()

        if self.std_serial is not None:
            if self.t_test_ms is not None and self.t_std_ms is not None:
                self.delay_s = max(0.0, (self.t_test_ms - self.t_std_ms) / 1000.0)
            elif self.t_std_ms is not None:
                self.delay_s = max(0.0, (now_ms() - self.t_std_ms) / 1000.0)
        return self.delay_s


class ProbeAgent:
    def __init__(
        self,
        probe: ProbeNode,
        registry: Registry,
        config: Any,
        crypto: ControlCrypto,
        logger: JsonlLogger,
        index: int = 0,
    ):
        self.probe = probe
        self.registry = registry
        self.config = config
        self.logger = logger
        self.index = index
        self.roots: list[RootNode] = list(registry.roots.values())
        self.trusted_keys = list(config.get_path("reference.trusted_roots", ["self", "union", "intl"]))
        self.monitored_key = str(config.get_path("reference.monitored_root", "public"))

        self.interval_s = float(config.get_path("probe.interval_s", 1.0))
        self.timeout_s = float(config.get_path("probe.query_timeout_s", 1.0))
        self.report_interval_s = float(config.get_path("probe.report_interval_s", 1.0))
        self.evidence_cycle_s = float(config.get_path("probe.evidence_cycle_s", 10.0))
        self.window_s = float(config.get_path("probe.window_s", 10.0))
        self.hotspot_top_n = int(config.get_path("switch.preheat.top_n", 2000))
        self.event_bucket_s = int(config.get_path("grading.event_bucket_s", 10))
        self.p95_threshold_ms = float(config.get_path("probe.p95_threshold_ms", 1000))
        self.delay_threshold_s = float(config.get_path("probe.publish_delay_threshold_s", 30))
        self.max_evidence_records = int(config.get_path("evidence.max_records_per_cycle", 5000))
        self.health_weights = config.get_path("health.weights", None)
        self.latency_norm = config.get_path("health.latency_norm", None)
        self.delay_norm = config.get_path("health.delay_norm", None)

        grade_cfg = config.get_path("grading", {}) or {}
        self.metrics: dict[str, RollingWindow] = {
            r.key: RollingWindow(window_s=self.window_s) for r in self.roots
        }
        self.baselines: dict[str, HealthBaseline] = {
            r.key: HealthBaseline(
                alpha=float(config.get_path("probe.ewma_alpha", 0.2)),
                sigma_cycles=int(config.get_path("probe.sigma_cycles", 10)),
                sigma_min=float(config.get_path("probe.sigma_min", 0.005)),
                level1_sigma=float(grade_cfg.get("level1_sigma", 0.5)),
                level2_sigma=float(grade_cfg.get("level2_sigma", 1.0)),
                level3_sigma=float(grade_cfg.get("level3_sigma", 2.0)),
                level3_health=float(grade_cfg.get("level3_health", 0.6)),
            )
            for r in self.roots
        }
        self.reference: dict[str, dict[RecordKey, str]] = {r.key: {} for r in self.roots}
        self.observed: dict[str, dict[RecordKey, str | None]] = {r.key: {} for r in self.roots}
        self.serial_trackers: dict[str, SerialTracker] = {
            r.key: SerialTracker(r.key, self.trusted_keys) for r in self.roots
        }
        self.reputation = ReputationStore(initial=0.5)
        self.last_summary: dict[str, dict] = {}
        self.reporter = Reporter(
            probe=probe,
            registry=registry,
            crypto=crypto,
            config=config,
            logger=logger,
            on_reputation=self._on_reputation,
        )
        self.fed = FederatedLearner(
            probe=probe,
            registry=registry,
            config=config,
            logger=logger,
            get_score=lambda: self.reputation.get(self.probe.num_id),
            stagger_index=index,
        )

        self._stop = asyncio.Event()
        self._tasks: list[asyncio.Task] = []
        self._fake_task: asyncio.Task | None = None
        self._cycle = 0
        self._phase_s = index * (self.interval_s / max(1, len(registry.probes)))
        self._last_log_ms = 0

        self.evidence_buffer: list[dict] = []
        self.evidence_cycle = 0
        self.last_evidence: dict | None = None

    async def start(self) -> None:
        await self.reporter.start()
        await self.fed.start()
        self._tasks = [
            asyncio.create_task(self._run_loop(), name=f"probe-{self.probe.key}-run"),
            asyncio.create_task(self._report_loop(), name=f"probe-{self.probe.key}-report"),
            asyncio.create_task(self._evidence_loop(), name=f"probe-{self.probe.key}-evidence"),
        ]
        self.logger.log("started", probe=self.probe.key, ip=self.probe.ip, phase_s=round(self._phase_s, 3))

    async def stop(self) -> None:
        self._stop.set()
        if self._fake_task is not None:
            self._fake_task.cancel()
            self._fake_task = None
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        await self.fed.stop()
        self.reporter.close()
        self.logger.log("stopped", probe=self.probe.key)

    async def _run_loop(self) -> None:
        if self._phase_s > 0:
            await asyncio.sleep(self._phase_s)
        while not self._stop.is_set():
            plan = build_plan(self._cycle, self.hotspot_top_n)
            for step in plan:
                if self._stop.is_set():
                    break
                results = await asyncio.gather(
                    *(self._query_root(root, step) for root in self.roots)
                )
                self._process(step, results)
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=self.interval_s)
                except asyncio.TimeoutError:
                    pass
            self._cycle += 1

    async def _query_root(self, root: RootNode, step: QueryStep) -> QueryResult:
        rtt_start = mono_ms()
        try:
            query = dns.message.make_query(
                step.qname,
                dns.rdatatype.from_text(step.qtype),
                use_edns=0,
            )
            response = await dns.asyncquery.udp(
                query,
                root.ip,
                timeout=self.timeout_s,
                port=root.dns_port,
                source=self.probe.ip,
            )
            rtt_ms = float(mono_ms() - rtt_start)
            rcode = int(response.rcode())
            records, serial = self._extract_records(response)
            return QueryResult(
                root_key=root.key,
                success=(rcode == dns.rcode.NOERROR),
                rtt_ms=rtt_ms,
                rcode=rcode,
                records=records,
                serial=serial,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return QueryResult(
                root_key=root.key,
                success=False,
                rtt_ms=float(mono_ms() - rtt_start),
                rcode=-1,
                error=repr(exc),
            )

    @staticmethod
    def _extract_records(response) -> tuple[dict[RecordKey, str], int | None]:
        records: dict[RecordKey, str] = {}
        ns_targets: dict[str, list[str]] = {}
        serial: int | None = None
        for section in (response.answer, response.authority, response.additional):
            for rrset in section:
                rtype = dns.rdatatype.to_text(rrset.rdtype)
                name = rrset.name.to_text().rstrip(".").lower()
                if rtype == "NS":
                    ns_targets.setdefault(name, [])
                    for rdata in rrset:
                        ns_targets[name].append(rdata.target.to_text().rstrip(".").lower())
                elif rtype == "A":
                    for rdata in rrset:
                        records[(name, "A")] = str(rdata.address)
                elif rtype == "TXT":
                    for rdata in rrset:
                        records[(name, "TXT")] = b"".join(rdata.strings).decode("utf-8", "replace")
                elif rtype == "SOA":
                    for rdata in rrset:
                        serial = int(rdata.serial)
        for name, targets in ns_targets.items():
            records[(name, "NS")] = ",".join(sorted(set(targets)))
        return records, serial

    def _process(self, step: QueryStep, results: list[QueryResult]) -> None:
        for result in results:
            self.metrics[result.root_key].add(result.success, result.rtt_ms, result.rcode)
            for key in step.standard_keys:
                if result.success and key in result.records:
                    self.observed[result.root_key][key] = result.records[key]
                else:
                    self.observed[result.root_key][key] = None

        if step.standard_keys:
            self._update_reference(step, results)
        if step.category == "soa":
            for tracker in self.serial_trackers.values():
                tracker.update(results)

    def _update_reference(self, step: QueryStep, results: list[QueryResult]) -> None:
        for target in self.roots:
            trusted = [
                r for r in results
                if r.root_key in self.trusted_keys
                and r.root_key != target.key
                and r.success
            ]
            if not trusted:
                continue
            for key in step.standard_keys:
                values = [r.records[key] for r in trusted if key in r.records]
                if not values:
                    continue
                value, count = Counter(values).most_common(1)[0]
                need = 2 if len(trusted) >= 2 else 1
                if count >= need or key not in self.reference[target.key]:
                    self.reference[target.key][key] = value

    def _correctness(self, root_key: str) -> tuple[float, bool, int]:
        ref = self.reference[root_key]
        if not ref:
            return 1.0, False, 0
        observed = self.observed[root_key]
        common = [key for key in ref if key in observed]
        if not common:
            return 1.0, False, 0
        matched = sum(1 for key in common if observed[key] is not None and observed[key] == ref[key])
        ready = len(common) >= len(ref) and len(ref) >= 12
        return matched / len(common), ready, len(common)

    async def _report_loop(self) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=self.report_interval_s)
            return
        except asyncio.TimeoutError:
            pass
        while not self._stop.is_set():
            try:
                self._report_once()
            except Exception as exc:
                self.logger.log("report_error", probe=self.probe.key, error=repr(exc))
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.report_interval_s)
            except asyncio.TimeoutError:
                pass

    def _report_once(self) -> None:
        ts = now_ms()
        for root in self.roots:
            window = self.metrics[root.key]
            avail = window.availability
            p95 = window.p95
            correct, correct_ready, common_keys = self._correctness(root.key)
            delay = self.serial_trackers[root.key].delay_s
            health = root_health(
                correct,
                avail,
                p95,
                delay,
                self.health_weights,
                self.latency_norm,
                self.delay_norm,
            )
            grade = self.baselines[root.key].evaluate(
                health=health,
                avail=avail,
                correct=correct,
                p95_ms=p95,
                delay_pub_s=delay,
                root_num_id=root.num_id,
                event_bucket_s=self.event_bucket_s,
                p95_threshold_ms=self.p95_threshold_ms,
                delay_threshold_s=self.delay_threshold_s,
            )

            summary = agent_pb2.HealthSummary(
                root_id=root.num_id,
                health_milli=int(round(health * 1000)),
                avail_milli=int(round(avail * 1000)),
                correct_milli=int(round(correct * 1000)),
                p95_ms=int(round(p95)),
                delay_pub_s=int(round(delay)),
                level=grade.level,
                event_id=grade.event_id,
                probe_id=self.probe.num_id,
                region_id=self.probe.region_id,
                operator_id=self.probe.operator_id,
                deviation_milli=int(round(grade.deviation * 1000)),
                sigma_milli=int(round(grade.sigma * 1000)),
                fault_type=grade.fault_type,
            )
            self.reporter.send_health(summary)

            state = {
                "root": root.key,
                "root_id": root.num_id,
                "health": round(health, 4),
                "avail": round(avail, 4),
                "correct": round(correct, 4),
                "correct_ready": correct_ready,
                "reference_keys": len(self.reference[root.key]),
                "observed_keys": common_keys,
                "p95_ms": round(p95, 2),
                "delay_pub_s": round(delay, 2),
                "level": grade.level,
                "event_id": grade.event_id,
                "fault_type": grade.fault_type,
                "baseline": round(grade.baseline, 4),
                "sigma": round(grade.sigma, 4),
                "deviation": round(grade.deviation, 4),
                "window_count": window.count,
                "level_change_ts": ts,
            }
            self.last_summary[root.key] = state

            fed_metrics = {
                **state,
                "rcodes": window.rcode_counts(),
                "total": window.count,
                "window_success_count": window.success_count,
                "mean_rtt_ms": window.mean_rtt,
                "qps": window.count / self.window_s if self.window_s > 0 else 0.0,
                "root_type": root.type,
                "root_health": health,
                "fused_health": health,
                "health_rec": health,
                "fail_verify": 1.0 - correct,
                "cache_hit": 0.0,
                "load": root.base_load,
                "cred": root.cred,
                "probes_reporting": 1,
                "regions_reporting": 1,
                "event_confirmed": 0,
                "event_age_s": 0.0,
                "switch_state": 0,
                "switch_weight_target": 0.0,
            }
            self.fed.observe(fed_metrics, grade.level, root.type)

            if grade.level > 0:
                alert = agent_pb2.Alert(
                    root_id=root.num_id,
                    level=grade.level,
                    event_id=grade.event_id,
                    probe_id=self.probe.num_id,
                    region_id=self.probe.region_id,
                    operator_id=self.probe.operator_id,
                    health_milli=int(round(health * 1000)),
                    deviation_milli=int(round(grade.deviation * 1000)),
                    sigma_milli=int(round(grade.sigma * 1000)),
                    fault_type=grade.fault_type,
                )
                self.reporter.send_alert(alert)
                if ts - self._last_log_ms >= 5000:
                    self.logger.log(
                        "alert",
                        probe=self.probe.key,
                        root=root.key,
                        level=grade.level,
                        health=round(health, 4),
                        deviation=round(grade.deviation, 4),
                        sigma=round(grade.sigma, 4),
                        fault_type=grade.fault_type,
                        event_id=grade.event_id,
                    )
                    self._last_log_ms = ts

            self.evidence_buffer.append({
                "ts_ms": ts,
                "probe": self.probe.key,
                "probe_id": self.probe.num_id,
                "region_id": self.probe.region_id,
                "operator_id": self.probe.operator_id,
                "root": root.key,
                "root_id": root.num_id,
                "health": round(health, 6),
                "avail": round(avail, 6),
                "correct": round(correct, 6),
                "correct_ready": correct_ready,
                "p95_ms": round(p95, 3),
                "delay_pub_s": round(delay, 3),
                "level": grade.level,
                "event_id": grade.event_id,
                "fault_type": grade.fault_type,
                "baseline": round(grade.baseline, 6),
                "sigma": round(grade.sigma, 6),
                "deviation": round(grade.deviation, 6),
                "window_count": window.count,
            })
            if len(self.evidence_buffer) > self.max_evidence_records:
                del self.evidence_buffer[: len(self.evidence_buffer) - self.max_evidence_records]

    async def _evidence_loop(self) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=self.evidence_cycle_s)
            return
        except asyncio.TimeoutError:
            pass
        while not self._stop.is_set():
            try:
                self._flush_evidence()
            except Exception as exc:
                self.logger.log("evidence_error", probe=self.probe.key, error=repr(exc))
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.evidence_cycle_s)
            except asyncio.TimeoutError:
                pass

    def _flush_evidence(self) -> None:
        if not self.evidence_buffer:
            return
        records = self.evidence_buffer
        self.evidence_buffer = []
        self.evidence_cycle += 1
        cycle = self.evidence_cycle
        lines = [canonical_json(record) for record in records]
        root_hash = merkle_root(lines)
        path: Path = Path(self.config.evidence_dir()) / self.probe.key / f"cycle-{cycle:08d}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as f:
            for line in lines:
                f.write(line + "\n")
        evidence = agent_pb2.EvidenceRoot(
            node_id=self.probe.num_id,
            node_type=1,
            cycle=cycle,
            root_hash=root_hash,
            record_count=len(lines),
            ts_ms=now_ms(),
        )
        self.reporter.send_evidence_root(evidence)
        self.last_evidence = {
            "cycle": cycle,
            "root_hash": root_hash.hex(),
            "record_count": len(lines),
            "ts_ms": evidence.ts_ms,
            "path": str(path),
        }
        self.logger.log(
            "evidence_cycle",
            probe=self.probe.key,
            cycle=cycle,
            records=len(lines),
            root_hash=root_hash.hex()[:16],
        )

    def set_fed_poisoned(self, enabled: bool) -> dict:
        self.fed.set_poisoned(enabled)
        return self.fed.state()

    async def forged_alerts(
        self,
        target_key: str = "public",
        level: int = 3,
        interval_s: float = 0.5,
        duration_s: float = 25.0,
        bucket_s: int = 5,
    ) -> None:
        """S8 演示：单个探针持续伪造同源告警，事件始终只有 1 个报告者。"""
        root = self.registry.root(target_key)
        started = now_ms()
        sent = 0
        interval_s = max(0.1, float(interval_s))
        while now_ms() - started < max(1.0, duration_s) * 1000:
            forged_id = event_id(
                root.num_id, FAULT_AVAIL, bucket(max(1, bucket_s)), "forged"
            )
            alert = agent_pb2.Alert(
                root_id=root.num_id,
                level=int(level),
                event_id=forged_id,
                probe_id=self.probe.num_id,
                region_id=self.probe.region_id,
                operator_id=self.probe.operator_id,
                health_milli=350,
                deviation_milli=-500,
                sigma_milli=20,
                fault_type=FAULT_AVAIL,
            )
            self.reporter.send_alert(alert)
            sent += 1
            await asyncio.sleep(interval_s)
        self.logger.log(
            "forged_alerts_done",
            probe=self.probe.key,
            target=target_key,
            sent=sent,
            duration_s=duration_s,
        )

    def start_forged_alerts(self, **kwargs) -> dict:
        if self._fake_task is not None and not self._fake_task.done():
            return {"started": False, "reason": "already_running"}
        self._fake_task = asyncio.create_task(
            self.forged_alerts(**kwargs), name=f"probe-{self.probe.key}-forged"
        )
        return {
            "started": True,
            "probe": self.probe.key,
            "duration_s": float(kwargs.get("duration_s", 25.0)),
        }

    def _on_reputation(self, msg: agent_pb2.ReputationUpdate) -> None:
        self.reputation.update(msg.probe_id, msg.tp, msg.fp)
        self.logger.log(
            "reputation_update",
            probe=self.probe.key,
            target=msg.probe_id,
            tp=msg.tp,
            fp=msg.fp,
            score=round(msg.score_milli / 1000.0, 4),
        )

    def state(self) -> dict:
        own_score = self.reputation.get(self.probe.num_id)
        return {
            "probe": self.probe.key,
            "probe_id": self.probe.num_id,
            "ip": self.probe.ip,
            "region": self.probe.region,
            "region_id": self.probe.region_id,
            "operator": self.probe.operator,
            "operator_id": self.probe.operator_id,
            "reputation": round(own_score, 4),
            "cycle": self._cycle,
            "roots": self.last_summary,
            "evidence": self.last_evidence,
            "fed": self.fed.state(),
        }
