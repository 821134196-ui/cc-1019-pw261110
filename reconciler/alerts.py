"""告警判定。

原则：**污染桶不参与开警**。只有 switch-splice 权威视图判为 usable 的
桶才纳入连续越限统计；污染桶即使数值越限，也只作为“被压制的伪告警”
记录，不触发真实告警——格式切换、计数器复位、上报缺口造成的波动都
属于这一类。

同时在朴素时间对齐视图（重叠期直接求和，模拟滚动更新前的旧管道行为）
上跑同样的规则，用来证明朴素做法会把切换波动误报成故障。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .model import (
    AlertEvent,
    Bucket,
    SuppressedAlert,
    Verdict,
)


@dataclass(frozen=True)
class AlertRule:
    """单条速率规则，单位：计数/秒。"""

    metric: str
    min_rate: Optional[float] = None
    max_rate: Optional[float] = None
    streak: int = 1  # 连续多少个可用桶越限才开警

    def breaches(self, rate: Optional[float]) -> Optional[str]:
        if rate is None:
            return None
        if self.max_rate is not None and rate > self.max_rate:
            return "max_rate"
        if self.min_rate is not None and rate < self.min_rate:
            return "min_rate"
        return None

    @property
    def threshold(self) -> float:
        return self.max_rate if self.max_rate is not None else (self.min_rate or 0.0)


def _rule_breach(rule: AlertRule, rate: Optional[float]) -> Optional[str]:
    return rule.breaches(rate)


def evaluate(
    metric: str,
    buckets: list[Bucket],
    rule: AlertRule,
) -> tuple[list[AlertEvent], list[SuppressedAlert]]:
    """对一个指标的全部时间桶执行告警判定。

    返回 (真实告警列表, 被压制的伪告警列表)。
    """
    events: list[AlertEvent] = []
    suppressed: list[SuppressedAlert] = []

    # ---- 权威视图：仅 usable 桶累积连续越限 ----
    streak_kind: Optional[str] = None
    streak_buckets: list[Bucket] = []

    def _flush() -> None:
        if streak_kind and len(streak_buckets) >= rule.streak:
            events.append(
                AlertEvent(
                    metric=metric,
                    rule=streak_kind,
                    threshold=rule.threshold,
                    streak_start=streak_buckets[0].start,
                    streak_end=streak_buckets[-1].end,
                    bucket_indices=tuple(b.index for b in streak_buckets),
                    rates=tuple(float(b.rate) for b in streak_buckets),
                )
            )

    for bucket in buckets:
        kind = (
            _rule_breach(rule, bucket.rate)
            if bucket.switch_verdict is Verdict.USABLE
            else None
        )
        if kind:
            bucket.alert_breach = True
            if kind == streak_kind:
                streak_buckets.append(bucket)
            else:
                _flush()
                streak_kind = kind
                streak_buckets = [bucket]
        else:
            _flush()
            streak_kind = None
            streak_buckets = []
    _flush()

    # ---- 污染桶越限：记录为被压制的伪告警 ----
    for bucket in buckets:
        if bucket.switch_verdict is Verdict.USABLE:
            continue
        kind = _rule_breach(rule, bucket.rate)
        if kind is None:
            continue
        suppressed.append(
            SuppressedAlert(
                metric=metric,
                bucket_index=bucket.index,
                start=bucket.start,
                end=bucket.end,
                rule=kind,
                threshold=rule.threshold,
                rate=float(bucket.rate),
                reasons=tuple(r.value for r in bucket.switch_reasons),
            )
        )

    # ---- 朴素时间对齐视图：重叠双算，演示误报 ----
    naive_kind: Optional[str] = None
    naive_streak: list[Bucket] = []

    def _naive_flush() -> None:
        if naive_kind and len(naive_streak) >= rule.streak:
            for b in naive_streak:
                b.naive_alert_breach = True

    for bucket in buckets:
        naive_rate = (
            bucket.aligned_naive_total / (bucket.end - bucket.start)
            if bucket.aligned_naive_total is not None
            else None
        )
        kind = _rule_breach(rule, naive_rate)
        if kind:
            if kind == naive_kind:
                naive_streak.append(bucket)
            else:
                _naive_flush()
                naive_kind = kind
                naive_streak = [bucket]
        else:
            _naive_flush()
            naive_kind = None
            naive_streak = []
    _naive_flush()

    return events, suppressed


def suppressed_naive_alarms(
    metric: str,
    buckets: list[Bucket],
    rule: AlertRule,
) -> list[SuppressedAlert]:
    """朴素视图越限、但权威视图未开警的桶（格式切换伪故障的直接证据）。"""
    out: list[SuppressedAlert] = []
    for bucket in buckets:
        if not bucket.naive_alert_breach or bucket.alert_breach:
            continue
        naive_rate = (
            bucket.aligned_naive_total / (bucket.end - bucket.start)
            if bucket.aligned_naive_total is not None
            else None
        )
        kind = rule.breaches(naive_rate)
        if kind is None:
            continue
        out.append(
            SuppressedAlert(
                metric=metric,
                bucket_index=bucket.index,
                start=bucket.start,
                end=bucket.end,
                rule=kind,
                threshold=rule.threshold,
                rate=float(naive_rate),
                reasons=tuple(r.value for r in bucket.switch_reasons)
                if bucket.switch_reasons
                else ("overlap_double_count",),
            )
        )
    return out
