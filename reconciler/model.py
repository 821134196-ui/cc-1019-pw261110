"""核心数据结构定义。"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Optional


class RecordType(enum.Enum):
    """上报格式类型。"""

    CUMULATIVE = "cumulative"
    DELTA = "delta"


class TaintReason(enum.Enum):
    """时间桶不可直接用于开警的原因。"""

    GAP = "gap"                         # 桶内存在没有任何来源覆盖的时间段
    PARTIAL_COVERAGE = "partial_coverage"  # 覆盖率不足（但有数据）
    COUNTER_RESET = "counter_reset"     # 累计计数器发生复位
    OVERLAP_MISMATCH = "overlap_mismatch"  # 重叠期两来源对账值差异超阈值
    SWITCH_ARTIFACT = "switch_artifact"  # 桶落在来源切换点上/护栏内
    SOURCE_OVERLAP = "source_overlap"   # 同一来源自身的 delta 窗口互相重叠


class Verdict(enum.Enum):
    """时间桶核对结论。"""

    USABLE = "usable"       # 数据可信，可用于开警
    TAINTED = "tainted"     # 有数据但存在污染原因，禁止据此开警
    NO_DATA = "no_data"     # 桶内没有任何数据


@dataclass(frozen=True)
class Record:
    """一条原始上报记录。

    cumulative 记录只使用 ``ts`` / ``value``（累计值）；
    delta 记录使用 ``ts``（窗口起点）、``end_ts``（窗口终点，左闭右开）
    与 ``value``（窗口增量）。
    """

    source: str
    metric: str
    record_type: RecordType
    ts: float
    value: float
    end_ts: Optional[float] = None
    seq: Optional[int] = None


@dataclass
class Fragment:
    """归一化后的时间片：[start, end) 内发生了 ``value`` 次计数。

    两种上报格式最终都被翻译成 Fragment，后续归并逻辑不再关心原始格式。
    """

    source: str
    metric: str
    kind: RecordType
    start: float
    end: float
    value: float
    record_ts: float
    reset: bool = False            # 该片由计数器复位后的区间产生
    source_overlap: bool = False  # 与同来源另一个窗口重叠

    @property
    def duration(self) -> float:
        return self.end - self.start


@dataclass(frozen=True)
class ResetEvent:
    """一次累计值复位事件。"""

    source: str
    metric: str
    at: float
    prev_value: float
    new_value: float


@dataclass(frozen=True)
class ParseIssue:
    """解析/归一化阶段发现的数据问题（不致命，保留在报告中）。"""

    source: str
    metric: str
    ts: Optional[float]
    error: str


@dataclass
class Bucket:
    """一个等宽时间桶在两种归并策略下的核对结果。"""

    index: int
    start: float
    end: float

    # ---- 按时间对齐（time-aligned）视图：重叠区间所有来源都计入 ----
    aligned_total: Optional[float] = None
    aligned_naive_total: Optional[float] = None  # 朴素求和（模拟旧管道双算）
    aligned_coverage: float = 0.0
    aligned_by_source: dict[str, float] = field(default_factory=dict)
    aligned_owned_spans: list[tuple[float, float]] = field(default_factory=list)
    aligned_unowned_spans: list[tuple[float, float]] = field(default_factory=list)
    aligned_reasons: list[TaintReason] = field(default_factory=list)
    aligned_verdict: Verdict = Verdict.NO_DATA

    # ---- 按来源切换点归并（switch-splice）视图：每段只认一个主人 ----
    switch_total: Optional[float] = None
    switch_coverage: float = 0.0
    switch_by_source: dict[str, float] = field(default_factory=dict)
    switch_unowned_spans: list[tuple[float, float]] = field(default_factory=list)
    switch_reasons: list[TaintReason] = field(default_factory=list)
    switch_verdict: Verdict = Verdict.NO_DATA

    # ---- 两视图对比与告警结论 ----
    comparison: str = "no_data"
    rate: Optional[float] = None                 # 权威视图（switch）速率
    alert_breach: bool = False                   # 权威视图在本桶越限
    alert_suppressed: bool = False               # 本桶被污染，越限被压制
    naive_alert_breach: bool = False             # 朴素时间对齐视图越限


@dataclass(frozen=True)
class AlertEvent:
    """一次真实触发的告警（连续可用桶越限达到阈值）。"""

    metric: str
    rule: str                # min_rate / max_rate
    threshold: float
    streak_start: float
    streak_end: float
    bucket_indices: tuple[int, ...]
    rates: tuple[float, ...]


@dataclass(frozen=True)
class SuppressedAlert:
    """一次被压制的“伪告警”：格式切换/数据缺口导致的波动，不算故障。"""

    metric: str
    bucket_index: int
    start: float
    end: float
    rule: str
    threshold: float
    rate: float                # 触发越限判断的速率（计数/秒）
    reasons: tuple[str, ...]
