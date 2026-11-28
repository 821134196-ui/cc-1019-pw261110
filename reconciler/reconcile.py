"""核对引擎：把归一化时间片归并到等宽时间桶，产出两种视图。

两种归并策略
------------
1. **time-aligned（按时间对齐）**：桶内任一时刻所有来源的覆盖都计入，
   重叠区间取各来源均值做对账；该视图能暴露“朴素求和双算”问题。
2. **switch-splice（按来源切换点归并）**：先用扫描线求出活跃来源集合的
   每个切换点，每一段只归一个主人（按来源首次出现时间定优先级），重叠
   期天然不双算。该视图是开警的权威依据。

污染判定（任一命中即不可用于开警）
----------------------------------
* gap：桶内存在任何来源都没覆盖的时间段（上报缺口/少采样点）；
* partial_coverage：覆盖率低于阈值；
* counter_reset：累计计数器在桶内发生复位；
* overlap_mismatch：重叠期两来源对账差异超相对容差；
* switch_artifact：桶内部包含来源切换点（护栏宽度可配置）；
* source_overlap：同一来源自身的 delta 窗口互相重叠。
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

from .intervals import subtract_spans, sweep_segments, total_len, union_spans
from .model import Bucket, Fragment, ResetEvent, TaintReason, Verdict

_EPS = 1e-9


@dataclass(frozen=True)
class ReconcileConfig:
    """核对参数。"""

    bucket_width: Optional[float] = None       # 缺省时按最窄 fragment 推断
    origin: Optional[float] = None             # 桶网格起点，缺省取整到桶宽
    coverage_threshold: float = 0.999          # 低于该覆盖率判 partial_coverage
    overlap_tol: float = 0.05                  # 重叠对账相对容差（5%）
    switch_guard: float = 0.0                  # 切换点额外护栏（秒）


@dataclass
class MetricReconcile:
    metric: str
    buckets: list[Bucket]
    cuts: list[float]
    sources: list[str]


@dataclass
class ReconcileResult:
    metrics: dict[str, MetricReconcile] = field(default_factory=dict)
    bucket_width: float = 0.0
    origin: float = 0.0


def _credit(frag: Fragment, seg_start: float, seg_end: float) -> float:
    """fragment 在 [seg_start, seg_end) 上按时间比例分摊的计数值。"""
    width = seg_end - seg_start
    if frag.duration <= 0:
        return 0.0
    return frag.value * width / frag.duration


def _gcd(a: float, b: float, eps: float = 1e-6) -> float:
    """浮点最大公约数（欧几里得算法，带精度下限）。"""
    a, b = abs(a), abs(b)
    while b > eps:
        a, b = b, a % b
    return a


def _infer_bucket_width(fragments: list[Fragment]) -> float:
    """推断桶宽：取所有窗口宽度的最大公约数，保证窗口边界落在网格上。"""
    durations = [f.duration for f in fragments if f.duration > 0]
    if not durations:
        return 60.0
    width = durations[0]
    for d in durations[1:]:
        width = _gcd(width, d)
        if width <= 1e-6:
            return min(durations)
    return width


def _diverges(values: list[float], tol: float) -> bool:
    """同一时间段多个来源给出的增量是否超相对容差。"""
    if len(values) < 2:
        return False
    abs_vals = [abs(v) for v in values]
    scale = max(max(abs_vals), _EPS)
    return (max(abs_vals) - min(abs_vals)) / scale > tol


def _build_grid(
    fragments: list[Fragment], config: ReconcileConfig
) -> tuple[float, float, list[tuple[float, float]]]:
    width = config.bucket_width or _infer_bucket_width(fragments)
    starts = [f.start for f in fragments]
    ends = [f.end for f in fragments if f.duration > 0]
    t_min, t_max = min(starts), max(ends)
    origin = config.origin
    if origin is None:
        origin = math.floor(t_min / width) * width
    n = max(1, math.ceil((t_max - origin) / width - _EPS))
    spans = [(origin + k * width, origin + (k + 1) * width) for k in range(n)]
    return width, origin, spans


def _source_priority(fragments: list[Fragment]) -> dict[str, int]:
    """来源首次出现越早，优先级越高（切换段归它所有）。"""
    first_seen: dict[str, float] = {}
    for f in sorted(fragments, key=lambda x: x.start):
        first_seen.setdefault(f.source, f.start)
    ordered = sorted(first_seen, key=lambda s: first_seen[s])
    return {source: i for i, source in enumerate(ordered)}


def _compute_cuts(
    fragments: list[Fragment], lo: float, hi: float
) -> tuple[list[float], list[tuple[float, float, str]]]:
    """扫描线求切换点，返回 (切到桶内的点, [(点, 新主人来源), ...])。

    主人 = 当前活跃来源中优先级最高者；活跃集合变化即产生切换点。
    """
    priority = _source_priority(fragments)
    segments = sweep_segments(fragments, lo, hi)
    cuts: list[float] = []
    cut_owners: list[tuple[float, float, str]] = []
    prev_owner: Optional[str] = None
    for s, e, active in segments:
        if not active:
            prev_owner = None
            continue
        owner = min({f.source for f in active}, key=lambda src: priority[src])
        if prev_owner is not None and owner != prev_owner:
            cuts.append(s)
            cut_owners.append((s, e, owner))
        prev_owner = owner
    return cuts, cut_owners


def _aligned_view(
    bucket: Bucket,
    fragments: list[Fragment],
    width: float,
    config: ReconcileConfig,
    reset_in_bucket: bool,
) -> None:
    """按时间对齐视图：所有来源都计入，重叠段取均值对账。"""
    segments = sweep_segments(fragments, bucket.start, bucket.end)
    by_source: dict[str, float] = {}
    naive_total = 0.0
    reconciled_total = 0.0
    covered: list[tuple[float, float]] = []
    mismatch = False
    source_overlap = False

    for s, e, active in segments:
        if not active:
            continue
        covered.append((s, e))
        seg_credits: dict[str, float] = {}
        for frag in active:
            c = _credit(frag, s, e)
            by_source[frag.source] = by_source.get(frag.source, 0.0) + c
            seg_credits[frag.source] = seg_credits.get(frag.source, 0.0) + c
            naive_total += c
            if frag.source_overlap:
                source_overlap = True
        reconciled_total += sum(seg_credits.values()) / len(active)
        if _diverges(list(seg_credits.values()), config.overlap_tol):
            mismatch = True

    covered_union = union_spans(covered)
    unowned = subtract_spans((bucket.start, bucket.end), covered_union)
    coverage = total_len(covered_union) / width

    bucket.aligned_total = reconciled_total if covered else None
    bucket.aligned_naive_total = naive_total if covered else None
    bucket.aligned_coverage = coverage
    bucket.aligned_by_source = by_source
    bucket.aligned_owned_spans = covered_union
    bucket.aligned_unowned_spans = unowned

    reasons: list[TaintReason] = []
    if not covered:
        bucket.aligned_verdict = Verdict.NO_DATA
        bucket.aligned_reasons = [TaintReason.GAP]
        return
    if unowned:
        reasons.append(TaintReason.GAP)
    if coverage < config.coverage_threshold:
        reasons.append(TaintReason.PARTIAL_COVERAGE)
    if reset_in_bucket:
        reasons.append(TaintReason.COUNTER_RESET)
    if mismatch:
        reasons.append(TaintReason.OVERLAP_MISMATCH)
    if source_overlap:
        reasons.append(TaintReason.SOURCE_OVERLAP)
    bucket.aligned_reasons = reasons
    bucket.aligned_verdict = Verdict.TAINTED if reasons else Verdict.USABLE


def _switch_view(
    bucket: Bucket,
    fragments: list[Fragment],
    width: float,
    config: ReconcileConfig,
    reset_in_bucket: bool,
    cuts_in_bucket: list[float],
    guarded: bool,
) -> None:
    """按来源切换点归并视图：每段只归一个主人，重叠不双算。"""
    priority = _source_priority(fragments)
    segments = sweep_segments(fragments, bucket.start, bucket.end)
    by_source: dict[str, float] = {}
    total = 0.0
    owned_spans: list[tuple[float, float]] = []
    unowned: list[tuple[float, float]] = []
    mismatch = False
    source_overlap = False

    for s, e, active in segments:
        if not active:
            unowned.append((s, e))
            continue
        owner = min({f.source for f in active}, key=lambda src: priority[src])
        owner_credit = 0.0
        seg_credits: dict[str, float] = {}
        for frag in active:
            c = _credit(frag, s, e)
            seg_credits[frag.source] = seg_credits.get(frag.source, 0.0) + c
            if frag.source == owner:
                owner_credit += c
            if frag.source_overlap:
                source_overlap = True
        by_source[owner] = by_source.get(owner, 0.0) + owner_credit
        total += owner_credit
        owned_spans.append((s, e))
        if _diverges(list(seg_credits.values()), config.overlap_tol):
            mismatch = True

    owned_union = union_spans(owned_spans)
    coverage = total_len(owned_union) / width

    bucket.switch_total = total if owned_spans else None
    bucket.switch_coverage = coverage
    bucket.switch_by_source = by_source
    bucket.switch_unowned_spans = unowned

    reasons: list[TaintReason] = []
    if not owned_spans:
        bucket.switch_verdict = Verdict.NO_DATA
        bucket.switch_reasons = [TaintReason.GAP]
        return
    if unowned:
        reasons.append(TaintReason.GAP)
    if coverage < config.coverage_threshold:
        reasons.append(TaintReason.PARTIAL_COVERAGE)
    if reset_in_bucket:
        reasons.append(TaintReason.COUNTER_RESET)
    if mismatch:
        reasons.append(TaintReason.OVERLAP_MISMATCH)
    if source_overlap:
        reasons.append(TaintReason.SOURCE_OVERLAP)
    if cuts_in_bucket or guarded:
        reasons.append(TaintReason.SWITCH_ARTIFACT)
    bucket.switch_reasons = reasons
    bucket.switch_verdict = Verdict.TAINTED if reasons else Verdict.USABLE


def _compare(bucket: Bucket, tol: float) -> None:
    if bucket.aligned_verdict is Verdict.NO_DATA and bucket.switch_verdict is Verdict.NO_DATA:
        bucket.comparison = "no_data"
        return
    if bucket.aligned_verdict is not bucket.switch_verdict:
        bucket.comparison = "verdict_diff"
        return
    a, s = bucket.aligned_total, bucket.switch_total
    if a is None or s is None:
        bucket.comparison = "verdict_diff"
        return
    scale = max(abs(a), abs(s), _EPS)
    bucket.comparison = "value_diff" if abs(a - s) / scale > tol else "agree"


def reconcile(
    fragments_by_metric: dict[str, list[Fragment]],
    resets: list[ResetEvent],
    config: Optional[ReconcileConfig] = None,
) -> ReconcileResult:
    """对所有指标执行核对，返回每个指标的逐桶结论。"""
    config = config or ReconcileConfig()
    result = ReconcileResult()

    for metric, fragments in fragments_by_metric.items():
        if not fragments:
            continue
        width, origin, spans = _build_grid(fragments, config)
        if not result.bucket_width:
            result.bucket_width = width
            result.origin = origin
        domain_lo, domain_hi = spans[0][0], spans[-1][1]
        cuts, _ = _compute_cuts(fragments, domain_lo, domain_hi)
        reset_times = {r.at for r in resets if r.metric == metric}

        buckets: list[Bucket] = []
        for idx, (b_start, b_end) in enumerate(spans):
            bucket = Bucket(index=idx, start=b_start, end=b_end)
            in_bucket = [
                f
                for f in fragments
                if f.start < b_end and f.end > b_start and f.duration > 0
            ]
            reset_here = any(b_start <= t < b_end for t in reset_times)
            cuts_here = [c for c in cuts if b_start < c < b_end]
            # 护栏：任一切换点（含桶内点）距桶边界小于护栏宽度即标记该桶
            guarded = any(
                config.switch_guard > 0
                and min(abs(c - b_start), abs(c - b_end)) < config.switch_guard
                for c in cuts
            )

            _aligned_view(bucket, in_bucket, width, config, reset_here)
            _switch_view(
                bucket, in_bucket, width, config, reset_here, cuts_here, guarded
            )
            _compare(bucket, config.overlap_tol)
            bucket.rate = (
                bucket.switch_total / width if bucket.switch_total is not None else None
            )
            buckets.append(bucket)

        sources = sorted({f.source for f in fragments})
        result.metrics[metric] = MetricReconcile(metric, buckets, cuts, sources)

    return result
