"""半开区间 [start, end) 上的纯函数工具。"""

from __future__ import annotations

from collections.abc import Sequence


def intersect(a_start: float, a_end: float, b_start: float, b_end: float) -> float:
    """两个半开区间的重叠长度，不重叠返回 0。"""
    lo = max(a_start, b_start)
    hi = min(a_end, b_end)
    return max(0.0, hi - lo)


def clipped(start: float, end: float, lo: float, hi: float) -> tuple[float, float] | None:
    """把 [start, end) 裁剪到 [lo, hi) 内；无交集返回 None。"""
    s = max(start, lo)
    e = min(end, hi)
    if s < e:
        return s, e
    return None


def union_spans(spans: Sequence[tuple[float, float]]) -> list[tuple[float, float]]:
    """合并互相接触或重叠的区间。"""
    if not spans:
        return []
    ordered = sorted(spans)
    merged: list[tuple[float, float]] = [ordered[0]]
    for s, e in ordered[1:]:
        ls, le = merged[-1]
        if s <= le:
            if e > le:
                merged[-1] = (ls, e)
        else:
            merged.append((s, e))
    return merged


def subtract_spans(
    domain: tuple[float, float], spans: Sequence[tuple[float, float]]
) -> list[tuple[float, float]]:
    """在 domain 内挖掉 spans（自动合并）覆盖的部分，返回剩余区间列表。"""
    lo, hi = domain
    remaining = [(lo, hi)]
    for cs, ce in union_spans(spans):
        nxt: list[tuple[float, float]] = []
        for s, e in remaining:
            if ce <= s or cs >= e:
                nxt.append((s, e))
                continue
            if cs > s:
                nxt.append((s, min(cs, e)))
            if ce < e:
                nxt.append((max(ce, s), e))
        remaining = nxt
    return [(s, e) for s, e in remaining if e - s > 0.0]


def total_len(spans: Sequence[tuple[float, float]]) -> float:
    return sum(e - s for s, e in spans)


def sweep_segments(
    fragments: Sequence, lo: float, hi: float
) -> list[tuple[float, float, list]]:
    """扫描线切分：把 [lo, hi) 切成若干段，每段上“活跃 fragment 集合”不变。

    返回 ``[(seg_start, seg_end, [active_fragment, ...]), ...]``。
    """
    points = {lo, hi}
    for f in fragments:
        s = max(f.start, lo)
        e = min(f.end, hi)
        if s < e:
            points.add(s)
            points.add(e)
    xs = sorted(p for p in points if lo <= p <= hi)
    segments: list[tuple[float, float, list]] = []
    for i in range(len(xs) - 1):
        s, e = xs[i], xs[i + 1]
        if e <= s:
            continue
        mid = (s + e) / 2.0
        active = [f for f in fragments if f.start <= mid < f.end]
        segments.append((s, e, active))
    return segments
