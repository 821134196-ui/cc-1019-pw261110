"""JSONL 解析与归一化：两种上报格式 → 统一 Fragment。

输入每行一条 JSON 记录：

    {"source": "legacy", "metric": "api_requests",
     "type": "cumulative", "ts": 1000, "value": 1200}

    {"source": "new", "metric": "api_requests",
     "type": "delta", "ts": 1000, "end_ts": 1060, "value": 600}

累计值处理遵循计数器惯例：值下降即判定为复位（如进程重启），复位不做
跨重启差分（重启前的增量无法从新计数器推断），并记录 ResetEvent。
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from .model import Fragment, ParseIssue, Record, RecordType, ResetEvent


def parse_ts(value: object) -> float:
    """支持 epoch 秒（int/float）与 ISO-8601 字符串两种时间戳。"""
    if isinstance(value, bool):  # bool 是 int 的子类，显式拒绝
        raise ValueError("时间戳不能是布尔值")
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    raise ValueError(f"无法识别的时间戳: {value!r}")


def _load_lines(path: Path) -> Iterable[tuple[int, str]]:
    with path.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if line:
                yield lineno, line


def read_records(paths: Iterable[str | Path]) -> tuple[list[Record], list[ParseIssue]]:
    """读取一个或多个 JSONL 文件，返回原始记录与解析问题列表。"""
    records: list[Record] = []
    issues: list[ParseIssue] = []
    for path in paths:
        p = Path(path)
        for lineno, line in _load_lines(p):
            try:
                obj = json.loads(line)
                source = str(obj["source"])
                metric = str(obj["metric"])
                rtype = RecordType(str(obj["type"]))
                ts = parse_ts(obj["ts"])
                value = float(obj["value"])
                end_ts = None
                if rtype is RecordType.DELTA:
                    if "end_ts" not in obj:
                        raise ValueError("delta 记录缺少 end_ts")
                    end_ts = parse_ts(obj["end_ts"])
                    if end_ts <= ts:
                        raise ValueError("delta 窗口 end_ts 必须大于 ts")
                if value < 0:
                    raise ValueError("计数值不允许为负数")
                seq = obj.get("seq")
                if seq is not None:
                    seq = int(seq)
            except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
                issues.append(
                    ParseIssue(
                        source=str(p),
                        metric="",
                        ts=None,
                        error=f"{p.name}:{lineno} 记录解析失败: {exc}",
                    )
                )
                continue
            records.append(
                Record(
                    source=source,
                    metric=metric,
                    record_type=rtype,
                    ts=ts,
                    value=value,
                    end_ts=end_ts,
                    seq=seq,
                )
            )
    return records, issues


def _fragments_cumulative(
    recs: list[Record],
) -> tuple[list[Fragment], list[ResetEvent], list[ParseIssue]]:
    """累计计数器：相邻采样点差分，下降判定复位。"""
    fragments: list[Fragment] = []
    resets: list[ResetEvent] = []
    issues: list[ParseIssue] = []
    prev: Optional[Record] = None

    for rec in recs:
        if prev is not None and rec.ts == prev.ts:
            # 同一时刻重复上报：保留值更大的一条，忽略另一条
            if rec.value > prev.value:
                prev = rec
            issues.append(
                ParseIssue(
                    rec.source, rec.metric, rec.ts,
                    f"忽略 {rec.source} 在 ts={rec.ts:g} 的重复累计采样",
                )
            )
            continue
        if prev is not None:
            if rec.ts < prev.ts:
                issues.append(
                    ParseIssue(
                        rec.source, rec.metric, rec.ts,
                        f"{rec.source} 累计采样时间倒流，已跳过",
                    )
                )
                continue
            if rec.value < prev.value:
                # 计数器复位（进程重启/计数器回绕）：不做跨重启差分
                resets.append(
                    ResetEvent(
                        source=rec.source,
                        metric=rec.metric,
                        at=rec.ts,
                        prev_value=prev.value,
                        new_value=rec.value,
                    )
                )
                fragments.append(
                    Fragment(
                        source=rec.source,
                        metric=rec.metric,
                        kind=RecordType.CUMULATIVE,
                        start=rec.ts,
                        end=rec.ts,  # 复位瞬间，长度为 0，仅用于标记复位时刻
                        value=0.0,
                        record_ts=rec.ts,
                        reset=True,
                    )
                )
            else:
                fragments.append(
                    Fragment(
                        source=rec.source,
                        metric=rec.metric,
                        kind=RecordType.CUMULATIVE,
                        start=prev.ts,
                        end=rec.ts,
                        value=rec.value - prev.value,
                        record_ts=rec.ts,
                    )
                )
        prev = rec
    return fragments, resets, issues


def _fragments_delta(
    recs: list[Record],
) -> tuple[list[Fragment], list[ParseIssue]]:
    """delta 窗口直接转 Fragment，并检测同来源窗口重叠。"""
    fragments: list[Fragment] = []
    issues: list[ParseIssue] = []
    sorted_recs = sorted(recs, key=lambda r: (r.ts, r.end_ts or r.ts))
    for i, rec in enumerate(sorted_recs):
        assert rec.end_ts is not None
        overlap = False
        for other in sorted_recs:
            if other is rec or other.ts >= rec.end_ts or (other.end_ts or other.ts) <= rec.ts:
                continue
            overlap = True
            issues.append(
                ParseIssue(
                    rec.source, rec.metric, rec.ts,
                    f"{rec.source} delta 窗口 [{rec.ts:g}, {rec.end_ts:g}) "
                    f"与 [{other.ts:g}, {other.end_ts:g}) 重叠",
                )
            )
        fragments.append(
            Fragment(
                source=rec.source,
                metric=rec.metric,
                kind=RecordType.DELTA,
                start=rec.ts,
                end=rec.end_ts,
                value=rec.value,
                record_ts=rec.ts,
                source_overlap=overlap,
            )
        )
    return fragments, issues


def normalize(
    records: Iterable[Record],
) -> tuple[dict[str, list[Fragment]], list[ResetEvent], list[ParseIssue]]:
    """按 (metric, source) 分组归一化。

    同一来源不允许混用两种格式（那本身就是配置错误），直接报问题。
    """
    grouped: dict[tuple[str, str], list[Record]] = {}
    for rec in records:
        grouped.setdefault((rec.metric, rec.source), []).append(rec)

    out: dict[str, list[Fragment]] = {}
    resets: list[ResetEvent] = []
    issues: list[ParseIssue] = []

    for (metric, source), recs in sorted(grouped.items()):
        kinds = {r.record_type for r in recs}
        if len(kinds) > 1:
            issues.append(
                ParseIssue(
                    source, metric, None,
                    f"来源 {source} 的指标 {metric} 混用了多种上报格式，整组丢弃",
                )
            )
            continue
        kind = next(iter(kinds))
        if kind is RecordType.CUMULATIVE:
            recs_sorted = sorted(recs, key=lambda r: r.ts)
            frags, r_events, r_issues = _fragments_cumulative(recs_sorted)
            resets.extend(r_events)
            issues.extend(r_issues)
        else:
            frags, r_issues = _fragments_delta(recs)
            issues.extend(r_issues)
        out.setdefault(metric, []).extend(frags)

    for metric in out:
        out[metric].sort(key=lambda f: (f.start, f.end, f.source))
    return out, resets, issues
