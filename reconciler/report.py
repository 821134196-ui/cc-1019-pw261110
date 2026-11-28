"""报告输出：结构化 JSON 与终端文本两种形式。"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from .model import (
    AlertEvent,
    Bucket,
    Fragment,
    ParseIssue,
    ResetEvent,
    SuppressedAlert,
    TaintReason,
    Verdict,
)
from .reconcile import ReconcileConfig, ReconcileResult

# 文本时间线字符（按严重度取最靠前的）
_GLYPH = {
    Verdict.NO_DATA: "·",
    Verdict.USABLE: ".",
    Verdict.TAINTED: "?",
}
_TAINT_GLYPH = {
    TaintReason.GAP: "G",
    TaintReason.PARTIAL_COVERAGE: "P",
    TaintReason.COUNTER_RESET: "R",
    TaintReason.OVERLAP_MISMATCH: "M",
    TaintReason.SWITCH_ARTIFACT: "S",
    TaintReason.SOURCE_OVERLAP: "O",
}


def fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _glyph(bucket: Bucket) -> str:
    if bucket.switch_verdict is not Verdict.TAINTED:
        return _GLYPH[bucket.switch_verdict]
    for reason in TaintReason:
        if reason in bucket.switch_reasons:
            return _TAINT_GLYPH[reason]
    return "?"


def _bucket_json(bucket: Bucket, width: float) -> dict:
    return {
        "index": bucket.index,
        "start": bucket.start,
        "end": bucket.end,
        "start_iso": fmt_ts(bucket.start),
        "time_aligned": {
            "verdict": bucket.aligned_verdict.value,
            "total": bucket.aligned_total,
            "naive_sum_total": bucket.aligned_naive_total,
            "coverage": round(bucket.aligned_coverage, 6),
            "by_source": bucket.aligned_by_source,
            "unowned_spans": bucket.aligned_unowned_spans,
            "reasons": [r.value for r in bucket.aligned_reasons],
        },
        "switch_splice": {
            "verdict": bucket.switch_verdict.value,
            "total": bucket.switch_total,
            "coverage": round(bucket.switch_coverage, 6),
            "by_source": bucket.switch_by_source,
            "unowned_spans": bucket.switch_unowned_spans,
            "reasons": [r.value for r in bucket.switch_reasons],
        },
        "comparison": bucket.comparison,
        "rate_per_sec": bucket.rate,
        "alert_breach": bucket.alert_breach,
        "alert_suppressed": bucket.alert_suppressed,
        "naive_alert_breach": bucket.naive_alert_breach,
    }


def build_json_report(
    result: ReconcileResult,
    config: ReconcileConfig,
    resets: list[ResetEvent],
    issues: list[ParseIssue],
    alerts: dict[str, tuple[list[AlertEvent], list[SuppressedAlert]]],
    naive_suppressed: dict[str, list[SuppressedAlert]],
    rules: dict[str, dict],
    fragments_by_metric: dict[str, list[Fragment]],
) -> dict:
    """组装完整的 JSON 报告对象。"""
    metrics_out: dict[str, dict] = {}
    for metric, mr in result.metrics.items():
        verdicts = Counter(b.switch_verdict.value for b in mr.buckets)
        reasons = Counter(
            r.value
            for b in mr.buckets
            for r in b.switch_reasons
        )
        comp = Counter(b.comparison for b in mr.buckets)
        ev, sup = alerts.get(metric, ([], []))
        metrics_out[metric] = {
            "sources": mr.sources,
            "switch_points": mr.cuts,
            "buckets": [_bucket_json(b, result.bucket_width) for b in mr.buckets],
            "summary": {
                "usable": verdicts.get(Verdict.USABLE.value, 0),
                "tainted": verdicts.get(Verdict.TAINTED.value, 0),
                "no_data": verdicts.get(Verdict.NO_DATA.value, 0),
                "taint_reasons": dict(reasons),
                "comparison": dict(comp),
            },
            "alerts": [
                {
                    "rule": e.rule,
                    "threshold": e.threshold,
                    "streak_start": fmt_ts(e.streak_start),
                    "streak_end": fmt_ts(e.streak_end),
                    "bucket_indices": list(e.bucket_indices),
                    "rates": list(e.rates),
                }
                for e in ev
            ],
            "suppressed_alerts": [
                {
                    "bucket_index": s.bucket_index,
                    "window": [fmt_ts(s.start), fmt_ts(s.end)],
                    "rule": s.rule,
                    "threshold": s.threshold,
                    "rate_per_sec": s.rate,
                    "reasons": list(s.reasons),
                }
                for s in sup
            ],
            "naive_pipeline_false_alarms": [
                {
                    "bucket_index": s.bucket_index,
                    "window": [fmt_ts(s.start), fmt_ts(s.end)],
                    "rule": s.rule,
                    "naive_rate_per_sec": s.rate,
                    "reasons": list(s.reasons),
                }
                for s in naive_suppressed.get(metric, [])
            ],
        }

    return {
        "report": "pipeline-reconciliation",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config": {
            "bucket_width": result.bucket_width,
            "origin": result.origin,
            "coverage_threshold": config.coverage_threshold,
            "overlap_tol": config.overlap_tol,
            "switch_guard": config.switch_guard,
            "alert_rules": rules,
        },
        "counter_resets": [
            {
                "metric": r.metric,
                "source": r.source,
                "at": fmt_ts(r.at),
                "prev_value": r.prev_value,
                "new_value": r.new_value,
            }
            for r in resets
        ],
        "parse_issues": [
            {"source": i.source, "metric": i.metric, "ts": i.ts, "error": i.error}
            for i in issues
        ],
        "metrics": metrics_out,
        "recommendation": (
            "仅在 switch_splice.verdict == usable 的桶上开警；"
            "tainted 桶的波动来自格式切换/复位/缺口，禁止当作真实故障。"
        ),
    }


def _format_suppressed(sup: list[SuppressedAlert]) -> list[str]:
    lines = []
    for s in sup:
        op = "<" if s.rule == "min_rate" else ">"
        lines.append(
            f"    - 桶 {s.bucket_index} [{fmt_ts(s.start)} ~ {fmt_ts(s.end)}] "
            f"{s.rule} 越限(rate={s.rate:.3f}/s {op} {s.threshold:g}) "
            f"压制原因: {','.join(s.reasons)}"
        )
    return lines


def build_text_report(
    result: ReconcileResult,
    alerts: dict[str, tuple[list[AlertEvent], list[SuppressedAlert]]],
    naive_suppressed: dict[str, list[SuppressedAlert]],
) -> str:
    """组装终端可读的文本报告。"""
    lines: list[str] = []
    lines.append("=" * 72)
    lines.append("采集管道离线核对报告（权威视图 = 按来源切换点归并）")
    lines.append("=" * 72)
    lines.append(
        "图例: . 可用(可开警)  ? 污染(禁止开警)  · 无数据\n"
        "      G=缺口 P=覆盖不足 R=计数复位 M=重叠对账不符 S=切换点 O=源内窗口重叠"
    )

    for metric, mr in result.metrics.items():
        lines.append("")
        lines.append(f"指标 {metric}  来源: {', '.join(mr.sources)}")
        cuts = ", ".join(fmt_ts(c) for c in mr.cuts) or "无"
        lines.append(f"来源切换点: {cuts}")
        timeline = "".join(_glyph(b) for b in mr.buckets)
        lines.append(f"时间线: {timeline}")
        usable = sum(b.switch_verdict is Verdict.USABLE for b in mr.buckets)
        tainted = sum(b.switch_verdict is Verdict.TAINTED for b in mr.buckets)
        no_data = sum(b.switch_verdict is Verdict.NO_DATA for b in mr.buckets)
        lines.append(f"桶统计: 可用 {usable} / 污染 {tainted} / 无数据 {no_data}")

        lines.append("  逐桶明细:")
        for b in mr.buckets:
            tag = b.switch_verdict.value
            rate = f"{b.rate:8.3f}/s" if b.rate is not None else "   n/a  "
            reasons = ",".join(r.value for r in b.switch_reasons) or "-"
            naive = (
                f"{b.aligned_naive_total:g}"
                if b.aligned_naive_total is not None
                else "n/a"
            )
            splice = f"{b.switch_total:g}" if b.switch_total is not None else "n/a"
            lines.append(
                f"    [{b.index:02d}] {fmt_ts(b.start)}  {tag:8s} "
                f"rate={rate} 切换归并={splice:>8s} 朴素求和={naive:>8s} "
                f"对比={b.comparison:12s} 原因={reasons}"
            )

        ev, sup = alerts.get(metric, ([], []))
        lines.append("  真实告警:")
        if not ev:
            lines.append("    （无）")
        for e in ev:
            lines.append(
                f"    - {e.rule} 越限 {fmt_ts(e.streak_start)} ~ {fmt_ts(e.streak_end)} "
                f"连续 {len(e.bucket_indices)} 桶, 速率={[round(x, 3) for x in e.rates]}"
            )
        lines.append("  被压制的伪告警（污染桶，禁止开警）:")
        if not sup:
            lines.append("    （无）")
        lines.extend(_format_suppressed(sup))

        ns = naive_suppressed.get(metric, [])
        lines.append("  朴素时间对齐管道的误报（重叠双算，权威视图未开警）:")
        if not ns:
            lines.append("    （无）")
        lines.extend(_format_suppressed(ns))

    lines.append("")
    lines.append("=" * 72)
    lines.append("结论: 仅可用桶可用于开警；所有 tainted 桶的波动均不得当作真实故障。")
    return "\n".join(lines)


def write_json(report: dict, path: Optional[str]) -> None:
    payload = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
    else:
        print(payload)
