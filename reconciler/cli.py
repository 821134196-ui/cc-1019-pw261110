"""命令行入口。

用法::

    python -m reconciler check data/*.jsonl --rules rules.json \
        --json-out report.json [--text] [--bucket-width 60] \
        [--origin EPOCH] [--coverage-threshold 0.999] [--overlap-tol 0.05] \
        [--switch-guard 0]

rules.json 形如::

    {"api_requests": {"min_rate": 1.0, "max_rate": 20.0, "streak": 2}}
"""

from __future__ import annotations

import argparse
import json
import sys

from .alerts import AlertRule, evaluate, suppressed_naive_alarms
from .ingest import normalize, read_records
from .reconcile import ReconcileConfig, reconcile
from .report import build_json_report, build_text_report, write_json


def _load_rules(path: str | None) -> dict[str, AlertRule]:
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    rules: dict[str, AlertRule] = {}
    for metric, cfg in raw.items():
        rules[metric] = AlertRule(
            metric=metric,
            min_rate=cfg.get("min_rate"),
            max_rate=cfg.get("max_rate"),
            streak=int(cfg.get("streak", 1)),
        )
    return rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconciler",
        description="采集器双格式上报离线核对器",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="对 JSONL 上报数据执行离线核对")
    check.add_argument("inputs", nargs="+", help="一个或多个 JSONL 数据文件")
    check.add_argument("--rules", help="告警规则 JSON 文件")
    check.add_argument("--bucket-width", type=float, default=None,
                       help="时间桶宽度（秒），缺省按最窄上报窗口推断")
    check.add_argument("--origin", type=float, default=None,
                       help="桶网格起点 epoch 秒，缺省向下取整到桶宽")
    check.add_argument("--coverage-threshold", type=float, default=0.999)
    check.add_argument("--overlap-tol", type=float, default=0.05,
                       help="重叠期来源间对账的相对容差")
    check.add_argument("--switch-guard", type=float, default=0.0,
                       help="切换点两侧额外护栏宽度（秒）")
    check.add_argument("--json-out", help="结构化报告输出路径，缺省打印到 stdout")
    check.add_argument("--text", action="store_true", help="同时输出文本报告到 stderr")
    return parser


def run_check(args: argparse.Namespace) -> int:
    rules = _load_rules(args.rules)
    records, parse_issues = read_records(args.inputs)
    if not records:
        print("错误: 没有读到任何有效记录", file=sys.stderr)
        return 2

    fragments, resets, issues = normalize(records)
    issues = parse_issues + issues
    config = ReconcileConfig(
        bucket_width=args.bucket_width,
        origin=args.origin,
        coverage_threshold=args.coverage_threshold,
        overlap_tol=args.overlap_tol,
        switch_guard=args.switch_guard,
    )
    result = reconcile(fragments, resets, config)

    alerts: dict = {}
    naive_suppressed: dict = {}
    for metric, mr in result.metrics.items():
        rule = rules.get(metric)
        if rule is None:
            alerts[metric] = ([], [])
            naive_suppressed[metric] = []
            continue
        ev, sup = evaluate(metric, mr.buckets, rule)
        alerts[metric] = (ev, sup)
        naive_suppressed[metric] = suppressed_naive_alarms(metric, mr.buckets, rule)
        for b in mr.buckets:
            b.alert_suppressed = any(
                s.bucket_index == b.index for s in sup
            )

    rules_json = {
        m: {
            "min_rate": r.min_rate,
            "max_rate": r.max_rate,
            "streak": r.streak,
        }
        for m, r in rules.items()
    }
    report = build_json_report(
        result, config, resets, issues, alerts, naive_suppressed,
        rules_json, fragments,
    )
    write_json(report, args.json_out)

    if args.text or not args.json_out:
        print(build_text_report(result, alerts, naive_suppressed), file=sys.stderr)

    # 解析问题不致命但以退出码 3 提示；正常核对退出 0
    return 3 if issues else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return run_check(args)
    parser.error(f"未知命令: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
