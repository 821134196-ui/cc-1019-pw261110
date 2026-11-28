"""pytest 之外也可直接运行的测试（python3 -I tests/test_reconciler.py）。"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reconciler.alerts import AlertRule, evaluate, suppressed_naive_alarms
from reconciler.ingest import normalize, parse_ts, read_records
from reconciler.intervals import subtract_spans, union_spans
from reconciler.model import Record, RecordType, TaintReason, Verdict
from reconciler.reconcile import ReconcileConfig, reconcile


def cum(source: str, metric: str, pairs: list[tuple[float, float]]) -> list[Record]:
    return [
        Record(source, metric, RecordType.CUMULATIVE, ts, value)
        for ts, value in pairs
    ]


def delta(source: str, metric: str, windows: list[tuple[float, float, float]]) -> list[Record]:
    return [
        Record(source, metric, RecordType.DELTA, ts, value, end_ts)
        for ts, end_ts, value in windows
    ]


def run(records: list[Record], **cfg) -> tuple:
    fragments, resets, issues = normalize(records)
    config = ReconcileConfig(bucket_width=60, **cfg)
    result = reconcile(fragments, resets, config)
    return result, fragments, resets, issues


class TestIntervals(unittest.TestCase):
    def test_union_and_subtract(self) -> None:
        self.assertEqual(union_spans([(0, 10), (5, 20), (30, 40)]),
                         [(0, 20), (30, 40)])
        self.assertEqual(subtract_spans((0, 100), [(10, 20), (30, 40)]),
                         [(0, 10), (20, 30), (40, 100)])
        self.assertEqual(subtract_spans((0, 10), [(0, 10)]), [])

    def test_parse_ts_iso_and_epoch(self) -> None:
        self.assertEqual(parse_ts(60), 60.0)
        self.assertEqual(parse_ts("1970-01-01T00:01:00Z"), 60.0)
        with self.assertRaises(ValueError):
            parse_ts(True)


class TestNormalize(unittest.TestCase):
    def test_cumulative_diff_and_reset(self) -> None:
        recs = cum("s", "m", [(0, 0), (60, 600), (120, 1200), (180, 10)])
        fragments, resets, issues = normalize(recs)
        frags = fragments["m"]
        # 复位前两个差分片段 + 一个零长度复位标记
        self.assertEqual([(f.start, f.end, f.value, f.reset) for f in frags],
                         [(0, 60, 600.0, False),
                          (60, 120, 600.0, False),
                          (180, 180, 0.0, True)])
        self.assertEqual(len(resets), 1)
        self.assertEqual((resets[0].prev_value, resets[0].new_value), (1200.0, 10.0))

    def test_delta_window_overlap_flagged(self) -> None:
        recs = delta("s", "m", [(0, 60, 100), (30, 90, 100)])
        fragments, _resets, issues = normalize(recs)
        self.assertTrue(all(f.source_overlap for f in fragments["m"]))
        self.assertTrue(any("重叠" in i.error for i in issues))

    def test_mixed_format_rejected(self) -> None:
        recs = [
            Record("s", "m", RecordType.CUMULATIVE, 0, 0),
            Record("s", "m", RecordType.DELTA, 0, 10, end_ts=60),
        ]
        fragments, _r, issues = normalize(recs)
        self.assertNotIn("m", fragments)
        self.assertTrue(any("混用" in i.error for i in issues))

    def test_jsonl_bad_line_is_issue_not_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.jsonl"
            p.write_text(
                '{"source":"s","metric":"m","type":"delta","ts":0,"end_ts":60,"value":1}\n'
                'not-json\n',
                encoding="utf-8",
            )
            records, issues = read_records([p])
            self.assertEqual(len(records), 1)
            self.assertEqual(len(issues), 1)


class TestReconcileViews(unittest.TestCase):
    def _overlap_records(self) -> list[Record]:
        # legacy 累计 10/s；new 同期 delta 也是 10/s，完全重叠
        return (
            cum("legacy", "m", [(0, 0), (60, 600), (120, 1200), (180, 1800)])
            + delta("new", "m", [(60, 120, 600), (120, 180, 600)])
        )

    def test_overlap_no_double_count_in_switch_view(self) -> None:
        result, *_ = run(self._overlap_records())
        b = result.metrics["m"].buckets
        # 桶 1（60-120）两来源重叠：权威视图 600，朴素视图 1200（双算）
        self.assertEqual(b[1].switch_total, 600.0)
        self.assertEqual(b[1].aligned_naive_total, 1200.0)
        self.assertEqual(b[1].switch_verdict, Verdict.USABLE)
        self.assertEqual(b[1].comparison, "agree")  # 对齐视图取均值，与权威一致

    def test_overlap_mismatch_taints_bucket(self) -> None:
        recs = (
            cum("legacy", "m", [(0, 0), (60, 600)])
            + delta("new", "m", [(0, 60, 300)])  # 差 50%，超过默认 5% 容差
        )
        result, *_ = run(recs)
        bucket = result.metrics["m"].buckets[0]
        self.assertIn(TaintReason.OVERLAP_MISMATCH, bucket.switch_reasons)
        self.assertEqual(bucket.switch_verdict, Verdict.TAINTED)

    def test_gap_when_both_sources_miss_span(self) -> None:
        # legacy 在 ts=60 后停止、ts=120 复位重启：[60,120) 无 legacy 数据；
        # new 只覆盖该桶前 30s → [90,120) 两来源都没有数据，是真缺口
        recs = (
            cum("legacy", "m", [(0, 0), (60, 600), (120, 0), (180, 600)])
            + delta("new", "m", [(60, 90, 300)])
        )
        result, *_ = run(recs)
        bucket = result.metrics["m"].buckets[1]
        self.assertEqual(bucket.switch_verdict, Verdict.TAINTED)
        self.assertIn(TaintReason.GAP, bucket.switch_reasons)
        self.assertTrue(bucket.switch_unowned_spans)
        self.assertEqual(bucket.switch_coverage, 0.5)

    def test_no_data_bucket_outside_fragments(self) -> None:
        # 单条窗口只占桶 0 的前 30s，桶 0 半覆盖；没有第二个桶
        recs = delta("s", "m", [(0, 30, 300)])
        result, *_ = run(recs)
        buckets = result.metrics["m"].buckets
        self.assertEqual(len(buckets), 1)
        self.assertEqual(buckets[0].switch_verdict, Verdict.TAINTED)

    def test_partial_coverage_taint(self) -> None:
        recs = delta("s", "m", [(0, 30, 300)])  # 只覆盖桶的一半
        result, *_ = run(recs)
        bucket = result.metrics["m"].buckets[0]
        self.assertEqual(bucket.switch_coverage, 0.5)
        self.assertIn(TaintReason.GAP, bucket.switch_reasons)
        self.assertIn(TaintReason.PARTIAL_COVERAGE, bucket.switch_reasons)

    def test_counter_reset_taint_and_event(self) -> None:
        recs = cum("s", "m", [(0, 0), (60, 600), (120, 50), (180, 650)])
        result, _f, resets, _i = run(recs)
        self.assertEqual(len(resets), 1)
        # 复位点 ts=120 落在桶 2
        self.assertEqual(result.metrics["m"].buckets[2].switch_verdict,
                         Verdict.TAINTED)
        self.assertIn(
            TaintReason.COUNTER_RESET,
            result.metrics["m"].buckets[2].switch_reasons,
        )

    def test_switch_cuts_and_guard(self) -> None:
        # 无护栏：legacy 在 ts=90（桶 1 内部）退出，new 同时接管
        recs = (
            cum("legacy", "m", [(0, 0), (60, 600), (90, 900)])
            + delta("new", "m", [(90, 120, 300), (120, 180, 600)])
        )
        result, *_ = run(recs)
        mr = result.metrics["m"]
        self.assertIn(90.0, mr.cuts)
        # 切换点在桶 1 内部 → 该桶带 switch_artifact，相邻桶不带
        self.assertIn(TaintReason.SWITCH_ARTIFACT, mr.buckets[1].switch_reasons)
        self.assertNotIn(TaintReason.SWITCH_ARTIFACT, mr.buckets[0].switch_reasons)

        # 护栏场景：切换点距桶边界 4s（< 5s 护栏）
        guarded_recs = (
            cum("legacy", "m", [(0, 0), (60, 600), (64, 640)])
            + delta("new", "m", [(64, 120, 560), (120, 180, 600)])
        )
        guarded, *_ = run(guarded_recs, switch_guard=5.0)
        gb = guarded.metrics["m"].buckets
        self.assertIn(TaintReason.SWITCH_ARTIFACT, gb[0].switch_reasons)
        self.assertIn(TaintReason.SWITCH_ARTIFACT, gb[1].switch_reasons)
        # 桶 2 距切点 56s，不受护栏影响
        self.assertNotIn(TaintReason.SWITCH_ARTIFACT, gb[2].switch_reasons)

    def test_clean_switch_on_bucket_boundary_is_usable(self) -> None:
        # 切换点恰好落在桶边界：没有任何桶内部出现属主变化，不应污染
        recs = (
            cum("legacy", "m", [(0, 0), (60, 600), (120, 1200)])
            + delta("new", "m", [(120, 180, 600)])
        )
        result, *_ = run(recs)
        for bucket in result.metrics["m"].buckets:
            self.assertNotIn(TaintReason.SWITCH_ARTIFACT, bucket.switch_reasons)

    def test_missing_sample_but_other_source_covers_is_usable(self) -> None:
        # legacy 跳过 ts=60 采样点，但 long-span 片段仍覆盖桶 1；new 也在
        recs = (
            cum("legacy", "m", [(0, 0), (120, 1200)])
            + delta("new", "m", [(60, 120, 600)])
        )
        result, *_ = run(recs)
        self.assertEqual(result.metrics["m"].buckets[1].switch_verdict,
                         Verdict.USABLE)


class TestAlerts(unittest.TestCase):
    def _steady_then_fault(self) -> list[Record]:
        # 4 个桶 10/s，桶 3-4 跌到 2/s（单 delta 管道，数据干净）
        windows = []
        for k, rate in [(0, 10), (1, 10), (2, 10), (3, 2), (4, 2)]:
            windows.append((k * 60, (k + 1) * 60, rate * 60))
        return delta("s", "m", windows)

    def test_real_alert_fires_on_streak_of_usable_buckets(self) -> None:
        result, *_ = run(self._steady_then_fault())
        rule = AlertRule("m", min_rate=5.0, streak=2)
        events, suppressed = evaluate("m", result.metrics["m"].buckets, rule)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].bucket_indices, (3, 4))
        self.assertEqual(suppressed, [])

    def test_tainted_bucket_breach_is_suppressed(self) -> None:
        # 桶 0 数据缺口但速率恰好算出来越限（半桶数据），必须压制
        recs = delta("s", "m", [(0, 30, 60)])  # rate 2/s 但只覆盖半桶
        result, *_ = run(recs)
        rule = AlertRule("m", min_rate=5.0, streak=1)
        events, suppressed = evaluate("m", result.metrics["m"].buckets, rule)
        self.assertEqual(events, [])
        self.assertEqual(len(suppressed), 1)
        self.assertIn("gap", suppressed[0].reasons)

    def test_naive_pipeline_double_count_false_alarm(self) -> None:
        recs = (
            cum("legacy", "m", [(0, 0), (60, 600), (120, 1200)])
            + delta("new", "m", [(0, 60, 600), (60, 120, 600)])
        )
        result, *_ = run(recs)
        rule = AlertRule("m", max_rate=15.0, streak=1)
        events, _sup = evaluate("m", result.metrics["m"].buckets, rule)
        false_alarms = suppressed_naive_alarms("m", result.metrics["m"].buckets, rule)
        # 权威视图从不告警；朴素视图每个重叠桶都误报
        self.assertEqual(events, [])
        self.assertEqual({s.bucket_index for s in false_alarms}, {0, 1})
        self.assertEqual(false_alarms[0].reasons, ("overlap_double_count",))


class TestEndToEndCLI(unittest.TestCase):
    def test_demo_scenario_cli(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            data_dir = Path(d) / "data"
            gen = [
                sys.executable, "-I",
                str(ROOT / "scripts" / "make_demo_data.py"),
                "--out-dir", str(data_dir),
            ]
            subprocess.run(gen, check=True, capture_output=True)
            report_path = Path(d) / "report.json"
            cmd = [
                sys.executable, "-I", str(ROOT / "bin" / "reconciler"),
                "check",
                str(data_dir / "legacy.jsonl"),
                str(data_dir / "new.jsonl"),
                str(data_dir / "queue_depth.jsonl"),
                "--rules", str(data_dir / "rules.json"),
                "--bucket-width", "60",
                "--json-out", str(report_path),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            api = report["metrics"]["api_requests"]

            # 真实故障只有桶 30-32 一条告警
            self.assertEqual(len(api["alerts"]), 1)
            self.assertEqual(api["alerts"][0]["bucket_indices"], [30, 31, 32])

            # 污染桶集合与各自原因
            tainted = {
                b["index"]: b["switch_splice"]["reasons"]
                for b in api["buckets"]
                if b["switch_splice"]["verdict"] == "tainted"
            }
            self.assertEqual(set(tainted), {12, 16, 17})
            self.assertEqual(tainted[12], ["overlap_mismatch"])
            self.assertEqual(set(tainted[16]), {"gap", "partial_coverage"})
            self.assertEqual(tainted[17], ["counter_reset"])

            # 朴素管道在重叠期产生误报，权威视图零误报
            naive = {f["bucket_index"] for f in api["naive_pipeline_false_alarms"]}
            self.assertTrue({10, 11, 14, 15} <= naive)
            self.assertNotIn(30, naive)  # 真实故障在朴素视图也报，不算误报

            # 复位事件被记录
            self.assertEqual(len(report["counter_resets"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
