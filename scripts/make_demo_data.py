#!/usr/bin/env python3
"""生成滚动更新场景的演示数据（确定性输出）。

场景时间轴（桶宽 60s，共 40 个桶，ts 从 0 开始）：

* 桶 0-9：只有旧管道 legacy，cumulative 格式，真值 10/s；
* 桶 10 起：新管道 new 以 delta 格式接入，两管道在桶 10-21 重叠，
  真值一致。朴素求和会把重叠期双算成 20/s，权威归并不双算；
* 桶 12：new 的窗口值人为偏低 10%（540 vs 600），超过 5% 对账容差，
  制造一次 overlap_mismatch；
* 桶 15：legacy 缺一个采样点（跳过 ts=900），但 new 完整覆盖，数据不丢；
* 桶 16：legacy 进程重启前的空窗 + new 只上报半个窗口（[960,990)），
  桶内 [990,1020) 两来源都没有数据 → gap + partial_coverage；
* 桶 17：legacy 重启，累计计数器在 ts=1020 复位到 0 → counter_reset；
* 桶 19：new 漏一个窗口，legacy 跨采样点长片段仍完整覆盖该桶；
* 桶 22 起：只剩 new 单管道；
* 桶 30-32：真实故障，真值跌到 2/s，连续 3 桶 → 必须触发真实告警。

第二个指标 queue_depth 全程只有 new 一条 delta 管道，用于验证单管道
场景下两视图结论一致。

用法::

    python3 -I scripts/make_demo_data.py --out-dir demo_data
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

BUCKET = 60
N_BUCKETS = 40
BASE_RATE = 10.0
FAULT_RATE = 2.0
FAULT_BUCKETS = range(30, 33)            # 真实故障桶
NEW_FIRST_BUCKET = 10                    # 新管道接入点
LEGACY_LAST_SAMPLE_BUCKET = 22           # legacy 最后一个采样点（ts=1320）
LEGACY_SKIP_SAMPLES = {15, 20}           # legacy 缺采样的桶边界
RESET_BUCKET = 17                        # legacy 计数器复位的桶
MISMATCH_BUCKET = 12                     # 人为制造对账不符的桶
NEW_SHORT_BUCKET = 16                    # new 只上报半个窗口的桶
NEW_MISSING_BUCKET = 19                  # new 漏窗口的桶


def truth_rate(bucket_idx: int) -> float:
    return FAULT_RATE if bucket_idx in FAULT_BUCKETS else BASE_RATE


def make_legacy_cumulative() -> list[dict]:
    """旧管道累计采样：跳过缺失点时计数器仍按真实流逝时间累加。"""
    records: list[dict] = []
    reset_ts = RESET_BUCKET * BUCKET  # 1020

    # ---- 复位前：采样点 k=0..14（ts 0..840），k=15 的采样点缺失 ----
    counter = 0.0
    records.append(
        {"source": "legacy", "metric": "api_requests", "type": "cumulative",
         "ts": 0, "value": counter}
    )
    prev_ts = 0
    for k in range(1, RESET_BUCKET):  # k = 1..16，落点 ts 60..960
        if k in LEGACY_SKIP_SAMPLES:
            continue
        ts = k * BUCKET
        # 无论中间跳过多少采样点，计数器累加的都是真实区间内的真值
        for b in range(prev_ts // BUCKET, k):
            counter += truth_rate(b) * BUCKET
        records.append(
            {"source": "legacy", "metric": "api_requests", "type": "cumulative",
             "ts": ts, "value": counter}
        )
        prev_ts = ts

    # ---- 进程重启：计数器在 reset_ts 复位到 0 ----
    counter = 0.0
    records.append(
        {"source": "legacy", "metric": "api_requests", "type": "cumulative",
         "ts": reset_ts, "value": counter}
    )
    prev_ts = reset_ts
    for k in range(RESET_BUCKET + 1, LEGACY_LAST_SAMPLE_BUCKET + 1):
        if k in LEGACY_SKIP_SAMPLES:
            continue
        ts = k * BUCKET
        for b in range(prev_ts // BUCKET, k):
            counter += truth_rate(b) * BUCKET
        records.append(
            {"source": "legacy", "metric": "api_requests", "type": "cumulative",
             "ts": ts, "value": counter}
        )
        prev_ts = ts
    return records


def make_new_delta() -> list[dict]:
    """新管道 delta 窗口：每个桶一个窗口，含短窗口/漏窗口/对账偏差。"""
    records: list[dict] = []
    for k in range(NEW_FIRST_BUCKET, N_BUCKETS):
        start = k * BUCKET
        if k == NEW_MISSING_BUCKET:
            continue  # 整个窗口漏报
        if k == NEW_SHORT_BUCKET:
            end = start + BUCKET // 2  # 只覆盖前 30s
            value = BASE_RATE * (end - start)
        else:
            end = start + BUCKET
            value = truth_rate(k) * BUCKET
        if k == MISMATCH_BUCKET:
            value = value * 0.9  # 人为偏低 10%，超出 5% 对账容差
        records.append(
            {"source": "new", "metric": "api_requests", "type": "delta",
             "ts": start, "end_ts": end, "value": value}
        )
    return records


def make_queue_depth() -> list[dict]:
    """辅助指标：单 delta 管道，恒定 5/s。"""
    records = []
    for k in range(N_BUCKETS):
        start = k * BUCKET
        records.append(
            {"source": "new", "metric": "queue_depth", "type": "delta",
             "ts": start, "end_ts": start + BUCKET, "value": 5.0 * BUCKET}
        )
    return records


def _write(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="生成核对器演示数据")
    parser.add_argument("--out-dir", default="demo_data")
    args = parser.parse_args()
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    _write(out / "legacy.jsonl", make_legacy_cumulative())
    _write(out / "new.jsonl", make_new_delta())
    _write(out / "queue_depth.jsonl", make_queue_depth())

    rules = {
        "api_requests": {
            "min_rate": 5.0,
            "max_rate": 15.0,
            "streak": 2,
        },
        "queue_depth": {
            "min_rate": 1.0,
            "max_rate": 10.0,
            "streak": 1,
        },
    }
    with (out / "rules.json").open("w", encoding="utf-8") as fh:
        json.dump(rules, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    print(f"演示数据已写入 {out}/")


if __name__ == "__main__":
    main()
