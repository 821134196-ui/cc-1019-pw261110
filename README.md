# 采集管道离线核对器

滚动更新期间，两条采集管道分别使用两种上报格式：

| 管道 | 格式 | 语义 |
| --- | --- | --- |
| legacy | `cumulative` | 采样点携带单调递增的累计计数器 |
| new | `delta` | 每条记录是一个 `[ts, end_ts)` 窗口内的增量 |

切换期两条管道会**短暂重叠**，也可能各自**缺采样点**。朴素按时间对齐
求和会在重叠期双算、在缺口处掉量，把格式切换造成的波动误报成故障。
本工具离线核对历史上报，给出每个时间桶是否还能用于开警的结论。

## 核心思路

1. **归一化**：累计计数器相邻采样点差分（下降判定为复位，不做跨重启
   差分），delta 窗口直接平移，两种格式统一成半开区间时间片 `Fragment`。
2. **两种归并视图对比**：
   - **time-aligned（按时间对齐）**：桶内所有来源都计入，重叠段取均值
     对账；同时保留一份“朴素求和”数字，模拟旧管道的双算行为。
   - **switch-splice（按来源切换点归并，权威视图）**：扫描线求出活跃
     来源集合的每个切换点，每段只归一个主人（来源首次出现越早优先级
     越高），重叠期天然不双算。
3. **污染判定**：命中以下任一原因的桶标记为 `tainted`，**禁止用于开警**：

   | 原因 | 含义 |
   | --- | --- |
   | `gap` | 桶内存在任何来源都没覆盖的时间段（上报缺口/少采样点叠加） |
   | `partial_coverage` | 覆盖率低于阈值（默认 99.9%） |
   | `counter_reset` | 累计计数器在桶内发生复位（进程重启/回绕） |
   | `overlap_mismatch` | 重叠期两来源对账差异超过相对容差（默认 5%） |
   | `switch_artifact` | 桶内部包含来源切换点，或落在切换点护栏内 |
   | `source_overlap` | 同一来源自身的 delta 窗口互相重叠 |

4. **告警判定**：只在权威视图的 `usable` 桶上统计连续越限；污染桶即使
   数值越限也只记入“被压制的伪告警”。另在朴素求和视图上跑同一规则，
   其多报的部分（重叠双算）作为误报证据输出。

## 使用

```bash
# 1. 造一份含全部污染场景的演示数据
python3 -I scripts/make_demo_data.py --out-dir demo_data

# 2. 核对（推荐 -I 隔离模式，防止数据目录中的同名模块被 import）
python3 -I bin/reconciler check \
    demo_data/legacy.jsonl demo_data/new.jsonl demo_data/queue_depth.jsonl \
    --rules demo_data/rules.json \
    --bucket-width 60 \
    --json-out report.json --text
```

输入为 JSONL，每行一条：

```json
{"source": "legacy", "metric": "api_requests", "type": "cumulative", "ts": 1000, "value": 1200}
{"source": "new", "metric": "api_requests", "type": "delta", "ts": 1000, "end_ts": 1060, "value": 600}
```

`ts` 支持 epoch 秒或 ISO-8601 字符串。规则文件：

```json
{"api_requests": {"min_rate": 5.0, "max_rate": 15.0, "streak": 2}}
```

常用参数：`--bucket-width`（缺省按窗口宽度的 GCD 推断）、`--origin`、
`--coverage-threshold`、`--overlap-tol`、`--switch-guard`（切换点两侧
护栏秒数，会把相邻桶也标为 `switch_artifact`）。

## 演示场景与预期结论

`make_demo_data.py` 构造的 40 个桶中：

- 桶 10–15、17–21：双管道重叠且真值一致。权威视图恒为 10/s；朴素求和
  视图双算成 20/s，越过 `max_rate=15` 产生**误报**（报告的
  `naive_pipeline_false_alarms`，原因 `overlap_double_count`）。
- 桶 12：new 窗口人为偏低 10% → `overlap_mismatch`。
- 桶 15：legacy 缺一个采样点，但 new 完整、legacy 长片段仍覆盖 → 仍 usable。
- 桶 16：legacy 重启空窗叠加 new 只报半个窗口 → `gap` + `partial_coverage`。
- 桶 17：legacy 计数器复位到 0 → `counter_reset`。
- 桶 19：new 漏窗口，legacy 长片段完整覆盖 → 仍 usable（单边少采样不丢数据）。
- 桶 30–32：真实故障跌到 2/s，连续 3 桶且全部 usable → **唯一一条真实告警**。

## 测试

```bash
python3 -I tests/test_reconciler.py
```

19 个用例覆盖区间工具、累计差分/复位、delta 重叠检测、两种视图、
全部六种污染原因、告警压制与 CLI 端到端。

## 代码结构

```
reconciler/
  model.py       数据结构（Record/Fragment/Bucket/告警事件/污染原因枚举）
  intervals.py   半开区间工具（合并、挖空、扫描线切分）
  ingest.py      JSONL 解析与归一化（累计差分、复位识别、窗口重叠检测）
  reconcile.py   桶网格 + 两种归并视图 + 污染判定
  alerts.py      连续越限告警、污染压制、朴素视图误报对照
  report.py      JSON / 文本报告
  cli.py         命令行入口
scripts/
  make_demo_data.py
tests/
  test_reconciler.py
```
