# 告警静默管理工具

把维护进度、静默规则匹配和过期核对串成一条证据链，对**两个本地监控端**
上的告警静默逐条给出：被哪条规则抑制、依据哪段维护证据、恢复通知是否真的
送达。核心是对照两种续签策略：

- **整组续签**：一个长窗口覆盖整组实例；
- **按仍在维护的实例续签**：短窗口、逐实例、只在维护仍然成立时续签。

## 证据链（每一步只消费上一步的结论）

1. **时钟对齐** — 监控端本地时间 → 控制面 UTC。声明时区偏移与额外 skew 都
   显式应用；无法被维护窗口印证的观测会被标记，而不是当成 UTC 直接采信。
2. **维护连续性** — 同一实例的多个维护窗口合并为一个 span；短于
   `maintenance_gap_ms` 的间隔记为**缝（gap）**，不是连续维护；`until=null`
   的窗口是 open-ended，边界不可证实。
3. **进度观测** — 只有落在**已证实**维护窗口内的进度事件才作为续签依据；
   控制面延迟（`maintenance_delay_ms`）计入静默的实际开始时刻。
4. **规则匹配** — 在固定时刻做区间包含匹配；实例规则优先于 zone/service
   规则；跨越维护缝的组规则**不能**覆盖缝内的告警。
5. **恢复核对** — 只有一条 `resolved` 通知在静默之外送达才算恢复证据；
   被同一静默吞掉的恢复通知单独报 `missed_recovery_notification`。
6. **续签比对** — 在同一份证据上模拟每个提交的实际窗口，分别给出整组与逐实例
   两种策略的覆盖、残留尾巴和过期目标。

## 关键判定

| 现象 | 判定 |
| --- | --- |
| 主服务可用性告警 | 任何规则都不得抑制（按 alert class，不按规则名）|
| 组规则跨维护缝 | 缝内告警**不受**组规则抑制 |
| 静默超出维护结束 | `residual_silence`；之后被抑制的告警是 `alert_suppressed_outside_maintenance` |
| 点播续签给已结束维护的实例 | `pointwise_renewed_outside_maintenance` |
| 续签周期 ≥ 心跳间隔 | `pointwise_renewal_gap`（续签链可能断档）|
| 静默总时长 > 短续签周期 | `silence_exceeds_short_renewal`（不是短期续签）|
| delete 未送达 | `lost_revocation`，规则仍在端点存活 |
| 两个窗口仅“重叠” | 重叠**不是**证据；单独报 `overlap_is_not_evidence` |
| open-ended 维护 | 边界不可证实，抑制结论进入 review |

## 使用

```bash
python3 -m silence.cli fixtures/scenario.json            # Markdown 审计报告
python3 -m silence.cli fixtures/scenario.json --json     # 机器可读报告
python3 -m silence.cli fixtures/scenario.json --severity high --scenario lost_revocation
python3 -m silence.cli fixtures/scenario.json --fail-on none   # 仅查看，不按严重度退出
```

退出码：存在 `critical` 级别的 finding，或任一 scenario 断言失败时为 1。

```bash
python3 -m unittest discover -s tests -v
python3 tools/build_fixture.py       # 重新生成 fixtures/scenario.json
```

## 文档格式

输入是一份 JSON（`fixtures/scenario.json` 为完整示例），主要字段：

- `monitors`：`utc_offset_ms`、`clock_skew_ms`、`heartbeat_interval_s`
- `instances`：`instance_id`、`zone`、`role`、`monitors`（哪些监控端上报它）
- `maintenance`：每个实例的维护窗口，`until=null` 表示未结束
- `events`：`maintenance_progress`，时间戳是**该监控端的本地时钟**
- `alerts`：派生告警或 `class: availability` 的可用性告警
- `silences`：`scope` 为 `instance` / `zone` / `service`，窗口在控制面 UTC 时钟
- `deliveries`：规则的 create/update/delete 及其送达状态
- `submissions`：续签提交，`mode` 为 `group_renewal` 或 `instance_pointwise`
- `scenarios`：断言语义（期望结果、期望/禁止的 finding），由 CLI 校验

`fixtures/scenario.json` 同时覆盖：整组续签残留、按实例续签、维护缝、
open-ended 维护、主从时钟偏移与额外 skew、10 分钟维护延时、未送达的 delete，
以及主服务可用性告警的保留。

## Finding 级别

- `critical`：可用性告警被抑制、已证实维护之外仍被抑制、恢复通知被静默吞掉、
  静默残留、给已结束维护的实例续签。
- `high`：整组规则超出维护、撤销未送达、维护缝被组规则跨越、静默超过短续签
  周期、open-ended 情况下的未证实抑制。
- `medium`：时钟偏移、延时导致静默迟到、维护缝本身、open-ended 边界。
- `low`：投递 pending、重复规则族。
- `info`：每条告警的匹配明细、可用性保护、整组覆盖结论、逐实例续签结论。

报告里每条告警都带 `rule_id` / `rule_monitor` / `recovery_evidence`，可直接
回答“哪条规则抑制了它、依据是什么、恢复通知有没有真的发出去”。
