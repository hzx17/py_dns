#!/usr/bin/env python3
"""生成 frr_alarms.log.tmp 测试数据（默认 100 万条 RAISE/CLEAR 交替日志）。"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

OUTPUT_FILE = Path(__file__).resolve().parent / "frr_alarms.log.tmp"
TOTAL_LINES = 1_000_000
PEER_IP = "10.20.18.40"
TZ = timezone(timedelta(hours=8))
BUFFER_SIZE = 1024 * 1024  # 1MB 写缓冲

RAISE_TEMPLATE = (
    '{{"timestamp":"{ts}","type":"RAISE","protocol":"BGP","peer_ip":"{peer}",'
    '"vrf_name":"default","old_state":"Established","new_state":"Clearing",'
    '"reason":"BGP Transition High -> Low"}}\n'
)
CLEAR_TEMPLATE = (
    '{{"timestamp":"{ts}","type":"CLEAR","protocol":"BGP","peer_ip":"{peer}",'
    '"reason":"BGP Established","duration":"1s"}}\n'
)


def format_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S+08:00")


def generate(output: Path = OUTPUT_FILE, total_lines: int = TOTAL_LINES) -> None:
    if total_lines % 2 != 0:
        raise ValueError("总行数必须为偶数（RAISE/CLEAR 成对出现）")

    pairs = total_lines // 2
    current = datetime(2026, 6, 17, 15, 32, 13, tzinfo=TZ)

    with output.open("w", encoding="utf-8", buffering=BUFFER_SIZE) as f:
        for i in range(pairs):
            raise_line = RAISE_TEMPLATE.format(ts=format_ts(current), peer=PEER_IP)
            clear_line = CLEAR_TEMPLATE.format(
                ts=format_ts(current + timedelta(seconds=1)), peer=PEER_IP
            )
            f.write(raise_line)
            f.write(clear_line)

            # 与样例一致：每对间隔约 4~5 秒，交替 5s / 4s
            current += timedelta(seconds=5 if i % 2 == 0 else 4)

    print(f"已生成 {total_lines:,} 条日志 -> {output}")


if __name__ == "__main__":
    generate()
