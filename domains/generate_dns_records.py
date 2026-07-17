#!/usr/bin/env python3
"""生成 DNS 批量导入数据包（zone file + CSV 配置 + zip）。"""

import argparse
import csv
import shutil
import time
import zipfile
from pathlib import Path

# 默认配置
VIEW_NAME = "default"
ZONE_NAME = "com"
TTL = 3600
SOA_SERIAL = 4
TOTAL_A_RECORDS = 600_000
BUFFER_SIZE = 1024 * 1024
FILE_NAME = "BuldAddData"


def ip_from_index(index: int) -> str:
    """从 1 开始递增：1.1.1.1, 1.1.1.2, ..."""
    val = 0x01010100 + index
    return f"{val >> 24}.{(val >> 16) & 0xFF}.{(val >> 8) & 0xFF}.{val & 0xFF}"


def write_csv(path: Path, headers: list[str], rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=headers, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def write_option_csv(path: Path) -> None:
    options = {
        "recursive_clients": "5000",
        "tcp_clients": "1000",
        "security_reinforce": "no",
        "no_case_compress": "yes",
        "tsig_fudge": "no",
        "minimal_response_enable": "no",
        "dnssec_enable": "no",
        "edns_enable": "yes",
        "auth_zone_forwarders_empty": "no",
        "max_cache_size": "0",
        "max_cache_ttl": "151200",
        "min_cache_ttl": "10",
        "max_ncache_ttl": "10800",
        "min_ncache_ttl": "60",
        "is_ecs_enable": "yes",
    }
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["Name", "Value"])
        for name, value in options.items():
            writer.writerow([name, value])


def write_zone_file(path: Path, zone: str, ttl: int, total_a_records: int) -> None:
    """生成 zone file，格式示例：
    com.\\t3600\\tIN\\tSOA\\tns.com. mail.com. 4 28800 3600 604800 1800
    1.com.\\t3600\\tIN\\tA\\t1.1.1.1
    """
    zone_dot = f"{zone}."
    ns_name = f"ns.{zone_dot}"

    with path.open("w", encoding="utf-8", buffering=BUFFER_SIZE, newline="\n") as f:
        f.write(
            f"{zone_dot}\t{ttl}\tIN\tSOA\t{ns_name} mail.{zone_dot} "
            f"{SOA_SERIAL} 28800 3600 604800 1800\n"
        )
        f.write(f"{zone_dot}\t{ttl}\tIN\tNS\t{ns_name}\n")
        f.write(f"{ns_name}\t{ttl}\tIN\tA\t127.0.0.1\n")

        for i in range(1, total_a_records + 1):
            f.write(f"{i}.{zone_dot}\t{ttl}\tIN\tA\t{ip_from_index(i)}\n")


def write_view_conf(path: Path, view: str, zone: str, db_file: str) -> None:
    content = (
        f'view "{view}" {{\n'
        f'\tzone "{zone}" {{\n'
        f"\t\ttype master;\n"
        f'\t\tfile "{db_file}";\n'
        f"\t}};\n"
        f"}};\n"
    )
    path.write_text(content, encoding="utf-8", newline="\n")


def write_empty_csvs(data_dir: Path) -> None:
    empty_files = {
        "Address_ACL.csv": ["Acl_name", "Networks", "Comment"],
        "Domain_ACL.csv": ["Domain_name", "Category_name", "Enable", "Comment"],
        "Domain_Group.csv": ["Category_name"],
        "Forward_Group.csv": ["Name", "Servers", "Comment"],
        "Forward_Zones.csv": [
            "View_name", "Zone_name", "Type", "Forwarders", "Forwarding_policy",
            "Exact_match", "Multilink_preference", "Enable", "Comment",
        ],
        "Hint_Zones.csv": ["View_name", "Enable", "Zone_content", "Comment"],
        "RPZ_Policy.csv": [
            "View_name", "Domain_name", "Type", "Response_policy",
            "TTL", "IP_address", "Enable", "Comment",
        ],
        "Stub_Zones.csv": ["View_name", "Zone_name", "Servers_list", "Enable", "Comment"],
    }
    for filename, headers in empty_files.items():
        write_csv(data_dir / filename, headers, [])


def zip_dir(source_dir: Path, zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for file_path in source_dir.rglob("*"):
            if file_path.is_file():
                zf.write(file_path, file_path.relative_to(source_dir).as_posix())


def generate(
    output_dir: Path,
    view_name: str = VIEW_NAME,
    zone_name: str = ZONE_NAME,
    ttl: int = TTL,
    total_a_records: int = TOTAL_A_RECORDS,
) -> Path:
    data_dir = output_dir / "data"
    db_dir = data_dir / "db"

    if data_dir.exists():
        shutil.rmtree(data_dir)
    db_dir.mkdir(parents=True)

    db_file = f"db.{zone_name}.{view_name}.txt"
    write_zone_file(db_dir / db_file, zone_name, ttl, total_a_records)

    write_csv(
        data_dir / "View.csv",
        ["View_name", "Acls", "Black_acls", "Allow_recursion", "Recursive_acls",
         "Non_recursive_acls", "NS_Forwarding_Exception", "Comment"],
        [{
            "View_name": view_name,
            "Acls": "any",
            "Black_acls": "",
            "Allow_recursion": "yes",
            "Recursive_acls": "",
            "Non_recursive_acls": "",
            "NS_Forwarding_Exception": "inherit",
            "Comment": "",
        }],
    )

    write_csv(
        data_dir / "Auth_Zones.csv",
        ["View_name", "Zone_name", "Default_TTL", "Secondary_NS",
         "NS_Forwarding_Exception", "DB_File"],
        [{
            "View_name": view_name,
            "Zone_name": zone_name,
            "Default_TTL": str(ttl),
            "Secondary_NS": "",
            "NS_Forwarding_Exception": "inherit",
            "DB_File": db_file,
        }],
    )

    write_empty_csvs(data_dir)
    write_option_csv(data_dir / "Option.csv")
    write_view_conf(data_dir / "view_zone.conf", view_name, zone_name, db_file)

    timestamp = int(time.time())
    zip_name = f"{FILE_NAME}_1View-1Zone-{total_a_records}Rdata_{timestamp}.zip"
    zip_path = output_dir / zip_name
    zip_dir(data_dir, zip_path)

    return zip_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="生成 DNS 批量导入数据包")
    parser.add_argument("-o", "--output-dir", type=Path, default=Path(__file__).resolve().parent,
                        help="输出目录，默认脚本所在目录")
    parser.add_argument("--view", default=VIEW_NAME, help="视图名称")
    parser.add_argument("--zone", default=ZONE_NAME, help="区名称")
    parser.add_argument("--ttl", type=int, default=TTL, help="TTL")
    parser.add_argument("-n", "--count", type=int, default=TOTAL_A_RECORDS,
                        help="A 记录数量，默认 600000")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    start = time.time()
    print(f"{int(start)}     {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(start))}")

    zip_path = generate(
        output_dir=args.output_dir,
        view_name=args.view,
        zone_name=args.zone,
        ttl=args.ttl,
        total_a_records=args.count,
    )

    end = time.time()
    print(f"已生成 {args.count:,} 条 A 记录 + 3 条基础记录")
    print(f"导入包 -> {zip_path.resolve()}")
    print(f"{int(end)}     {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(end))}")


if __name__ == "__main__":
    main()
