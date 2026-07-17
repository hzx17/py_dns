# py_dns

DNS 相关工具脚本集合，用于批量生成 DNS 导入数据、证书链测试、RPZ 导入测试等。

## 主要脚本

| 脚本 | 说明 |
|------|------|
| `generate_dns_records.py` | 生成 DNS 批量导入数据包（zone file + CSV + zip） |
| `all.py` | 综合工具脚本 |
| `generate_frr_alarms.py` | 生成 FRR 告警日志 |
| `test_cert_chain.py` | 证书链测试 |
| `test_rpz_auto_import.py` | RPZ 自动导入测试 |
| `verify_vmse_cert/` | VMSE 证书校验（Go） |

## 使用示例

```bash
python generate_dns_records.py --help
```
