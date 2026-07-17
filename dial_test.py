import random
import string

# ===================== 核心配置 =====================
TOTAL_NUM = 20000          # 生成2万条数据
OUTPUT_FILE = "拨测数据_2万条_监控地址唯一.txt"  # 输出文件名

# 【固定所有字段】除了监控地址，其余全部保持一致
FIXED_DNS_TYPE = "A"               # 拨测类型
FIXED_DETECT_NODE = "local.dcms"    # 拨测节点
FIXED_DNS_SERVER = "8.8.8.8"       # 目的DNS服务器
FIXED_VIEW = "AAA"                  # 视图
FIXED_EXPECT_VAL = "1.1.1.1"        # 期望解析值
FIXED_ACTUAL_VAL = "1.1.1.1"        # 拨测解析值
FIXED_DELAY = "100"                 # 解析时延（ms）
FIXED_RESULT = "成功"               # 拨测结果
FIXED_ERROR_REASON = ""             # 异常原因（空）
FIXED_STATUS = "正常"               # 拨测状态
# ====================================================

def generate_unique_domain(exist_domains):
    """生成唯一不重复的随机域名"""
    while True:
        # 随机生成3-8位前缀 + 固定后缀
        prefix = ''.join(random.choices(string.ascii_lowercase + string.digits, k=random.randint(3, 8)))
        domain = f"{prefix}.com"
        # 确保不重复
        if domain not in exist_domains:
            exist_domains.add(domain)
            return domain

if __name__ == "__main__":
    # 表头（完全保持原格式）
    header = "监控地址,拨测类型,拨测节点,目的DNS服务器,视图,期望解析值,拨测解析值,解析时延（ms）,拨测结果,异常原因,拨测状态"
    
    exist_domains = set()
    data_lines = []
    
    # 生成2万条唯一监控地址 + 固定字段
    for _ in range(TOTAL_NUM):
        monitor = generate_unique_domain(exist_domains)
        # 拼接行：仅第一个字段不同，其余全固定
        line = f"{monitor},{FIXED_DNS_TYPE},{FIXED_DETECT_NODE},{FIXED_DNS_SERVER},{FIXED_VIEW},\"{FIXED_EXPECT_VAL}\",{FIXED_ACTUAL_VAL},{FIXED_DELAY},{FIXED_RESULT},{FIXED_ERROR_REASON},{FIXED_STATUS}"
        data_lines.append(line)
    
    # 写入TXT文件
    with open(OUTPUT_FILE, "w", encoding="utf-8", newline="\n") as f:
        f.write(header + "\n")
        f.write("\n".join(data_lines))
    
    print(f"✅ 生成完成！共 {TOTAL_NUM} 条数据")
    print(f"✅ 监控地址全部唯一，其余字段完全相同")
    print(f"✅ 文件保存至：{OUTPUT_FILE}")