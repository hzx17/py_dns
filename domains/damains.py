import random
import string

# 配置项
TOTAL_COUNT = 100000  # 生成10万个域名
OUTPUT_FILE = "rpz_list.txt"  # 输出文件名

# 常用域名后缀（随机分配）
DOMAIN_SUFFIXES = ["com", "cn", "net", "org", "io", "top", "xyz", "info"]

def generate_random_domain():
    """生成单个随机唯一域名"""
    # 前缀：3-8位 小写字母+数字组合
    prefix_len = random.randint(3, 8)
    prefix = ''.join(random.choices(string.ascii_lowercase + string.digits, k=prefix_len))
    # 后缀：随机选一个
    suffix = random.choice(DOMAIN_SUFFIXES)
    return f"{prefix}.{suffix}"

def generate_domains_file():
    """生成10万域名并写入文件"""
    print(f"开始生成 {TOTAL_COUNT} 个域名...")
    
    # 用集合保证域名唯一
    domains = set()
    while len(domains) < TOTAL_COUNT:
        domains.add(generate_random_domain())

    # 写入文件，每行一个
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(domains))
    
    print(f"生成完成！文件保存在：{OUTPUT_FILE}")
    print(f"总数量：{len(domains)} 个")

# 执行生成
if __name__ == "__main__":
    generate_domains_file()