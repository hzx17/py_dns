import random
import string
import struct
import socket
import ipaddress
import os
import sys
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.append(BASE_DIR)
# from com.test.test_ssh import SSH

# 生成随机字符串的函数
def generate_random_string(length):
    letters_and_digits = string.ascii_lowercase + string.digits
    return ''.join(random.choice(letters_and_digits) for i in range(length))

# 生成主域名和顶级域名

def random_domain(length):
    domain = generate_random_string(63) + ".com"
    remaining_length = length - len(domain)

    # 生成子域名，注意子域名之间以点分隔，每个子域名的长度不能超过63个字符
    subdomains = []
    while remaining_length > 0:
        # 计算下一个子域名的长度
        subdomain_length = min(63, remaining_length - 1)  # 减1是因为需要一个字符用于点
        subdomains.append(generate_random_string(subdomain_length))
        remaining_length -= subdomain_length + 1  # 减1是因为需要一个字符用于点

    # 合并所有的子域名和主域名，得到最终的URL


    return '.'.join(reversed(subdomains)) + '.' + domain
def get_random_ipv4():
    RANDOM_IP_POOL = ['0.0.0.0/0']
    str_ip = RANDOM_IP_POOL[random.randint(0, len(RANDOM_IP_POOL) - 1)]
    str_ip_addr = str_ip.split('/')[0]
    str_ip_mask = str_ip.split('/')[1]
    ip_addr = struct.unpack('>I', socket.inet_aton(str_ip_addr))[0]
    mask = 0x0
    for i in range(31, 31 - int(str_ip_mask), -1):
        mask = mask | (1 << i)
    ip_addr_min = ip_addr & (mask & 0xffffffff)
    ip_addr_max = ip_addr | (~mask & 0xffffffff)
    return socket.inet_ntoa(struct.pack('>I', random.randint(ip_addr_min, ip_addr_max)))

def get_random_ipv6():
    return str(ipaddress.IPv6Address(random.randint(0, 2**128-1)))

#生成导入文件
with open('import.txt',"w",encoding="utf-8") as file:
    for i in range(0,10000):
        file.writelines(f'{random_domain(189)}\n')
        #  file.writelines(f'{i}.baidudasklfajsf.asdasfsakfaskjfsakjfa.com\n')

# 上传导入文件到/home/mtuser/sync_localdata/rpz_list.txt
# ssh=SSH(ip="10.2.18.39",username='root',password='zdns@knet.cn')
# ssh.exec_command("mkdir -p /home/mtuser/sync_localdata")
# ssh.upload_file("import.txt", "/home/mtuser/sync_localdata/rpz_list.txt")

