# 导入 csv 库
import csv
from datetime import datetime
import ipaddress
import os
import random
import struct
import socket
import time
import io
# import pandas as pd
import zipfile
import string
import sys

FILE_NAME = "BuldAddData"

def transpose_csv(input_csv_file, output_csv_file):
    """
    Transpose a CSV file and ensure Unix (LF) line endings.
    :param input_csv_file: Input CSV file path
    :param output_csv_file: Output CSV file path
    """
    with open(input_csv_file, newline='', encoding='utf-8-sig') as infile:
        reader = csv.reader(infile)
        data = list(reader)

    # Transposing the data
    transposed_data = list(zip(*data))

    # Writing the transposed data to a new CSV file with Unix (LF) line endings
    with open(output_csv_file, mode='w', newline='', encoding='utf-8-sig') as outfile:
        writer = csv.writer(outfile, lineterminator='\n')

        # Writing the transposed data
        for row in transposed_data:
            writer.writerow(row)
def zipDir(dirpath, outFullName):
    """
    压缩指定文件夹
    :param dirpath: 目标文件夹路径
    :param outFullName: 压缩文件保存路径+xxxx.zip
    :return: 无
    """
    zip = zipfile.ZipFile(outFullName, "w", zipfile.ZIP_DEFLATED,compresslevel=9)  # 创建zip文件

    for path, dirnames, filenames in os.walk(dirpath):  # 遍历文件
        fpath = path.replace(dirpath, "")  # 去掉目标跟路径，只对目标文件夹下边的文件及文件夹进行压缩（即生成相对路径）
        for filename in filenames:
            zip.write(os.path.join(path, filename), os.path.join(fpath, filename))
    zip.close()

def del_files(dir_path):
    if os.path.isfile(dir_path):
        try:
            os.remove(dir_path) # 这个可以删除单个文件，不能删除文件夹
        except BaseException as e:
            print(e)
    elif os.path.isdir(dir_path):
        file_lis = os.listdir(dir_path)
        for file_name in file_lis:
            # if file_name != 'wibot.log':
            tf = os.path.join(dir_path, file_name)
            del_files(tf)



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

    # return "1.1.1.1"

def get_random_ipv6():
    return f"ab02::{random.randint(0,9999)}:{random.randint(0,9999)}"
    return str(ipaddress.IPv6Address(random.randint(0, 2**128-1)))


index =0

def generate_random_domain(length=50):

    global index
    index += 1
    label=str(index)+"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    return label[:length]

    domain_parts = []
    for i in range((length+49) // 50):   
        sld = ''.join(random.choices(string.ascii_lowercase + string.digits, k=50))
        domain_parts.append(sld)
    # tlds = ['com', 'net', 'org']
    # domain_parts.append(random.choice(tlds))
    domain = '.'.join(domain_parts)
    return domain[-length:]

def generate_random_string(length=3):
    return ''.join(random.choices(string.ascii_lowercase, k=length))

class Buldadd():

    def __init__(self):
        pass

    def write_csv(self, header_list, data_list, csv_file, T=False, del_null=False):
        with open(csv_file, mode="w", encoding="utf-8-sig", newline="") as f:
            f.write(','.join(header_list) + '\n')
            
            for row in data_list:
                row_values = []
                for key in header_list:
                    value = row.get(key, '')
                    if value == '':
                        value = '""'  # 空值替换为 ""
                    elif ',' in value or '\n' in value:
                        # 包含多行内容的字段直接用双引号包围，不转义换行符
                        value = '"' + value + '"'
                    row_values.append(value)
                f.write(','.join(row_values) + '\n')
        if T:
            transpose_csv(csv_file, csv_file)
        if del_null:
            lines = []
            with open(csv_file, mode="r+", encoding="utf-8-sig", newline="\n") as f:
                for line in f.readlines():
                    if line != '\n':
                        lines.append(line)
            with open(csv_file, mode="w+", encoding="utf-8-sig", newline="\n") as f:
                for line in lines:
                    f.write(line)

    def write_txt(self,file,data):
        with io.open(file, mode="w", encoding="UTF-8", newline="\n") as f:
            f.write(u'{}'.format(data))

    def view_csv_data(self,link_view,path='',is_zh='',View_name='',Acls='',Black_acls='',Allow_recursion='',Recursive_acls='',Non_recursive_acls='',NS_Forwarding_Exception='',Comment=''):
        header_list = ["View_name",'Acls','Black_acls','Allow_recursion','Recursive_acls','Non_recursive_acls','NS_Forwarding_Exception','Comment']
        date_list= []
        view_list=[]
        for i in link_view:
            view_dict ={}
            for j in header_list:
                if j == "View_name":
                    view_dict.update({j:i})
                    view_list.append(i)
                elif j == "Acls" and i == "default":
                    view_dict.update({j: 'any'})
                elif j == "Allow_recursion":
                    view_dict.update({j: 'yes'})
                elif j == "NS_Forwarding_Exception":
                    view_dict.update({j: 'inherit'})
                else:
                    view_dict.update({j: ''})
            date_list.append(view_dict)
        self.write_csv(header_list=header_list,data_list=date_list,csv_file=os.path.join(path,'View.csv'))
        return view_list
    def acl_csv_data(self,acl_num,path='',Acl_name='',Networks='',Comment=''):
        header_list = ['Acl_name','Networks','Comment']
        date_list= []
        acl_list = []
        for i in range(acl_num):
            view_dict ={}
            for j in header_list:
                if j == header_list[0]:
                    acl_name=f'acl{i}'
                    acl_list.append(acl_name)
                    view_dict.update({j:acl_name})
                elif j == header_list[1]:
                    # view_dict.update({j: get_random_ipv4()+';' + get_random_ipv4()})
                    view_dict[j] = ';'.join(get_random_ipv4() for _ in range(10))
                else:
                    view_dict.update({j: ''})
            date_list.append(view_dict)
        self.write_csv(header_list=header_list,data_list=date_list,csv_file=os.path.join(path,'Address_ACL.csv') )
        return acl_list

    def zone_csv_data(self,link_view=[],link_zone=[],path='',View_name=[],Zone_name=[],Default_TTL=[],Secondary_NS=[],NS_Forwarding_Exception=[],DB_File=[]):
        header_list = ['View_name','Zone_name','Default_TTL','Secondary_NS','NS_Forwarding_Exception','DB_File']
        date_list= []
        for view in link_view:
            for zone in link_zone:
                view_dict ={}
                for j in header_list:

                    if j == header_list[0]:
                        view_dict.update({j:view})
                    elif j == header_list[1]:
                        view_dict.update({j: zone})
                    elif j == header_list[2]:
                        view_dict.update({j: '3600'})
                    elif j == header_list[4]:
                        view_dict.update({j: 'inherit'})
                    elif j == header_list[5]:
                        view_dict.update({j: f'db.{zone}.{view}.txt'})
                    else:
                        view_dict.update({j: ''})
                date_list.append(view_dict)

        if View_name and Zone_name and DB_File:
            for a in range(len(View_name)):
                view_dict = {header_list[0]: View_name[a],
                             header_list[1]: Zone_name[a],
                             header_list[2]: Default_TTL[a],
                             header_list[3]: Secondary_NS[a],
                             header_list[4]: NS_Forwarding_Exception[a],
                             header_list[5]: DB_File[a]}
                date_list.append(view_dict)
        self.write_csv(header_list=header_list,data_list=date_list,csv_file=os.path.join(path,'Auth_Zones.csv'))

    def domain_acl_csv_data(self,domain_acl_num,domain_group_num=1,path='',length=100,Domain_name=[],Category_name=[],Enable=[],Comment=[]):
        header_list = ['Domain_name', 'Category_name', 'Enable', 'Comment']
        header_list1 = ['Category_name']
        date_list = []
        date_list1 = []
        for i in range(domain_group_num):
            view_dict1 = {}
            for j in header_list1:
                if j == header_list1[0]:
                    view_dict1.update({j: f'domain_group{i}'})
                else:
                    view_dict1.update({j: ''})
            date_list1.append(view_dict1)
            domain=generate_random_domain(length)
            for m in range(domain_acl_num):
                view_dict = {}
                for j in header_list:
                    if j == header_list[0]:
                        view_dict.update({j: f'{domain+str(m)}.'})
                    elif j == header_list[1]:
                        view_dict.update({j: f'domain_group{i}'})
                    elif j == header_list[2]:
                        view_dict.update({j: 'yes'})
                    else:
                        view_dict.update({j: ''})
                date_list.append(view_dict)
        self.write_csv(header_list=header_list, data_list=date_list, csv_file=os.path.join(path,'Domain_ACL.csv'))
        self.write_csv(header_list=header_list1, data_list=date_list1, csv_file=os.path.join(path,'Domain_Group.csv'))

    def forward_group_csv_data(self,forward_group_num,path='',Name='',Servers='',Comment=''):
        header_list = ['Name','Servers','Comment']
        date_list= []
        for i in range(forward_group_num):
            view_dict ={}
            for j in header_list:
                if j == header_list[0]:
                    view_dict.update({j:f'forward_group{i}'})
                elif j == header_list[1]:
                    view_dict.update({j: get_random_ipv4()+';' + get_random_ipv4()})
                else:
                    view_dict.update({j: ''})
            date_list.append(view_dict)
        self.write_csv(header_list=header_list,data_list=date_list,csv_file=os.path.join(path,'Forward_Group.csv') )

    def forward_zone_csv_data(self,forward_zone,link_view=[],path='',length=50,View_name='',Zone_name='',Type='',Forwarders='',Forwarding_policy='',Exact_match='',Multilink_preference='',Enable='',Comment=''):
        header_list = ['View_name','Zone_name','Type','Forwarders','Forwarding_policy','Exact_match','Multilink_preference','Enable','Comment']
        date_list= []
        for i in range(forward_zone):
            view_dict ={}
            for j in header_list:
                if j == header_list[0]:
                    if len(link_view)>i:
                        view_dict.update({j:link_view[i]})
                    else:
                        view_dict.update({j: link_view[0]})
                elif j == header_list[1]:
                    view_dict.update({j: generate_random_domain(length)})
                elif j == header_list[2]:
                    view_dict.update({j: 'domain'})
                elif j == header_list[3]:
                    view_dict.update({j: get_random_ipv4() + '#53'})
                elif j == header_list[4]:
                    view_dict.update({j:  'First/Order'})
                elif j == header_list[5]:
                    view_dict.update({j:  'no'})
                elif j == header_list[6]:
                    view_dict.update({j:  'no'})
                elif j == header_list[7]:
                    view_dict.update({j:  'yes'})
                else:
                    view_dict.update({j: ''})
            date_list.append(view_dict)
        self.write_csv(header_list=header_list,data_list=date_list,csv_file=os.path.join(path,'Forward_Zones.csv'))

    def hint_zone_csv_data(self,hint_num,length=100,link_view=[],path='',View_name='',Enable='',Zone_content='',Comment=''):


        header_list = ['View_name','Enable','Zone_content','Comment']
        data_list= []
        for i in link_view:
            view_dict ={}
            for j in header_list:
                if j == header_list[0]:
                    view_dict.update({j: i})
                elif j == header_list[1]:
                    view_dict.update({j: 'yes'})
                elif j == header_list[2]:
                    root_domin = generate_random_domain(length)+'.'
                    random_root=''
                    for g in range(hint_num-1):
                        random_root=random_root+f"{root_domin}\t3600\tIN\tA\t{get_random_ipv4()}\n"
                    view_dict.update({j: f".\t3600\tIN\tNS\t{root_domin}\n{random_root}"})
                else:
                    view_dict.update({j: ''})
            data_list.append(view_dict)
        if hint_num == 0:
            data_list=[]
        self.write_csv(header_list=header_list,data_list=data_list,csv_file=os.path.join(path,'Hint_Zones.csv'),del_null=True)

    def option_csv_data(self,path='',Name='Value',recursive_clients='5000',tcp_clients='1000',security_reinforce='no',no_case_compress='yes',tsig_fudge='no',
                        minimal_response_enable='no',dnssec_enable='no',edns_enable='yes',auth_zone_forwarders_empty='no',max_cache_size='0',max_cache_ttl='151200',
                        min_cache_ttl='10',max_ncache_ttl='10800',min_ncache_ttl='60',is_ecs_enable='yes'):
        header_list = ['Name','recursive_clients','tcp_clients','security_reinforce','no_case_compress','tsig_fudge',
                       'minimal_response_enable','dnssec_enable','edns_enable','auth_zone_forwarders_empty','max_cache_size','max_cache_ttl',
                       'min_cache_ttl','max_ncache_ttl','min_ncache_ttl','is_ecs_enable']
        option_list= [Name,recursive_clients,tcp_clients,security_reinforce,no_case_compress,tsig_fudge,
                        minimal_response_enable,dnssec_enable,edns_enable,auth_zone_forwarders_empty,max_cache_size,max_cache_ttl,
                        min_cache_ttl,max_ncache_ttl,min_ncache_ttl,is_ecs_enable]
        date_list = []
        view_dict = {}
        for i in range(len(header_list)):
            view_dict.update({header_list[i]:option_list[i]})
        date_list.append(view_dict)
        self.write_csv(header_list=header_list,data_list=date_list,csv_file=os.path.join(path,'Option.csv'),T=True)

    def rpz_policy_csv_data(self,rpz_num,length=253,link_view=[],path='',View_name='',Enable='',Zone_content='',Comment=''):
        header_list = ['View_name','Domain_name','Type','Response_policy','TTL','IP_address','Enable','Comment']
        type = ['redirect','nxdomain','nodata','passthru','drop']
        date_list= []
        for i in range(rpz_num):
            domain= generate_random_domain(length)
            view_dict ={}
            for j in header_list:
                if j == header_list[0]:
                    view_dict.update({j: link_view[i%len(link_view)]})
                elif j == header_list[1]:
                    view_dict.update({j:domain })
                elif j == header_list[2]:
                    view_dict.update({j: 'domain'})
                elif j == header_list[3]:
                    view_dict.update({j: type[i%5]})
                elif j == header_list[4]:
                    if type[i%5] == 'redirect':
                        view_dict.update({j: '3600'})
                    else:
                        view_dict.update({j: ''})
                elif j == header_list[5]:
                    if type[i % 5] == 'redirect':
                        view_dict.update({j: get_random_ipv4()})
                    else:
                        view_dict.update({j: ''})
                elif j == header_list[6]:
                    view_dict.update({j: 'yes'})
                else:
                    view_dict.update({j: ''})
            date_list.append(view_dict)
        self.write_csv(header_list=header_list,data_list=date_list,csv_file=os.path.join(path,'RPZ_Policy.csv'))

    def stub_zone_csv_data(self, stub_zone_num, length=50,link_view=[],path='', View_name='', Zone_name='', Servers_list='', Enable='', Comment='',):
        header_list = ['View_name','Zone_name','Servers_list','Enable','Comment']
        date_list = []
        for i in range(stub_zone_num):
            view_dict = {}
            for j in header_list:
                if j == header_list[0]:
                    if len(link_view) > i:
                        view_dict.update({j: link_view[i]})
                    else:
                        view_dict.update({j: link_view[0]})
                elif j == header_list[1]:
                    view_dict.update({j:generate_random_domain(length) })
                elif j == header_list[2]:
                    view_dict.update({j: get_random_ipv4() + '#53'})
                elif j == header_list[3]:
                    view_dict.update({j: 'yes'})
                else:
                    view_dict.update({j: ''})
            date_list.append(view_dict)
        self.write_csv(header_list=header_list, data_list=date_list, csv_file=os.path.join(path,'Stub_Zones.csv'))

    # def zone_db(self, rrs_num, length=50,link_view=[],link_zone=[],path='',time_info='',dnsperf_data=False,):
    #     # type_dict = {"SRV":1}
    #     type_dict = {"A":1,"AAAA":1,"SRV":1,"NAPTR":1}
        
    #     # type_dict = {"A":1,"AAAA":1}
    #     ttl = '3600'
    #     count=0
    #     zone_num=len(link_zone) * len(link_view) * 3
    #     for w,view in enumerate(link_view):
    #         dnsperf_lines = []
    #         for z,zone in enumerate(link_zone):
    #             if (z+1)*(w+1) > int(rrs_num/3):
    #                 break
    #             zone_data = f'{zone}. {ttl} SOA ns.{zone}. mail.{zone}. 1 28800 3600 604800 1800\n' \
    #                         f'{zone}. {ttl} NS ns.{zone}.\n' \
    #                         f'ns.{zone}. {ttl} A 127.0.0.1'.split('\n')
    #             domain_name_len = ( length - len(zone) - 2 ) if (length - len(zone) - 2) > 0 else  10
    #             for i in range(int(rrs_num/len(link_view)/len(link_zone)/(type_dict['A']+type_dict['AAAA']+type_dict['SRV']+type_dict['NAPTR']))+2):
    #             # for i in range(int(rrs_num/len(link_view)/len(link_zone)/(type_dict['A']+(type_dict['AAAA'])))+2):
    #                 for k,v in type_dict.items():
    #                     if k=="A":
    #                         domain = generate_random_domain(domain_name_len)
    #                         for i in range(v):
    #                             if count >= rrs_num-zone_num:
    #                                 break
    #                             else:
    #                                 count += 1
    #                             v4 = get_random_ipv4()
    #                             rrs_data = f'{domain}.{zone}. {ttl} {k} {v4}'
    #                             zone_data.append(rrs_data)
    #                     if k == "AAAA":
    #                         domain = generate_random_domain(domain_name_len)
    #                         for i in range(v):
    #                             if count >= rrs_num-zone_num:
    #                                 break
    #                             else:
    #                                 count += 1
    #                             v6 = get_random_ipv6()
    #                             rrs_data = f'{domain}.{zone}. {ttl} {k} {v6}'
    #                             zone_data.append(rrs_data)
    #                     if k == "SRV":
    #                         domain = generate_random_domain(domain_name_len)
    #                         for i in range(v):
    #                             if count >= rrs_num-zone_num:
    #                                 break
    #                             else:
    #                                 count += 1
    #                             rrs_data = f'{domain}.{zone}. {ttl} {k} 1 0 9 {generate_random_string(10)}.{zone}{i}.'
    #                             zone_data.append(rrs_data)
    #                     if k == 'NAPTR':
    #                         domain = generate_random_domain(domain_name_len)
    #                         for i in range(v):
    #                             if count >= rrs_num-zone_num:
    #                                 break
    #                             else:
    #                                 count += 1
    #                             rrs_data = f'{domain}.{zone}. {ttl} {k} 101 10 "u" "sip+E2U" "" {generate_random_string(10)}.{zone}{i}.'
    #                             zone_data.append(rrs_data)
    #             if dnsperf_data:
    #                 rrs_lists = [line.split() for line in zone_data[3:]]
    #                 for rrs_list in rrs_lists:
    #                     dnsperf_line = ' '.join([rrs_list[0], rrs_list[2]])
    #                     dnsperf_lines.append(dnsperf_line)
    #             self.write_txt(file=os.path.join(path, f'db.{zone}.{view}.txt'), data='\n'.join(zone_data))
    #         if dnsperf_data:
    #             path_dnsperf = os.path.join(os.path.dirname(os.path.dirname(path)), 'dnsperf_data')
    #             try:
    #                 os.makedirs(path_dnsperf)
    #             except BaseException as e:
    #                 pass
    #             self.write_txt(file=os.path.join(path_dnsperf, f'dnsperf_{view}{time_info}.txt'), data='\n'.join(dnsperf_lines))


    def zone_db(self, rrs_num, length=30, link_view=[], link_zone=[], path='', time_info='', dnsperf_data=False):
        type_dict = {"A":10, "AAAA":10, "SRV":10, "NAPTR":10}
        ttl = '3600'
        types = list(type_dict.keys())
        weights = list(type_dict.values())  
        weight_sum = sum(weights)

        total_groups = len(link_view) * len(link_zone)
        if total_groups == 0:
            return
        rrs_num -= len(link_zone) * len(link_view) * 3
        rrs_per_group = rrs_num // total_groups
        remain = rrs_num % total_groups  # 有余数时，前面的 group 多分 1 条
        group_id = 0
        for view in link_view:
            dnsperf_lines = []

            for zone in link_zone:
                group_total = rrs_per_group + (1 if group_id < remain else 0)
                group_id += 1
                zone_data = [
                    f'{zone}. {ttl} SOA ns.{zone}. mail.{zone}. 1 28800 3600 604800 1800',
                    f'{zone}. {ttl} NS ns.{zone}.',
                    f'ns.{zone}. {ttl} A 127.0.0.1'
                ]
                domain_name_len = max(10, length - len(zone) - 2)

                base = group_total // weight_sum
                extra = group_total % weight_sum

                per_type_count = {}
                carry = 0
                for t, w in type_dict.items():
                    count_t = base * w
                    if carry < extra:
                        count_t += 1
                        carry += 1
                    per_type_count[t] = count_t
                type_pool = []
                for t, c in per_type_count.items():
                    type_pool.extend([t] * c)
                # random.shuffle(type_pool)   # 决定记录顺序是否随机产生 
                for t in type_pool:
                    domain = generate_random_domain(domain_name_len)
                    if t == "A":
                        rrs = f'{domain}.{zone}. {ttl} A {get_random_ipv4()}'
                    elif t == "AAAA":
                        rrs = f'{domain}.{zone}. {ttl} AAAA {get_random_ipv6()}'
                    elif t == "SRV":
                        rrs = f'{domain}.{zone}. {ttl} SRV 1 0 9 {generate_random_string(10)}.{zone}.'
                    elif t == "NAPTR":
                        rrs = f'{domain}.{zone}. {ttl} NAPTR 101 10 "u" "sip+E2U" "" {generate_random_string(10)}.{zone}.'

                # for t in type_pool:
                #     domain = generate_random_domain(domain_name_len)
                #     if t == "A":
                #         rrs = f'{domain}.{zone}. {ttl} A 10.10.10.{get_random_ipv4().split(".")[-1]}'    
                #     elif t == "AAAA":
                #         rrs = f'{domain}.{zone}. {ttl} AAAA aaaa::{get_random_ipv6().split(":")[-1]}'
                #     elif t == "SRV":
                #         rrs = f'{domain}.{zone}. {ttl} SRV 1 0 9 aaaaaaaaaaaaaaaaaaaaa.{zone}.'
                #     elif t == "NAPTR":
                #         rrs = f'{domain}.{zone}. {ttl} NAPTR 101 10 "u" "sip+E2U" "" aaaaaaaaaaaaaaaaaaaaa.{zone}.'

                    else:
                        rand = generate_random_string(12)
                        rrs = f'{domain}.{zone}. {ttl} {t} "{rand}"'
                    zone_data.append(rrs)

                self.write_txt(
                    file=os.path.join(path, f'db.{zone}.{view}.txt'),
                    data='\n'.join(zone_data)
                )

            if dnsperf_data:
                path_dnsperf = os.path.join(os.path.dirname(os.path.dirname(path)), 'dnsperf_data')
                os.makedirs(path_dnsperf, exist_ok=True)
                self.write_txt(
                    file=os.path.join(path_dnsperf, f'dnsperf_{view}{time_info}.txt'),
                    data='\n'.join(dnsperf_lines)
                )

    def zone_conf(self, link_view=[], link_zone=[],path=''):
        zone_conf = []
        for view in link_view:
            zone_conf.append(f'view "{view}" {{')
            for zone in link_zone:
                zone_conf.append(f'\tzone "{zone}" {{\n\t\ttype master;\n\t\tfile "db.{zone}.{view}.txt";\n\t}};')
            zone_conf.append('};')
        zone_conf_txt = '\n'.join(zone_conf)
        self.write_txt(file=os.path.join(path,'view_zone.conf'), data=zone_conf_txt)


    def all_date_zip_ex(self,domain_length,rrs_num,acl_num,zone_num,domain_acl_num,forward_group_num,forward_zone,hint_num,rpz_num,stub_zone_num,view_num,dnsperf_data=False,domain_group_num=1):
        time_info =str(int(time.time()))
        cur_path = os.getcwd()
        path_db = os.path.join(cur_path,'data','db')
        path_csv = os.path.join(cur_path, 'data')
        del_files(path_csv)
        try:
            os.makedirs(path_db)
        except BaseException as e:
            print(e)
        link_view = [ generate_random_string(10) for i in range(view_num-1)]
        link_view.append('default')
        link_view.reverse()
        # lable = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaadddddddddddd.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaadddddddddddd.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaadddddddddddd.a29999"
        lable = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        link_zone = [lable+ (6-len(str(i)))*"a" +str(i) for i in range(zone_num)]
        # link_zone = [f'{i}.com1' for i in range(zone_num)]
        # link_zone.append('com')

        self.zone_db(rrs_num=6000000,link_view=link_view[:1],link_zone=link_zone[:2],path=path_db,dnsperf_data=dnsperf_data,time_info=time_info)
        self.zone_db(rrs_num=2000000,link_view=link_view[:1],link_zone=link_zone[2:],path=path_db,dnsperf_data=dnsperf_data,time_info=time_info)
        self.acl_csv_data(acl_num=acl_num,path=path_csv)
        self.zone_csv_data(link_zone=link_zone,link_view=link_view,path=path_csv)
        self.domain_acl_csv_data(domain_acl_num=domain_acl_num,domain_group_num=domain_group_num,path=path_csv)
        self.forward_group_csv_data(forward_group_num=forward_group_num,path=path_csv)
        self.forward_zone_csv_data(forward_zone=forward_zone,link_view=link_view,path=path_csv)
        self.hint_zone_csv_data(hint_num=hint_num,link_view=link_view,path=path_csv)
        self.option_csv_data(path=path_csv)
        self.rpz_policy_csv_data(rpz_num=rpz_num,link_view=link_view,path=path_csv)
        self.stub_zone_csv_data(stub_zone_num=stub_zone_num,link_view=link_view,path=path_csv)
        self.view_csv_data(link_view=link_view,path=path_csv)
        self.zone_conf(link_view=link_view, link_zone=link_zone,path=path_csv)
        zipDir(path_csv, os.path.join(cur_path , f"{FILE_NAME}_{time_info}.zip"))

        self.zone_db(rrs_num=rrs_num,link_view=link_view,link_zone=link_zone,path=path_db,dnsperf_data=dnsperf_data,time_info=time_info)
    
    def all_date_zip(self,domain_length,rrs_num,acl_num,zone_num,domain_acl_num,forward_group_num,forward_zone,hint_num,rpz_num,stub_zone_num,view_num,dnsperf_data=False,domain_group_num=1):
        time_info =str(int(time.time()))
        cur_path = os.path.dirname(os.path.realpath(__file__))
        path_db = os.path.join(cur_path,'data','db')
        path_csv = os.path.join(cur_path, 'data')
        del_files(path_csv)
        try:
            os.makedirs(path_db)
        except BaseException as e:
            print(e)
        link_view = [ generate_random_string(10) for i in range(view_num-1)]
        link_view.append('default')
        link_view.reverse()
        # link_zone = [f'eeeeeeeee.dddddddddddd.bbbbbbbbb.ccccccccccc.com{i}' for i in range(zone_num)]
        # zone_name_lable= "a"*60+"."+"a"*60+"."+"a"*60
        # zone_name_lable= "b"*60+"."+"b"*60+"."+"b"*60
        zone_name_lable= "a"*5

        link_zone = [str(i)+zone_name_lable[len(str(i)):] for i in range(zone_num)]
        # link_zone = [f'cn{i}' for i in range(zone_num)]
        # link_zone = [f'com{i}' for i in range(zone_num)]
        # link_zone = [f'tlp29b6hk2k0q59qcj2ezz9g1qpsuhvjn7od28ynn6ugphr7gcov392.u7bor2phqpf4rbklxenuhv86eyl0bs8d9s4qkru72fojk7ip1x27hv71nbtvwmc.4030496dqojo88hnta1nqwtf7yd2uitqmrhk15b1cvbh0nwgr32ux7z95y5iu24.24fx8{i}' for i in range(zone_num)]
        # link_zone = [s[-189:] for s in link_zone]
        # link_zone = ["com"]

        self.zone_db(length=domain_length,rrs_num=rrs_num,link_view=link_view,link_zone=link_zone,path=path_db,dnsperf_data=dnsperf_data,time_info=time_info)
        self.acl_csv_data(acl_num=acl_num,path=path_csv)
        self.zone_csv_data(link_zone=link_zone,link_view=link_view,path=path_csv)
        self.domain_acl_csv_data(length=domain_length,domain_acl_num=domain_acl_num,domain_group_num=domain_group_num,path=path_csv)
        self.forward_group_csv_data(forward_group_num=forward_group_num,path=path_csv)
        self.forward_zone_csv_data(forward_zone=forward_zone,link_view=link_view,path=path_csv)
        self.hint_zone_csv_data(length=domain_length,hint_num=hint_num,link_view=link_view,path=path_csv)
        self.option_csv_data(path=path_csv)
        self.rpz_policy_csv_data(length=domain_length,rpz_num=rpz_num,link_view=link_view,path=path_csv)
        self.stub_zone_csv_data(stub_zone_num=stub_zone_num,link_view=link_view,path=path_csv)
        self.view_csv_data(link_view=link_view,path=path_csv)
        self.zone_conf(link_view=link_view, link_zone=link_zone,path=path_csv)


        parts = []
        rules = [(view_num, "View"),(zone_num, "Zone"),(rrs_num, "Rdata"),(stub_zone_num, "StubZ"),(forward_zone, "ForwardZ"),(forward_group_num, "ForwardGroup"),(hint_num, "Hint"),(rpz_num, "RPZ"),(acl_num, "ACL"),(domain_group_num, "dcl"),(domain_acl_num, "DCL"),]

        for value, label in rules:
            if value == 0:continue
            else:parts.append(f"{value}{label}")
        prefix = "-".join(parts)
        zipDir(path_csv, os.path.join(cur_path, f"{FILE_NAME}_{prefix}_{time_info}.zip"))

def main ():
    global  FILE_NAME
    if len(sys.argv) >1 :
        FILE_NAME = sys.argv[1]
    
    print(str(int(time.time()))+ "     "+ time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()))
   
    # Buldadd().all_date_zip(rrs_num=1500000, acl_num=5000, view_num=10, zone_num=1500, forward_group_num=100,forward_zone=5000, hint_num=100, rpz_num=0, stub_zone_num=100, domain_group_num=100,domain_acl_num=5000, dnsperf_data=True)
    # 500地址调度对象
    # Buldadd().all_date_zip(rrs_num=0, acl_num=500, view_num=1, zone_num=0, forward_group_num=0,forward_zone=0, hint_num=0, rpz_num=0, stub_zone_num=0, domain_group_num=0,domain_acl_num=0, dnsperf_data=False)
    # 5000地址调度对象
    # Buldadd().all_date_zip(rrs_num=0, acl_num=5000, view_num=1, zone_num=0, forward_group_num=0,forward_zone=0, hint_num=0, rpz_num=0, stub_zone_num=0, domain_group_num=0,domain_acl_num=0, dnsperf_data=False)
    # 3W权威区
    # Buldadd().all_date_zip(rrs_num=8000000, acl_num=0, view_num=1, zone_num=30000, forward_group_num=0,forward_zone=0, hint_num=0, rpz_num=0, stub_zone_num=0, domain_group_num=0,domain_acl_num=0, dnsperf_data=False)
    # 50W数据
    # Buldadd().all_date_zip(rrs_num=500000, acl_num=0, view_num=1, zone_num=1, forward_group_num=0,forward_zone=0, hint_num=0, rpz_num=0, stub_zone_num=0, domain_group_num=0,domain_acl_num=0, dnsperf_data=False)
    # 2W转发区数据
    # Buldadd().all_date_zip(rrs_num=0, acl_num=0, view_num=1, zone_num=0, forward_group_num=0,forward_zone=20000, hint_num=0, rpz_num=0, stub_zone_num=0, domain_group_num=0,domain_acl_num=0, dnsperf_data=False)
    # 3W权威区 50W数据 2W转发区数据
    # Buldadd().all_date_zip_ex(rrs_num=0, acl_num=0, view_num=1, zone_num=1, forward_group_num=0,forward_zone=0, hint_num=0, rpz_num=0, stub_zone_num=0, domain_group_num=0,domain_acl_num=0, dnsperf_data=False)
    # 800W-50Wrrs数据
    # Buldadd().all_date_zip(rrs_num=8000000, acl_num=0, view_num=1, zone_num=30000, forward_group_num=0,forward_zone=0, hint_num=0, rpz_num=0, stub_zone_num=0, domain_group_num=0,domain_acl_num=0, dnsperf_data=False)
    # 100W本地策略 
    # Buldadd().all_date_zip(rrs_num=0, acl_num=0, view_num=1, zone_num=0, forward_group_num=0,forward_zone=0, hint_num=0, rpz_num=400000, stub_zone_num=0, domain_group_num=6,domain_acl_num=100000, dnsperf_data=False)
    # 100W域名调度对象 
    # Buldadd().all_date_zip(rrs_num=0, acl_num=0, view_num=1, zone_num=0, forward_group_num=0,forward_zone=0, hint_num=0, rpz_num=0, stub_zone_num=0, domain_group_num=10,domain_acl_num=100000, dnsperf_data=False)
    # 40W本地策略 
    # Buldadd().all_date_zip(rrs_num=0, acl_num=0, view_num=1, zone_num=0, forward_group_num=0,forward_zone=0, hint_num=0, rpz_num=400000, stub_zone_num=0, domain_group_num=0,domain_acl_num=0, dnsperf_data=False)


    # Buldadd().all_date_zip(domain_length=50 ,rrs_num=50000, acl_num=10, view_num=5, zone_num=10, forward_group_num=3,forward_zone=10, hint_num=10, rpz_num=1000, stub_zone_num=10, domain_group_num=10,domain_acl_num=100, dnsperf_data=False)
   

    Buldadd().all_date_zip(domain_length=30 ,view_num=1, zone_num=1,rrs_num=2000000, stub_zone_num=0,forward_zone=0,forward_group_num=0, hint_num=0, rpz_num=0, acl_num=0,  domain_group_num=0,domain_acl_num=0, dnsperf_data=False)


    print(str(int(time.time()))+ "     "+ time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()))

 # rrs_num rrs的总数包含NS SOA，
 # acl_num 地址调度对象总数， 
 # acl_num 视图总数 
 # zone_num 每个视图区数量，
 # forward_group_num 转发组总数，
 # forward_zone 转发区总数，
 # hint_num 每个视图的根配置中的记录总数包括NS，
 # rpz_num 本地策略总数，
 # stub_zone_num 存根区总数，
 # domain_group_num 域名调度对象总数，
 # domain_acl_num  每个域名调度对象域名总数
 
 
if __name__ == "__main__":
    main()
    
