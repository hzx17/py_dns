import os
import shutil
import argparse
from typing import Tuple, Optional
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
import subprocess
import tempfile
import paramiko

# ========== 密钥算法配置（也可通过命令行 --algorithm 指定）==========
# 可选: "rsa" | "ecc" | "dsa"
DEFAULT_KEY_ALGORITHM = "dsa"
RSA_KEY_SIZE = 2048
EC_CURVE = ec.SECP256R1()
DSA_KEY_SIZE = 2048
KEY_PASSWORD = "EPSN1025SFIP"

SUPPORTED_ALGORITHMS = ("rsa", "ecc", "dsa")


def normalize_key_algorithm(algorithm: str) -> str:
    algo = algorithm.lower().strip()
    if algo not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"不支持的密钥算法: {algorithm!r}，可选: {', '.join(SUPPORTED_ALGORITHMS)}"
        )
    return algo


def generate_private_key_for_algorithm(
    algorithm: str,
    key_size: int = RSA_KEY_SIZE,
    ec_curve: ec.EllipticCurve = EC_CURVE,
) -> PrivateKeyTypes:
    """按算法生成私钥（RSA / ECC / DSA）。"""
    algorithm = normalize_key_algorithm(algorithm)
    if algorithm == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    if algorithm == "ecc":
        return ec.generate_private_key(ec_curve)
    return dsa.generate_private_key(key_size=key_size)


def build_key_usage(private_key: PrivateKeyTypes, is_ca: bool) -> x509.KeyUsage:
    """RSA 支持 keyEncipherment；ECC/DSA 仅用于签名。"""
    use_key_encipherment = isinstance(private_key, rsa.RSAPrivateKey)
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=use_key_encipherment,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=is_ca,
        crl_sign=is_ca,
        encipher_only=False,
        decipher_only=False,
    )


class CertificateChainGenerator:
    def __init__(
        self,
        output_dir: str = "./cert_chain",
        key_algorithm: str = DEFAULT_KEY_ALGORITHM,
        rsa_key_size: int = RSA_KEY_SIZE,
        ec_curve: ec.EllipticCurve = EC_CURVE,
        dsa_key_size: int = DSA_KEY_SIZE,
    ):
        """
        初始化证书链生成器
        :param output_dir: 证书输出目录
        :param key_algorithm: 密钥算法 rsa / ecc / dsa
        :param rsa_key_size: RSA 密钥长度（仅 rsa 时有效）
        :param ec_curve: 椭圆曲线（仅 ecc 时有效）
        :param dsa_key_size: DSA 密钥长度（仅 dsa 时有效）
        """
        self.output_dir = output_dir
        self.key_algorithm = normalize_key_algorithm(key_algorithm)
        self.rsa_key_size = rsa_key_size
        self.ec_curve = ec_curve
        self.dsa_key_size = dsa_key_size
        if not os.path.exists(output_dir):
            os.makedirs(output_dir)

    def generate_encrypted_key_pair(
        self, key_size: Optional[int] = None, password: str = KEY_PASSWORD
    ) -> Tuple[PrivateKeyTypes, bytes]:
        """
        生成加密保存用的私钥对
        :param key_size: RSA/DSA 密钥长度（ECC 忽略）
        :param password: 私钥加密密码
        :return: (私钥对象, 密码 bytes)
        """
        size = key_size if key_size is not None else (
            self.rsa_key_size if self.key_algorithm == "rsa" else self.dsa_key_size
        )
        private_key = generate_private_key_for_algorithm(
            self.key_algorithm, key_size=size, ec_curve=self.ec_curve
        )
        return private_key, password.encode("utf-8")

    def save_private_key(self, private_key: PrivateKeyTypes, filename: str, password: bytes):
        """
        保存加密的私钥
        """
        key_path = os.path.join(self.output_dir, filename)
        with open(key_path, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(password)
            ))
        return key_path

    def generate_certificate(
        self,
        private_key: PrivateKeyTypes,
        subject_name: str,
        issuer_cert: Optional[x509.Certificate] = None,
        issuer_key: Optional[PrivateKeyTypes] = None,
        is_ca: bool = False,
        path_length: Optional[int] = None,
        valid_days: int = 3650,
        cert_filename: str = "cert.pem",
        country: str = "CN",
        state: str = "",
        org: str = "",
        org_unit: str = ""
    ) -> Tuple[str, x509.Certificate]:
        """
        生成证书
        :param private_key: 私钥
        :param subject_name: 证书主体名称
        :param issuer_cert: 颁发者证书（根证书为None）
        :param issuer_key: 颁发者私钥（根证书为None）
        :param is_ca: 是否为CA证书
        :param path_length: CA证书路径长度限制
        :param valid_days: 有效期（天）
        :param cert_filename: 证书文件名
        :param country: 国家
        :param state: 省/州
        :param org: 组织
        :param org_unit: 组织单位
        :return: (证书路径, 证书对象)
        """
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, subject_name),
            x509.NameAttribute(NameOID.COUNTRY_NAME, country),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, org_unit),
        ])

        # 如果是自签名证书，使用自己的信息作为颁发者
        if issuer_cert is None:
            issuer = subject
            signing_key = private_key
        else:
            issuer = issuer_cert.subject
            signing_key = issuer_key

        # 设置证书有效期
        valid_from = datetime.datetime(2024, 12, 20, 9, 6, 3)  # 2024-12-20 09:06:03
        valid_until = datetime.datetime(2034, 12, 18, 9, 6, 3)  # 2034-12-18 09:06:03

        cert_builder = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            valid_from
        ).not_valid_after(
            valid_until
        )

        # 添加基本约束扩展
        cert_builder = cert_builder.add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=path_length),
            critical=True
        )

        cert_builder = cert_builder.add_extension(
            build_key_usage(private_key, is_ca), critical=True
        )

        # 签名证书
        certificate = cert_builder.sign(
            signing_key,
            hashes.SHA256()
        )

        # 保存证书
        cert_path = os.path.join(self.output_dir, cert_filename)
        with open(cert_path, "wb") as f:
            f.write(certificate.public_bytes(serialization.Encoding.PEM))

        return cert_path, certificate

    def save_certificate_chain(self, cert_chain: list, filename: str):
        """
        将证书链保存到一个文件中
        :param cert_chain: 证书列表，按照从根CA到下级CA的顺序
        :param filename: 输出文件名
        """
        chain_path = os.path.join(self.output_dir, filename)
        with open(chain_path, "wb") as f:
            for cert in cert_chain:
                f.write(cert.public_bytes(serialization.Encoding.PEM))
        return chain_path

def generate_end_entity_certificate(
    generator: CertificateChainGenerator,
    ca_cert: x509.Certificate,
    ca_key: PrivateKeyTypes,
    common_name: str,
    cert_filename: str = "server.pem",
    key_filename: str = "server.key"
) -> Tuple[str, str]:
    """
    通过CA签发终端实体证书
    :param generator: 证书生成器实例
    :param ca_cert: CA证书
    :param ca_key: CA私钥
    :param common_name: 证书通用名称
    :param cert_filename: 证书文件名
    :param key_filename: 私钥文件名
    :return: (证书路径, 私钥路径)
    """
    # 生成加密的私钥
    entity_key, entity_pwd = generator.generate_encrypted_key_pair(key_size=2048)
    entity_key_path = generator.save_private_key(entity_key, key_filename, entity_pwd)

    # 生成证书
    cert_path, _ = generator.generate_certificate(
        private_key=entity_key,
        subject_name=common_name,
        issuer_cert=ca_cert,
        issuer_key=ca_key,
        is_ca=False,
        path_length=None,
        cert_filename=cert_filename,
        country="CN",
        state="Shaanxi",
        org="Cloudcore network product",
        org_unit="PS product"
    )

    return cert_path, entity_key_path

def generate_crl(
    ca_cert_path: str,
    ca_key_path: str,
    crl_path: str,
    key_password: str = "EPSN1025SFIP"
):
    """
    使用OpenSSL生成证书吊销列表
    :param ca_cert_path: CA证书路径
    :param ca_key_path: CA私钥路径
    :param crl_path: 输出的CRL文件路径
    :param key_password: CA私钥的密码
    """
    # 创建临时的OpenSSL配置文件
    with tempfile.NamedTemporaryFile(mode='w', suffix='.cnf', delete=False) as temp_cnf:
        config_content = f"""
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = .
database         = index.txt
new_certs_dir    = newcerts
certificate      = {ca_cert_path}
private_key      = {ca_key_path}
default_days     = 365
default_md       = sha256
preserve         = no
default_crl_days = 30

[ crl_ext ]
authorityKeyIdentifier=keyid:always
"""
        temp_cnf.write(config_content)
        config_path = temp_cnf.name

    try:
        # 创建所需的目录和文件
        os.makedirs("newcerts", exist_ok=True)
        if not os.path.exists("index.txt"):
            open("index.txt", "w").close()
        if not os.path.exists("crlnumber"):
            with open("crlnumber", "w") as f:
                f.write("01")

        # 生成CRL
        cmd = [
            "openssl", "ca", "-config", config_path,
            "-gencrl",
            "-out", crl_path,
            "-passin", f"pass:{key_password}"
        ]
        
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        stdout, stderr = process.communicate()

        if process.returncode != 0:
            raise Exception(f"生成CRL失败: {stderr.decode()}")
        
        print(f"CRL已生成: {crl_path}")

    finally:
        # 清理临时文件
        os.unlink(config_path)

def revoke_certificate(
    ca_cert_path: str,
    ca_key_path: str,
    cert_to_revoke_path: str,
    crl_path: str,
    key_password: str = "EPSN1025SFIP",
    temp_dir: str = None
):
    """
    将指定证书添加到吊销列表中（Windows环境）
    :param ca_cert_path: CA证书路径
    :param ca_key_path: CA私钥路径
    :param cert_to_revoke_path: 要吊销的证书路径
    :param crl_path: CRL文件输出路径
    :param key_password: CA私钥的密码
    :param temp_dir: 临时文件目录（可选）
    """
    # 如果没有指定临时目录，则使用当前目录
    if temp_dir is None:
        temp_dir = os.path.dirname(ca_cert_path) or "."
    
    # 确保临时目录存在
    os.makedirs(temp_dir, exist_ok=True)
    
    # 创建临时的OpenSSL配置文件
    with tempfile.NamedTemporaryFile(mode='w', suffix='.cnf', delete=False) as temp_cnf:
        config_content = f"""
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = {temp_dir}
database         = {os.path.join(temp_dir, 'index.txt')}
new_certs_dir    = {os.path.join(temp_dir, 'newcerts')}
certificate      = {ca_cert_path}
private_key      = {ca_key_path}
default_days     = 365
default_md       = sha256
preserve         = no
default_crl_days = 30

[ crl_ext ]
authorityKeyIdentifier=keyid:always
"""
        temp_cnf.write(config_content)
        config_path = temp_cnf.name

    try:
        # 创建所需的目录和文件
        newcerts_dir = os.path.join(temp_dir, "newcerts")
        os.makedirs(newcerts_dir, exist_ok=True)
        
        index_path = os.path.join(temp_dir, "index.txt")
        if not os.path.exists(index_path):
            open(index_path, "w").close()
            
        crlnumber_path = os.path.join(temp_dir, "crlnumber")
        if not os.path.exists(crlnumber_path):
            with open(crlnumber_path, "w") as f:
                f.write("01")

        # 吊销证书
        revoke_cmd = [
            "openssl", "ca", "-config", config_path,
            "-revoke", cert_to_revoke_path,
            "-passin", f"pass:{key_password}"
        ]
        
        process = subprocess.Popen(
            revoke_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        stdout, stderr = process.communicate()

        if process.returncode != 0:
            raise Exception(f"证书吊销失败: {stderr.decode()}")

        # 生成新的CRL
        gencrl_cmd = [
            "openssl", "ca", "-config", config_path,
            "-gencrl",
            "-out", crl_path,
            "-passin", f"pass:{key_password}"
        ]
        
        process = subprocess.Popen(
            gencrl_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        stdout, stderr = process.communicate()

        if process.returncode != 0:
            raise Exception(f"生成CRL失败: {stderr.decode()}")
        
        print(f"证书已成功吊销并更新CRL: {crl_path}")

    finally:
        # 清理临时配置文件
        os.unlink(config_path)

def generate_certificate_chain(
    key_algorithm: str = DEFAULT_KEY_ALGORITHM,
    output_dir: str = "./cert_chain",
):
    algorithm = normalize_key_algorithm(key_algorithm)
    generator = CertificateChainGenerator(
        output_dir=output_dir, key_algorithm=algorithm
    )
    print(f"密钥算法: {algorithm.upper()}")

    try:
        # 1. 生成根CA (类似common.vmse)
        root_key, root_pwd = generator.generate_encrypted_key_pair(key_size=2048)
        root_key_path = generator.save_private_key(root_key, "root_ca.key", root_pwd)
        _, root_cert = generator.generate_certificate(
            private_key=root_key,
            subject_name="common.vmse",
            is_ca=True,
            path_length=2,
            valid_days=3650,
            cert_filename="root_ca.pem",
            country="CN",
            state="Guangdong",
            org="Huawei",
            org_unit="Huawei Technologies Co.Ltd."
        )

        # 2. 生成中间CA (类似cloudcore.common.vmse)
        intermediate_key, inter_pwd = generator.generate_encrypted_key_pair(key_size=2048)
        intermediate_key_path = generator.save_private_key(intermediate_key, "intermediate_ca.key", inter_pwd)
        _, intermediate_cert = generator.generate_certificate(
            private_key=intermediate_key,
            subject_name="cloudcore.common.vmse",
            issuer_cert=root_cert,
            issuer_key=root_key,
            is_ca=True,
            path_length=1,
            valid_days=3650,
            cert_filename="intermediate_ca.pem",
            country="CN",
            state="Guangdong",
            org="Huawei",
            org_unit="Cloudcore network product"
        )

        # 3. 生成下级CA (类似siaPS.cloudcore.common.vmse)
        sub_ca_key, sub_pwd = generator.generate_encrypted_key_pair(key_size=2048)
        sub_ca_key_path = generator.save_private_key(sub_ca_key, "sub_ca.key", sub_pwd)
        _, sub_ca_cert = generator.generate_certificate(
            private_key=sub_ca_key,
            subject_name="siaPS.cloudcore.common.vmse",
            issuer_cert=intermediate_cert,
            issuer_key=intermediate_key,
            is_ca=True,
            path_length=0,
            valid_days=3650,
            cert_filename="sub_ca.pem",
            country="CN",
            state="Shaanxi",
            org="Cloudcore network product",
            org_unit="PS product"
        )

        # 使用下级CA签发服务器证书
        server_cert_path, server_key_path = generate_end_entity_certificate(
            generator=generator,
            ca_cert=sub_ca_cert,
            ca_key=sub_ca_key,
            common_name="server.example.com",
            cert_filename="vmse_server.crt",
            key_filename="vmse_server.key"
        )

        # 使用下级CA签发客户端证书
        client_cert_path, client_key_path = generate_end_entity_certificate(
            generator=generator,
            ca_cert=sub_ca_cert,
            ca_key=sub_ca_key,
            common_name="client.example.com",
            cert_filename="vmse_client.crt",
            key_filename="vmse_client.key"
        )

        # HTTPS 服务端证书
        https_cert_path, https_key_path = generate_end_entity_certificate(
            generator=generator,
            ca_cert=sub_ca_cert,
            ca_key=sub_ca_key,
            common_name="server.https",
            cert_filename="server_https.crt",
            key_filename="server_https.key",
        )

        # 保存完整的证书链到一个文件
        cert_chain = [root_cert, intermediate_cert, sub_ca_cert]  # 按照从根到叶的顺序
        chain_path_client = generator.save_certificate_chain(cert_chain, "vmse_client_ca.crt")
        chain_path_server = generator.save_certificate_chain(cert_chain, "vmse_server_ca.crt")

        # dot_doh：3 个（与 vmse_server 侧一致）
        dot_doh_files = [
            ("vmse_client_ca.crt", "dot_doh_client_ca.crt"),
            ("vmse_server.crt", "dot_doh_server.crt"),
            ("vmse_server.key", "dot_doh_server.key"),
        ]
        for src_name, dst_name in dot_doh_files:
            shutil.copy2(
                os.path.join(generator.output_dir, src_name),
                os.path.join(generator.output_dir, dst_name),
            )

        # node：与 vmse 一一对应复制（六件套）
        node_files = [
            ("vmse_client_ca.crt", "node_client_ca.crt"),
            ("vmse_client.crt", "node_client.crt"),
            ("vmse_client.key", "node_client.key"),
            ("vmse_server_ca.crt", "node_server_ca.crt"),
            ("vmse_server.crt", "node_server.crt"),
            ("vmse_server.key", "node_server.key"),
        ]
        for src_name, dst_name in node_files:
            shutil.copy2(
                os.path.join(generator.output_dir, src_name),
                os.path.join(generator.output_dir, dst_name),
            )

        print(f"\n证书链已保存到: {chain_path_client}")
        print(f"\n证书链已保存到: {chain_path_server}")
        print("\ndot_doh 已生成（3 个，内容与 vmse 对应文件相同）:")
        for _, dst_name in dot_doh_files:
            print(f"  {dst_name}")
        print("\nnode 六件套已生成（内容与 vmse 对应文件相同）:")
        for _, dst_name in node_files:
            print(f"  {dst_name}")
        print(f"根CA私钥已生成: {root_key_path}")
        print(f"中间CA私钥已生成: {intermediate_key_path}")
        print(f"下级CA私钥已生成: {sub_ca_key_path}")
        print(f"\n服务器证书已生成: {server_cert_path}")
        print(f"服务器私钥已生成: {server_key_path}")
        print(f"客户端证书已生成: {client_cert_path}")
        print(f"客户端私钥已生成: {client_key_path}")
        print(f"HTTPS 证书已生成: {https_cert_path}")
        print(f"HTTPS 私钥已生成: {https_key_path}")
        print(f"\n所有私钥的加密密码为: {KEY_PASSWORD}")

    except Exception as e:
        print(f"证书生成失败: {str(e)}")

def upload_vmse_certificates(
    ssh_client: paramiko.SSHClient,
    sftp_client: paramiko.SFTPClient,
    cert_chain_dir: str,
    remote_base_dir: str,
    files_to_upload: list
) -> None:
    """
    将VMSE证书文件上传到Linux服务器
    :param ssh_client: SSH客户端连接
    :param sftp_client: SFTP客户端连接
    :param cert_chain_dir: 本地证书链目录
    :param remote_base_dir: 远程目标目录
    :param files_to_upload: 需要上传的文件列表
    """
    # 在远程创建工作目录
    stdin, stdout, stderr = ssh_client.exec_command(f"mkdir -p {remote_base_dir}")
    if stderr.read():
        raise Exception(f"创建远程目录失败: {stderr.read().decode()}")

    # 上传所有文件
    for file_name in files_to_upload:
        local_path = os.path.join(cert_chain_dir, file_name)
        remote_path = f"{remote_base_dir}/{file_name}"
        if os.path.exists(local_path):
            sftp_client.put(local_path, remote_path)
            # 设置适当的文件权限
            ssh_client.exec_command(f"chmod 600 {remote_path}")

def setup_openssl_environment(
    ssh_client: paramiko.SSHClient,
    sftp_client: paramiko.SFTPClient,
    remote_base_dir: str
) -> None:
    """
    在远程服务器上设置OpenSSL环境
    :param ssh_client: SSH客户端连接
    :param sftp_client: SFTP客户端连接
    :param remote_base_dir: 远程工作目录
    """
    # 创建OpenSSL配置文件
    openssl_config = f"""
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = {remote_base_dir}
database         = {remote_base_dir}/index.txt
new_certs_dir    = {remote_base_dir}/newcerts
certificate      = {remote_base_dir}/sub_ca.pem
private_key      = {remote_base_dir}/sub_ca.key
default_days     = 365
default_md       = sha256
preserve         = no
default_crl_days = 30

[ crl_ext ]
authorityKeyIdentifier=keyid:always
"""
    # 将配置写入远程文件
    with sftp_client.open(f"{remote_base_dir}/openssl.cnf", 'w') as f:
        f.write(openssl_config)

    # 创建必要的目录和文件
    commands = [
        f"cd {remote_base_dir}",
        f"mkdir -p newcerts",
        f"touch index.txt",
        f"echo '01' > crlnumber"
    ]
    
    channel = ssh_client.get_transport().open_session()
    channel.exec_command(" && ".join(commands))
    if channel.recv_exit_status() != 0:
        raise Exception("设置OpenSSL环境失败")

def revoke_certificate_and_generate_crl(
    ssh_client: paramiko.SSHClient,
    remote_base_dir: str,
    certs_to_revoke: list,
    key_password: str
) -> None:
    """
    在远程服务器上执行证书吊销和CRL生成
    :param ssh_client: SSH客户端连接
    :param remote_base_dir: 远程工作目录
    :param certs_to_revoke: 要吊销的证书文件名列表
    :param key_password: CA私钥密码
    """
    commands = [f"cd {remote_base_dir}"]
    
    # 为每个证书添加吊销命令
    for cert in certs_to_revoke:
        commands.append(
            f"openssl ca -config openssl.cnf -revoke {remote_base_dir}/{cert} -passin pass:{key_password}"
        )
    
    # 最后生成CRL
    commands.append(
        f"openssl ca -config openssl.cnf -gencrl -out {remote_base_dir}/vmse_revoked.crl -passin pass:{key_password}"
    )

    channel = ssh_client.get_transport().open_session()
    channel.get_pty()
    channel.exec_command(" && ".join(commands))
    
    if channel.recv_exit_status() != 0:
        stderr = channel.makefile_stderr('r')
        raise Exception(f"证书吊销操作失败: {stderr.read()}")

def verify_crl(
    ssh_client: paramiko.SSHClient,
    remote_base_dir: str
) -> str:
    """
    验证生成的CRL文件
    :param ssh_client: SSH客户端连接
    :param remote_base_dir: 远程工作目录
    :return: CRL文件的内容
    """
    verify_cmd = f"openssl crl -in {remote_base_dir}/vmse_revoked.crl -text -noout"
    stdin, stdout, stderr = ssh_client.exec_command(verify_cmd)
    return stdout.read().decode()

def revoke_vmse_certificate_on_linux(
    cert_chain_dir: str,
    ssh_host: str,
    ssh_username: str,
    ssh_password: str,
    ssh_port: int = 22,
    certs_to_revoke: list = ["vmse_client.crt"],
    key_password: str = "EPSN1025SFIP"
) -> str:
    """
    将VMSE证书链上传到Linux服务器并执行吊销操作
    :param cert_chain_dir: 本地证书链目录
    :param ssh_host: SSH服务器地址
    :param ssh_username: SSH用户名
    :param ssh_password: SSH密码
    :param ssh_port: SSH端口
    :param certs_to_revoke: 要吊销的证书文件名列表
    :param key_password: CA私钥密码
    :return: 生成的CRL文件的本地路径
    """
    remote_base_dir = "/tmp/vmse_cert_chain"
    ssh = None
    sftp = None

    try:
        # 建立SSH连接
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(ssh_host, ssh_port, ssh_username, ssh_password)
        sftp = ssh.open_sftp()

        # 需要上传的文件列表
        files_to_upload = [
            "root_ca.pem", "root_ca.key",
            "intermediate_ca.pem", "intermediate_ca.key",
            "sub_ca.pem", "sub_ca.key",
            "vmse_client_ca.crt", "vmse_server_ca.crt","vmse_client.crt", 
            "vmse_server.crt", "vmse_client.key", "vmse_server.key",
            "server_https.crt", "server_https.key",
            "dot_doh_client_ca.crt", "dot_doh_server.crt", "dot_doh_server.key",
            "node_client_ca.crt", "node_client.crt", "node_client.key",
            "node_server_ca.crt", "node_server.crt", "node_server.key",
        ]
        # 添加要吊销的证书到上传列表
        files_to_upload.extend(certs_to_revoke)

        # 1. 上传证书文件
        upload_vmse_certificates(ssh, sftp, cert_chain_dir, remote_base_dir, files_to_upload)

        # 2. 设置OpenSSL环境
        setup_openssl_environment(ssh, sftp, remote_base_dir)

        # 3. 执行证书吊销和CRL生成
        revoke_certificate_and_generate_crl(ssh, remote_base_dir, certs_to_revoke, key_password)

        # 4. 下载生成的CRL文件
        local_crl_path = os.path.join(cert_chain_dir, "vmse_revoked.crl")
        sftp.get(f"{remote_base_dir}/vmse_revoked.crl", local_crl_path)

        # 5. 验证CRL文件
        crl_content = verify_crl(ssh, remote_base_dir)
        print("\nCRL文件内容验证：")
        print(crl_content)

        print(f"证书吊销成功，CRL文件已下载到: {local_crl_path}")
        return local_crl_path

    except Exception as e:
        raise Exception(f"证书吊销操作失败: {str(e)}")

    finally:
        if sftp:
            sftp.close()
        if ssh:
            ssh.close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="生成 VMSE / dot_doh / node 测试证书链")
    parser.add_argument(
        "-a",
        "--algorithm",
        choices=SUPPORTED_ALGORITHMS,
        default=DEFAULT_KEY_ALGORITHM,
        help=f"密钥算法（默认: {DEFAULT_KEY_ALGORITHM}）",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default="./cert_chain",
        help="证书输出目录（默认: ./cert_chain）",
    )
    args = parser.parse_args()

    generate_certificate_chain(
        key_algorithm=args.algorithm,
        output_dir=args.output_dir,
    )

    # 然后执行远程吊销操作

    # crl_path = revoke_vmse_certificate_on_linux(
    #         cert_chain_dir="./cert_chain",  # 证书链目录
    #         ssh_host="10.2.13.103",      # 替换为你的Linux服务器地址
    #         ssh_username="root",           # 替换为你的SSH用户名
    #         ssh_password="zdns@knet.cn",  # 替换为你的SSH密码
    #         certs_to_revoke=["vmse_client.crt"]  # 要吊销的证书列表
    #     )
