import random
import hashlib
import string
from phe import paillier


class EllipticCurve:
    """简化的椭圆曲线实现"""

    def __init__(self, p, a, b, gx, gy, n):
        self.p = p  # 素数域
        self.a = a  # 曲线参数 a
        self.b = b  # 曲线参数 b
        self.G = (gx, gy)  # 基点
        self.n = n  # 基点阶数

    def point_add(self, P, Q):
        """点加法"""
        if P is None:
            return Q
        if Q is None:
            return P

        xp, yp = P
        xq, yq = Q

        if P != Q:
            # 计算斜率
            s = (yq - yp) * pow(xq - xp, self.p - 2, self.p) % self.p
        else:
            # 倍点
            s = (3 * xp * xp + self.a) * pow(2 * yp, self.p - 2, self.p) % self.p

        xr = (s * s - xp - xq) % self.p
        yr = (s * (xp - xr) - yp) % self.p
        return (xr, yr)

    def scalar_mult(self, k, P):
        """标量乘法"""
        R = None
        while k > 0:
            if k & 1:
                R = self.point_add(R, P)
            P = self.point_add(P, P)
            k >>= 1
        return R


# 使用 secp256r1 (NIST P-256) 曲线参数
p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
a = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

curve = EllipticCurve(p, a, b, gx, gy, n)


class PasswordCheckupClient:
    """Google Password Checkup 客户端"""

    def __init__(self, username, password):
        self.username = username
        self.password = password
        self.k1 = random.randint(1, n - 1)  # 私钥 k1
        self.public_key = None  # 服务器的公钥

    def prepare_checkup(self):
        """准备密码检查数据"""
        # 创建密码标识符: username + password
        identifier = f"{self.username}:{self.password}"

        # 哈希标识符到曲线上的点
        point_v = self.hash_to_point(identifier)

        # 计算 point_v * k1
        processed_point = curve.scalar_mult(self.k1, point_v)

        return processed_point, self.k1

    def process_response(self, y, z, encrypted_values, k1):
        """处理服务器响应"""
        # 计算 Z' = {z^{k1} for z in z}
        z_prime = [curve.scalar_mult(k1, point) for point in z]

        # 找出交集
        for zp in z_prime:
            if zp in y:
                # 找到匹配项，密码已泄露
                return True

        # 无匹配项，密码安全
        return False

    def hash_to_point(self, identifier):
        """哈希标识符到椭圆曲线上的点"""
        # 使用 SHA-256 哈希
        hashed = hashlib.sha256(identifier.encode()).digest()
        # 转换为整数作为 x 坐标
        x = int.from_bytes(hashed, 'big') % p

        # 寻找曲线上的有效点
        while True:
            # 计算 y^2 = x^3 + a*x + b
            y_sq = (x ** 3 + a * x + b) % p
            # 检查 y_sq 是否为二次剩余
            y = self.modular_sqrt(y_sq, p)
            if y is not None:
                return (x, y)
            x = (x + 1) % p

    @staticmethod
    def modular_sqrt(a, p):
        """Tonelli-Shanks 算法计算模平方根"""
        # 当 p ≡ 3 mod 4 时使用快速方法
        if p % 4 == 3:
            return pow(a, (p + 1) // 4, p)
        # 其他情况需要完整实现 (此处简化)
        for y in range(1, p):
            if pow(y, 2, p) == a:
                return y
        return None


class PasswordCheckupServer:
    """Google Password Checkup 服务器"""

    def __init__(self, leaked_credentials):
        # leaked_credentials: 泄露的凭证列表 [(username, password), ...]
        self.leaked_credentials = leaked_credentials
        self.k2 = random.randint(1, n - 1)  # 服务器私钥 k2
        self.public_key, self.private_key = paillier.generate_paillier_keypair()

    def process_request(self, client_point):
        """处理客户端请求"""
        # 计算 Y = {client_point^{k2}}
        y_point = curve.scalar_mult(self.k2, client_point)

        # 为泄露凭证创建标识符并计算 Z
        z_points = []
        for username, password in self.leaked_credentials:
            identifier = f"{username}:{password}"
            point_w = self.hash_to_point(identifier)
            z_point = curve.scalar_mult(self.k2, point_w)
            z_points.append(z_point)

        # 为每个泄露凭证创建加密值（这里值设为1，表示泄露）
        encrypted_values = [self.public_key.encrypt(1) for _ in self.leaked_credentials]

        return y_point, z_points, encrypted_values

    @staticmethod
    def hash_to_point(identifier):
        """哈希标识符到椭圆曲线上的点"""
        hashed = hashlib.sha256(identifier.encode()).digest()
        x = int.from_bytes(hashed, 'big') % p
        while True:
            y_sq = (x ** 3 + a * x + b) % p
            y = PasswordCheckupClient.modular_sqrt(y_sq, p)
            if y is not None:
                return (x, y)
            x = (x + 1) % p


def generate_password(length=12):
    """生成随机密码"""
    chars = string.ascii_letters + string.digits + string.punctuation
    return ''.join(random.choice(chars) for _ in range(length))


def main():
    # 模拟泄露的凭证数据库
    leaked_credentials = [
        ("user1", "P@ssw0rd123!"),
        ("user2", "SecurePwd456"),
        ("admin", "AdminPass789"),
        ("test_user", "TestPassword"),
        ("john_doe", "JohnsSecret!")
    ]

    # 创建服务器
    server = PasswordCheckupServer(leaked_credentials)

    # 模拟用户检查密码
    test_cases = [
        # 安全密码 (不在泄露数据库中)
        ("safe_user", generate_password()),

        # 泄露的密码
        ("user1", "P@ssw0rd123!"),

        # 另一个安全密码
        ("another_user", generate_password()),

        # 另一个泄露的密码
        ("admin", "AdminPass789")
    ]

    for username, password in test_cases:
        # 创建客户端
        client = PasswordCheckupClient(username, password)

        # 客户端准备检查
        client_point, k1 = client.prepare_checkup()

        # 服务器处理请求
        y_point, z_points, encrypted_vals = server.process_request(client_point)

        # 客户端处理响应
        is_leaked = client.process_response([y_point], z_points, encrypted_vals, k1)

        # 检查结果
        actual_leaked = (username, password) in leaked_credentials
        result = "正确" if is_leaked == actual_leaked else "错误"

        print(f"用户名: {username}")
        print(f"密码: {'*' * len(password)}")
        print(f"实际状态: {'已泄露' if actual_leaked else '安全'}")
        print(f"检测结果: {'已泄露' if is_leaked else '安全'} ({result})")
        print("-" * 50)


if __name__ == "__main__":
    main()