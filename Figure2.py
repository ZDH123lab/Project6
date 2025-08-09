import random
import hashlib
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


class Party1:
    def __init__(self, identifiers):
        self.identifiers = identifiers  # 标识符集合
        self.k1 = random.randint(1, n - 1)  # 私钥 k1
        self.public_key = None  # P2 的公钥
        self.intersection_size = 0

    def round1(self):
        """生成并发送处理后的标识符集合"""
        processed_ids = []
        for v in self.identifiers:
            # 哈希标识符到曲线上的点
            point_v = self.hash_to_point(v)
            # 计算 point_v * k1
            processed_point = curve.scalar_mult(self.k1, point_v)
            processed_ids.append(processed_point)

        random.shuffle(processed_ids)
        return processed_ids

    def round3(self, y, z, encrypted_values):
        """处理 P2 的响应并返回交集和密文"""
        # 计算 Z' = {z^{k1} for z in z}
        z_prime = [curve.scalar_mult(self.k1, point) for point in z]

        # 找出交集
        intersection_indices = []
        for i, zp in enumerate(z_prime):
            if zp in y:
                intersection_indices.append(i)

        self.intersection_size = len(intersection_indices)

        # 同态求和：计算交集中值的和
        sum_ciphertext = self.public_key.encrypt(0)
        for idx in intersection_indices:
            sum_ciphertext += encrypted_values[idx]

        return sum_ciphertext, self.intersection_size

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
        for y in range(1, p):
            if pow(y, 2, p) == a:
                return y
        return None


class Party2:
    def __init__(self, items):
        # items: [(w1, t1), (w2, t2), ...] 标识符和值对
        self.items = items
        self.k2 = random.randint(1, n - 1)  # 私钥 k2
        self.public_key, self.private_key = paillier.generate_paillier_keypair()

    def round2(self, x):
        """处理 P1 的消息并返回响应"""
        # 计算 Y = {x^{k2} for x in x} 并打乱
        y = [curve.scalar_mult(self.k2, point) for point in x]
        random.shuffle(y)

        # 计算 Z = {H(w_j)^{k2}} 和加密值
        z = []
        encrypted_values = []
        for w, t in self.items:
            point_w = self.hash_to_point(w)
            z_point = curve.scalar_mult(self.k2, point_w)
            z.append(z_point)
            encrypted_values.append(self.public_key.encrypt(t))

        # 打乱 Z 和加密值
        combined = list(zip(z, encrypted_values))
        random.shuffle(combined)
        z_shuffled, enc_shuffled = zip(*combined)

        return y, list(z_shuffled), list(enc_shuffled)

    def decrypt_sum(self, sum_ciphertext):
        """解密交集和"""
        return self.private_key.decrypt(sum_ciphertext)

    @staticmethod
    def hash_to_point(identifier):
        """与 P1 相同的哈希到点方法"""
        hashed = hashlib.sha256(identifier.encode()).digest()
        x = int.from_bytes(hashed, 'big') % p
        while True:
            y_sq = (x ** 3 + a * x + b) % p
            y = Party1.modular_sqrt(y_sq, p)
            if y is not None:
                return (x, y)
            x = (x + 1) % p


def main():
    # 模拟数据
    common_ids = [f"user{i}" for i in range(5)]
    p1_ids = common_ids + [f"extra{i}" for i in range(3)]
    p2_items = [(id, random.randint(1, 100)) for id in common_ids] + \
               [(f"extra{i}", random.randint(1, 100)) for i in range(2, 5)]

    # 初始化参与方
    p1 = Party1(p1_ids)
    p2 = Party2(p2_items)

    # 协议执行
    # Round 1: P1 -> P2
    x = p1.round1()

    # Round 2: P2 -> P1
    y, z, encrypted_vals = p2.round2(x)

    # Round 3: P1 -> P2
    p1.public_key = p2.public_key  # P1 需要 P2 的公钥
    sum_ciphertext, intersection_size = p1.round3(y, z, encrypted_vals)

    # P2 解密结果
    intersection_sum = p2.decrypt_sum(sum_ciphertext)

    # 计算真实值
    real_intersection = set(common_ids) & set(w for w, _ in p2.items)
    real_sum = sum(t for w, t in p2.items if w in real_intersection)

    # 输出结果
    print(f"真实交集大小: {len(real_intersection)}")
    print(f"计算交集大小: {intersection_size}")
    print(f"真实交集和: {real_sum}")
    print(f"计算交集和: {intersection_sum}")


if __name__ == "__main__":
    main()