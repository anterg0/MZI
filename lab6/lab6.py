import os
from dataclasses import dataclass
from typing import Tuple
from gost import hash_gost


@dataclass
class GOST34_10_Params:
    p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
    a = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc
    b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
    q = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    
    Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
    Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5


class Point:
    def __init__(self, x, y, curve_params):
        self.x = x
        self.y = y
        self.curve = curve_params
        self.is_infinity = (x is None and y is None)
    
    def __add__(self, other):
        if self.is_infinity:
            return Point(other.x, other.y, self.curve)
        if other.is_infinity:
            return Point(self.x, self.y, self.curve)
        
        p = self.curve.p
        
        if self.x == other.x:
            if self.y == other.y:
                s = (3 * self.x * self.x + self.curve.a) * pow(2 * self.y, -1, p) % p
            else:
                return Point(None, None, self.curve)
        else:
            s = (other.y - self.y) * pow(other.x - self.x, -1, p) % p
        
        x3 = (s * s - self.x - other.x) % p
        y3 = (s * (self.x - x3) - self.y) % p
        
        return Point(x3, y3, self.curve)
    
    def __mul__(self, scalar):
        if scalar == 0:
            return Point(None, None, self.curve)
        if scalar == 1:
            return Point(self.x, self.y, self.curve)
        
        result = Point(None, None, self.curve)
        addend = Point(self.x, self.y, self.curve)
        
        while scalar:
            if scalar & 1:
                result = result + addend
            addend = addend + addend
            scalar >>= 1
        
        return result


class GOST34_10:
    def __init__(self):
        self.params = GOST34_10_Params()
        self.G = Point(self.params.Gx, self.params.Gy, self.params)
    
    def hash_message(self, message: bytes) -> int:
        message_bytes = list(message)
        h_list = hash_gost(message_bytes)
        h_int = int.from_bytes(bytes(h_list), byteorder='big')
        h_mod = (h_int % (self.params.q - 1)) + 1
        return h_mod
    
    def generate_keypair(self) -> Tuple[int, Tuple[int, int]]:
        d = int.from_bytes(os.urandom(32), byteorder='big') % (self.params.q - 1) + 1
        Q = self.G * d
        return d, (Q.x, Q.y)
    
    def sign(self, message: bytes, d: int) -> Tuple[int, int]:
        while True:
            k = int.from_bytes(os.urandom(32), byteorder='big') % (self.params.q - 1) + 1
            C = self.G * k
            r = C.x % self.params.q
            
            if r == 0:
                continue
            
            e = self.hash_message(message)
            s = (r * d + k * e) % self.params.q
            
            if s == 0:
                continue
            
            return r, s
    
    def verify(self, message: bytes, signature: Tuple[int, int], 
               public_key: Tuple[int, int]) -> bool:
        r, s = signature
        Qx, Qy = public_key
        
        if not (0 < r < self.params.q):
            return False
        if not (0 < s < self.params.q):
            return False
        
        e = self.hash_message(message)
        v = pow(e, -1, self.params.q)
        z1 = (s * v) % self.params.q
        z2 = (-r * v) % self.params.q
        
        Q = Point(Qx, Qy, self.params)
        G_mul = self.G * z1
        Q_mul = Q * z2
        R = G_mul + Q_mul
        
        if R.is_infinity:
            return False
        
        return r == (R.x % self.params.q)


def bytes_to_hex(data: bytes) -> str:
    return data.hex()


def int_to_bytes(n: int, length: int = 32) -> bytes:
    return n.to_bytes(length, byteorder='big')


def bytes_to_int(data: bytes) -> int:
    return int.from_bytes(data, byteorder='big')


def main():
    gost = GOST34_10()
    
    try:
        with open('input.txt', 'r', encoding='utf-8') as f:
            message = f.read()
    except FileNotFoundError:
        print("Ошибка: файл input.txt не найден")
        return
    
    d, (Qx, Qy) = gost.generate_keypair()
    print(f"Закрытый ключ d (hex):\n{d:032x}")
    print(f"\nОткрытый ключ Q:")
    print(f"  Qx = {Qx:032x}")
    print(f"  Qy = {Qy:032x}")
    print()
    
    message_bytes = message.encode('utf-8')
    r, s = gost.sign(message_bytes, d)

    sig_file = 'signature.sig'
    with open(sig_file, 'w', encoding='utf-8') as f:
        f.write(f"{r:032x}\n{s:032x}\n")

    with open(sig_file, 'r', encoding='utf-8') as f:
        r_hex = f.readline().strip()
        s_hex = f.readline().strip()

    r_read = int(r_hex, 16)
    s_read = int(s_hex, 16)
    print(f"Компонента r (hex): {r_read:032x}")
    print(f"Компонента s (hex): {s_read:032x}")
    print()

    is_valid = gost.verify(message_bytes, (r_read, s_read), (Qx, Qy))
    print(f"Результат проверки подписи: {'ВЕРНА' if is_valid else 'НЕВЕРНА'}")
    print()
    forged_message = message + " [ПОДДЕЛКА]"
    forged_message_bytes = forged_message.encode('utf-8')
    is_forged_valid = gost.verify(forged_message_bytes, (r_read, s_read), (Qx, Qy))
    print(f"Тест на обнаружение подделки: {'НЕВЕРНА' if not is_forged_valid else 'ВЕРНА'}")


if __name__ == "__main__":
    main()
