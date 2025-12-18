import os
from dataclasses import dataclass
from gost import hash_gost


@dataclass
class Secp256k1:
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    a = 0
    b = 7
    q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


class Point:
    def __init__(self, x, y, curve):
        self.x = x
        self.y = y
        self.curve = curve
        self.infinity = (x is None and y is None)

    def __add__(self, other):
        if self.infinity:
            return Point(other.x, other.y, self.curve)
        if other.infinity:
            return Point(self.x, self.y, self.curve)
        p = self.curve.p
        if self.x != other.x:
            s = (other.y - self.y) * pow(other.x - self.x, -1, p) % p
        else:
            if (self.y + other.y) % p == 0:
                return Point(None, None, self.curve)
            s = (3 * self.x * self.x + self.curve.a) * pow(2 * self.y, -1, p) % p
        x3 = (s * s - self.x - other.x) % p
        y3 = (s * (self.x - x3) - self.y) % p
        return Point(x3, y3, self.curve)

    def __mul__(self, scalar):
        if scalar == 0 or self.infinity:
            return Point(None, None, self.curve)
        result = Point(None, None, self.curve)
        addend = Point(self.x, self.y, self.curve)
        while scalar:
            if scalar & 1:
                result = result + addend
            addend = addend + addend
            scalar >>= 1
        return result


class ECElGamalGOST:
    def __init__(self):
        self.params = Secp256k1()
        self.G = Point(self.params.Gx, self.params.Gy, self.params)

    def generate_keypair(self):
        d = (int.from_bytes(os.urandom(32), 'big') % self.params.q) + 1
        Q = self.G * d
        return d, Q

    def encrypt(self, msg: bytes, pubkey: Point):
        k = (int.from_bytes(os.urandom(32), 'big') % self.params.q) + 1
        C1 = self.G * k
        S = pubkey * k
        x_bytes = S.x.to_bytes(32, 'big')
        key_material = hash_gost(list(x_bytes))
        key = bytes(key_material)
        C2 = bytes(a ^ b for a, b in zip(msg, (key * ((len(msg) + 31) // 32))[:len(msg)]))
        return C1, C2

    def decrypt(self, C1: Point, ct: bytes, d: int):
        S = C1 * d
        x_bytes = S.x.to_bytes(32, 'big')
        key_material = hash_gost(list(x_bytes))
        key = bytes(key_material)
        plaintext = bytes(a ^ b for a, b in zip(ct, (key * ((len(ct) + 31) // 32))[:len(ct)]))
        return plaintext


def main():
    crypto = ECElGamalGOST()
    d, Q = crypto.generate_keypair()

    try:
        with open("input.txt", "rb") as f:
            message = f.read().rstrip(b'\r\n')
    except FileNotFoundError:
        print("Файл input.txt не найден")
        return

    C1, C2 = crypto.encrypt(message, Q)

    decrypted = crypto.decrypt(C1, C2, d)

    with open("encrypted.txt", "w", encoding="utf-8") as f:
        f.write(C2.hex().upper())

    with open("output.txt", "wb") as f:
        f.write(decrypted)

    print("Шифрование и расшифрование успешно выполнены!\n")
    print("Открытый ключ Q:")
    print("Qx =", format(Q.x, '064x').upper())
    print("Qy =", format(Q.y, '064x').upper())
    print("\nТочка R (записана в R.txt):")
    print("Rx =", format(C1.x, '064x').upper())
    print("Ry =", format(C1.y, '064x').upper())
    print("\nЗашифрованное сообщение (C2) записано в encrypted.txt (в hex)")
    print("Первые 128 символов:", C2.hex().upper()[:128], "..." if len(C2) > 64 else "")
    print("\nСовпадение исходного и расшифрованного сообщения:", 
          "Да" if decrypted == message else "Нет")


if __name__ == "__main__":
    main()