def to_bytes(s):
    return s.encode('utf-8')

S_BOX = [
    234, 9, 103, 60, 5, 79, 232, 229,
    45, 51, 131, 3, 168, 29, 170, 216,
    99, 161, 111, 204, 220, 209, 78, 89,
    72, 191, 157, 119, 226, 184, 244, 134,
    21, 61, 175, 15, 223, 100, 230, 28,
    128, 185, 84, 208, 164, 44, 113, 105,
    27, 85, 203, 146, 153, 130, 66, 42,
    250, 140, 174, 133, 115, 4, 52, 73,
    65, 10, 104, 238, 30, 211, 46, 121,
    2, 190, 159, 172, 112, 156, 95, 47,
    124, 177, 77, 202, 81, 38, 123, 13,
    182, 242, 64, 33, 225, 0, 241, 122,
    210, 37, 106, 163, 82, 98, 34, 218,
    187, 214, 125, 132, 120, 219, 252, 32,
    135, 215, 245, 48, 198, 222, 76, 231,
    213, 192, 227, 144, 19, 152, 110, 12,
    217, 126, 196, 201, 248, 148, 109, 138,
    63, 249, 200, 36, 197, 101, 127, 145,
    149, 54, 16, 167, 102, 80, 239, 181,
    14, 83, 224, 142, 69, 176, 118, 171,
    251, 136, 43, 246, 155, 18, 165, 68,
    53, 90, 94, 41, 93, 162, 116, 212,
    205, 25, 235, 193, 74, 58, 169, 199,
    17, 180, 49, 147, 92, 158, 160, 75,
    141, 20, 96, 31, 137, 117, 186, 11,
    67, 233, 88, 91, 24, 97, 237, 247,
    86, 195, 236, 39, 221, 87, 240, 178,
    40, 206, 194, 1, 207, 71, 150, 114,
    56, 107, 243, 179, 166, 183, 50, 143,
    254, 154, 129, 59, 55, 23, 7, 8,
    108, 151, 22, 139, 228, 253, 173, 26,
    188, 35, 255, 62, 70, 189, 6, 57
]

def xor_data(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def pad_pkcs7(data):
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)

def unpad_pkcs7(data):
    return data[:-data[-1]]

class BeltCipher:
    def __init__(self, key_bytes):
        if len(key_bytes) < 32:
            key_bytes = (key_bytes * (32 // len(key_bytes) + 1))[:32]
        self.k = [(key_bytes[4*i] << 24) | (key_bytes[4*i+1] << 16) | (key_bytes[4*i+2] << 8) | key_bytes[4*i+3] for i in range(8)]

    def _s_transform(self, val):
        b0 = S_BOX[(val >> 24) & 0xFF]
        b1 = S_BOX[(val >> 16) & 0xFF]
        b2 = S_BOX[(val >> 8) & 0xFF]
        b3 = S_BOX[val & 0xFF]
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3

    def _rotl(self, num, shift):
        return ((num << shift) & 0xFFFFFFFF) | (num >> (32 - shift))

    def _g_function(self, a, r):
        return self._rotl(self._s_transform(a), r)

    def _split_block(self, block):
        a = int.from_bytes(block[0:4], 'big')
        b = int.from_bytes(block[4:8], 'big')
        c = int.from_bytes(block[8:12], 'big')
        d = int.from_bytes(block[12:16], 'big')
        return a, b, c, d

    def _merge_block(self, a, b, c, d):
        return (a.to_bytes(4, 'big') + b.to_bytes(4, 'big') +
                c.to_bytes(4, 'big') + d.to_bytes(4, 'big'))

    def encrypt_block(self, block):
        a, b, c, d = self._split_block(block)
        
        for i in range(1, 9):
            b ^= self._g_function((a + self.k[(7*i - 6 - 1) % 8]) & 0xFFFFFFFF, 5)
            c ^= self._g_function((d + self.k[(7*i - 5 - 1) % 8]) & 0xFFFFFFFF, 21)
            a = (a - self._g_function((b + self.k[(7*i - 4 - 1) % 8]) & 0xFFFFFFFF, 13)) & 0xFFFFFFFF
            e = self._g_function((b + c + self.k[(7*i - 3 - 1) % 8]) & 0xFFFFFFFF, 21) ^ i
            b = (b + e) & 0xFFFFFFFF
            c = (c - e) & 0xFFFFFFFF
            d = (d + self._g_function((c + self.k[(7*i - 2 - 1) % 8]) & 0xFFFFFFFF, 13)) & 0xFFFFFFFF
            b ^= self._g_function((a + self.k[(7*i - 1 - 1) % 8]) & 0xFFFFFFFF, 21)
            c ^= self._g_function((d + self.k[(7*i - 1) % 8]) & 0xFFFFFFFF, 5)
            a, b = b, a
            c, d = d, c
            b, c = c, b
        
        return self._merge_block(b, d, a, c)

    def decrypt_block(self, block):
        b, d, a, c = self._split_block(block)
        
        for i in range(8, 0, -1):
            b, c = c, b
            c, d = d, c
            a, b = b, a
            c ^= self._g_function((d + self.k[(7*i - 1) % 8]) & 0xFFFFFFFF, 5)
            b ^= self._g_function((a + self.k[(7*i - 1 - 1) % 8]) & 0xFFFFFFFF, 21)
            d = (d - self._g_function((c + self.k[(7*i - 2 - 1) % 8]) & 0xFFFFFFFF, 13)) & 0xFFFFFFFF
            e = self._g_function((b + c + self.k[(7*i - 3 - 1) % 8]) & 0xFFFFFFFF, 21) ^ i
            c = (c + e) & 0xFFFFFFFF
            b = (b - e) & 0xFFFFFFFF
            a = (a + self._g_function((b + self.k[(7*i - 4 - 1) % 8]) & 0xFFFFFFFF, 13)) & 0xFFFFFFFF
            c ^= self._g_function((d + self.k[(7*i - 5 - 1) % 8]) & 0xFFFFFFFF, 21)
            b ^= self._g_function((a + self.k[(7*i - 6 - 1) % 8]) & 0xFFFFFFFF, 5)
        
        return self._merge_block(a, b, c, d)

    def encrypt_ecb(self, data):
        data = pad_pkcs7(data)
        result = b''
        for i in range(0, len(data), 16):
            result += self.encrypt_block(data[i:i+16])
        return result

    def decrypt_ecb(self, data):
        result = b''
        for i in range(0, len(data), 16):
            result += self.decrypt_block(data[i:i+16])
        return unpad_pkcs7(result)

    def encrypt_cfb(self, data, iv):
        output = b''
        prev = iv
        for i in range(0, len(data), 16):
            enc = self.encrypt_block(prev)
            block = xor_data(enc[:len(data[i:i+16])], data[i:i+16])
            output += block
            prev = block
        return output

    def decrypt_cfb(self, data, iv):
        output = b''
        prev = iv
        for i in range(0, len(data), 16):
            enc = self.encrypt_block(prev)
            block = xor_data(enc[:len(data[i:i+16])], data[i:i+16])
            output += block
            prev = data[i:i+16]
        return output

key = to_bytes("KEYKEYKEYEOIEJLASKDMKSJDOQIWJEOIWEJ")
iv = to_bytes("InitializationV")
mode = 1
input_file = "input.txt"
output_file = "cipher.txt"

cipher = BeltCipher(key)

with open(input_file, "rb") as f:
    original = f.read()

if mode == 1:
    encrypted = cipher.encrypt_ecb(original)
    decrypted = cipher.decrypt_ecb(encrypted)
else:
    encrypted = cipher.encrypt_cfb(original, iv)
    decrypted = cipher.decrypt_cfb(encrypted, iv)

with open(output_file, "wb") as f:
    f.write(encrypted)

print("Encryption complete")
print("Decrypted text:", decrypted.decode('utf-8', errors='ignore'))
