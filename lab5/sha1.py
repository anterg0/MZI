import struct

def rotate_left(value, bits):
    return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF

def hash_sha1(message_bytes):
    h0 = 0x67452301
    h1 = 0xEFCDAB89
    h2 = 0x98BADCFE
    h3 = 0x10325476
    h4 = 0xC3D2E1F0

    bytes_ = bytearray(message_bytes)
    bytes_.append(0x80)

    while len(bytes_) % 64 != 56:
        bytes_.append(0x00)

    message_length_bits = len(message_bytes) * 8
    bytes_.extend(struct.pack('>Q', message_length_bits))

    for i in range(0, len(bytes_), 64):
        w = [0] * 80

        for j in range(16):
            w[j] = struct.unpack('>I', bytes_[i + j * 4:i + j * 4 + 4])[0]

        for j in range(16, 80):
            w[j] = rotate_left(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1)

        a, b, c, d, e = h0, h1, h2, h3, h4

        for j in range(80):
            if j < 20:
                f = (b & c) | (~b & d)
                k = 0x5A827999
            elif j < 40:
                f = b ^ c ^ d
                k = 0x6ED9EBA1
            elif j < 60:
                f = (b & c) | (b & d) | (c & d)
                k = 0x8F1BBCDC
            else:
                f = b ^ c ^ d
                k = 0xCA62C1D6

            temp = (rotate_left(a, 5) + f + e + k + w[j]) & 0xFFFFFFFF
            e, d, c, b, a = d, c, rotate_left(b, 30), a, temp

        h0 = (h0 + a) & 0xFFFFFFFF
        h1 = (h1 + b) & 0xFFFFFFFF
        h2 = (h2 + c) & 0xFFFFFFFF
        h3 = (h3 + d) & 0xFFFFFFFF
        h4 = (h4 + e) & 0xFFFFFFFF

    hash_bytes = struct.pack('>5I', h0, h1, h2, h3, h4)
    return hash_bytes