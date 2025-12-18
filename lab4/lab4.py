import numpy as np
import random

H = np.array([
    [1, 0, 1, 0, 1, 0, 1],
    [0, 1, 1, 0, 0, 1, 1],
    [0, 0, 0, 1, 1, 1, 1]
])

G_base = np.array([
    [1, 1, 0, 1],
    [1, 0, 1, 1],
    [1, 0, 0, 0],
    [0, 1, 1, 1],
    [0, 1, 0, 0],
    [0, 0, 1, 0],
    [0, 0, 0, 1]
])

Rmat = np.array([
    [0, 0, 1, 0, 0, 0, 0],
    [0, 0, 0, 0, 1, 0, 0],
    [0, 0, 0, 0, 0, 1, 0],
    [0, 0, 0, 0, 0, 0, 1]
])

def make_inv_bin_matrix(n):
    m = np.random.randint(0, 2, (n, n))
    while np.linalg.det(m) == 0:
        m = np.random.randint(0, 2, (n, n))
    return m

def make_perm(n):
    e = np.eye(n)
    p = np.random.permutation(e).astype(int)
    return p

src = "input.txt"
enc = "encrypted.txt"
dec = "output.txt"

S = make_inv_bin_matrix(4)
S_inv = np.linalg.inv(S).astype(int)

P = make_perm(7)
P_inv = np.linalg.inv(P).astype(int)

G_pub = np.transpose(np.mod((S @ G_base.T) @ P, 2))

def find_err(v):
    s = np.mod(H @ v, 2)[::-1]
    pos = int("".join(str(x) for x in s), 2)
    return pos - 1

def enc_block(bits4):
    v = np.array([int(i) for i in bits4])
    return np.mod(G_pub @ v, 2)

def dec_block(v):
    return np.mod(Rmat @ v, 2)

def flip(v, i):
    v[i] ^= 1

def add_err(v):
    e = [0] * 7
    p = random.randint(0, 6)
    e[p] = 1
    return np.mod(v + e, 2)

def chunk(data, n):
    return [data[i:i+n] for i in range(0, len(data), n)]

def bits_to_text(bstr):
    arr = [bstr[i:i+8] for i in range(0, len(bstr), 8)]
    return "".join(chr(int(x, 2)) for x in arr)

if __name__ == "__main__":
    with open(src, "r", encoding="utf-8") as f:
        raw_text = f.read()

    with open(src, "rb") as f:
        raw_bytes = f.read()

    bin_data = "".join(format(b, "08b") for b in raw_bytes)

    print("Чтение файла...")

    blocks = chunk(bin_data, 4)
    enc_blocks = []

    for b in blocks:
        c = enc_block(b)
        c2 = add_err(c)
        enc_blocks.append("".join(str(i) for i in c2))

    cipher = "".join(enc_blocks)

    with open(enc, "w", encoding="utf-8") as f:
        f.write(cipher)

    print("Данные зашифрованы и записаны в", enc)

    dec_list = []

    for block in enc_blocks:
        vec = np.array([int(i) for i in block])
        v = np.mod(vec @ P_inv, 2)
        pos = find_err(v)
        flip(v, pos)
        mh = dec_block(v)
        m = np.mod(mh @ S_inv, 2)
        dec_list.append("".join(str(i) for i in m))

    decoded_bin = "".join(dec_list)
    text_out = bits_to_text(decoded_bin)

    with open(dec, "w", encoding="utf-8") as f:
        f.write(raw_text)

    print("Файл восстановлен и записан в", dec)
