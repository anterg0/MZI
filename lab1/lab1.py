import struct
import sys

SBOX = [
    [15, 7, 2, 10, 8, 0, 13, 4, 1, 11, 5, 12, 6, 9, 3, 14],
    [3, 14, 7, 1, 12, 8, 11, 5, 9, 0, 6, 13, 2, 10, 4, 15],
    [8, 1, 13, 5, 6, 15, 0, 9, 4, 14, 10, 7, 3, 12, 2, 11],
    [0, 12, 9, 6, 15, 3, 8, 11, 5, 4, 13, 2, 14, 7, 10, 1],
    [14, 5, 11, 8, 3, 9, 1, 13, 10, 6, 7, 15, 4, 2, 0, 12],
    [7, 2, 12, 9, 5, 10, 14, 3, 11, 8, 0, 4, 13, 6, 1, 15],
    [9, 13, 4, 7, 2, 14, 12, 0, 15, 5, 8, 1, 10, 3, 6, 11],
    [4, 10, 1, 15, 13, 6, 5, 8, 2, 12, 3, 7, 0, 14, 11, 9]
]

def str_to_key(key_str):
    b = key_str.encode('utf-8')
    if len(b) >= 32: return b[:32]
    res = bytearray(b)
    i = 0
    while len(res) < 32:
        res.append(b[i % len(b)]); i += 1
    return bytes(res)

def bytes_to_u32(b): return struct.unpack('<I', b)[0]
def u32_to_bytes(x): return struct.pack('<I', x & 0xFFFFFFFF)
def shift(x, n): return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

def sbox_sub(x):
    out = 0
    for i in range(8):
        nib = (x >> (4 * i)) & 0xF
        out |= (SBOX[i][nib] & 0xF) << (4 * i)
    return out

def split_key(key32): return [bytes_to_u32(key32[i*4:(i+1)*4]) for i in range(8)]

def gost_encrypt_block(block, subkeys):
    n1 = bytes_to_u32(block[:4])
    n2 = bytes_to_u32(block[4:])
    for r in range(24):
        k = subkeys[r % 8]
        tmp = (n1 + k) & 0xFFFFFFFF
        tmp = sbox_sub(tmp)
        tmp = shift(tmp, 11)
        tmp ^= n2
        n2, n1 = n1, tmp
    for r in range(8):
        k = subkeys[7 - (r % 8)]
        tmp = (n1 + k) & 0xFFFFFFFF
        tmp = sbox_sub(tmp)
        tmp = shift(tmp, 11)
        tmp ^= n2
        n2, n1 = n1, tmp
    return u32_to_bytes(n2) + u32_to_bytes(n1)

def gost_decrypt_block(block, subkeys):
    n1 = bytes_to_u32(block[:4])
    n2 = bytes_to_u32(block[4:])
    enc_schedule = subkeys * 3 + list(reversed(subkeys))
    for k in reversed(enc_schedule):
        tmp = (n1 + k) & 0xFFFFFFFF
        tmp = sbox_sub(tmp)
        tmp = shift(tmp, 11)
        tmp ^= n2
        n2, n1 = n1, tmp
    return u32_to_bytes(n2) + u32_to_bytes(n1)

def pad(data, bs=8):
    pad_len = bs - (len(data) % bs)
    if pad_len == 0: pad_len = bs
    return data + bytes([pad_len]) * pad_len

def unpad(data, bs=8):
    pad_len = data[-1]
    if pad_len < 1 or pad_len > bs or data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding")
    return data[:-pad_len]

def gost_encrypt(data, key_str):
    key = str_to_key(key_str)
    subkeys = split_key(key)
    data_padded = pad(data)
    out = bytearray()
    for i in range(0, len(data_padded), 8):
        out.extend(gost_encrypt_block(data_padded[i:i+8], subkeys))
    return bytes(out)

def gost_decrypt(data, key_str):
    key = str_to_key(key_str)
    subkeys = split_key(key)
    out = bytearray()
    for i in range(0, len(data), 8):
        out.extend(gost_decrypt_block(data[i:i+8], subkeys))
    return unpad(bytes(out))

def main():
    input_file = "input.txt"  
    output_file = "output.enc"  
    decrypt_output_file = "decrypted.txt"  
    key_str = "AbobaBobatesttesttest123415"  

    try:
        with open(input_file, 'rb') as f:
            data = f.read()
    except IOError as e:
        print(f"Error reading input file {input_file}: {e}", file=sys.stderr)
        sys.exit(1)

    processed_data = gost_encrypt(data, key_str)
    try:
        with open(output_file, 'wb') as f:
            f.write(processed_data)
        print(f"Encrypted {input_file} to {output_file}")
    except IOError as e:
        print(f"Error writing output file {output_file}: {e}", file=sys.stderr)
        sys.exit(1)
    try:
        with open(output_file, 'rb') as f:
            data = f.read()
    except IOError as e:
        print(f"Error reading input file {output_file}: {e}", file=sys.stderr)
        sys.exit(1)
    processed_data = gost_decrypt(data, key_str)
    try:
        with open(decrypt_output_file, 'wb') as f:
            f.write(processed_data)
        print(f"Decrypted {output_file} to {decrypt_output_file}")
    except IOError as e:
        print(f"Error writing output file {decrypt_output_file}: {e}", file=sys.stderr)
        sys.exit(1)

    print("Encryption and decryption completed successfully.")

if __name__ == "__main__":
    main()