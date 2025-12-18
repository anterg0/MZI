import random
from sympy import isprime

def generate_keys(bits=512):
    while True:
        p = random.getrandbits(bits)
        if isprime(p) and p % 4 == 3:
            break
    while True:
        q = random.getrandbits(bits)
        if isprime(q) and q % 4 == 3:
            break
    N = p * q
    return (N, p, q)

def encrypt(message, N):
    m = int.from_bytes(message.encode('utf-8'), 'big')
    if m >= N:
        raise ValueError("The message is too large for the key size")
    c = pow(m, 2, N)
    return c

def decrypt(ciphertext, p, q):
    N = p * q
    m_p = pow(ciphertext, (p + 1) // 4, p)
    m_q = pow(ciphertext, (q + 1) // 4, q)
    _, yp, yq = extended_gcd(p, q)
    r1 = (yp * p * m_q + yq * q * m_p) % N
    r2 = N - r1
    r3 = (yp * p * m_q - yq * q * m_p) % N
    r4 = N - r3
    for r in [r1, r2, r3, r4]:
        try:
            decrypted_message = r.to_bytes((r.bit_length() + 7) // 8, 'big').decode('utf-8')
            return decrypted_message
        except UnicodeDecodeError:
            continue
    raise ValueError("Decryption failed, none of the roots produced a valid message")

def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y

def read_file(file_path):
    with open(file_path, 'r', encoding='utf-8') as f:
        return f.read()

def write_file(file_path, data):
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(data)

if __name__ == "__main__":
    bits = 8096
    N, p, q = generate_keys(bits)
    
    message = read_file('input.txt')
    
    try:
        ciphertext = encrypt(message, N)
        write_file('encrypted.txt', str(ciphertext))
        print("Файл зашифрован и сохранён в 'encrypted.txt'")
    except Exception as e:
        print(f"Ошибка при шифровании: {e}")
        raise
    
    try:
        ciphertext = int(read_file('encrypted.txt'))
        decrypted_message = decrypt(ciphertext, p, q)
        write_file('output.txt', decrypted_message)
        print("Файл расшифрован и сохранён в 'output.txt'")
    except Exception as e:
        print(f"Ошибка при расшифровке: {e}")
        raise