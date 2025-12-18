from sha1 import hash_sha1
from gost import hash_gost

with open("input.txt", "rb") as file:
    message_bytes = file.read()

print(f"Исходный текст: {message_bytes.decode('utf-8')}")

sha1_hash_value = hash_sha1(message_bytes)
print(f"SHA-1 хеш:\n{bytes(sha1_hash_value).hex()}")

gost_hash_value = hash_gost(message_bytes)
print(f"GOST34.11 хеш:\n{bytes(gost_hash_value).hex()}")