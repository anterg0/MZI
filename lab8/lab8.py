import numpy as np
from PIL import Image
import os


# ========================== КОНСТАНТЫ ==========================
DCT_BLOCK_SIZE = 8
BIT_TARGET_COEFF = (4, 4)

JPEG_QUANTIZATION_LUMINANCE = np.array(
    [
        [8, 6, 5, 8, 12, 20, 26, 31],
        [6, 6, 7, 10, 13, 29, 30, 28],
        [7, 7, 8, 12, 20, 29, 35, 28],
        [7, 9, 11, 15, 26, 44, 40, 31],
        [9, 11, 19, 28, 34, 55, 52, 39],
        [12, 18, 28, 32, 41, 52, 57, 46],
        [25, 32, 39, 44, 52, 61, 60, 51],
        [36, 46, 48, 49, 56, 50, 52, 50],
    ],
    dtype=np.float64,
)

JPEG_QUANTIZATION_CHROMINANCE = np.array(
    [
        [9, 9, 12, 24, 50, 50, 50, 50],
        [9, 11, 13, 33, 50, 50, 50, 50],
        [12, 13, 28, 50, 50, 50, 50, 50],
        [24, 33, 50, 50, 50, 50, 50, 50],
        [50, 50, 50, 50, 50, 50, 50, 50],
        [50, 50, 50, 50, 50, 50, 50, 50],
        [50, 50, 50, 50, 50, 50, 50, 50],
        [50, 50, 50, 50, 50, 50, 50, 50],
    ],
    dtype=np.float64,
)


def build_dct_basis_matrix(size):
    row_indices = np.arange(0, size).reshape(size, 1)
    col_indices = np.arange(size)
    scaling_factors = np.where(row_indices == 0, np.sqrt(1 / size), np.sqrt(2 / size))
    angles = np.pi * (2 * col_indices + 1) * row_indices / (2 * size)
    return scaling_factors * np.cos(angles)


DCT_MATRIX = build_dct_basis_matrix(DCT_BLOCK_SIZE)


# ========================== ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ==========================
def dct_forward(data_block):
    return DCT_MATRIX @ data_block @ DCT_MATRIX.T


def dct_inverse(coeffs):
    return DCT_MATRIX.T @ coeffs @ DCT_MATRIX


def text_to_bitstream(text):
    encoded_bytes = text.encode("utf-8")
    length_prefix = f"{len(encoded_bytes):032b}"
    byte_bits = [f"{byte:08b}" for byte in encoded_bytes]
    return length_prefix + "".join(byte_bits)


def bitstream_to_text(bitstring):
    if len(bitstring) < 32:
        return ""
    length_bits = bitstring[:32]
    data_length = int(length_bits, 2)
    data_bits = bitstring[32:32 + data_length * 8]

    byte_list = [int(data_bits[i:i + 8], 2) for i in range(0, len(data_bits), 8) if len(data_bits[i:i + 8]) == 8]

    try:
        return bytes(byte_list).decode("utf-8")
    except:
        return "[Ошибка декодирования]"


def modify_lsb_coefficient(coeff_value, bit):
    return ((coeff_value >> 1) << 1) | bit


def extract_lsb_coefficient(coeff_value):
    return coeff_value & 1


def make_zigzag_map(n=8):
    result = []
    for s in range(2 * n - 1):
        if s % 2 == 0:
            x = min(s, n - 1)
            y = s - x
            while x >= 0 and y < n:
                result.append((x, y))
                x -= 1
                y += 1
        else:
            y = min(s, n - 1)
            x = s - y
            while y >= 0 and x < n:
                result.append((x, y))
                y -= 1
                x += 1
    return result


def write_jpeg_with_custom_qtable(rgb_image, path):
    dir_name = os.path.dirname(path)
    if dir_name:
        os.makedirs(dir_name, exist_ok=True)
    
    zigzag_pattern = make_zigzag_map(8)
    luminance_table = [int(JPEG_QUANTIZATION_LUMINANCE[i, j]) for i, j in zigzag_pattern]
    chrominance_table = [int(JPEG_QUANTIZATION_CHROMINANCE[i, j]) for i, j in zigzag_pattern]

    rgb_image.save(
        path,
        "JPEG",
        qtables=[luminance_table, chrominance_table],
        subsampling=0,
        quality=100
    )


def extend_block_to_8x8(block, target_size=DCT_BLOCK_SIZE):
    if block.shape == (target_size, target_size):
        return block
    padded_block = np.zeros((target_size, target_size), dtype=block.dtype)
    h, w = block.shape
    padded_block[:h, :w] = block

    if h < target_size:
        padded_block[h:, :w] = block[-1, :]
    if w < target_size:
        padded_block[:h, w:] = block[:, -1]
    if h < target_size and w < target_size:
        padded_block[h:, w:] = block[-1, -1]
    return padded_block


# ========================== ОСНОВНЫЕ ФУНКЦИИ СТЕГАНОГРАФИИ ==========================
def hide_data_in_image(original_image, bitstream):
    ycbcr_image = original_image.convert("YCbCr")
    image_array = np.array(ycbcr_image, dtype=np.float64)
    luminance = image_array[:, :, 0]

    h, w = luminance.shape
    blocks_v = (h + DCT_BLOCK_SIZE - 1) // DCT_BLOCK_SIZE
    blocks_h = (w + DCT_BLOCK_SIZE - 1) // DCT_BLOCK_SIZE
    total_blocks = blocks_v * blocks_h

    if len(bitstream) > total_blocks:
        raise ValueError(f"Слишком длинное сообщение! Нужно {len(bitstream)} блоков, есть только {total_blocks}")

    processed = luminance.copy()
    u, v = BIT_TARGET_COEFF
    bit_idx = 0

    for by in range(0, h, DCT_BLOCK_SIZE):
        for bx in range(0, w, DCT_BLOCK_SIZE):
            block = luminance[by:by + DCT_BLOCK_SIZE, bx:bx + DCT_BLOCK_SIZE]
            padded = extend_block_to_8x8(block)
            centered = padded - 128.0
            dct_coeffs = dct_forward(centered)
            quant_coeffs = np.rint(dct_coeffs / JPEG_QUANTIZATION_LUMINANCE).astype(np.int32)

            if bit_idx < len(bitstream):
                bit = int(bitstream[bit_idx])
                quant_coeffs[u, v] = modify_lsb_coefficient(quant_coeffs[u, v], bit)
                bit_idx += 1

            reconstructed_dct = quant_coeffs * JPEG_QUANTIZATION_LUMINANCE
            reconstructed_block = dct_inverse(reconstructed_dct) + 128.0

            end_y = min(by + DCT_BLOCK_SIZE, h)
            end_x = min(bx + DCT_BLOCK_SIZE, w)
            processed[by:end_y, bx:end_x] = reconstructed_block[:end_y - by, :end_x - bx]

    image_array[:, :, 0] = np.clip(np.rint(processed), 0, 255)
    return Image.fromarray(image_array.astype(np.uint8), "YCbCr").convert("RGB")


def extract_bits_from_image(stego_image, bits_needed):
    ycbcr = stego_image.convert("YCbCr")
    lum = np.array(ycbcr)[:, :, 0]
    h, w = lum.shape
    u, v = BIT_TARGET_COEFF
    bits = []

    for by in range(0, h, DCT_BLOCK_SIZE):
        for bx in range(0, w, DCT_BLOCK_SIZE):
            if len(bits) >= bits_needed:
                break
            block = lum[by:by + DCT_BLOCK_SIZE, bx:bx + DCT_BLOCK_SIZE]
            padded = extend_block_to_8x8(block)
            centered = padded - 128.0
            dct_coeffs = dct_forward(centered)
            quant_coeffs = np.rint(dct_coeffs / JPEG_QUANTIZATION_LUMINANCE).astype(np.int32)
            bits.append(str(extract_lsb_coefficient(quant_coeffs[u, v])))
        if len(bits) >= bits_needed:
            break
    return "".join(bits)


# ========================== ПУБЛИЧНЫЕ ФУНКЦИИ ДЛЯ ПОЛЬЗОВАТЕЛЯ ==========================
def encrypt_message(input_path, message, output_path):
    if not os.path.exists(input_path):
        print(f"Ошибка: Файл не найден: {input_path}")
        return False

    img = Image.open(input_path).convert("RGB")
    bitstream = text_to_bitstream(message)

    h, w = img.size[1], img.size[0]
    total_blocks = ((h + 7) // 8) * ((w + 7) // 8)

    if len(bitstream) > total_blocks:
        print(f"Ошибка: Сообщение слишком длинное!")
        print(f"   Доступно блоков: {total_blocks} (макс ~{total_blocks//8} символов)")
        print(f"   Требуется: {len(bitstream)} бит ({len(bitstream)//8} байт + 4 байта длины)")
        return False

    print(f"Скрываем сообщение ({len(message)} символов, {len(bitstream)} бит)...")
    stego_img = hide_data_in_image(img, bitstream)
    write_jpeg_with_custom_qtable(stego_img, output_path)
    print(f"Готово! Изображение со скрытым сообщением сохранено: {output_path}")
    return True


def decrypt_message(image_path):
    if not os.path.exists(image_path):
        print(f"Ошибка: Файл не найден: {image_path}")
        return

    try:
        img = Image.open(image_path).convert("RGB")

        length_bits = extract_bits_from_image(img, 32)
        if len(length_bits) < 32:
            print("Сообщение не найдено.")
            return

        msg_len = int(length_bits, 2)
        total_bits = 32 + msg_len * 8

        all_bits = extract_bits_from_image(img, total_bits)
        if len(all_bits) < total_bits:
            print("Не удалось прочитать всё сообщение (недостаточно блоков).")
            return

        text = bitstream_to_text(all_bits)
        if text.startswith("[Ошибка"):
            print("В изображении нет корректного скрытого сообщения.")
        else:
            print("\nСкрытое сообщение успешно извлечено:\n")
            print("="*50)
            print(text)
            print("="*50)
    except Exception as e:
        print(f"Ошибка при извлечении: {e}")



def main():

    while True:
        print("\nВыберите действие:")
        print("1. Скрыть сообщение в изображении")
        print("2. Извлечь сообщение из изображения")
        print("3. Выход")
        choice = input("\nВведите номер (1–3): ").strip()

        if choice == "1":
            print("\n--- Сокрытие сообщения ---")
            src = input("Путь к исходному изображению: ").strip('"\'')
            if not os.path.exists(src):
                print("Файл не найден!")
                continue

            msg = input("Введите сообщение для сокрытия:\n> ")
            if not msg:
                print("Сообщение пустое!")
                continue

            dest = input("Путь для сохранения изображения с сообщением (например, stego.jpg): ").strip('"\'')
            if not dest.lower().endswith(('.jpg', '.jpeg')):
                dest += ".jpg"

            encrypt_message(src, msg, dest)

        elif choice == "2":
            print("\n--- Извлечение сообщения ---")
            path = input("Путь к изображению со скрытым сообщением: ").strip('"\'')
            decrypt_message(path)

        elif choice == "3":
            break

        else:
            print("Неверный выбор, попробуйте снова.")


if __name__ == "__main__":
    main()