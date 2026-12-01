from collections import Counter


def sanitize_key(keyword: str) -> str:
    cleaned = "".join(ch for ch in (keyword or "") if ch.isalpha()).upper()
    if not cleaned:
        raise ValueError("Keyword must contain at least one alphabetic character (A-Z).")
    return cleaned


def vigenere_encrypt(plaintext: str, keyword: str, preserve_non_alpha: bool = True):
    if not plaintext or not plaintext.strip():
        raise ValueError("Please enter a plaintext message to encrypt.")

    key = sanitize_key(keyword)
    key_len = len(key)
    key_index = 0
    result = []
    trace = []

    for ch in plaintext:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            p_val = ord(ch) - base
            key_char = key[key_index % key_len]
            k_val = ord(key_char) - ord("A")
            c_val = (p_val + k_val) % 26
            cipher_char = chr(base + c_val)

            result.append(cipher_char)
            trace.append({
                "index": len(trace) + 1,
                "plain": ch,
                "p_val": p_val,
                "key": key_char,
                "k_val": k_val,
                "mod_val": c_val,
                "cipher": cipher_char,
            })
            key_index += 1
        elif preserve_non_alpha:
            result.append(ch)

    return "".join(result), key, trace


def vigenere_decrypt(ciphertext: str, keyword: str, preserve_non_alpha: bool = True):
    if not ciphertext or not ciphertext.strip():
        raise ValueError("Please enter a ciphertext message to decrypt.")

    key = sanitize_key(keyword)
    key_len = len(key)
    key_index = 0
    result = []

    for ch in ciphertext:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            c_val = ord(ch) - base
            key_char = key[key_index % key_len]
            k_val = ord(key_char) - ord("A")
            p_val = (c_val - k_val + 26) % 26
            plain_char = chr(base + p_val)

            result.append(plain_char)
            key_index += 1
        elif preserve_non_alpha:
            result.append(ch)

    return "".join(result), key, key_index


def calculate_ic(text: str) -> float:
    letters = [ch.upper() for ch in (text or "") if ch.isalpha()]
    n = len(letters)
    if n < 2:
        return 0.0

    counts = Counter(letters)
    numerator = sum(freq * (freq - 1) for freq in counts.values())
    return numerator / (n * (n - 1))