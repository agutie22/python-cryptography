import hashlib

def int_byte_len(n: int) -> int:
    return (n.bit_length() + 7) // 8