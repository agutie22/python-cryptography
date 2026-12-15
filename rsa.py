import math, hashlib

from primes import generate_prime

E = 65537
MIN_SECURE_BITS = 2048
MIN_TEST_BITS = 16

def keygen(bits: int = 2048, *, insecure: bool = False) -> tuple[tuple[int,int], tuple[int,int]]:
    e = E
    min_bits = MIN_TEST_BITS if insecure else MIN_SECURE_BITS

    if bits < min_bits or bits % 2:
        usage = "" if insecure else "; pass insecure = True for testing with smaller keys"
        raise ValueError(f"bits must be an even number >= {min_bits}{usage}")

    while True:
        p = generate_prime(bits//2)
        q = generate_prime(bits//2)
        phi = (p-1) * (q-1)
        if p != q and math.gcd(e, phi) == 1:
            break
    
    n = p * q
    d = pow(e, -1, phi)

    pub = (n,e)
    priv = (n,d)

    return pub, priv
    
def encrypt(message: int, pub: tuple[int, int]) -> int:
    n,e = pub

    if not 0 <= message < n:
        raise ValueError("message is outside the modulus")

    return pow(message, e, n)

def decrypt(ciphertext: int, priv: tuple[int, int]) -> int:
    n,d = priv

    if not 0 <= ciphertext < n:
        raise ValueError("ciphertext is outside the modulus")
    
    return pow(ciphertext, d, n)

def sha256_int(msg: bytes) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")

def sign(msg: bytes, priv: tuple[int, int]) -> int:
    n,d = priv

    h = sha256_int(msg)
    if h >= n:
        raise ValueError("key too small to sign a SHA256 hash")
    return pow(h, d, n)

def verify(msg: bytes, signature: int, pub: tuple[int, int]) -> bool:
    n,e = pub
    
    if not 0 <= signature < n:
        return False

    h = sha256_int(msg)

    return pow(signature, e, n) == h