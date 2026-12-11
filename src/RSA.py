import math, hashlib
from primes import generate_primes

E = 65537

def keygen(bits: int = 1024) -> tuple[tuple[int,int], tuple[int,int]]:
    e = E
    
    while True:
        p = generate_primes(bits//2)
        q = generate_primes(bits//2)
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