from sympy import isprime
import secrets

def generate_primes(bits: int) -> int:

    while True:
        prime = secrets.randbits(bits) | (0b11 << bits-2) | 1
        if isprime(prime):
            return prime
    