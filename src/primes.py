from sympy import isprime
import secrets

def generate_primes(bits: int):

    prime = secrets.randbits(bits) | (1 << bits-1) | 1
    
    while not isprime(prime):
        prime = secrets.randbits(bits)
        prime = prime | (1 << bits -1) | 1
    
    return prime
    