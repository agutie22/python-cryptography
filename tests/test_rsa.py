import random
import rsa
import pytest


def test_insecure_rsa():
    pub, priv = rsa.keygen(512, insecure=True)
    m = random.randrange(pub[0])
    assert rsa.decrypt(rsa.encrypt(m, pub), priv) == m

def test_rsa():
    pub, priv = rsa.keygen()
    m = random.randrange(pub[0])
    assert rsa.decrypt(rsa.encrypt(m, pub), priv) == m

def test_insecure_rsa_modulus():
    pub, _ = rsa.keygen(512, insecure=True)
    n, _ = pub
    assert n.bit_length() == 512

def test_rsa_modulus():
    pub, _ = rsa.keygen()
    n, _ = pub
    assert n.bit_length() == 2048

@pytest.mark.parametrize("bits", [0, 1, 2, 4, 8, 15, 513])
def test_insecure_keygen_invalid_input(bits):
    with pytest.raises(ValueError):
        rsa.keygen(bits, insecure=True)

@pytest.mark.parametrize("bits", [0, 8, 1024, 2046, 2049])
def test_keygen_invalid_input(bits):
    with pytest.raises(ValueError):
        rsa.keygen(bits)

