import random
import rsa
import pytest

@pytest.fixture(scope="module")
def keypair_512():
    return rsa.keygen(512, insecure=True)

@pytest.fixture(scope="module")
def keypair_2048():
    return rsa.keygen()

def test_insecure_rsa(keypair_512):
    pub, priv = keypair_512
    m = random.randrange(pub[0])
    assert rsa.decrypt(rsa.encrypt(m, pub), priv) == m

def test_rsa(keypair_2048):
    pub, priv = keypair_2048
    m = random.randrange(pub[0])
    assert rsa.decrypt(rsa.encrypt(m, pub), priv) == m

def test_insecure_rsa_modulus(keypair_512):
    pub, _ = keypair_512
    n, _ = pub
    assert n.bit_length() == 512

def test_rsa_modulus(keypair_2048):
    pub, _ = keypair_2048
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


def test_sign_verify(keypair_512):
    pub, priv = keypair_512
    sig = rsa.sign(b"hello", priv)
    assert rsa.verify(b"hello", sig, pub)


def test_verify_rejects_wrong_message(keypair_512):
    pub, priv = keypair_512
    sig = rsa.sign(b"hello", priv)
    assert not rsa.verify(b"goodbye", sig, pub)


def test_verify_rejects_wrong_key(keypair_512):
    _, priv = keypair_512
    other_pub, _ = rsa.keygen(512, insecure=True)
    sig = rsa.sign(b"hello", priv)
    assert not rsa.verify(b"hello", sig, other_pub)


def test_verify_rejects_signature_plus_n(keypair_512):
    pub, priv = keypair_512
    sig = rsa.sign(b"hello", priv)
    assert not rsa.verify(b"hello", sig + pub[0], pub)
