import random
import rsa


def test_rsa():
    pub, priv = rsa.keygen(512)
    m = random.randrange(pub[0])
    assert rsa.decrypt(rsa.encrypt(m, pub), priv) == m
