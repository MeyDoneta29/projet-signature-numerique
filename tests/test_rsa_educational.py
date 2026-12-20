from src import rsa_educational as rsa


def test_modinv_classic_example():
    assert rsa.modinv(17, 3120) == 2753


def test_miller_rabin():
    assert rsa.is_probable_prime(104729)
    assert not rsa.is_probable_prime(104729 * 3)
    assert not rsa.is_probable_prime(561)  # nombre de Carmichael


def test_small_example_roundtrip():
    n, e, d = 3233, 17, 2753
    assert pow(pow(65, d, n), e, n) == 65


def test_sign_verify_message_and_tamper():
    k = rsa.generate_keypair(512)
    s = rsa.sign_message(b"bonjour", k["d"], k["n"])
    assert rsa.verify_message(b"bonjour", s, k["e"], k["n"])
    assert not rsa.verify_message(b"bonjouR", s, k["e"], k["n"])


def test_malleability_of_textbook_rsa():
    n, d = 3233, 2753
    assert (pow(7, d, n) * pow(11, d, n)) % n == pow(77, d, n)
