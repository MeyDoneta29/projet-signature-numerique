"""RSA pedagogique : pour expliquer les maths. NON SECURISE, ne pas utiliser en vrai.
Responsable : Luce.
"""
import hashlib
import secrets


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Euclide etendu : retourne (g, x, y) avec a*x + b*y = g = pgcd(a, b)."""
    x0, y0, x1, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def modinv(a: int, m: int) -> int:
    """Inverse de a modulo m (d = e^-1 mod phi)."""
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("Pas d'inverse : a et m ne sont pas premiers entre eux.")
    return x % m


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Test de primalite de Miller-Rabin."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Genere un nombre premier de `bits` bits."""
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 512) -> dict:
    """Genere une cle RSA pedagogique : retourne n, e, d, p, q."""
    e = 65537
    while True:
        p, q = generate_prime(bits // 2), generate_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if egcd(e, phi)[0] == 1:
            break
    return {"n": p * q, "e": e, "d": modinv(e, phi), "p": p, "q": q}


def digest_int(message: bytes) -> int:
    """Empreinte SHA-256 du message, vue comme un grand entier."""
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def sign_message(message: bytes, d: int, n: int) -> int:
    """Signature 'textbook' : s = h^d mod n (h = SHA-256 du message)."""
    h = digest_int(message)
    if h >= n:
        raise ValueError("n trop petit pour signer une empreinte SHA-256 (utilisez 512 bits ou plus).")
    return pow(h, d, n)


def verify_message(message: bytes, s: int, e: int, n: int) -> bool:
    """Verification : s^e mod n doit etre egal a h."""
    return pow(s, e, n) == digest_int(message)


def demo_small_example() -> None:
    """Exemple a la main : p=61, q=53 (n=3233, e=17, d=2753)."""
    p, q, e = 61, 53, 17
    n, phi = p * q, (p - 1) * (q - 1)
    d = modinv(e, phi)
    h = 65  # "empreinte" d'exemple
    s = pow(h, d, n)
    print(f"p={p}, q={q}, n={n}, phi={phi}, e={e}, d={d}")
    print(f"Empreinte h={h}  ->  signature s = h^d mod n = {s}")
    print(f"Verification : s^e mod n = {pow(s, e, n)}  (doit valoir {h})")


def demo_malleability() -> None:
    """Faiblesse du RSA 'textbook' : sig(m1) * sig(m2) = sig(m1 * m2) mod n."""
    n, e, d = 3233, 17, 2753
    m1, m2 = 7, 11
    s1, s2 = pow(m1, d, n), pow(m2, d, n)
    forged = (s1 * s2) % n
    print(f"s1={s1}, s2={s2}, s1*s2 mod n = {forged}")
    print(f"Signature valide de {m1 * m2} ? {forged == pow(m1 * m2, d, n)}")
    print("=> signature valide fabriquee sans la cle privee, a partir de 2 signatures existantes : d'ou le padding PSS.")


if __name__ == "__main__":
    demo_small_example()
    print()
    demo_malleability()
