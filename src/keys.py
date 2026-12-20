"""Generation et chargement des cles RSA au format PEM. Responsable : Luce."""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_keypair(priv_path: str, pub_path: str, bits: int = 2048,
                     password: str | None = None) -> None:
    """Genere une paire de cles RSA et les ecrit en PEM.

    La cle privee peut etre protegee par un mot de passe (chiffrement PEM).
    """
    if bits < 2048:
        raise ValueError("Taille de cle trop petite : minimum 2048 bits.")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)

    if password:
        encryption = serialization.BestAvailableEncryption(password.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()

    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        ))

    with open(pub_path, "wb") as f:
        f.write(private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))


def load_private_key(path: str, password: str | None = None):
    """Charge une cle privee PEM (avec mot de passe si elle est protegee)."""
    with open(path, "rb") as f:
        data = f.read()
    pwd = password.encode("utf-8") if password else None
    return serialization.load_pem_private_key(data, password=pwd)


def load_public_key(path: str):
    """Charge une cle publique PEM."""
    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_public_key(data)
