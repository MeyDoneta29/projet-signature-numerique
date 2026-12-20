"""Signature d'un fichier (SHA-256 + RSA-PSS). Responsable : Luce."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils

from src.hashing import sha256_file
from src.keys import load_private_key


def sign_file(file_path: str, priv_path: str, sig_path: str,
              password: str | None = None) -> None:
    """Signe un fichier : empreinte SHA-256, puis signature RSA-PSS.

    La signature est ecrite (en binaire) dans sig_path.
    """
    private_key = load_private_key(priv_path, password)
    digest = bytes.fromhex(sha256_file(file_path))  # etape 1 : on hache le fichier

    signature = private_key.sign(    # etape 2 : on signe l'empreinte
        digest,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        utils.Prehashed(hashes.SHA256()),
    )

    with open(sig_path, "wb") as f:
        f.write(signature)
