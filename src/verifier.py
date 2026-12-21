"""Verification d'une signature (SHA-256 + RSA-PSS). Responsable : Luce."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils

from src.hashing import sha256_file
from src.keys import load_public_key


def verify_file(file_path: str, sig_path: str, pub_path: str) -> tuple[bool, str]:
    """Verifie la signature d'un fichier.

    Retourne (True, message) si la signature est valide,
    (False, cause) sinon.
    """
    try:
        public_key = load_public_key(pub_path)
    except FileNotFoundError:
        return False, f"Cle publique introuvable : {pub_path}"
    except ValueError:
        return False, "Cle publique illisible (format PEM invalide)."

    try:
        with open(sig_path, "rb") as f:
            signature = f.read()
    except FileNotFoundError:
        return False, f"Fichier de signature introuvable : {sig_path}"

    try:
        digest = bytes.fromhex(sha256_file(file_path))  # on recalcule l'empreinte
    except FileNotFoundError:
        return False, f"Fichier a verifier introuvable : {file_path}"

    try:
        public_key.verify(
            signature,
            digest,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            utils.Prehashed(hashes.SHA256()),
        )
    except InvalidSignature:
        return False, ("INVALIDE : le fichier a ete modifie, la cle publique "
                       "ne correspond pas, ou la signature est corrompue.")
    return True, "VALIDE : le fichier est intact et la signature correspond a la cle publique."
