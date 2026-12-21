"""Tests de bout en bout de la CLI : keygen, sign, verify, hash et cas d'erreur."""
from __future__ import annotations

from src.cli import main

# Empreinte SHA-256 officielle de la chaine "abc"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def make_keys(tmp_path, name="cle", password=None):
    """Genere une paire de cles dans tmp_path et renvoie (chemin_prive, chemin_public)."""
    priv = tmp_path / f"{name}_privee.pem"
    pub = tmp_path / f"{name}_publique.pem"
    argv = ["keygen", "--private", str(priv), "--public", str(pub)]
    if password:
        argv += ["--password", password]
    assert main(argv) == 0
    return priv, pub


def make_file(tmp_path, name="contrat.txt", content=b"mon contrat"):
    path = tmp_path / name
    path.write_bytes(content)
    return path


def test_hash_command(tmp_path, capsys):
    fichier = make_file(tmp_path, content=b"abc")
    assert main(["hash", str(fichier)]) == 0
    assert ABC_SHA256 in capsys.readouterr().out


def test_keygen_creates_both_files(tmp_path):
    priv, pub = make_keys(tmp_path)
    assert priv.is_file()
    assert pub.is_file()


def test_sign_then_verify_is_valid(tmp_path, capsys):
    priv, pub = make_keys(tmp_path)
    fichier = make_file(tmp_path)
    assert main(["sign", str(fichier), "-k", str(priv)]) == 0
    assert (tmp_path / "contrat.txt.sig").is_file()
    assert main(["verify", str(fichier), "-k", str(pub)]) == 0
    assert "VALIDE" in capsys.readouterr().out


def test_modified_file_is_invalid(tmp_path, capsys):
    priv, pub = make_keys(tmp_path)
    fichier = make_file(tmp_path)
    main(["sign", str(fichier), "-k", str(priv)])
    fichier.write_bytes(b"mon contrat!")  # un seul octet de plus
    assert main(["verify", str(fichier), "-k", str(pub)]) == 1
    assert "INVALIDE" in capsys.readouterr().err


def test_wrong_public_key_is_invalid(tmp_path, capsys):
    priv, _ = make_keys(tmp_path, "a")
    _, autre_pub = make_keys(tmp_path, "b")
    fichier = make_file(tmp_path)
    main(["sign", str(fichier), "-k", str(priv)])
    assert main(["verify", str(fichier), "-k", str(autre_pub)]) == 1
    assert "INVALIDE" in capsys.readouterr().err


def test_corrupted_signature_is_invalid(tmp_path, capsys):
    priv, pub = make_keys(tmp_path)
    fichier = make_file(tmp_path)
    main(["sign", str(fichier), "-k", str(priv)])
    sig = tmp_path / "contrat.txt.sig"
    data = bytearray(sig.read_bytes())
    data[0] ^= 0xFF  # on inverse les bits du premier octet
    sig.write_bytes(bytes(data))
    assert main(["verify", str(fichier), "-k", str(pub)]) == 1
    assert "INVALIDE" in capsys.readouterr().err


def test_password_protected_key(tmp_path):
    priv, pub = make_keys(tmp_path, password="secret")
    fichier = make_file(tmp_path)
    assert main(["sign", str(fichier), "-k", str(priv), "--password", "secret"]) == 0
    assert main(["verify", str(fichier), "-k", str(pub)]) == 0


def test_large_file(tmp_path):
    priv, pub = make_keys(tmp_path)
    gros = make_file(tmp_path, "gros.bin", b"\x00" * (5 * 1024 * 1024))  # 5 Mo
    assert main(["sign", str(gros), "-k", str(priv)]) == 0
    assert main(["verify", str(gros), "-k", str(pub)]) == 0


def test_sign_missing_file_returns_error(tmp_path, capsys):
    priv, _ = make_keys(tmp_path)
    assert main(["sign", str(tmp_path / "absent.pdf"), "-k", str(priv)]) == 1
    assert "Erreur" in capsys.readouterr().err


def test_verify_missing_signature_returns_error(tmp_path):
    _, pub = make_keys(tmp_path)
    fichier = make_file(tmp_path)  # aucun .sig n'a ete cree
    assert main(["verify", str(fichier), "-k", str(pub)]) == 1


def test_hash_missing_file_returns_error(tmp_path, capsys):
    assert main(["hash", str(tmp_path / "absent.pdf")]) == 1
    assert "Erreur" in capsys.readouterr().err
