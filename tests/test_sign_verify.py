import pytest

from src.keys import generate_keypair
from src.signer import sign_file
from src.verifier import verify_file


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    d = tmp_path_factory.mktemp("keys")
    priv, pub = str(d / "priv.pem"), str(d / "pub.pem")
    generate_keypair(priv, pub)
    return priv, pub


@pytest.fixture
def document(tmp_path):
    f = tmp_path / "contrat.txt"
    f.write_bytes(b"Contrat de test : montant 1000 XOF\n" * 100)
    return f


def test_sign_and_verify_valid(keys, document, tmp_path):
    priv, pub = keys
    sig = str(tmp_path / "contrat.sig")
    sign_file(str(document), priv, sig)
    ok, msg = verify_file(str(document), sig, pub)
    assert ok, msg
    assert msg.startswith("VALIDE")


def test_modified_file_is_invalid(keys, document, tmp_path):
    priv, pub = keys
    sig = str(tmp_path / "contrat.sig")
    sign_file(str(document), priv, sig)
    data = bytearray(document.read_bytes())
    data[0] ^= 0x01  # on change un seul bit
    document.write_bytes(bytes(data))
    ok, msg = verify_file(str(document), sig, pub)
    assert not ok
    assert msg.startswith("INVALIDE")


def test_wrong_public_key_is_invalid(keys, document, tmp_path):
    priv, _ = keys
    other_priv, other_pub = str(tmp_path / "o_priv.pem"), str(tmp_path / "o_pub.pem")
    generate_keypair(other_priv, other_pub)
    sig = str(tmp_path / "contrat.sig")
    sign_file(str(document), priv, sig)
    ok, _ = verify_file(str(document), sig, other_pub)
    assert not ok


def test_corrupted_signature_is_invalid(keys, document, tmp_path):
    priv, pub = keys
    sig = tmp_path / "contrat.sig"
    sign_file(str(document), priv, str(sig))
    raw = bytearray(sig.read_bytes())
    raw[10] ^= 0xFF
    sig.write_bytes(bytes(raw))
    ok, _ = verify_file(str(document), str(sig), pub)
    assert not ok


def test_missing_files_give_clear_message(keys, document, tmp_path):
    _, pub = keys
    ok, msg = verify_file(str(document), str(tmp_path / "absent.sig"), pub)
    assert not ok and "introuvable" in msg
    ok, msg = verify_file(str(tmp_path / "absent.txt"), str(tmp_path / "absent.sig"), pub)
    assert not ok


def test_password_protected_private_key(document, tmp_path):
    priv, pub = str(tmp_path / "p.pem"), str(tmp_path / "pub.pem")
    generate_keypair(priv, pub, password="secret123")
    sig = str(tmp_path / "contrat.sig")
    sign_file(str(document), priv, sig, password="secret123")
    ok, _ = verify_file(str(document), sig, pub)
    assert ok
    with pytest.raises(TypeError):
        sign_file(str(document), priv, sig)  # sans mot de passe : refuse


def test_small_key_is_refused(tmp_path):
    with pytest.raises(ValueError):
        generate_keypair(str(tmp_path / "a.pem"), str(tmp_path / "b.pem"), bits=1024)
