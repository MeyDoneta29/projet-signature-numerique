def test_cryptography_is_installed():
    import cryptography
    assert cryptography.__version__