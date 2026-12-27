import pytest
from ssh_keysmith.manager import SSHKeyManager
from ssh_keysmith.errors import KeyAlreadyExistsError, InvalidKeyNameError, KeyNotFoundError


def test_generate_list_fingerprint_and_validate(tmp_path):
    manager = SSHKeyManager(tmp_path / ".ssh")
    private, public = manager.generate_key("unit_test")
    assert private in manager.list_keys()
    assert manager.validate_key(public) == "ed25519"
    assert manager.fingerprint(public).startswith("SHA256:")
    assert (tmp_path / ".ssh" / "unit_test").stat().st_mode & 0o777 == 0o600


def test_refuses_overwrite(tmp_path):
    manager = SSHKeyManager(tmp_path)
    manager.generate_key("same")
    with pytest.raises(KeyAlreadyExistsError):
        manager.generate_key("same")


@pytest.mark.parametrize("name", ["../escape", "/tmp/key", "a/b", "..", ""])
def test_rejects_unsafe_names(tmp_path, name):
    manager = SSHKeyManager(tmp_path)
    with pytest.raises(InvalidKeyNameError):
        manager.generate_key(name)


def test_delete_requires_existing_key(tmp_path):
    manager = SSHKeyManager(tmp_path)
    with pytest.raises(KeyNotFoundError):
        manager.delete_key("missing")


def test_rsa_generation(tmp_path):
    manager = SSHKeyManager(tmp_path)
    _, public = manager.generate_key("rsa_test", "rsa")
    assert manager.validate_key(public) == "rsa"


def test_encrypted_private_key_requires_correct_passphrase(tmp_path):
    from cryptography.hazmat.primitives import serialization
    manager = SSHKeyManager(tmp_path)
    private, public = manager.generate_key("encrypted", passphrase="correct horse battery staple")
    data = (tmp_path / "encrypted").read_bytes()
    loaded = serialization.load_pem_private_key(data, password=b"correct horse battery staple")
    assert loaded is not None
    with pytest.raises(ValueError):
        serialization.load_pem_private_key(data, password=b"wrong")
