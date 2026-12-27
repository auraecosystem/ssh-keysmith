from ssh_key_manager import SSHKeyManager

def test_generate_and_list():
    manager = SSHKeyManager(ssh_dir="./test_keys")
    priv, pub = manager.generate_key(name="test_ed25519")
    keys = manager.list_keys()
    assert priv in keys or pub.replace(".pub", "") in keys
