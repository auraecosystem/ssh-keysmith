from ssh_keysmith.audit import audit_local_keys


def test_audit_empty_directory(tmp_path):
    result = audit_local_keys(tmp_path)
    assert result["directory"] == str(tmp_path)
    assert isinstance(result["findings"], list)
