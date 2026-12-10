from superclaw.harness.acp_client import ACPHarnessAdapter


def test_droid_default_auth_method_only_when_key_env_set(monkeypatch):
    monkeypatch.delenv("SUPERCLAW_ACP_AUTH_METHOD", raising=False)
    adapter = ACPHarnessAdapter({"agent": "droid"})
    try:
        adapter.auth_methods = ["device-pairing", "factory-api-key"]
        monkeypatch.setenv("FACTORY_API_KEY", "fk-secret")
        assert adapter._choose_auth_method() == "factory-api-key"
        monkeypatch.delenv("FACTORY_API_KEY")
        assert adapter._choose_auth_method() is None
    finally:
        adapter.cleanup_workspace()
