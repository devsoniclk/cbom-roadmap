from cbom_roadmap.core import inventory_summary


def test_only_cryptographic_assets_are_counted():
    cbom = {"components": [
        {"type": "cryptographic-asset", "name": "AES-256"},
        {"type": "cryptographic-asset", "name": "RSA-2048"},
        {"type": "library", "name": "openssl"},
    ]}
    summary = inventory_summary(cbom)
    assert sum(summary.values()) == 2


def test_a_symmetric_asset_is_ok_and_an_rsa_asset_is_quantum_vulnerable():
    cbom = {"components": [
        {"type": "cryptographic-asset", "name": "AES-256"},
        {"type": "cryptographic-asset", "name": "AES-128"},
        {"type": "cryptographic-asset", "name": "RSA-2048"},
    ]}
    summary = inventory_summary(cbom)
    assert summary["ok"] == 2
    assert summary["quantum-vulnerable"] == 1
