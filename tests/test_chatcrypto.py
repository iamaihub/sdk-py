"""Chat seal tests. v2 needs cryptography>=46; v1 still runs on older releases."""
import pytest

from poh_sdk.chatcrypto import derive_encryption_keypair, is_envelope, seal, unseal

# Frozen ML-KEM-768 key for derive_encryption_keypair("rust-interop"), same pin as the node.
RUST_INTEROP_MLKEM = "t1Z+1RN3WqRkXdZq/Qo5qsl4DBwpR6wDaEE8x5ckiqcdhtFl+HjG1NR0h1kaNSKimpplBceOy2NVfROxD+RUPliUlWc2SwRKwwpjH2hHdFyJZRJ26rwIS8KWaow/dIS+3xaVKgWrKOB97fYksqK+xqYZLMmnN+IqfYO3YGVGvoR5U3WUPayim5lerCi6eCx+/bTAFJTOyAxCHypYGUsckVGc5Ltuk2g5sniAF6sCPmVZx2Aftlqv5zeCC+BcXNaqclI8O/vPngB+kdxwnvfHSXbFoglzGTFd1kO1V5Z+6kZZbHSvxSUIIpy/6LMCf3eZJSqEdLFdf4qIBjSuXOu5laFdcQETSEV3o4UZ/RfDX9micGmOiiVa6EksPlqqxfjNnoYZ5BMP6WGXSopHL6ItEDoSO5VIq2ZVZceDN5Rhehxx3VC99LoFpulrNBC3BAZEUGBKh2Vpz5JQnawEV6qiTxS90soB/ABoiqMSDnMUB0rHkcE5xFRL9ADPQuk1T/yxyLZ/J8wHcCaN7yKpIUSHGtxXxLuBhqsl0UIlMBlUauKe56EIdiO82aVt/xGPTzuKeMqAJHKnIhISMMgcEpMWVcqg9wZ9MOSW7riugIWBzEMP/Mh5dcRQ9qdO2IdJLLAQwfZWFCBgFhAcoMmCMAamecQBqPdZCJw7K9MtckMKOOIrj1x7WEVwRHeGT7YiiLNyuzIBxbANG/NbEzUqttq5cdZjUbmRvTGP0igAA0S1n1ITeIdzSeZAAjfPHwvErLpjsQqqc7u0RZRoCJTN6ROXzvFoAqIOMQcxgsFTapd+gfo8NBpjKwCy3NCaySfGlaK1q6FCq9dZ2tc3kdBAtIu4Kja8ixBBB/JJrTeb+SIJ4maThGUZHvssx7QTFUEmcgGUMEAwTGUY9XtoRjytQXaatXIaDVqA8TfA7fvHL6J0pDJ8LiEEEjVN72mnpZaWk5mp9PITGhcV9+McsJLO+LA4TbSjNhMre0CgVYyPLEaOz6iQFql89IShotpGPWB/xKp9tTPI2Dy1smuOHCDE0pmzZ9MtWolf0SAmOIVKxQBDiNFKTTC5ZyaF4YR7XSN5SNc2TcwStZAgRTcGzfwUOnZbsXgp6ICPmOI2zLqeqMhl6pQqHDlIjlgXSzacpvM5dHyDdLq6ReeECNZmOyBnQovOpDs+GCVVdnOHwLwtzmO8Ibc0R4vO+2t0nzx4HUI1NhkfPaGKN9kgJ2EHY/wi+hxEnRK9uzU7hhaZPmx23HlDV5R7sFSoIIIPXvKak4ET6CMEEfWjwTIejgYymOgZ8WWZQatiGLM/wRw+1oqd6qBA1rpTn8IW4mmnXhMO+sJCAZvKuvNzGhBL0yMSvBd50vRztlK/7/F5Ide1VTSjjEqg8YF77QEnHxxPoLd3WSV2xFZzAeahk/I0nnRxZ8KN/bBpe7RxT0etehIki1lm+5qPsaw1DYWjiTwxaGdkr3JabyrGsnZUissOG1RLrwJ+CMSMESi4txcOyBMJpkUKz5cGnqyGo9JRMYuha4Q9UOUQIgCu2fOf3gXWb6kyidRUCQVm3s+oTG4AqR3btu5RrjIXwr8="


def test_v1_round_trip():
    kp = derive_encryption_keypair("py-secret")
    env = seal(kp["publicKeyB64"], "hello")
    assert env["v"] == 1
    assert is_envelope(env)
    assert unseal(env, kp["privateKeyB64"]) == "hello"


def test_v2_matches_node_pin_and_round_trips():
    kp = derive_encryption_keypair("rust-interop")
    if "mlkemPublicKeyB64" not in kp:
        pytest.skip("cryptography>=46 is required for ML-KEM-768")
    assert kp["publicKeyB64"] == "KEuWmZUz5CWxn2QsMVq2ViPk6AQw5ZpFP7KYwiraiRs="
    assert kp["mlkemPublicKeyB64"] == RUST_INTEROP_MLKEM
    env = seal(kp["publicKeyB64"], "hybrid", kp["mlkemPublicKeyB64"])
    assert env["v"] == 2
    assert unseal(env, kp["privateKeyB64"], kp["mlkemSeedB64"]) == "hybrid"
    with pytest.raises(ValueError):
        unseal(env, kp["privateKeyB64"])
