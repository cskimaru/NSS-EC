"""Fast correctness checks of the NSS-EC library. Run: python -m pytest unit_tests -q"""
import hashlib, itertools, json, os, secrets

import pytest
from cryptography.exceptions import InvalidTag

from nssec import pipeline as P
from nssec.stats import describe
from nssec.storage import MemoryStore, NSSClient, RecoveryError


@pytest.fixture
def client():
    name = secrets.token_hex(4)
    return NSSClient([MemoryStore(f"{name}/csp{i}") for i in range(3)])


@pytest.mark.parametrize("n", [0, 1, 5, 6, 7, 1000, 2**20 + 3])
def test_roundtrip_all_sizes(n):
    data = os.urandom(n)
    e = P.encode(data)
    idx = list(range(P.RS_N))
    assert P.decode(e.shards, idx, e.shard_nonces, e.shamir_shares, e.padding, e.file_mac) == data


def test_placement_rule():
    for c in range(3):
        assert P.key_bundle_target(c) == (c + 1) % 3
        for j in P.shards_of(c):
            assert P.csp_of_shard(j) == c
            assert P.key_owner(j) != c                      # nobody holds keys for its own shards
            assert j in P.shards_of(P.key_bundle_target(P.key_owner(j)))


def test_shamir_threshold():
    key = os.urandom(32)
    shares = P.shamir_split_key(key)
    for pair in itertools.combinations(shares, 2):
        assert P.shamir_reconstruct_key(list(pair)) == key
    for s in shares:
        assert P.shamir_reconstruct_key([s]) != key


def test_rs_threshold():
    data = os.urandom(6000)
    shards, pad = P.rs_encode(data)
    for combo in itertools.combinations(range(9), 6):
        assert P.rs_decode([shards[j] for j in combo], list(combo), pad) == data
    with pytest.raises(ValueError):
        P.rs_decode(shards[:5], list(range(5)), pad)


def test_no_plaintext_hash_stored(client):
    data = os.urandom(10000)
    e = P.encode(data)
    client.upload("f", e)
    sha = hashlib.sha256(data).hexdigest()
    for st in client.stores:
        for k in st.list_sizes("f/"):
            assert sha.encode() not in st.get(k)
    assert "file_mac" in client.read_share("f", 0) and "hash" not in client.read_share("f", 0)


def test_mac_detects_wrong_data():
    e = P.encode(b"abc" * 100)
    assert P.file_mac(e.master_key, b"abc" * 100) == e.file_mac
    assert P.file_mac(e.master_key, b"abd" * 100) != e.file_mac


def test_robust_download_flags_and_recovers(client):
    data = os.urandom(50000)
    client.upload("f", P.encode(data))
    st, k = client.stores[1], client.shard_key("f", 4)
    b = bytearray(st.get(k)); b[-1] ^= 1; st.put(k, bytes(b))
    r = client.download("f")
    assert r.data == data and r.bad_shards == [4]


def test_corrupt_share_is_routed_around(client):
    data = os.urandom(5000)
    client.upload("f", P.encode(data))
    m = client.read_share("f", 0); m["y"] += 1
    client.stores[0].put(client.share_key("f", 0), json.dumps(m).encode())
    r = client.download("f")
    assert r.data == data and 0 not in r.share_pair


def test_two_offline_is_reported_not_corrupted(client):
    client.upload("f", P.encode(os.urandom(5000)))
    with pytest.raises(RecoveryError):
        client.download("f", available=[2])


def test_rekey_blocks_old_shares(client):
    data = os.urandom(5000)
    client.upload("f", P.encode(data))
    rk = client.rekey("f")
    old = P.shamir_reconstruct_key(rk["old_shares"][:2])
    with pytest.raises(InvalidTag):
        P.decrypt_shard(*client.read_shard("f", 0), old, 0)
    r = client.download("f")
    assert r.data == data and r.version == 2


def test_regenerate_lost_provider(client):
    data = os.urandom(5000)
    e = P.encode(data)
    client.upload("f", e)
    repl = MemoryStore(secrets.token_hex(4))
    client.regenerate("f", 2, repl)
    new = NSSClient([client.stores[0], client.stores[1], repl])
    assert new.download("f", available=[0, 2]).data == data
    assert new.download("f", available=[1, 2]).data == data
    assert (new.read_share("f", 2)["x"], new.read_share("f", 2)["y"]) == e.shamir_shares[2]


def test_chunked_roundtrip(client):
    data = os.urandom(3 * 1024 * 1024 + 5)
    client.upload_chunked("c", data, chunk_size_mb=1)
    assert client.download_chunked("c") == data


def test_describe():
    d = describe([1, 2, 3, 4, 100])
    assert d["n"] == 5 and d["median"] == 3 and d["outliers_1_5iqr"] == 1
    assert d["ci95_low"] < d["mean"] < d["ci95_high"]


def test_s3_store_roundtrip():
    """The boto3 S3 path, against moto's in-process S3."""
    moto = pytest.importorskip("moto")
    from nssec.storage import S3Store
    with moto.mock_aws():
        stores = [S3Store(f"c{i}", "https://s3.amazonaws.com", f"bucket-{i}", "k", "s") for i in range(3)]
        for s in stores:
            s.ensure()
        cl = NSSClient(stores)
        data = os.urandom(300_000)
        cl.upload("T/x", P.encode(data))
        assert cl.download("T/x").data == data
        assert cl.download("T/x", available=[0, 2]).data == data
        cl.delete("T/x")
        assert cl.is_empty("T/")
