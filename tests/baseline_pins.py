"""Pinned release inputs for local rollback and guest tests."""
import hashlib
import json

RELEASES = {
    # Git commit, steer-crypto axis, SHA-256 of concatenated ngtcp2 patches.
    "v2.7.0": ("c635ca338fc07961d298f702c57d61bad4a58e23", "2.2",
               "243ba3ee39404fd483494849a619410acd9656d6050eafddd2c3c35cc68b707c"),
    "v2.7.1": ("1510164aa0fcd1c9319c8d98608c44f8f37fbce7", "3.0",
               "ba65c1717d2f4d58255e76e144602f362545fb07017dfda9dd647f6b93a4cddb"),
    # 2.7.2 вернула ось 2.3 и серию ngtcp2 1.25.0-2; патчи те же, что в 2.7.1.
    "v2.7.2": ("fc4a70fd3df6b5ec03916c0b3f0b078fab38ae40", "2.3",
               "ba65c1717d2f4d58255e76e144602f362545fb07017dfda9dd647f6b93a4cddb"),
}


def verified_tag(directory):
    meta = json.loads((directory / 'baseline.json').read_bytes())
    tag = meta['tag']
    if tag not in RELEASES or meta['commit'] != RELEASES[tag][0]:
        raise ValueError('unknown baseline release')
    if hashlib.sha256((directory / 'rollback.tar').read_bytes()).hexdigest() != meta['rollback']:
        raise ValueError('unexpected rollback digest')
    return tag
