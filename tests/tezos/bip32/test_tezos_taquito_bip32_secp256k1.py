# Copyright (c) 2026 Emanuele Bellocchia
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.

# Imports
import binascii

from bip_utils import (
    Bip32KeyIndex,
    Bip32Slip10Secp256k1,
    EllipticCurveTypes,
    MvrkAddrEncoder,
    MvrkAddrPrefixes,
    TezosTaquitoBip32Secp256k1,
    XtzAddrEncoder,
    XtzAddrPrefixes,
)
from bip_utils.bip.bip32.slip10.bip32_slip10_mst_key_generator import Bip32Slip10MstKeyGeneratorConst
from tests.bip.bip32.test_bip32_base import Bip32BaseTests
from tests.bip.bip32.test_bip32_slip10_secp256k1 import TEST_VECT as TEST_VECT_SLIP10
from tests.bip.bip32.test_bip32_slip10_secp256k1 import (
    TEST_VECT_EX_KEY_ERR,
    TEST_VECT_PUBLIC_DER_EX_KEY,
    TEST_VECT_PUBLIC_DER_PUB_KEY,
)


# Seed of the mnemonic "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
TEST_SEED = b"5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"

# Path from the Taquito tests (derive-key-from-mnemonic.spec.ts), verified with Taquito 25.2.0
# The private key of m/44'/1729'/146' starts with a zero byte, so the next ones are different from SLIP-0010
TEST_VECT = [
    {
        "seed": TEST_SEED,
        "curve_type": EllipticCurveTypes.SECP256K1,
        "master": {
            "index": 0,
            "ex_pub": "xpub661MyMwAqRbcFkPHucMnrGNzDwb6teAX1RbKQmqtEF8kK3Z7LZ59qafCjB9eCRLiTVG3uxBxgKvRgbubRhqSKXnGGb1aoaqLrpMBDrVxga8",
            "ex_priv": "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu",
            "pub_key": "03d902f35f560e0470c63313c7369168d9d7df2d49bf295fd9fb7cb109ccee0494",
            "priv_key": "1837c1be8e2995ec11cda2b066151be2cfb48adf9e47b151d46adab3a21cdf67",
            "chain_code": "7923408dadd3c7b56eed15567707ae5e5dca089de972e07f3b860450e2a3b70e",
            "parent_fprint": "00000000",
        },
        "der_paths": [
            # m/44'
            {
                "path": "m/44'",
                "index": Bip32KeyIndex.HardenIndex(44),
                "ex_pub": "xpub68jrRzQopSUSfYDVF7r6KMbite5ge2zei1y94YhzTbJvt9wUC9DXaEPfvmcz7E5XdgQYTvUqehtjSM3Zvc4MadbTzabTNZvWq12kjzkKA3b",
                "ex_priv": "xprv9ukW2Usuz4v9T49296K5xDezLcFCEaGoLo3YGAJNuFmx1McKebuH2S5C5VhaFsBxuChmARtTHRLKnmLjRSL7vGuyDrCaBh7mfdyefDdp5hh",
                "pub_key": "03428a2da3e76291667a67a38ed45468ceb0d156bc8beda6e86fbc4cf295087c2b",
                "priv_key": "cd46049fb82a4fccbd967c5234e61152f4df87d01d1ef833420814c67ee4b7ea",
                "chain_code": "45d3b0e8206db10a08d555317c7e245c5bbd12254ce968f3c79a959d4e6af98a",
                "parent_fprint": "73c5da0a",
            },
            # m/44'/1729'
            {
                "path": "m/44'/1729'",
                "index": Bip32KeyIndex.HardenIndex(1729),
                "ex_pub": "xpub6AmukNpN4yzefT4GEYs55tUsLunj2Kd6K9fGwykKqPzDGs9pc9KkSQTZbxHyF2jUm2GVXa5bCJfAbYyLhJinihYXheoqXexionwuhu9WzJy",
                "ex_priv": "xprv9wnZLsHUEcSMSxyo8XL4ikY8nsxEcruEwvjg9bLiH4TEQ4pg4c1Vtc95kfBVra5fWQX5aAAirSaqHbeURkSTcCnY6FNrTQvdgj5AFbFbjwd",
                "pub_key": "034047d0c80ced06b1fbfe5ed970a9877dccf342ac2e6b387cc3c27fc7fe9eb0ca",
                "priv_key": "2e33f146a64243842e9906ec962ee2c34c6d5860d531af4959d9573d80c1da6d",
                "chain_code": "8fba70aa6c3ffcc128d24aa27e4cb159b8ce1f08a4d4149ada19f1105ed32432",
                "parent_fprint": "88b3582b",
            },
            # m/44'/1729'/146'
            {
                "path": "m/44'/1729'/146'",
                "index": Bip32KeyIndex.HardenIndex(146),
                "ex_pub": "xpub6C4hrdc2pytRYeWfqLTp3sKftWfZidQcucXPHB4xWyc2jX8jF4VX4fCjSFdnfh8LqDdepHJG9ADxmWdJ8fpj26eYPLxJZ98kMSgUXjAgbFg",
                "ex_priv": "xprv9y5MT858zcL8LASCjJvogjNwLUq5KAgmYPbnUnfLxe53rioahXBGWrtFavkdN8kMn9dmhc52QCV9RKSVf1ujM4Zg7jMLwkPVkhkipJzw6Ph",
                "pub_key": "03fb908c6109d95172c50b950a99f5de724dc5cc6bc447b87c8a7184ca6e549b36",
                "priv_key": "00522648c265afeacb55f1b18d9922347cfe3aef682c927c378b34bdb0131ba7",
                "chain_code": "ae9a30d3dd9ece754d023a7a78d851687437eddda0b905b8e36aaeb460e4cd24",
                "parent_fprint": "3825d095",
            },
            # m/44'/1729'/146'/0'
            {
                "path": "m/44'/1729'/146'/0'",
                "index": Bip32KeyIndex.HardenIndex(0),
                "ex_pub": "xpub6EPLxUM38dpEaVtwdPrdrEW4tNN2ugrwWcTFDJ93An6diashXKm66pr9jqxENyMeFbUzki2XkYRqm6VoSJpPomFqZH8nuDuJmiSLN4epqZF",
                "ex_priv": "xprvA1PzYxp9JGFwN1pUXNKdV6ZLLLXYWE969PXeQujRcSZeqnYYynSqZ2XftaodYz557srQ6hnb95Jzj68EVi91PDnMeNZ7yogEcQzZC9B6u4g",
                "pub_key": "027884c9be82b8eaf63e168ef4d7520f7e0d424d758827053836b7240f9708f9de",
                "priv_key": "6900310fadedc8a5bb8310ff73b9420da183643fb2444b88e988e3ed73fc40df",
                "chain_code": "f526882aa45f409aaf6f016f101db628a3a5b254eea7ae766c6869dbeec088f4",
                "parent_fprint": "73f91b34",
            },
            # m/44'/1729'/146'/0'/1
            {
                "path": "m/44'/1729'/146'/0'/1",
                "index": 1,
                "ex_pub": "xpub6H5DS7FQ2VTsDuwzZ48rvJLtfaG4dNoh1r27GhQ2DvyYJ4JWZ2G23ze4dUfGVM2Cbojt8SUHsMjyPTfvCZuXzR538usQ6g59nnUbAsrfzrB",
                "ex_priv": "xprvA45s2biWC7ua1RsXT2brZAQA7YRaDv5qed6WUJzQfbSZRFyN1UwmWCKanB1LDVtaQfN4pTdztK7N3wHtgbHiXmpMJyc8jtDFBVgHGLvKvGU",
                "pub_key": "03e49f0a65c5af3d032b5a87e7755394f2ba83c5f8c90c3d292f2c6d07273247e9",
                "priv_key": "8b1a0e45fe7b091fb291a663ae41acf8722a47525373c92f36f44a8a5eb85fcb",
                "chain_code": "395b47df736e91cb164330e60da7053df985ac741a6fd6dbebf41c40d4f5f98e",
                "parent_fprint": "e199690c",
            },
        ],
    },
]

# Tests for addresses
TEST_VECT_ADDR = [
    # Taquito 25.2.0, private key starting with a zero byte in the path
    {
        "encoder": XtzAddrEncoder,
        "addr_params": {"prefix": XtzAddrPrefixes.TZ2},
        "path": "m/44'/1729'/146'/0'",
        "address": "tz29aU9dN2H1twhvoGvCHVsbzo3VhYaMAbzY",
        "address_slip10": "tz2DEAG7mYjuHKhBcZiVUfWZJ9oT3v9fmgbi",
    },
    {
        "encoder": XtzAddrEncoder,
        "addr_params": {"prefix": XtzAddrPrefixes.TZ2},
        "path": "m/44'/1729'/146'/0'/1",
        "address": "tz2L3DFhWbzfQqSG6s9KQ66WWqH8p685Xe5D",
        "address_slip10": "tz2FGm5izGfEpCzMVMSPFiyxDD3dUdgBDuYH",
    },
    # Taquito 25.2.0, same address of SLIP-0010
    {
        "encoder": XtzAddrEncoder,
        "addr_params": {"prefix": XtzAddrPrefixes.TZ2},
        "path": "m/44'/1729'/0'/0'",
        "address": "tz2V8sWp1WJGnFuWmCpcLVuGknMNWXE95bf4",
        "address_slip10": "tz2V8sWp1WJGnFuWmCpcLVuGknMNWXE95bf4",
    },
    # webmavryk 2.0.1, private key starting with a zero byte in the path
    {
        "encoder": MvrkAddrEncoder,
        "addr_params": {"prefix": MvrkAddrPrefixes.MV2},
        "path": "m/44'/1969'/43'/0'",
        "address": "mv2a3bMpAsSJhX7ffeMMkTo5bkQnULFP8rsd",
        "address_slip10": "mv2TwEn5woM7B5Xsmo3zcBQBhT9eaan2qXLD",
    },
]


#
# Tests
#
class TezosTaquitoBip32Secp256k1Tests(Bip32BaseTests):
    # Tests supported derivation
    def test_supported_derivation(self):
        self.assertTrue(TezosTaquitoBip32Secp256k1.IsPublicDerivationSupported())

    # Run all tests in test vector using FromSeed for construction and ChildKey for derivation
    def test_from_seed_with_child_key(self):
        self._test_from_seed_with_child_key(TezosTaquitoBip32Secp256k1, TEST_VECT)

    # Run all tests in test vector using FromSeed for construction and DerivePath for derivation
    def test_from_seed_with_derive_path(self):
        self._test_from_seed_with_derive_path(TezosTaquitoBip32Secp256k1, TEST_VECT)

    # Run all tests in test vector using FromSeedAndPath for construction
    def test_from_seed_and_path(self):
        self._test_from_seed_and_path(TezosTaquitoBip32Secp256k1, TEST_VECT)

    # Run all tests in test vector using FromExtendedKey for construction
    def test_from_ex_key(self):
        self._test_from_ex_key(TezosTaquitoBip32Secp256k1, TEST_VECT)

    # Run all tests in test vector using FromPrivateKey for construction
    def test_from_priv_key(self):
        self._test_from_priv_key(TezosTaquitoBip32Secp256k1, TEST_VECT)

    # Run all tests in test vector using FromPublicKey for construction
    def test_from_pub_key(self):
        self._test_from_pub_key(TezosTaquitoBip32Secp256k1, TEST_VECT)

    # Test public derivation from extended key
    def test_public_derivation_ex_key(self):
        self._test_public_derivation_ex_key(TezosTaquitoBip32Secp256k1, TEST_VECT_PUBLIC_DER_EX_KEY)

    # Test public derivation from public key
    def test_public_derivation_pub_key(self):
        self._test_public_derivation_pub_key(TezosTaquitoBip32Secp256k1, TEST_VECT_PUBLIC_DER_PUB_KEY)

    # Test elliptic curve
    def test_elliptic_curve(self):
        self._test_elliptic_curve(TezosTaquitoBip32Secp256k1, EllipticCurveTypes.SECP256K1)

    # Test invalid extended key
    def test_invalid_ex_key(self):
        self._test_invalid_ex_key(TezosTaquitoBip32Secp256k1, TEST_VECT_EX_KEY_ERR)

    # Test invalid seed
    def test_invalid_seed(self):
        self._test_invalid_seed(TezosTaquitoBip32Secp256k1, b"\x00" * (Bip32Slip10MstKeyGeneratorConst.SEED_MIN_BYTE_LEN - 1))

    # Test SLIP-0010 derivation retry
    def test_forced_retry_derivation(self):
        self._test_forced_retry_derivation(TezosTaquitoBip32Secp256k1)

    # Test that keys are the same of SLIP-0010 if no private key starts with a zero byte
    def test_same_as_slip10(self):
        self._test_from_seed_with_child_key(TezosTaquitoBip32Secp256k1, TEST_VECT_SLIP10[:1])

    # Test addresses
    def test_addr(self):
        seed_bytes = binascii.unhexlify(TEST_SEED)
        for test in TEST_VECT_ADDR:
            with self.subTest(path=test["path"]):
                bip32_ctx = TezosTaquitoBip32Secp256k1.FromSeedAndPath(seed_bytes, test["path"])
                self.assertEqual(test["address"],
                                 test["encoder"].EncodeKey(bip32_ctx.PublicKey().KeyObject(), **test["addr_params"]))

                bip32_ctx = Bip32Slip10Secp256k1.FromSeedAndPath(seed_bytes, test["path"])
                self.assertEqual(test["address_slip10"],
                                 test["encoder"].EncodeKey(bip32_ctx.PublicKey().KeyObject(), **test["addr_params"]))
