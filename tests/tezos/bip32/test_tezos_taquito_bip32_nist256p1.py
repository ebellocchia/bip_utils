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
    Bip32Slip10Nist256p1,
    EllipticCurveTypes,
    MvrkAddrEncoder,
    MvrkAddrPrefixes,
    TezosTaquitoBip32Nist256p1,
    XtzAddrEncoder,
    XtzAddrPrefixes,
)
from bip_utils.bip.bip32.slip10.bip32_slip10_mst_key_generator import Bip32Slip10MstKeyGeneratorConst
from tests.bip.bip32.test_bip32_base import Bip32BaseTests
from tests.bip.bip32.test_bip32_slip10_nist256p1 import TEST_VECT as TEST_VECT_SLIP10
from tests.bip.bip32.test_bip32_slip10_nist256p1 import TEST_VECT_PUBLIC_DER_EX_KEY, TEST_VECT_PUBLIC_DER_PUB_KEY
from tests.bip.bip32.test_bip32_slip10_secp256k1 import TEST_VECT_EX_KEY_ERR


# Seed of the mnemonic "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
TEST_SEED = b"5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"

# Path from the Taquito tests (derive-key-from-mnemonic.spec.ts), verified with Taquito 25.2.0
# The private key of m/44'/1729'/152' starts with a zero byte, so the next ones are different from SLIP-0010
TEST_VECT = [
    {
        "seed": TEST_SEED,
        "curve_type": EllipticCurveTypes.NIST256P1,
        "master": {
            "index": 0,
            "ex_pub": "xpub661MyMwAqRbcGXj7U98bPN6HQF9MyZPPypRutW8Wcha7z4hNZF7Yvrm4Vc6eAqTjum5EPbsX7JUpidAAESamuuSov11iSzA42Q2busdtcyw",
            "ex_priv": "xprv9s21ZrQH143K43eeN7bb2E9YrDJsa6fYcbWK67iu4N397GNE1hoJP4SaeLz1g4QzPEokQD7XmzWszVPDB7zDmyrtwrHFPYxHasf2GmhCJE5",
            "pub_key": "029983a77b155ed3b3b9e1ddd223bd5aa073834c8f61113b2f1b883aaa70971b5f",
            "priv_key": "8e78e451bfb137afc6ab230725d621f0880801989328d970073288856d7ab996",
            "chain_code": "c7a888c4c670406e7aaeb6e86555ce0c4e738a337f9a9bc239f6d7e475110a4e",
            "parent_fprint": "00000000",
        },
        "der_paths": [
            # m/44'
            {
                "path": "m/44'",
                "index": Bip32KeyIndex.HardenIndex(44),
                "ex_pub": "xpub69Cmm3NQEy1USHVytgwc2bZqpsYFhW1hxGRZotCxXVc3FNb6iUauisSHg86XhLNJw2AXywki9kZdi2RHf5DLkrSvHW58GoMipyQAhnJP7U4",
                "ex_priv": "xprv9vDRMXqWQbTBDoRWnfQbfTd7GqhmJ3Hrb3Vy1VoLyA54NaFxAwGfB57opqJ2cTCnk7QpVAvfgtga8NegUsBwh485DHiDkLjTkqAhkPNMVAP",
                "pub_key": "0304bbf5101ec4df5aa58fdedbc0fde463c310e1e21d257adccb54133bf63116ef",
                "priv_key": "1b761ae5ff4ba386d92ede850bb64a992f139c98a48c78c827c4404081f5f9e3",
                "chain_code": "f802549117bac9e1424d2d936c4c30a681736417d9ade0b8b4c3a80313b64ddd",
                "parent_fprint": "b2eb04fd",
            },
            # m/44'/1729'
            {
                "path": "m/44'/1729'",
                "index": Bip32KeyIndex.HardenIndex(1729),
                "ex_pub": "xpub6AzeJivpSBsHgBDMN4MTcmJSXXkB2WainmLMovUW1NK3yo6fjhP6X85Abpcj5R1RYcqvDNTZBuAg4yobRABv17qV9Lf534tg7pcdcVrcWgz",
                "ex_priv": "xprv9x1HuDPvbpJzTh8tG2pTFdMhyVugd3rsRYQm1Y4tT2n56zmXCA4qyKkgkYaCrXM3MtgJxUz2sh5XzC4bNKNLcqEwSsMHnRtzTSXLxBFEfZ5",
                "pub_key": "032746e506df5b68d9caae309ee7233dd906277048d39d77e10d15337d9693617c",
                "priv_key": "a1dded2ef5ac4bdfe56d82066c1f2a1cb039abf5fa2b5f269d2a565d83122a7b",
                "chain_code": "f58b2c90f55ce7e9027a23554eec8b1c9f0d08e7240f1d7b23d7ad336efc0516",
                "parent_fprint": "a691fac6",
            },
            # m/44'/1729'/152'
            {
                "path": "m/44'/1729'/152'",
                "index": Bip32KeyIndex.HardenIndex(152),
                "ex_pub": "xpub6CT1VuHhvQbt1usGDrZv2UMsPQiy7XGgPFsKyQR1vH4Po9pTfgTyQhf3UfyVipXE6unWkdu8ur6fEVgraL3Nt1CTNdThaAEkwNeuTM4UAZB",
                "ex_priv": "xprv9yTf6Pkp633aoRno7q2ufLR8qNtUi4Yq22wjB21QMwXQvMVK899iruLZdNwRKsPx11JwitJHpwUV6z8oyT1CfzDfZGzQFDDioLU5L8iTetq",
                "pub_key": "0308333daabf7607a5ae4dbb802e71f00a84d0b081694d52d6c0675922a78a4f78",
                "priv_key": "001ae856cbf0accbb146b39b2c3e8fbc8a436c57b3d506013c733770f098c899",
                "chain_code": "9601a8c2a10a5308d6a8f681907b6cd85c046e1a4471b2845177522899cbaf27",
                "parent_fprint": "6c77813d",
            },
            # m/44'/1729'/152'/0'
            {
                "path": "m/44'/1729'/152'/0'",
                "index": Bip32KeyIndex.HardenIndex(0),
                "ex_pub": "xpub6EZSjPS55n2EXVPEWqHnuP3uDbsnf3CYLagMUYpdyt1CbhczPmV3bMRPtV5TSjjaB6Y6HjAb7c6p9hK5ffkF47yH3V5mrxwu73egveQ8siN",
                "ex_priv": "xprvA1a6KsuBFQTwK1JmQoknYF7Afa3JFaUgyMkkgAR2RYUDiuHqrEAo3Z6v3E644PQ58RBQQq5T3upkgyDQPaDUae5r8ni9zcqJrepWkeeGpqi",
                "pub_key": "02d797f36e02d796453ba6f1823c1073a75d208d588ee8cdb8f3b074e5d7e7e887",
                "priv_key": "dcf58a78332addaed77ac412c945d399d3e3342bbfe40a269b47e9eb69c3daac",
                "chain_code": "2f2c32506352f83d7b7fb45f95db0e3903e6d5f92823fd3398cf059e8a19fe76",
                "parent_fprint": "8ba9e772",
            },
            # m/44'/1729'/152'/0'/1
            {
                "path": "m/44'/1729'/152'/0'/1",
                "index": 1,
                "ex_pub": "xpub6FTPZumCLs7Su38MDfuoFTb3Xf1179ynAJoY9ZU783R8RZaKsQPZpd4YuR6xjcZyEZewF87NGTTACjtvw7rBedytjLdXeHseF4mbMiuSzPu",
                "ex_priv": "xprvA2U3AQEJWVZ9gZ3t7eNntKeJydAWhhFvo5swMB4VZht9YmFBKs5KGpk54A93MgQiBKGSPsWwMAXV2THK2Wg5xKrFUNBuYnsdMephBCivbcd",
                "pub_key": "023b406c9f585c51e8138db589d6ef421f5f60f47f86de372e39ba7d0db6c02ccd",
                "priv_key": "43fbfbb65cb166a3643fba0dcba969d893792f80a0bd1ce54b37584335271e11",
                "chain_code": "bc51c9f8991ce7d00db0ff070e5faed7fd81acfd4c455d69b48d0c12f3899030",
                "parent_fprint": "058337d7",
            },
        ],
    },
]

# Tests for addresses
TEST_VECT_ADDR = [
    # Taquito 25.2.0, private key starting with a zero byte in the path
    {
        "encoder": XtzAddrEncoder,
        "addr_params": {"prefix": XtzAddrPrefixes.TZ3},
        "path": "m/44'/1729'/152'/0'",
        "address": "tz3iQVCtgakqm4UATCQn4v8pZPr9R2YKU34D",
        "address_slip10": "tz3Xn11YfrnUjDht7qVRWkTETo2Xw9aRy5VH",
    },
    {
        "encoder": XtzAddrEncoder,
        "addr_params": {"prefix": XtzAddrPrefixes.TZ3},
        "path": "m/44'/1729'/152'/0'/1",
        "address": "tz3iexHDkwHFm8PuRy6APQenEQfebEWm26E2",
        "address_slip10": "tz3Yo7aXkEHMabCjT3ipp792pWa7Z24SMrQE",
    },
    # Taquito 25.2.0, same address of SLIP-0010
    {
        "encoder": XtzAddrEncoder,
        "addr_params": {"prefix": XtzAddrPrefixes.TZ3},
        "path": "m/44'/1729'/0'/0'",
        "address": "tz3Z2ieN3G57rFR8G24pnL2u4FPisJhHxVrt",
        "address_slip10": "tz3Z2ieN3G57rFR8G24pnL2u4FPisJhHxVrt",
    },
    # webmavryk 2.0.1, private key starting with a zero byte in the path
    {
        "encoder": MvrkAddrEncoder,
        "addr_params": {"prefix": MvrkAddrPrefixes.MV3},
        "path": "m/44'/1969'/425'/0'",
        "address": "mv3Cc14VifQsprLmp2tHhEcsFjBKQAzYJRS3",
        "address_slip10": "mv3C1EuNH8gmc49XoRuEDugFmEJrit3Qkqhv",
    },
]


#
# Tests
#
class TezosTaquitoBip32Nist256p1Tests(Bip32BaseTests):
    # Tests supported derivation
    def test_supported_derivation(self):
        self.assertTrue(TezosTaquitoBip32Nist256p1.IsPublicDerivationSupported())

    # Run all tests in test vector using FromSeed for construction and ChildKey for derivation
    def test_from_seed_with_child_key(self):
        self._test_from_seed_with_child_key(TezosTaquitoBip32Nist256p1, TEST_VECT)

    # Run all tests in test vector using FromSeed for construction and DerivePath for derivation
    def test_from_seed_with_derive_path(self):
        self._test_from_seed_with_derive_path(TezosTaquitoBip32Nist256p1, TEST_VECT)

    # Run all tests in test vector using FromSeedAndPath for construction
    def test_from_seed_and_path(self):
        self._test_from_seed_and_path(TezosTaquitoBip32Nist256p1, TEST_VECT)

    # Run all tests in test vector using FromExtendedKey for construction
    def test_from_ex_key(self):
        self._test_from_ex_key(TezosTaquitoBip32Nist256p1, TEST_VECT)

    # Run all tests in test vector using FromPrivateKey for construction
    def test_from_priv_key(self):
        self._test_from_priv_key(TezosTaquitoBip32Nist256p1, TEST_VECT)

    # Run all tests in test vector using FromPublicKey for construction
    def test_from_pub_key(self):
        self._test_from_pub_key(TezosTaquitoBip32Nist256p1, TEST_VECT)

    # Test public derivation from extended key
    def test_public_derivation_ex_key(self):
        self._test_public_derivation_ex_key(TezosTaquitoBip32Nist256p1, TEST_VECT_PUBLIC_DER_EX_KEY)

    # Test public derivation from public key
    def test_public_derivation_pub_key(self):
        self._test_public_derivation_pub_key(TezosTaquitoBip32Nist256p1, TEST_VECT_PUBLIC_DER_PUB_KEY)

    # Test elliptic curve
    def test_elliptic_curve(self):
        self._test_elliptic_curve(TezosTaquitoBip32Nist256p1, EllipticCurveTypes.NIST256P1)

    # Test invalid extended key
    def test_invalid_ex_key(self):
        self._test_invalid_ex_key(TezosTaquitoBip32Nist256p1, TEST_VECT_EX_KEY_ERR)

    # Test invalid seed
    def test_invalid_seed(self):
        self._test_invalid_seed(TezosTaquitoBip32Nist256p1, b"\x00" * (Bip32Slip10MstKeyGeneratorConst.SEED_MIN_BYTE_LEN - 1))

    # Test SLIP-0010 derivation retry
    def test_forced_retry_derivation(self):
        self._test_forced_retry_derivation(TezosTaquitoBip32Nist256p1)

    # Test that keys are the same of SLIP-0010 if no private key starts with a zero byte
    def test_same_as_slip10(self):
        self._test_from_seed_with_child_key(TezosTaquitoBip32Nist256p1, TEST_VECT_SLIP10[:1])

    # Test addresses
    def test_addr(self):
        seed_bytes = binascii.unhexlify(TEST_SEED)
        for test in TEST_VECT_ADDR:
            with self.subTest(path=test["path"]):
                bip32_ctx = TezosTaquitoBip32Nist256p1.FromSeedAndPath(seed_bytes, test["path"])
                self.assertEqual(test["address"],
                                 test["encoder"].EncodeKey(bip32_ctx.PublicKey().KeyObject(), **test["addr_params"]))

                bip32_ctx = Bip32Slip10Nist256p1.FromSeedAndPath(seed_bytes, test["path"])
                self.assertEqual(test["address_slip10"],
                                 test["encoder"].EncodeKey(bip32_ctx.PublicKey().KeyObject(), **test["addr_params"]))
