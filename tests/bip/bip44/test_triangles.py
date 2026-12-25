"""TRI7 public BIP39 receiving-address fixtures; never fund these addresses."""

import unittest

from bip_utils import (
    Base58Decoder,
    Bip32Slip10Secp256k1,
    Bip39SeedGenerator,
    Bip44,
    Bip44Changes,
    Bip44Coins,
    P2PKHAddrEncoder,
)


MNEMONIC = "abandon " * 11 + "about"
CURRENT = (
    (0, "", "TWrw4PfBWQkanfBfEVrAhLkhjyJaMQLNE6"),
    (1, "", "TBJZfB8YUHdo1iXSa1TRtoycL8rHAmiUPk"),
    (2, "25th word", "TVV38ypCEuAZVcvbE3WFMgKcqdUxAzSnVr"),
)
LEGACY = (
    (0, "", "TDrHzzu8pwHh1i4p2UwCFcQi3ktsBXpDDy"),
    (1, "", "TTnL9domAvoj5jbEdFdWegx3J9GpguXeKs"),
    (2, "25th word", "TSp4ApzLKoZ3SdHCHT6nTL6WP4Nhxdnpds"),
)


class TrianglesTests(unittest.TestCase):
    """Match the independent TRI7 wallet fixtures."""

    def test_current_addresses(self):
        """Test addresses derived with the registered coin type."""
        for index, passphrase, expected in CURRENT:
            with self.subTest(index=index):
                seed = Bip39SeedGenerator(MNEMONIC).Generate(passphrase)
                root = Bip44.FromSeed(seed, Bip44Coins.TRIANGLES)
                self.assertEqual(root.CoinConf().CoinIndex(), 2223)
                derived = root.Purpose().Coin().Account(0)
                derived = derived.Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
                self.assertEqual(derived.PublicKey().ToAddress(), expected)

    def test_legacy_explicit_derivation_only(self):
        """Test legacy addresses derived with an explicit path."""
        # 2222 is allocated to Coinweb, not TRI. Do not register it.
        for index, passphrase, expected in LEGACY:
            with self.subTest(index=index):
                seed = Bip39SeedGenerator(MNEMONIC).Generate(passphrase)
                derived = Bip32Slip10Secp256k1.FromSeedAndPath(
                    seed, f"m/44'/2222'/0'/0/{index}"
                )
                self.assertEqual(
                    P2PKHAddrEncoder.EncodeKey(derived.PublicKey().RawCompressed().ToBytes(),
                                              net_ver=b"\x41"),
                    expected,
                )

    def test_serialization_prefixes(self):
        """Test address, WIF and extended key prefixes."""
        seed = Bip39SeedGenerator(MNEMONIC).Generate()
        root = Bip44.FromSeed(seed, Bip44Coins.TRIANGLES)
        derived = root.DeriveDefaultPath()
        self.assertEqual(derived.PublicKey().ToAddress(), CURRENT[0][2])
        payload = Base58Decoder.CheckDecode(derived.PrivateKey().ToWif())
        self.assertEqual(len(payload), 34)
        self.assertEqual(payload[0], 0xc1)
        self.assertEqual(payload[-1], 1)
        public_payload = Base58Decoder.CheckDecode(derived.PublicKey().ToExtended())
        self.assertEqual(public_payload[:4], bytes.fromhex("0488b21e"))

    def test_public_key_only(self):
        """Test construction from a public key only."""
        public_key = bytes.fromhex(
            "03a6212cad0d8dd17792309c23668ba37aceaf38bbe7e4e6f67e0f4dfeb18579a1"
        )
        public = Bip44.FromPublicKey(public_key, Bip44Coins.TRIANGLES)
        self.assertEqual(public.PublicKey().ToAddress(), CURRENT[0][2])
        self.assertTrue(public.IsPublicOnly())
