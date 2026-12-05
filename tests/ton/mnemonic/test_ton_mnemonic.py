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
import re
import unittest

from bip_utils import (
    TonLanguages,
    TonMnemonic,
    TonMnemonicGenerator,
    TonMnemonicValidator,
    TonSeedGenerator,
    TonSeedTypes,
    TonWordsNum,
)


# Verified with ton-crypto wallet: https://github.com/ton-org/ton-crypto
TEST_VECT = [
    {
        "mnemonic": "ask fossil tragic dune session prize own bundle element shift pony trouble hamster topple mammal estate strike impulse post moment club hard step lamp",
        "passphrase": "",
        "seed_hd": b"1ebeff074cfc42d61e4819f48f86d4a8740c90acd5b515884a2ea58187fe16aa227ab03764349e7942136354c060f2074ed8dceeee45cfdabf0205cf476fb9fc",
        "seed_priv": b"ef1c1bce29e7497157699b1b5365d69f02b30a567f9cc0ab74962c9a466106698909a23c6c00ea8426c40562c21868314496bfe10622a6016333efea30d51562",
        "lang": TonLanguages.ENGLISH,
    },
    {
        "mnemonic": "polar regular twist rose satisfy dove allow prepare frown appear neck ready entry island win turkey consider social muffin door rough maze impact online",
        "passphrase": "",
        "seed_hd": b"fd26ff9457cfbe32f353a76ece6dd81894663ba9b403f29a17d1e836643269d2781b7c76f775c8dea90905d3673551046b46d01aa9a5f255d8d4729cae58aa7c",
        "seed_priv": b"f5c79f584790dd71bb0517c2d25a7106120bda1a50e77cbf50676b922bbef2501b22306bc64d6ce02734ec86368430c83390976d63e1553417efe68f87cd0470",
        "lang": TonLanguages.ENGLISH,
    },
    {
        "mnemonic": "cube note entry boost security canyon near focus oxygen brain depart goose differ invite van galaxy logic slogan garden innocent nerve alert immune alert",
        "passphrase": "test",
        "seed_hd": b"a1067b8bbf5e7ac4b742b1a8c56a58679024c90c292227b167f6f9a057b02e04ca1ffc0a6cdeed49a3c5cb68d0bf5ff98adcf653041e28f8f903cd3625d675d0",
        "seed_priv": b"c906ba27f54421d6145fbe026e44e2502324d8b2824362688d771bc9b2c57a041fac07dc65c4e73a0a5b1753541f0f3d248ec6a9a443f23ea34e34e15ff50bd5",
        "lang": TonLanguages.ENGLISH,
    },
    {
        "mnemonic": "retreat slim repair prevent blame brick net hello resist welcome wheat banner atom cluster current run divide coast use blame mango absent truly captain",
        "passphrase": "test",
        "seed_hd": b"3c7b890418e2c53ab448cad96f7b7c8d37911fedb7547f2e2a9256b88f4d6b518b3d5609239c29b6ac012dfa4ed565d27d8a03e55c4bfa27f1497412d66a47e3",
        "seed_priv": b"08d0acbf2d2320729e54945d456de03d689f152f3791ac120dcff1b6973c1070f0aab7d670c5d57fc412e67963f6ef9553e19460b4babc4edd59008c417666b4",
        "lang": TonLanguages.ENGLISH,
    },
]

# Tests for invalid mnemonics
TEST_VECT_MNEMONIC_INVALID = [
    # Wrong length
    {
        "mnemonic": "ask fossil tragic dune session prize own bundle element shift pony trouble hamster topple mammal estate strike impulse post moment club hard step",
        "exception": ValueError,
    },
    {
        "mnemonic": "ask fossil tragic dune session prize own bundle element shift pony trouble hamster topple mammal estate strike impulse post moment club hard step lamp step",
        "exception": ValueError,
    },
    # Not existent word
    {
        "mnemonic": "ask fossil tragic dune session prize own bundle element shift pony trouble hamster topple mammal estate strike impulse post moment club hard step notexistent",
        "exception": ValueError,
    },
]


#
# Tests
#
class TonMnemonicTests(unittest.TestCase):
    # Run all tests in test vector
    def test_vector(self):
        for test in TEST_VECT:
            lang = test["lang"]
            mnemonic = test["mnemonic"]
            passphrase = test["passphrase"]

            # Test mnemonic validator (language specified)
            mnemonic_validator = TonMnemonicValidator(lang)
            self.assertTrue(mnemonic_validator.IsValid(mnemonic, passphrase))
            mnemonic_validator.Validate(mnemonic, passphrase)
            # Test mnemonic validator (automatic language detection)
            mnemonic_validator = TonMnemonicValidator()
            self.assertTrue(mnemonic_validator.IsValid(mnemonic, passphrase))
            mnemonic_validator.Validate(mnemonic, passphrase)

            # Test seed generator
            seed_hd = TonSeedGenerator(mnemonic, passphrase, lang).Generate(TonSeedTypes.HD_KEY)
            self.assertEqual(test["seed_hd"], binascii.hexlify(seed_hd))

            seed_priv = TonSeedGenerator(mnemonic, passphrase, lang).Generate(TonSeedTypes.PRIVATE_KEY)
            self.assertEqual(test["seed_priv"], binascii.hexlify(seed_priv))

            seed_priv = TonSeedGenerator(mnemonic, passphrase, lang).Generate()
            self.assertEqual(test["seed_priv"], binascii.hexlify(seed_priv))

    # Test that the seed does not depend on case or extra whitespaces (ton-crypto lower cases the words)
    def test_normalization(self):
        for test in TEST_VECT:
            mnemonic = "  " + test["mnemonic"].upper().replace(" ", "\n  ")
            self.assertTrue(TonMnemonicValidator(test["lang"]).IsValid(mnemonic, test["passphrase"]))

            seed_priv = TonSeedGenerator(mnemonic, test["passphrase"], test["lang"]).Generate()
            self.assertEqual(test["seed_priv"], binascii.hexlify(seed_priv))

            seed_hd = TonSeedGenerator(mnemonic, test["passphrase"], test["lang"]).Generate(TonSeedTypes.HD_KEY)
            self.assertEqual(test["seed_hd"], binascii.hexlify(seed_hd))

    # Test mnemonic generator
    def test_generator(self):
        for lang in TonLanguages:
            for words_num in TonWordsNum:
                for passphrase in ["", "test"]:
                    mnemonic = TonMnemonicGenerator(lang).FromWordsNumber(words_num, passphrase)

                    self.assertTrue(isinstance(mnemonic, TonMnemonic))
                    self.assertEqual(words_num, mnemonic.WordsCount())
                    self.assertTrue(TonMnemonicValidator(lang).IsValid(mnemonic, passphrase))

                    self.assertRaises(ValueError, TonMnemonicGenerator(lang).FromWordsNumber, words_num - 1)
                    self.assertRaises(ValueError, TonMnemonicGenerator(lang).FromWordsNumber, words_num + 1)

    # Test validation of a mnemonic with/without a passphrase
    def test_passphrase_validation(self):
        mnemonic = TonMnemonicGenerator().FromWordsNumber(TonWordsNum.WORDS_NUM_24)
        self.assertFalse(TonMnemonicValidator().IsValid(mnemonic, "test"))
        self.assertRaises(ValueError, TonSeedGenerator, mnemonic, "test")

        mnemonic = TonMnemonicGenerator().FromWordsNumber(TonWordsNum.WORDS_NUM_24, "test")
        self.assertFalse(TonMnemonicValidator().IsValid(mnemonic))
        self.assertRaises(ValueError, TonSeedGenerator, mnemonic)

        # A passphrase mnemonic shall not be valid with a different passphrase
        mnemonic = TEST_VECT[2]["mnemonic"]
        self.assertFalse(TonMnemonicValidator().IsValid(mnemonic, "wrong"))
        self.assertRaises(ValueError, TonSeedGenerator, mnemonic, "wrong")

    # Tests invalid mnemonic
    def test_invalid_mnemonic(self):
        for test in TEST_VECT_MNEMONIC_INVALID:
            lang = test["lang"] if "lang" in test else TonLanguages.ENGLISH

            self.assertFalse(TonMnemonicValidator(lang).IsValid(test["mnemonic"]))
            self.assertRaises(test["exception"], TonMnemonicValidator(lang).Validate, test["mnemonic"])
            with self.assertRaises(test["exception"]) as ctx:
                TonSeedGenerator(test["mnemonic"], "", lang)
            # The mnemonic words shall not be in the exception message, nor in a chained exception
            self.assertIsNone(ctx.exception.__cause__)
            self.assertIsNone(ctx.exception.__context__)
            ex_words = re.findall(r"\w+", str(ctx.exception))
            for word in test["mnemonic"].split(" "):
                self.assertNotIn(word, ex_words)

    # Tests invalid parameters
    def test_invalid_params(self):
        self.assertRaises(TypeError, TonMnemonicGenerator, 0)
        self.assertRaises(TypeError, TonMnemonicValidator, 0)
        self.assertRaises(TypeError, TonSeedGenerator, "", "", 0)

        mnemonic = TonMnemonicGenerator().FromWordsNumber(TonWordsNum.WORDS_NUM_24)
        self.assertRaises(TypeError, TonSeedGenerator(mnemonic).Generate, 0)
