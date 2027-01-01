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
from bip_utils import XtzAddr, XtzAddrDecoder, XtzAddrEncoder, XtzAddrPrefixes
from tests.addr.test_addr_base import AddrBaseTests
from tests.addr.test_addr_const import (
    TEST_ED25519_ADDR_INVALID_KEY_TYPES,
    TEST_NIST256P1_ADDR_INVALID_KEY_TYPES,
    TEST_SECP256K1_ADDR_INVALID_KEY_TYPES,
)
from tests.ecc.test_ecc import (
    TEST_VECT_ED25519_PUB_KEY_INVALID,
    TEST_VECT_NIST256P1_PUB_KEY_INVALID,
    TEST_VECT_SECP256K1_PUB_KEY_INVALID,
    Ed25519PublicKey,
    Nist256p1PublicKey,
    Secp256k1PublicKey,
)


# Some random public keys
TEST_VECT = [
    {
        "pub_key": b"00c984cd868dae74bc8879ed6079c53cfb328e0bc095a1d587c26c4d79bdb4f354",
        "address_dec": b"6e305f9f45dee7923733ecdfd31abd949c045ec3",
        "address_params": {
            "prefix": XtzAddrPrefixes.TZ1,
        },
        "address": "tz1VgeyGiyNEA2JfqJH4utRqox9fkN2uwhbp",
    },
    {
        "pub_key": b"00ade94377eb07a7f406937c4b0e1aa6e64f78ba0e9faa3fbe43386a5a20f79804",
        "address_dec": b"b1b571e3849857bc8624ab77af0f20c86e2e1037",
        "address_params": {
            "prefix": XtzAddrPrefixes.TZ1,
        },
        "address": "tz1bqff5qsRZ3ix1Er6XXs8uUKYuzvRyVa8p",
    },
    {
        "pub_key": b"003dad9044f1eec4b981fbdb8f0a3128c62d6f64dde84220a0c5aba12711224f45",
        "address_dec": b"96b068eeb0f66d11b7baaaa4abd20ea84c429167",
        "address_params": {
            "prefix": XtzAddrPrefixes.TZ1,
        },
        "address": "tz1ZNoP4tpSAHs1iLbobCvhF8t9DDaoCTzR8",
    },
    {
        "pub_key": b"2ae8dfda6cfa73f759a84a328c0f1003541adf647e2d85f6c8c8f42f7045e217",
        "address_dec": b"b8925de806f0010e74ffd70695e2d3e50d6110fa",
        "address_params": {
            "prefix": XtzAddrPrefixes.TZ1,
        },
        "address": "tz1cTxNAJ2NvkeyjpZKp4WpeqqkRPYX7HgGY",
    },
    {
        "pub_key": b"804e68f00f2a25fe4abc55022757de59604c874f91cc0fb60da580ad4481992f",
        "address_dec": b"1e31ade32e8045b4d611ae777a0bb87b521236b4",
        "address_params": {
            "prefix": XtzAddrPrefixes.TZ1,
        },
        "address": "tz1NPgUeafMfD7VZbsKkzoJiR8pRynViiTE3",
    },
]

# Public keys and addresses of Tezos main net bakers
TEST_VECT_SECP256K1 = [
    {
        "pub_key": b"03df5c30211ca0f6a799fa326d26662ea798858c2cbf5468b6b447869310feccbb",
        "address_dec": b"4b7c404fd4fbcf931cde0a8971caf76f53c8e5c0",
        "address_params": {
            "prefix": XtzAddrPrefixes.TZ2,
        },
        "address": "tz2FCNBrERXtaTtNX6iimR1UJ5JSDxvdHM93",
    },
    {
        "pub_key": b"0355a899ea82c80e4e378d50f6cf71689d8c6cc3977e95a5bf3a69036b5781ddde",
        "address_dec": b"21bb8156a8d032ccf28ab94fe18fe9408196b190",
        "address_params": {
            "prefix": XtzAddrPrefixes.TZ2,
        },
        "address": "tz2BPbakwgRGwtnjdouvCiQFBdKeSiiYL9E5",
    },
]

# Public keys and addresses of Tezos main net bakers
TEST_VECT_NIST256P1 = [
    {
        "pub_key": b"02de449ce8ebe181fa51fc76e723bdd315500bb2bd429fcc8da60a714fb0bc44e4",
        "address_dec": b"a37912bedda9f9ebd9073feeb242ef71fbf496b8",
        "address_params": {
            "prefix": XtzAddrPrefixes.TZ3,
        },
        "address": "tz3bEQoFCZEEfZMskefZ8q8e4eiHH1pssRax",
    },
    {
        "pub_key": b"03650884b5454f55b064e9a21f315b91f37ef769ff51fcd0d2d12a86206a7eab55",
        "address_dec": b"c30b0820b85c78bff5bbbc2ffdfd6e6450b693b4",
        "address_params": {
            "prefix": XtzAddrPrefixes.TZ3,
        },
        "address": "tz3e7LbZvUtoXhpUD1yb6wuFodZpfYRb9nWJ",
    },
]

# Tests for decoding with invalid strings
TEST_VECT_DEC_INVALID = [
    # Invalid prefix
    "tz2Cbgh5VwSAmk5uk2XpZzmLRXhQ9KV6uExk",
    # Invalid checksum
    "tz1PvUiruN1oqzT3TrUyuMo5sxSPdRzgQKk2",
    # Invalid encoding
    "tz1PvUiruN1oqzT3TrUyuMo5sxSPdS0e3kSq",
    # Invalid lengths
    "Cn68Z22gs5gPejzt14wjig8TUFfNXvu8dSb",
    "4xSdJ6eLyZEBLy5wsYoj9b6ahbtGgKQaBvjrGy",
]


#
# Tests
#
class XtzAddrTests(AddrBaseTests):
    # Test encode key
    def test_encode_key(self):
        self._test_encode_key(XtzAddrEncoder, Ed25519PublicKey, TEST_VECT)
        self._test_encode_key(XtzAddrEncoder, Secp256k1PublicKey, TEST_VECT_SECP256K1)
        self._test_encode_key(XtzAddrEncoder, Nist256p1PublicKey, TEST_VECT_NIST256P1)

    # Test decode address
    def test_decode_addr(self):
        self._test_decode_addr(XtzAddrDecoder, TEST_VECT)
        self._test_decode_addr(XtzAddrDecoder, TEST_VECT_SECP256K1)
        self._test_decode_addr(XtzAddrDecoder, TEST_VECT_NIST256P1)

    # Test invalid decoding
    def test_invalid_dec(self):
        self._test_invalid_dec(
            XtzAddrDecoder,
            {
                "prefix": XtzAddrPrefixes.TZ1,
            },
            TEST_VECT_DEC_INVALID)

    # Test invalid keys
    def test_invalid_keys(self):
        self._test_invalid_keys(
            XtzAddrEncoder,
            {
                "prefix": XtzAddrPrefixes.TZ1,
            },
            TEST_ED25519_ADDR_INVALID_KEY_TYPES,
            TEST_VECT_ED25519_PUB_KEY_INVALID
        )
        self._test_invalid_keys(
            XtzAddrEncoder,
            {
                "prefix": XtzAddrPrefixes.TZ2,
            },
            TEST_SECP256K1_ADDR_INVALID_KEY_TYPES,
            TEST_VECT_SECP256K1_PUB_KEY_INVALID
        )
        self._test_invalid_keys(
            XtzAddrEncoder,
            {
                "prefix": XtzAddrPrefixes.TZ3,
            },
            TEST_NIST256P1_ADDR_INVALID_KEY_TYPES,
            TEST_VECT_NIST256P1_PUB_KEY_INVALID
        )

    # Test invalid parameters
    def test_invalid_params(self):
        self._test_invalid_params_dec(
            XtzAddrDecoder,
            {"prefix": 0},
            TypeError
        )
        self._test_invalid_params_enc(
            XtzAddrEncoder,
            {"prefix": 0},
            TypeError
        )

    # Test old address class
    def test_old_addr_cls(self):
        self.assertTrue(XtzAddr is XtzAddrEncoder)
