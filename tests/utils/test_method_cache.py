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
import copy
import gc
import pickle
import unittest
import weakref

from bip_utils import (
    Bip32Slip10Ed25519,
    Bip32Slip10Secp256k1,
    Bip44,
    Bip44Changes,
    Bip44Coins,
    ElectrumV2Standard,
    Monero,
)
from bip_utils.utils.misc import cached_method
from bip_utils.utils.misc.method_cache import MethodCacheConst


# Generic seed for testing
TEST_SEED = b"\x01" * 32


# Class for testing, it counts the calls to the methods
class CachedClass:
    def __init__(self, val):
        self.val = val
        self.calls_num = 0

    @cached_method
    def NoArgs(self):
        """Docstring."""
        self.calls_num += 1
        return object()

    @cached_method
    def Args(self, first, second=0):
        self.calls_num += 1
        return self.val, first, second

    @cached_method
    def NoneResult(self):
        self.calls_num += 1

    @cached_method
    def Error(self):
        self.calls_num += 1
        raise ValueError("Error")


# Child class that overrides a cached method and calls the base one
class CachedChildClass(CachedClass):
    @cached_method
    def Args(self, first, second=0):
        return ("child", *super().Args(first, second))


#
# Tests
#
class MethodCacheTests(unittest.TestCase):
    # Test that the results are computed once
    def test_same_call(self):
        obj = CachedClass(1)
        self.assertIs(obj.NoArgs(), obj.NoArgs())
        self.assertEqual(1, obj.calls_num)

        self.assertIsNone(obj.NoneResult())
        self.assertIsNone(obj.NoneResult())
        self.assertEqual(2, obj.calls_num)

        self.assertEqual("NoArgs", CachedClass.NoArgs.__name__)
        self.assertEqual("Docstring.", CachedClass.NoArgs.__doc__)

    # Test different arguments
    def test_args(self):
        obj = CachedClass(1)
        for _ in range(2):
            self.assertEqual((1, 2, 0), obj.Args(2))
            self.assertEqual((1, 2, 3), obj.Args(2, 3))
            self.assertEqual((1, 2, 4), obj.Args(2, second=4))
            self.assertEqual((1, 5, 4), obj.Args(first=5, second=4))
        self.assertEqual(4, obj.calls_num)

    # Test that the results are not shared between objects
    def test_different_objects(self):
        obj_1, obj_2 = CachedClass(1), CachedClass(2)
        for _ in range(2):
            self.assertEqual((1, 0, 0), obj_1.Args(0))
            self.assertEqual((2, 0, 0), obj_2.Args(0))

    # Test a child class that calls the cached method of the base class
    def test_child_class(self):
        obj = CachedChildClass(1)
        for _ in range(2):
            self.assertEqual(("child", 1, 2, 3), obj.Args(2, 3))
        self.assertEqual(1, obj.calls_num)

    # Test that exceptions are not cached
    def test_exception(self):
        obj = CachedClass(1)
        self.assertRaises(ValueError, obj.Error)
        self.assertRaises(ValueError, obj.Error)
        self.assertEqual(2, obj.calls_num)

    # Test the maximum number of results
    def test_max_num(self):
        obj = CachedClass(1)
        for i in range(MethodCacheConst.RESULTS_MAX_NUM * 3 + 1):
            self.assertEqual((1, i, 0), obj.Args(i))
            self.assertLessEqual(len(vars(obj)["_cached_results"]), MethodCacheConst.RESULTS_MAX_NUM)

    # Test that private keys are released with the object, without waiting for the garbage collector
    def test_keys_released(self):
        gc.disable()
        try:
            bip44_ctx = Bip44.FromSeed(TEST_SEED, Bip44Coins.BITCOIN).DeriveDefaultPath()
            priv_key = bip44_ctx.PrivateKey()
            priv_key.ToWif()
            priv_key.ToExtended()
            priv_key.PublicKey().ToAddress()
            electrum_v2 = ElectrumV2Standard.FromSeed(TEST_SEED)
            electrum_v2.GetAddress(0, 0)

            obj_refs = [weakref.ref(obj) for obj in (
                bip44_ctx, priv_key, priv_key.Bip32Key(), priv_key.Bip32Key().KeyObject(),
                electrum_v2, electrum_v2.GetPrivateKey(0, 0),
            )]
            self.assertTrue(all(ref() is not None for ref in obj_refs))

            del bip44_ctx, priv_key, electrum_v2
            self.assertTrue(all(ref() is None for ref in obj_refs))
        finally:
            gc.enable()

    # Test that the same objects are returned by the keys classes
    def test_keys(self):
        change_ctx = Bip44.FromSeed(TEST_SEED, Bip44Coins.BITCOIN).Purpose().Coin().Account(0).Change(Bip44Changes.CHAIN_EXT)
        # More objects than the maximum number of results, since it's not shared
        addr_ctxs = [change_ctx.AddressIndex(i) for i in range(MethodCacheConst.RESULTS_MAX_NUM + 10)]
        addrs = [ctx.PublicKey().ToAddress() for ctx in addr_ctxs]
        self.assertEqual(len(addrs), len(set(addrs)))
        for ctx, addr in zip(addr_ctxs, addrs):
            self.assertIs(addr, ctx.PublicKey().ToAddress())

    # Test copying and pickling
    def test_copy_pickle(self):
        for obj in (Bip32Slip10Ed25519.FromSeed(TEST_SEED).PrivateKey(), Monero.FromSeed(TEST_SEED).PrivateSpendKey()):
            pub_key = obj.PublicKey().RawCompressed()
            for new_obj in (copy.copy(obj), copy.deepcopy(obj), pickle.loads(pickle.dumps(obj))):
                self.assertEqual(pub_key.ToBytes(), new_obj.PublicKey().RawCompressed().ToBytes())

        # Secp256k1 objects cannot be pickled
        priv_key = Bip32Slip10Secp256k1.FromSeed(TEST_SEED).PrivateKey()
        self.assertEqual(priv_key.ToExtended(), copy.copy(priv_key).ToExtended())
