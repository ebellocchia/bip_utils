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

"""Module for Tezos BIP32 keys derivation based on nist256p1 curve compatible with Taquito."""

# Imports
from typing import Type

from typing_extensions import override

from bip_utils.bip.bip32 import Bip32Slip10Nist256p1, IBip32KeyDerivator
from bip_utils.tezos.bip32.tezos_taquito_key_derivator import TezosTaquitoKeyDerivator


class TezosTaquitoBip32Nist256p1(Bip32Slip10Nist256p1):
    """
    Tezos BIP32 nist256p1 class compatible with Taquito.
    It allows master keys generation and keys derivation for tz3 addresses like the Taquito library
    (and for mv3 addresses like the webmavryk library, which is based on it).
    The keys are different from Bip32Slip10Nist256p1 only if a hardened index is derived from a private key
    starting with a zero byte.
    """

    @override
    @staticmethod
    def _KeyDerivator() -> Type[IBip32KeyDerivator]:
        """
        Return the key derivator class.

        Returns:
            IBip32KeyDerivator class: Key derivator class
        """
        return TezosTaquitoKeyDerivator
