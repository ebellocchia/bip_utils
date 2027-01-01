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

"""Module for getting BIP49 coins configuration."""

# Imports
import warnings
from types import MappingProxyType
from typing import FrozenSet, Mapping

from bip_utils.bip.conf.bip49.bip49_coins import Bip49Coins
from bip_utils.bip.conf.bip49.bip49_conf import Bip49Conf
from bip_utils.bip.conf.common import BipCoinConf, BipCoins


class Bip49ConfGetterConst:
    """Class container for BIP49 configuration getter constants."""

    # Map from Bip49Coins to configuration classes
    COIN_TO_CONF: Mapping[BipCoins, BipCoinConf] = MappingProxyType({
        Bip49Coins.BITCOIN: Bip49Conf.BitcoinMainNet,
        Bip49Coins.BITCOIN_REGTEST: Bip49Conf.BitcoinRegTest,
        Bip49Coins.BITCOIN_TESTNET: Bip49Conf.BitcoinTestNet,
        Bip49Coins.BITCOIN_CASH: Bip49Conf.BitcoinCashMainNet,
        Bip49Coins.BITCOIN_CASH_TESTNET: Bip49Conf.BitcoinCashTestNet,
        Bip49Coins.BITCOIN_CASH_SLP: Bip49Conf.BitcoinCashSlpMainNet,
        Bip49Coins.BITCOIN_CASH_SLP_TESTNET: Bip49Conf.BitcoinCashSlpTestNet,
        Bip49Coins.BITCOIN_SV: Bip49Conf.BitcoinSvMainNet,
        Bip49Coins.BITCOIN_SV_TESTNET: Bip49Conf.BitcoinSvTestNet,
        Bip49Coins.DASH: Bip49Conf.DashMainNet,
        Bip49Coins.DASH_TESTNET: Bip49Conf.DashTestNet,
        Bip49Coins.DIGIBYTE: Bip49Conf.DigibyteMainNet,
        Bip49Coins.DOGECOIN: Bip49Conf.DogecoinMainNet,
        Bip49Coins.DOGECOIN_TESTNET: Bip49Conf.DogecoinTestNet,
        Bip49Coins.ECASH: Bip49Conf.EcashMainNet,
        Bip49Coins.ECASH_TESTNET: Bip49Conf.EcashTestNet,
        Bip49Coins.LITECOIN: Bip49Conf.LitecoinMainNet,
        Bip49Coins.LITECOIN_TESTNET: Bip49Conf.LitecoinTestNet,
        Bip49Coins.MAZACOIN: Bip49Conf.MazacoinMainNet,
        Bip49Coins.MAZACOIN_TESTNET: Bip49Conf.MazacoinTestNet,
        Bip49Coins.ZCASH: Bip49Conf.ZcashMainNet,
        Bip49Coins.ZCASH_TESTNET: Bip49Conf.ZcashTestNet,
    })

    # These coins don't support SegWit, so BIP49 (P2SH-P2WPKH) addresses are not safe for them
    # (see https://github.com/ebellocchia/bip_utils/issues/117)
    COIN_TO_CONF_BIP49_WARN: FrozenSet[BipCoins] = frozenset({
        Bip49Coins.BITCOIN_CASH,
        Bip49Coins.BITCOIN_CASH_TESTNET,
        Bip49Coins.BITCOIN_CASH_SLP,
        Bip49Coins.BITCOIN_CASH_SLP_TESTNET,
        Bip49Coins.BITCOIN_SV,
        Bip49Coins.BITCOIN_SV_TESTNET,
        Bip49Coins.DASH,
        Bip49Coins.DASH_TESTNET,
        Bip49Coins.DOGECOIN,
        Bip49Coins.DOGECOIN_TESTNET,
        Bip49Coins.ECASH,
        Bip49Coins.ECASH_TESTNET,
        Bip49Coins.ZCASH,
        Bip49Coins.ZCASH_TESTNET,
    })


class Bip49ConfGetter:
    """
    BIP49 configuration getter class.
    It allows to get the BIP49 configuration of a specific coin.
    """

    @staticmethod
    def GetConfig(coin_type: BipCoins) -> BipCoinConf:
        """
        Get coin configuration.
        A FutureWarning is issued for COIN_TO_CONF_BIP49_WARN coins (i.e. coins without SegWit support).

        Args:
            coin_type (BipCoins): Coin type

        Returns:
            BipCoinConf: Coin configuration

        Raises:
            TypeError: If coin type is not of a Bip49Coins enumerative
        """
        if not isinstance(coin_type, Bip49Coins):
            raise TypeError("Coin type is not an enumerative of Bip49Coins")
        if coin_type in Bip49ConfGetterConst.COIN_TO_CONF_BIP49_WARN:
            warnings.warn(
                f"BIP-0049 for {coin_type.name} should not be used. "
                "The coin does not support SegWit, so the generated addresses are not safe for receiving funds.",
                FutureWarning,
                # Point to the caller of Bip49 construction methods (e.g. Bip49.FromSeed)
                stacklevel=3,
            )
        return Bip49ConfGetterConst.COIN_TO_CONF[coin_type]
