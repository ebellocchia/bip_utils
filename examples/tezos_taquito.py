"""
Example of Tezos keys derivation like the Taquito library.

Taquito derives the keys of tz2 and tz3 addresses slightly differently from BIP32 if a private key in the path starts
with a zero byte (about 1.5% of the mnemonics).
The TezosTaquitoBip32 classes always result in the same addresses of Taquito, and so of the wallets using it.
"""

from bip_utils import (
    Bip39MnemonicGenerator,
    Bip39SeedGenerator,
    Bip39WordsNum,
    Bip44,
    Bip44Coins,
    TezosTaquitoBip32Nist256p1,
    TezosTaquitoBip32Secp256k1,
    XtzAddrEncoder,
    XtzAddrPrefixes,
)


# Default derivation path of Taquito
TAQUITO_DEF_PATH = "m/44'/1729'/0'/0'"

# Generate random mnemonic
mnemonic = Bip39MnemonicGenerator().FromWordsNumber(Bip39WordsNum.WORDS_NUM_24)
print(f"Mnemonic string: {mnemonic}")
# Generate seed from mnemonic
seed_bytes = Bip39SeedGenerator(mnemonic).Generate()

# tz1 address (ed25519), Taquito follows the standard derivation so Bip44 can be used
bip44_ctx = Bip44.FromSeed(seed_bytes, Bip44Coins.TEZOS).DeriveDefaultPath()
print(f"tz1 address: {bip44_ctx.PublicKey().ToAddress()}")

# tz2 address (secp256k1)
bip32_ctx = TezosTaquitoBip32Secp256k1.FromSeedAndPath(seed_bytes, TAQUITO_DEF_PATH)
tz2_addr = XtzAddrEncoder.EncodeKey(bip32_ctx.PublicKey().KeyObject(), prefix=XtzAddrPrefixes.TZ2)
print(f"tz2 private key: {bip32_ctx.PrivateKey().Raw().ToHex()}")
print(f"tz2 address: {tz2_addr}")

# tz3 address (nist256p1)
bip32_ctx = TezosTaquitoBip32Nist256p1.FromSeedAndPath(seed_bytes, TAQUITO_DEF_PATH)
tz3_addr = XtzAddrEncoder.EncodeKey(bip32_ctx.PublicKey().KeyObject(), prefix=XtzAddrPrefixes.TZ3)
print(f"tz3 private key: {bip32_ctx.PrivateKey().Raw().ToHex()}")
print(f"tz3 address: {tz3_addr}")
