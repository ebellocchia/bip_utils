## Tezos library

The Tezos library allows to derive the keys of *tz2* and *tz3* addresses in the same way of the [Taquito](https://github.com/ecadlabs/taquito) library.

Taquito, and so the wallets using it to derive these keys from a mnemonic (e.g. Umami), follows BIP-0032 and SLIP-0010 with one exception: if a private key starts with a zero byte, it's serialized differently when deriving a hardened index from it.\
Therefore, the resulting keys and addresses are different from the standard ones in about 1.5% of the cases with the path `m/44'/1729'/0'/0'`, and they are the same in all the others.\
The same applies to the webmavryk library, which is based on Taquito, for *mv2* and *mv3* addresses.

The following classes can be used:

|Address type|Curve|Same as Taquito|Standard|
|---|---|---|---|
|*tz2*/*mv2*|Secp256k1|`TezosTaquitoBip32Secp256k1`|`Bip32Slip10Secp256k1`|
|*tz3*/*mv3*|Nist256p1|`TezosTaquitoBip32Nist256p1`|`Bip32Slip10Nist256p1`|

They are used like all the other BIP-0032 classes (see [BIP-0032](https://github.com/ebellocchia/bip_utils/tree/master/readme/bip32.md)).

*tz1*/*mv1* addresses are not affected, so the [BIP-0044 module](https://github.com/ebellocchia/bip_utils/tree/master/readme/bip44.md) shall be used for them.

**Code example**

    from bip_utils import (
        Bip39SeedGenerator, MvrkAddrEncoder, MvrkAddrPrefixes, TezosTaquitoBip32Nist256p1,
        TezosTaquitoBip32Secp256k1, XtzAddrEncoder, XtzAddrPrefixes
    )

    # Generate seed from mnemonic
    mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    seed_bytes = Bip39SeedGenerator(mnemonic).Generate()

    # Derive the keys and get the tz2 address
    bip32_ctx = TezosTaquitoBip32Secp256k1.FromSeedAndPath(seed_bytes, "m/44'/1729'/0'/0'")
    print(bip32_ctx.PrivateKey().Raw().ToHex())
    print(bip32_ctx.PublicKey().RawCompressed().ToHex())
    print(XtzAddrEncoder.EncodeKey(bip32_ctx.PublicKey().KeyObject(),
                                   prefix=XtzAddrPrefixes.TZ2))

    # Same for the tz3 address
    bip32_ctx = TezosTaquitoBip32Nist256p1.FromSeedAndPath(seed_bytes, "m/44'/1729'/0'/0'")
    print(XtzAddrEncoder.EncodeKey(bip32_ctx.PublicKey().KeyObject(),
                                   prefix=XtzAddrPrefixes.TZ3))

    # Same for a Mavryk address
    bip32_ctx = TezosTaquitoBip32Secp256k1.FromSeedAndPath(seed_bytes, "m/44'/1969'/0'/0'")
    print(MvrkAddrEncoder.EncodeKey(bip32_ctx.PublicKey().KeyObject(),
                                    prefix=MvrkAddrPrefixes.MV2))
