# 2.15.0

- Fix `XtzAddrEncoder` and `MvrkAddrEncoder` using the ed25519 curve for all the prefixes: `TZ2`/`MV2` now require secp256k1 public keys and `TZ3`/`MV3` nist256p1 public keys.
  **Breaking:** ed25519 public keys are now rejected with these prefixes (`TypeError` for key objects, `ValueError` for bytes). They were encoded to addresses whose funds cannot be spent. `TZ1` and `MV1` are not affected.
- Fix DigiByte WIF and P2SH net versions not matching DigiByte Core (`0x80` instead of `0x9e` for WIF, `0x3f` instead of `0x16` for P2SH).
  **Breaking:** DigiByte WIFs exported by previous versions are no longer decoded with the DigiByte configuration.
  To decode or encode them, pass the old net version `b"\x9e"` to `WifDecoder.Decode` or `WifEncoder.Encode`. Keys and addresses are not affected.
- Fix TON mnemonics with passphrase not matching `ton-crypto`.
  `TonMnemonicValidator` (and so `TonSeedGenerator`) accepted a passphrase mnemonic with any passphrase, and `TonMnemonicGenerator` generated passphrase mnemonics that `ton-crypto` rejects.
  Now they perform the same checks of `ton-crypto` (`mnemonicValidate`/`mnemonicNew`).
  **Breaking:** most mnemonics generated with a passphrase by versions 2.11.0 to 2.14.1 are no longer valid, so `TonSeedGenerator` raises `ValueError` for them.
  Since they are not valid in `ton-crypto` either, use version 2.14.1 to derive the keys from them and move any funds to a new wallet.
  Mnemonics without passphrase are not affected.
- Add support for DigiByte for BIP-0049 and BIP-0084 (`Bip49Coins.DIGIBYTE`, `Bip84Coins.DIGIBYTE`).
- Add support for Mazacoin for BIP-0044, BIP-0049 and BIP-0084 (`Bip44Coins.MAZACOIN`, `Bip49Coins.MAZACOIN`, `Bip84Coins.MAZACOIN` and the related test nets).
- Add `TezosTaquitoBip32Secp256k1` and `TezosTaquitoBip32Nist256p1` to derive the keys of Tezos *tz2*/*tz3* addresses (and Mavryk *mv2*/*mv3*) like the Taquito library, which is different from BIP-0032 when a private key starts with a zero byte.
- Fix `P2WPKHAddrDecoder` accepting P2WSH addresses (i.e. 32-byte witness programs), which were decoded to 32 bytes instead of being rejected with `ValueError`.
- Fix `SplToken` raising `ValueError` for token mints that are PDAs (e.g. Wormhole wrapped tokens), since they are not valid ed25519 public keys.
- Fix `XlmAddrEncoder` and `XlmAddrDecoder` validating Stellar secret seeds (`XlmAddrTypes.PRIV_KEY`) as public keys, so about half of them were rejected with `ValueError`.
  `XlmAddrEncoder` now accepts `Ed25519PrivateKey` objects for `XlmAddrTypes.PRIV_KEY`, and raises `TypeError` for public key objects (they were encoded to a string that is not the secret seed of the account).
- Fix private keys being kept in memory after deleting the objects containing them, because of the `lru_cache` shared by all the objects of a class.
  The results are now cached inside each object, so they are released together with it. This also makes the cache effective when using a lot of objects.
- Fix `CardanoByronLegacy`, `ElectrumV2Standard` and `ElectrumV2Segwit` raising `TypeError` for `Bip32KeyIndex` objects, and `CardanoByronLegacy` rejecting integers that are already hardened.
- Fix `Substrate.FromPublicKey` and `Substrate.FromPrivateKey` raising `AssertionError` for keys that are `None` (now `SubstrateKeyError`) and for public keys of a wrong type, e.g. strings (now `TypeError`).
- Fix `SS58Decoder` accepting strings with a reserved first byte (128..255), which were decoded to a format and data bytes that encode to a different string.
- Fix `SS58Decoder` raising `IndexError` instead of `ValueError` for strings too short to contain the format.
- Fix `Base58XmrDecoder` accepting blocks whose value doesn't fit into the block size, which were decoded to the same bytes of the valid block (and so accepted by `XmrAddrDecoder` as the same address).
- Fix `AdaByronAddrDecoder` raising `TypeError` instead of `ValueError` for addresses with unexpected CBOR item types.
- Fix `FilSecp256k1AddrDecoder` raising `IndexError` instead of `ValueError` for addresses with nothing after the prefix.
- Fix `Bech32Decoder` rejecting strings with an empty data part (e.g. the BIP-0173 test vector `A12UEL5L`), which are valid and produced by `Bech32Encoder`.
- Fix `AlgorandMnemonicDecoder` accepting mnemonics with nonzero padding bits in the last entropy word, which were decoded to the same entropy of the valid mnemonic (rejected by the official Algorand SDKs).
- Fix `NanoAddrDecoder` rejecting addresses with the legacy `xrb_` prefix, which are still valid (`NanoAddrEncoder` keeps using the `nano_` prefix).
- Fix `Bip32PathParser` and `SubstratePath` handling of path elements with numeric characters that are not ASCII digits (e.g. `²`, `٣`).
  `Bip32PathParser` raised `ValueError` instead of `Bip32PathError` or accepted them as numbers, now it always raises `Bip32PathError`.
  `SubstratePath` raised `ValueError` or encoded them as integers, now they are encoded as strings like *polkadot.js* and *sp-core* (different chain code for elements with non-ASCII decimal digits).
- Fix `Bip32PathParser` accepting hardened path elements whose index is already hardened (e.g. `2147483648'`), which were silently parsed as a different index (e.g. `0'`).
- Fix `MoneroMnemonicDecoder` accepting mnemonics whose word triples encode a value that doesn't fit into 4 bytes, which were decoded to entropy with an invalid length.
- Fix `MoneroPolyseedMnemonicDecoder` accepting mnemonics with the reserved feature bit set (rejected by the reference *polyseed* implementation).
- Fix `XmrIntegratedAddrDecoder` accepting addresses without a payment ID, which were decoded without checking the expected payment ID.
- Fix `TonSeedGenerator` generating a seed different from `ton-crypto` for mnemonics with upper case letters or extra whitespaces.
  The mnemonic was validated after normalization, but the seed was computed from the string as it was given.

# 2.14.1

- Update dependencies for Python 3.14.
  Since *coincurve* has no release for Python 3.14 yet, [coincurve-fork](https://pypi.org/project/coincurve-fork/) is used instead for Python 3.14 (same `coincurve` import name).
  The dependency will be switched back to *coincurve* once version 22.0.0 is released.

# 2.14.0

- Add support for BIP-0085 deterministic entropy (`Bip85` class), including the BIP85-DRNG-SHAKE256 generator (`Bip85Drng` class).
  All the BIP-0085 applications are supported except RSA and RSA GPG, since they require RSA key generation.
- Add support for Nostr keys: NIP-06 derivation (`Bip44Coins.NOSTR`), *npub* addresses (`NostrAddrEncoder`/`NostrAddrDecoder`) and *nsec* private keys (`NostrNsecEncoder`/`NostrNsecDecoder`).
- Add support for SLIP-0039 Shamir's secret sharing of the seed into mnemonic shares, with two-level (groups/members) schemes, passphrase and extendable backup flag.
  Shares are generated with `Slip39MnemonicGenerator` and combined with `Slip39SeedGenerator`, single shares can be validated (`Slip39MnemonicValidator`) and encoded/decoded (`Slip39MnemonicEncoder`/`Slip39MnemonicDecoder`).
  Extendable backups can be extended with a new set of shares, without the passphrase (`Slip39MnemonicGenerator.FromMnemonics`).
- Add support for Kaspa addresses, both Schnorr and ECDSA (`KasAddrEncoder`/`KasAddrDecoder`).
- Add `Shake256` class.
- Add support for the following coins:

|Coin | Main net enum | Test net enum |
|---|---|---|
|Cronos POS|`Bip44Coins.CRONOS_POS`|-|
|Kaspa|`Bip44Coins.KASPA`|`Bip44Coins.KASPA_TESTNET`|
|Nostr|`Bip44Coins.NOSTR`|-|
|THORChain|`Bip44Coins.THORCHAIN`|-|
- Replace `ecdsa` dependency with `cryptography` for the _nist256p1_ curve, so scalar multiplications are performed by OpenSSL in constant time (and much faster).
  `UnderlyingObject` of `Nist256p1PublicKey`, `Nist256p1PrivateKey` and `Nist256p1Point` now returns *cryptography* objects.
- Remove the *ecdsa* implementation of the secp256k1 curve, together with the `USE_COINCURVE` option in *bip_utils/ecc/conf.py*: *coincurve* is always used.
  The `Secp256k1PublicKeyCoincurve`, `Secp256k1PrivateKeyCoincurve` and `Secp256k1PointCoincurve` classes are renamed to `Secp256k1PublicKey`, `Secp256k1PrivateKey` and `Secp256k1Point`, which were already their exported names.
- Fix `NanoAddrDecoder` accepting addresses with nonzero padding bits (i.e. first character after the prefix different from `1` or `3`), which were decoded to the same public key of the valid address.
- Fix `AlgoAddrDecoder` and `FilSecp256k1AddrDecoder` accepting addresses with nonzero unused bits in the last character, or with Base32 padding, which were decoded to the same bytes of the valid address.

# 2.13.0

- Print a `FutureWarning` for BIP-0049 coins without SegWit support

|Coin | Main net enum | Test net enum |
|---|---|---|
|Bitcoin Cash|`Bip49Coins.BITCOIN_CASH`|`Bip49Coins.BITCOIN_CASH_TESTNET`|
|Bitcoin Cash SLP|`Bip49Coins.BITCOIN_CASH_SLP`|`Bip49Coins.BITCOIN_CASH_SLP_TESTNET`|
|BitcoinSV|`Bip49Coins.BITCOIN_SV`|`Bip49Coins.BITCOIN_SV_TESTNET`|
|Dash|`Bip49Coins.DASH`|`Bip49Coins.DASH_TESTNET`|
|Dogecoin|`Bip49Coins.DOGECOIN`|`Bip49Coins.DOGECOIN_TESTNET`|
|eCash|`Bip49Coins.ECASH`|`Bip49Coins.ECASH_TESTNET`|
|Zcash|`Bip49Coins.ZCASH`|`Bip49Coins.ZCASH_TESTNET`|
- Fix SLIP-0010 child key derivation when the resulting key is invalid, for both `Bip32Slip10Nist256p1` and `Bip32Slip10Secp256k1`.
  The derivation is now retried as specified by SLIP-0010, for both private and public derivation.
- Add support for `pycryptodome` 4.x.

# 2.12.3

- Remove `crcmod` dependency.
  `crcmod` was only used to compute the XMODEM-CRC for Stellar addresses. The XMODEM-CRC is now computed with `binascii.crc_hqx` from the Python standard library, with no change in the results.
- Keep mnemonic words out of exception messages.

# 2.12.2

- Add support for `cbor2` 6.x.
  `cbor2` 6.x removed `CBORDecodeValueError` and `CBORDecodeError` is not a subclass of `ValueError` anymore.
  Decoding is now based on `CBORDecodeError`, so an invalid CBOR encoding always results in a `ValueError` as documented, with any supported `cbor2` version.
- Fix `py-sr25519-bindings` dependency for Python 3.7 and 3.8.

# 2.12.1

- Replace `ed25519-blake2b` dependency with `ed25519-blake2b-fork`.
  `ed25519-blake2b-fork` is a fork I created to enable automated wheel builds. Since pre-compiled wheels are now included in the PyPI release, Windows users will no longer encounter compilation errors when installing the library.

# 2.12.0

- Add support for Monero Polyseed mnemonics

# 2.11.0

- Add support for TON addresses (V3R1, V3R2, V4, V5R1)
- Add support for TON BIP44 derivation: `Bip44Coins.TON`
- Add support for TON mnemonics/seed generation and key derivation in according to `ton-crypto`

# 2.10.0

- Update dependencies for Python 3.13
- Add support for the following coins:

|Coin | Main net enum | Test net enum |
|---|---|---|
|Celestia|`Bip44Coins.CELESTIA`|-|
|dYdX|`Bip44Coins.DYDX`|-|
|NEO N3|`Bip44Coins.NEO_N3`|-|
|Neutron|`Bip44Coins.NEUTRON`|-|
|Nimiq|`Bip44Coins.NIMIQ`|-|
|Mavryk Chain|`Bip44Coins.MAVRYK`|-|
|Digibyte|`Bip44Coins.DIGIBYTE`|-|

- Add WIF configuration for Neo and Neo N3
- **Breaking:** `NeoAddrEncoder` renamed to `NeoLegacyAddrEncoder`.\
  From an algorithmic point of view, the new `NeoAddrEncoder` works the same as before. The only difference is that the prefix/suffix bytes are passed as parameters instead of being read from the configuration.\
  Therefore, `NeoLegacyAddrEncoder` is simply defined as follows:

      class NeoLegacyAddrEncoder(IAddrEncoder):
          @staticmethod
          def EncodeKey(pub_key: Union[bytes, IPublicKey],
                        **kwargs: Any) -> str:
              return NeoAddrEncoder.EncodeKey(
                  pub_key,
                  ver=kwargs["ver"],
                  prefix=CoinsConf.NeoLegacy.ParamByKey("addr_prefix"),
                  suffix=CoinsConf.NeoLegacy.ParamByKey("addr_suffix")
              )

# 2.9.3

- Add support for Bitcoin RegTest for all BIPs: `Bip44Coins.BITCOIN_REGTEST`, `Bip49Coins.BITCOIN_REGTEST`, `Bip84Coins.BITCOIN_REGTEST`, `Bip86Coins.BITCOIN_REGTEST`
- Keep leading zeroes in Aptos addresses by default

# 2.9.2

- Fix dependencies depending on the Python version
- Fix dependencies for Python 3.12

# 2.9.1

- Update dependencies for Python 3.12

# 2.9.0

- Add support for the following coins:

|Coin | Main net enum | Test net enum|
|---|---|---|
|Arbitrum|`Bip44Coins.ARBITRUM`|-|
|Fetch.ai|`Bip44Coins.FETCH_AI`|-|
|Fetch.ai (Ethereum coin type)|`Bip44Coins.FETCH_AI_ETH`|-|
|Metis|`Bip44Coins.METIS`|-|
|Optimism|`Bip44Coins.OPTIMISM`|-|
|Sui|`Bip44Coins.SUI`|-|
|Stafi (Cosmos)|`Bip44Coins.STAFI`|-|

- Add `Brainwallet` module to create brainwallets with different algorithms (wallets whose passphrase is chosen by the user)

# 2.8.0

- Fix coincurve version
- Add support for Injective

# 2.7.1

- Fix bug in Bitcoin Taproot address encoding, when the tweaked public key had leading zeros

# 2.7.0

- Add support for Icon
- Use *pynacl* library for Monero ed25519 arithmetics, speeding it up a lot (around 5 times faster on my machine)

# 2.6.1

- Fix CIP1852 Cardano Icarus/Ledger extended key prefix
- Fix `Bip32ChainCode.Length` and `Bip32FingerPrint.Length` methods that were conflicting with the base class method
- Reformat files with `isort`

# 2.6.0

- Add support for Cardano:
  - Cardano Byron legacy (old Daedalus addresses, i.e. `Ddz...`)
  - Cardano Byron-Icarus (Yoroi addresses in the `Ae2...` format)
  - Cardano Shelley (Yoroi addresses in the `addr1...` format)
- Add support for Ergo (`Bip44Coins.ERGO`, `Bip44Coins.ERGO_TESTNET`)
- Add `ChainCode` method to Bip32 and Bip44 key classes to quickly get it
- Add `PublicKey` method to `Bip44PrivateKey`
- `Bip32Base` class:
  - Add `Curve` method
  - Remove `IsPrivateUnhardenedDerivationSupported` method (same meaning of `IsPublicDerivationSupported`)
- `Bip32KeyIndex` class:
  - `Bip32Utils` methods move to `Bip32KeyIndex`
  - Add `Harden`/`Unharden` methods to `Bip32KeyIndex`
- `DataBytes` class:
  - Add possibility to get length (`Length`, `Size`, `__len__`)
  - Add possibility to check for equality (`__eq__`)
  - Add possibility to iterate over bytes (`__iter__`)
- Add `Curve` method to `Bip32PublicKey`/`Bip32PrivateKey` classes
- Add possibility to create a `Bip32PublicKey` class from an `IPoint` instance
- Add `CurveType` method to `IPoint` classes
- BIP32 classes were renamed in a consistent way:
  - `Bip32Ed25519Slip` -> `Bip32Slip10Ed25519`
  - `Bip32Ed25519Blake2bSlip` -> `Bip32Slip10Ed25519Blake2b`
  - `Bip32Nist256p1` -> `Bip32Slip10Nist256p1`
  - `Bip32Secp256k1` -> `Bip32Slip10Secp256k1`
  - `Bip32Ed25519Kholaw` -> `Bip32KholawEd25519`

  Old classes kept for compatibility
- Update key net version to get `xprv` prefix for BIP32 Kholaw private extended keys

# 2.5.1

- Fix public derivation for `ElectrumV1` and `ElectrumV2` classes
- Check for master key object when constructing a `ElectrumV2Base` class
- Add some utility methods to `ElectrumV1` class (`FromPrivateKey`, `FromPublicKey`)

# 2.5.0

- Add support for Electrum mnemonics and keys derivation (both v1 and v2)
- Module for BIP32 keys serialization/deserialization available for external use
- Add support for Axelar coin
- Add support for uncompressed public keys to `P2PKHAddrEncoder`
- Add support for [SLIP-0032](https://github.com/satoshilabs/slips/blob/master/slip-0032.md)
- `Bip32Path` can distinguish between absolute and relative paths
- `Bip32PathParser` discards empty elements
- Some rework on the *bech32* and *bip32_key_ser* modules

# 2.4.0

- Add local implementation of Substrate SCALE encoding (remove dependency from [scalecodec](https://pypi.org/project/scalecodec/))
- Add support to [BIP32-Ed25519 (Khovratovich/Law)](https://github.com/LedgerHQ/orakolo/blob/master/papers/Ed25519_BIP%20Final.pdf) derivation scheme
- `Bip32Base.FromPrivateKey` and `Bip32Base.FromPublicKey` can now recover the full derivation data (if specified)
- `Bip44Base.FromPrivateKey` can now recover the full derivation data (if specified)
- Add `Bip44Base.FromPublicKey` method
- Always use Cryptodome for *RIPEMD160*

# 2.3.0

- Add support for Bitcoin Taproot addresses (P2TR)
- Add support for [BIP-0086](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki)
- Add support for [bech32m](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)
- Add support for Algorand 25-word mnemonic
- Add support for Solana SPL token
- P2WPKH decoding/encoding methods don't need anymore the witness version as parameter, since it's fixed to zero internally (it can still be passed without errors though, it's just ignored)
- Use Cryptodome if *ripemd160* and *sha512_256* algorithms are not available in *hashlib*
- Add documentation using sphinx
- Some refactoring for mnemonic module
- **Breaking changes**:
  - Mnemonic-specific checksum exceptions (i.e. `Bip39ChecksumError` and `MoneroChecksumError`) were replaced by the common `MnemonicChecksumError`

# 2.2.1

- Exported some missing utility classes

# 2.2.0

- Add support for the following coins:

|Coin|Main net enum|Test net enum|
|---|---|---|
|Akash Network |`Bip44Coins.AKASH_NETWORK`|-|
|Certik |`Bip44Coins.CERTIK`|-|
|Near Protocol |`Bip44Coins.NEAR_PROTOCOL`|-|
|Osmosis |`Bip44Coins.OSMOSIS`|-|
|Secret Network (old path)|`Bip44Coins.SECRET_NETWORK_OLD`|-|
|Secret Network (new path)|`Bip44Coins.SECRET_NETWORK_NEW`|-|

- Add possibility to decode and validate addresses. The old address classes are split into decoder/encoder classes to maintain the same design of the other decoding/encoding modules (e.g. `AlgoAddrDecoder`, `AlgoAddrEncoder`). The old address classes are kept for compatibility but they are just aliases for the correspondent encoder class (e.g. `AlgoAddr` -> `AlgoAddrEncoder`) .
- Add support to [BIP-0038](https://github.com/bitcoin/bips/blob/master/bip-0038.mediawiki) (with and without EC multiplication)
- Some minor improvements and refactoring

# 2.1.0

- Add support for Celo, eCash and Bitcoin Cash Simple Ledger Protocol:

|Coin|Main net enum|Test net enum|
|---|---|---|
|Bitcoin Cash SLP|`Bip44Coins.BITCOIN_CASH_SLP`|`Bip44Coins.BITCOIN_CASH_SLP_TESTNET`|
|Celo|`Bip44Coins.CELO`|-|
|eCash|`Bip44Coins.ECASH`|`Bip44Coins.ECASH_TESTNET`|

|Coin|Main net enum|Test net enum|
|---|---|---|
|Bitcoin Cash SLP|`Bip49Coins.BITCOIN_CASH_SLP`|`Bip49Coins.BITCOIN_CASH_SLP_TESTNET`|
|eCash|`Bip49Coins.ECASH`|`Bip49Coins.ECASH_TESTNET`|

- Add class `BchAddrConverter` for converting Bitcoin Cash addresses
- Fix point from/to bytes conversion when using *ecdsa* < 0.17

# 2.0.2

- Add configuration files for flake8 and prospector
- Fix all flake8 warnings
- Fix the vast majority of prospector warnings
- Remove all star imports (`import *`)

# 2.0.1

- Fix *setup.py* so that it doesn't include the *tests* folder in the final distribution

# 2.0.0

- Lots of improvements and new features:
  - Add implementation of SLIP-0010
  - Add support for nist256p1, ed25519, ed25519-blake2b and sr25519 curves
  - Add support for new coins based on the new curves (see below)
  - Add support for Substrate (Polkadot ecosystem) keys derivation and addresses generation
  - Add support for Monero mnemonic generation and validation
  - Add support for Monero keys derivation and addresses/subaddresses generation
  - Usage of *coincurve* library for secp256k1 curve (still possible to use *ecdsa*, anyway)
  - Better usage of private and public keys:
    - Improved and more complete class hierarchy and design
    - Easier construction (from bytes, from point, from object)
    - Possibility to pass as argument the key object in addition to key raw bytes (e.g. to methods of Bip and address classes)
    - Keys validation
    - Possibility to use both compressed/uncompressed public keys without the need of converting
  - General code refactoring and re-design to keep everything neat and tidy
- New supported coins:
  - BIP44 coins:
    - Algorand
    - Elrond
    - Filecoin
    - Kusama (based on BIP44 and ed25519 SLIP-0010, like TrustWallet, it won't generate the same addresses of Polkadot-JS)
    - Monero (based on BIP44 and secp256k1 or ed25519 SLIP-0010, it won't generate the same addresses of the official wallets but it supports subaddresses generation)
    - Nano
    - NEO
    - Ontology
    - Polkadot (based on BIP44 and ed25519 SLIP-0010, like TrustWallet, it won't generate the same addresses of Polkadot-JS)
    - Solana
    - Stellar
    - Tezos
    - Theta Network
    - Zilliqa
  - Substrate coins (based on the official wallet, e.g. Polkadot-JS):
    - Acala
    - Bifrost
    - Chainx
    - Edgeware
    - Karura
    - Kusama
    - Moonbeam
    - Moonriver
    - Phala Network
    - Plasm Network
    - Sora
    - Stafi
    - Polkadot
    - Generic Substrate coin
  - Monero (based on the official wallet)
- **Breaking changes**:
  - `Bip32` class does not exist anymore. It has been replaced by different classes depending on the underlying elliptic curve: `Bip32Ed25519Slip`, `Bip32Ed25519Blake2bSlip`, `Bip32Nist256p1`, `Bip32Secp256k1`
  - `Bip49` and `Bip84` now have their own coin types: `Bip49Coins` and `Bip84Coins`
  - `Bip39MnemonicValidator.GetEntropy` method has been replaced by `Bip39MnemonicDecoder.Decode` method
  - The mnemonic in `Bip39MnemonicValidator` class is passed as argument to the methods instead of the constructor (e.g. `Bip39MnemonicValidator(mnemonic).IsValid()` -> `Bip39MnemonicValidator().IsValid(mnemonic)`)
  - `P2PKH, P2SH and P2WPKH` address classes now have an "Addr" suffix  (i.e. `P2PKHAddr, P2SHAddr and P2WPKHAddr`, same for BCH versions)
  - In address classes, the `ToAddress` method now is called `EncodeKey` (e.g. `EthAddr.ToAddress` -> `EthAddr.EncodeKey`) and the additional parameters shall be explicitly named
  - `AtomBech32Decoder`/`AtomBech32Encoder` is now simply called `Bech32Decoder`/`Bech32Encoder`
  - `P2PKHAddr`/`P2SHAddr`/`P2WPKHAddr` classes do not have anymore Bitcoin net versions as default parameter

# 1.11.1

- Add missing *MANIFEST.in* file, that was preventing the package to be installed from *pip*

# 1.11.0

- Add new BIP-0039 languages:

|Language|Enum|
|---|---|
|Chinese (simplified)|`Bip39Languages.CHINESE_SIMPLIFIED`|
|Chinese (traditional)|`Bip39Languages.CHINESE_TRADITIONAL`|
|Korean|`Bip39Languages.KOREAN`|

- Add support for the following coins:

|Coin|Main net enum|
|---|---|
|Polygon|`Bip44Coins.POLYGON`|
|Fantom Opera|`Bip44Coins.FANTOM_OPERA`|
|Harmony One (Metamask address)|`Bip44Coins.HARMONY_ONE_METAMASK`|
|Harmony One (Ethereum address)|`Bip44Coins.HARMONY_ONE_ETH`|
|Harmony One (Cosmos address)|`Bip44Coins.HARMONY_ONE_ATOM`|
|Huobi Chain|`Bip44Coins.HUOBI_CHAIN`|
|OKEx Chain (Ethereum address)|`Bip44Coins.OKEX_CHAIN_ETH`|
|OKEx Chain (Cosmos address)|`Bip44Coins.OKEX_CHAIN_ATOM`|
|OKEx Chain (Old Cosmos address before mainnet upgrade)|`Bip44Coins.OKEX_CHAIN_ATOM_OLD`|

# 1.10.0

- Add support for Terra (`Bip44Coins.TERRA`)
- Add support for different BIP-0039 languages:

|Language|Enum|
|---|---|
|English|`Bip39Languages.ENGLISH`|
|Italian|`Bip39Languages.ITALIAN`|
|French|`Bip39Languages.FRENCH`|
|Spanish|`Bip39Languages.SPANISH`|
|Portuguese|`Bip39Languages.PORTUGUESE`|
|Czech|`Bip39Languages.CZECH`|

- **Breaking changes**:
  - `Bip39MnemonicGenerator` is not a static class anymore but shall be constructed, for example:

        Bip39MnemonicGenerator().FromWordsNumber(words_num)
        Bip39MnemonicGenerator().FromEntropy(entropy_bytes)

  - `Bip39MnemonicValidator.Validate` now raises exceptions instead of returning a bool
  - Add `Bip39MnemonicValidator.IsValid` that validates a mnemonic returning bool (same as the old `Bip39MnemonicValidator.Validate`)

# 1.9.0

- Add support for AVAX (`Bip44Coins.AVAX_X_CHAIN`, `Bip44Coins.AVAX_C_CHAIN`, `Bip44Coins.AVAX_P_CHAIN`)

# 1.8.0

- Add python typing
- Make the code PEP8 compliant
- Some refactoring to break circular dependencies
- Fix documentation errors

# 1.7.0

- Add support for Binance Smart Chain (`Bip44Coins.BINANCE_SMART_CHAIN`)
- Rename `Bip44Coins.BINANCE_COIN` to `Bip44Coins.BINANCE_CHAIN`

# 1.6.0

- Add `FromAddressPrivKey` method for creating a Bip object from a private key related to an address
- Merge pull request for adding Nine Chronicles Gold

# 1.5.0

- Add support for Ethereum Classic and VeChain

# 1.4.0

- Add support for Kava, IRIS network and Binance Coin

# 1.3.1

- Fix setup.py for loading all packages in sub-folders

# 1.3.0

- Add support for Zcash, Cosmos and Band Protocol
- Organize project into different folders

# 1.2.0

- Add support for Tron

# 1.1.0

- Fix WIF for private keys correspondent to compressed public keys
- Add support for Bitcoin Cash and BitcoinSV
- Refactor Bech32 module to support both Segwit and Bitcoin Cash formats

# 1.0.5

- Add support for Ripple alphabet in `Base58` module. The alphabet is now passed as parameter, so it's possible to choose if encoding/decoding with the Bitcoin or Ripple one (default parameter is Bitcoin to maintain retro-compatibility).

# 1.0.4

- Add `Bip39WordsNum` for enumerating accepted words number and `Bip39EntropyBitLen` for accepted entropy bit lengths
  **NOTE**: `Bip39MnemonicGenerator.FromWordsNumber` and `EntropyGenerator.Generate` methods still accept integers as parameter to maintain retro-compatibility
- Improve *bip39* module

# 1.0.3

- Add binary search algorithm for finding a word in BIP39 words list
- Remove some useless exceptions in `Bip32`, since they those checks are already performed by *ecdsa* library

# 1.0.2

- Minor improvements in `Bip32` module

# 1.0.1

- Fix `BipCoinBase.ComputeAddress` method, raising exception in case of invalid address class

# 1.0.0

- Improve and simplify coin configuration so that it's easier to read, modify and maintain
- Add classes for private and public keys that are in charge of getting keys with different format
- Refactor `Bip32` class
- Move exceptions to separated files
- General code re-factor and improvement

# 0.5.2

- Fix minimum depth for public derivation (set to account level)

# 0.5.1

- Fix bug in `PathParser` class
- Refactor `PathParser` class
- Add possibility to use `p` for hardened indexes, e.g. `m/0'/1'` is the same of `m/0p/1p`

# 0.5.0

- Add some simple methods to Bip classes: `Bip44Base.SpecName`, `Bip44Base.CoinNames`, `Bip44Base.IsCoinAllowed`, `Bip44Base.IsPublicOnly`, `Bip44Base.IsTestNet`
- Add `GetConfig` method to coin helper classes, remove `GetWifNetVersion` method
- Export `EntropyGenerator`
- Rename `Bip32.IsIndexHardened` to `Bip32.IsHardenedIndex`
- Remove `Bip32.SetTestNet` method
- Remove useless exceptions
- Add support for Dogecoin BIP-0049
- Fix DASH WIF main net version and Dogecoin test net versions

# 0.4.0

- Add support for DASH coin (both Bip44 and Bip49 are supported).
- Add *key_helper* module for checking if a key is private or public compressed/uncompressed.
- Add error checking to classes that generate addresses (`P2PKH`, `P2SH`, `P2WPKH`, `EthAddr`, `XrpAddr`). They now raise a `ValueError` exception if the provided key is not valid
- *WIF* module checks for key validity when encoding; when decoding, it checks if the resulting key is valid

# 0.3.0

- Redesign architecture to make easier to add new coins
- Add support for the following coins:
  - Litecoin
  - Dogecoin
  - Ethereum
  - Ripple

# 0.2.0

- Add possibility to create a `Bip32`, `Bip44`, `Bip49` and `Bip84` object from an extended key
- Rename `Bip44Base.Chain` to `Bip44Base.Change`
- Rename `Bip44Chains`to `Bip44Changes`
- Added some helper methods to `Bip44Base` (`IsMasterLevel`, `IsPurposeLevel`, `IsCoinLevel`, `IsAccountLevel`, `IsChangeLevel` and `IsAddressIndexLevel`)

# 0.1.1

- Fix *bip39* module (`self` in `@staticmethod`)

# 0.1.0

Included modules:
- BIP-0039
- BIP-0032 with path parser
- BIP-0044, BIP-0049 and BIP-0084
- P2PKH address generation
- P2SH address generation
- P2WPKH address generation
- WIF encoder/decoder
- base58 encoder/decoder
