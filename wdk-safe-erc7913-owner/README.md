# Safe ERC-7913 SLH-DSA owner

Unaudited research prototype for testnets only.

`SafeErc7913SlhOwner` lets Safe 1.5.0 use an SLH-DSA-SHA2-128s key as a contract owner. It binds one verifier address, its runtime codehash and one public key at deployment. The owner checks the live codehash and calls `IERC7913SignatureVerifier.verify` with the 32-byte key, the digest and the raw signature. The fixture uses the Solidity `Erc7913SlhVerifier` adapter and the pinned `GlauxSlhVerifier`, with FIPS 205 Pure mode and an empty context.

The bytes32 ERC-1271 overload takes the digest directly and returns `0x1626ba7e` on success. The legacy bytes overload verifies `keccak256(data)` and returns `0x20c13b0b` on success. Both return `0xffffffff` when verification fails.

## Before deployment

The constructor rejects a zero address, an address without code, an EIP-7702 delegation and a zero key. It cannot detect the mistakes below. Each one can lock the Safe or weaken its threshold, and the immutables cannot be changed afterwards.

1. **Pass the ERC-7913 adapter, not the raw verifier.** `verifier` must implement `verify(bytes,bytes32,bytes)`, as `Erc7913SlhVerifier` does. The raw `GlauxSlhVerifier` exposes `verifyPure` instead. Deployment with it succeeds, but every signature then fails. Check that `supportsInterface(0x024ad318)` returns true on the adapter.
2. **Check the adapter's code.** Compare its codehash with the build you reviewed. It must not be an upgradeable proxy: the owner pins the proxy's codehash, which stays the same when the implementation changes.
3. **Use a distinct public key for every owner of a Safe.** Safe counts owner addresses. Two owner contracts with the same `PUBLIC_KEY` let one key holder supply two of the required signatures. Compare `PUBLIC_KEY()` across the Safe's owners before adding one.
4. **Separate the hash in the caller.** The owner verifies the hash it receives and adds no chain ID or address. Safe transaction and message hashes bind both. Any other caller must do so itself, or a signature can be replayed elsewhere.
5. **Sign a test message before adding the owner.** Call `isValidSignature` on the deployed owner with an envelope from the actual key over a test hash, and expect `0x1626ba7e`. Compare `erc7913Signer()` with the wallet's `getErc7913Signer()`.
6. **Keep a recovery path.** While testing, keep another owner that can reach the threshold until a transaction signed with this one has executed.

## Envelope

The WDK package emits `abi.encode(bytes signer, bytes signature)` with exactly 8,064 bytes. Offsets below are relative to the envelope start, with exclusive end positions.

| Byte range | Contents |
| --- | --- |
| `[0:32]` | Signer offset `0x40` |
| `[32:64]` | Signature offset `0xa0` |
| `[64:96]` | Signer length `52` |
| `[96:116]` | ERC-7913 verifier address |
| `[116:148]` | Public key, `PK.seed \|\| PK.root` |
| `[148:160]` | Zero padding |
| `[160:192]` | Signature length `7,856` |
| `[192:8048]` | SLH-DSA signature |
| `[8048:8064]` | Zero padding |

Safe wraps this envelope in its contract signature format. For a single owner, the entry is the owner address as a 32-byte word, the 32-byte offset `65`, one byte `v = 0`, the 32-byte envelope length and the envelope.

## Measurements

| Measurement | Prague | Osaka |
| --- | ---: | ---: |
| Owner runtime | 3,040 B | 3,040 B |
| Owner `isValidSignature(bytes32,bytes)` execution gas | 816,407 | 816,407 |
| Safe proxy `isValidSignature(bytes32,bytes)` execution gas | 870,022 | 870,022 |
| Safe 1.5.0 `execTransaction` full transaction gas | 1,105,830 | 1,105,830 |
| Foundry tests passed | 21 | 21 |

The ERC-1271 figures measure the static call on the fixture message. The transaction figure includes intrinsic and calldata gas for the isolated 1-of-1 ETH transfer. The owner has zero storage slots, zero `CLZ` instructions and no MODEXP calls.

The compiler runtime is byte-identical across profiles. Its SHA-256 is `e57f3af6dbeb674842287cb0152f4b10ed3495790c9dbbfe0ff8c5574a1eded8`. The deployed owner with the test immutables has SHA-256 `7d92eceac43b9c1f3b681eb6ea6eff7f6122b76ce5d94f0ea0e6bcea55db64ce`. The 2,058-byte deployed Glaux verifier has Keccak-256 `0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`. The test deployment restores the compiler trailer present in that pinned runtime.

## Reproduce

Run from this directory with Foundry 1.7.1 and a local solc 0.8.28 executable. Set `SOLC_0828` to the compiler executable path. The signed fixture is included, so the tests need neither Node.js nor `npm install`.

```sh
forge test --offline --use "$SOLC_0828" --isolate -vv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --use "$SOLC_0828" --isolate -vv
```

Regenerating the fixture is optional. It needs Node.js 22.3 or later and a copy of `wdk-wallet-evm-pq` in a sibling directory of that name, with its dependencies installed:

```sh
(cd ../wdk-wallet-evm-pq && npm install)
node test/generate-fixture.mjs
```

The generator uses that package to sign a Safe transaction hash and a Safe message ID with a public fixture seed. The test compares those hashes against the Safe proxy and its fallback handler. Foundry targets Prague bytecode for solc 0.8.28 in both profiles. An opcode probe checks that the Osaka profile runs under Osaka rules.

`Safe.bin` and `SafeProxy.bin` are the vendored Safe 1.5.0 runtimes from the quorum fixtures. `CompatibilityFallbackHandler.bin` was built from Safe's `v1.5.0` source with solc 0.8.28, Prague, 10,000 optimizer runs, legacy code generation and metadata disabled. [Safe source at v1.5.0](https://github.com/safe-fndn/safe-smart-account/tree/v1.5.0)

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE), except for the three Safe runtimes in `test/fixtures/safe-1.5.0/`. Those test-only files are LGPL-3.0-only: see their [license](test/fixtures/safe-1.5.0/LICENSE), [GPL-3.0](test/fixtures/safe-1.5.0/GPL-3.0.txt) and [provenance](test/fixtures/safe-1.5.0/README.md). They are never compiled into or deployed with the owner contract.

AI tools assisted with implementation and review.
