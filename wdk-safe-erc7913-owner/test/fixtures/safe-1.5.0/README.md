# Safe 1.5.0 Test Fixtures

These precompiled runtime binaries are **test-only fixtures** used by [`test/SafeErc7913SlhOwner.t.sol`](../../SafeErc7913SlhOwner.t.sol) to exercise `SafeErc7913SlhOwner` against a local Safe 1.5.0 proxy in Foundry. They are never compiled into or deployed with the owner contract.

| File | Contents | Runtime Keccak-256 pinned by the test |
| --- | --- | --- |
| `Safe.bin` | Safe singleton runtime | `0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2` |
| `SafeProxy.bin` | Safe proxy runtime | `0x4e381985ca68b3e5d27b4425fa581c19cf33146d3f887a3cfca96f55528ea46f` |
| `CompatibilityFallbackHandler.bin` | Fallback handler runtime, built from the `v1.5.0` source with solc 0.8.28, Prague, 10,000 optimizer runs, legacy code generation and metadata disabled | `0xcefd6499573d40027c4d93b42ad7a5a46df75c63d666b33c3c447738477f649c` |

- **Upstream provenance:** [`safe-fndn/safe-smart-account`](https://github.com/safe-fndn/safe-smart-account/tree/v1.5.0) at tag `v1.5.0`.
- **License:** The three `.bin` files above are LGPL-3.0-only. The full text is in [`LICENSE`](LICENSE). The LGPL-3.0 incorporates the terms of the GPL-3.0: see [`GPL-3.0.txt`](GPL-3.0.txt).
- **License scope:** LGPL-3.0-only covers these fixtures and nothing else in the package. The rest is under the [MIT license](../../../LICENSE) in the package root.
