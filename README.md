# WDK Post-Quantum EVM Wallet & Safe ERC-7913 SLH-DSA Owner

> **Status.** Unaudited — testnets and local evaluation only. Never use with real funds.

Standalone `@tetherto/wdk-wallet` post-quantum EVM module and Safe v1.5.0 ERC-7913 owner contract verifying NIST FIPS 205 `SLH-DSA-SHA2-128s` signatures on Prague and Osaka EVM.

## Packages

1. **`wdk-wallet-evm-pq/`** (`@glaux-eth/wdk-wallet-evm-pq@0.3.1`, **MIT**):
   - Testnet `@tetherto/wdk-wallet` module for Safe v1.5.0 owners signing with NIST FIPS 205 `SLH-DSA-SHA2-128s`, governed by `@tetherto/wdk` and `@tetherto/wdk-policies`.
   - Verified locally: **`119/119` tests across `16` suites** (`0` fail, `0` skipped, including `6` real `@tetherto/wdk` + `@tetherto/wdk-policies` integration tests and OpenSSL 3.5+ parity), `standard` 0 errors, `node --check bare.js`, `tsc --noEmit --strict` 0 errors.
2. **`wdk-safe-erc7913-owner/`** (`SafeErc7913SlhOwner.sol`, **MIT**):
   - Immutable ERC-1271 / ERC-7913 Safe v1.5.0 owner contract delegating `SLH-DSA-SHA2-128s` verification to the frozen `2,058 B` `GlauxSlhVerifier.sol` runtime.
   - Verified locally: **`3,040 B` runtime bytecode** identical on Prague and Osaka (`via_ir = false`, runtime codehash pinned in tests), **`21/21` isolated Foundry tests** (`1,105,830` gas full Safe v1.5.0 `execTransaction`).

## Quickstart

```sh
# 1. Wallet module (Node >= 22.3.0; set OPENSSL to OpenSSL 3.5+ for SLH-DSA parity)
cd wdk-wallet-evm-pq
npm install
npm run lint
npm test

# 2. Safe ERC-7913 owner contract (Foundry + solc 0.8.28)
cd ../wdk-safe-erc7913-owner
forge test --offline
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline
```

## Licensing

- All original JavaScript, TypeScript, and Solidity source files in both `wdk-wallet-evm-pq/` and `wdk-safe-erc7913-owner/` are licensed under **MIT** (see root `LICENSE` and per-package `LICENSE` files).
- Pre-compiled Safe v1.5.0 test binaries under `wdk-safe-erc7913-owner/test/fixtures/safe-1.5.0/` are third-party **LGPL-3.0-only** test fixtures accompanied by `LGPL-3.0.txt` and `GPL-3.0.txt` in that directory.

## Attribution

AI tools assisted with implementation and review.

## Security & Contact

Report security issues privately to `glaux-eth@protonmail.com` (see [SECURITY.md](SECURITY.md)).

## Attribution

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli)).
AI tools assisted with implementation and review.
