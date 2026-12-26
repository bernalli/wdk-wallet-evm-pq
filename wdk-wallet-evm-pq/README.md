<!-- SPDX-License-Identifier: MIT -->
# wdk-wallet-evm-pq

A Tether WDK wallet module whose only key is post-quantum. Each account holds one [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) `SLH-DSA-SHA2-128s` key and signs as an owner of a [Safe](https://safe.global).

> **Unaudited prototype, for testnets only.** Do not use it with real funds. The package is marked `private` so it cannot be published by accident.

`WalletManagerEvmPq` and its account classes extend `@tetherto/wdk-wallet` (`1.0.0-beta.28`). The package runs on Node 22.3 or later and ships a Bare entrypoint (`bare.js`) and TypeScript declarations (`types/index.d.ts`). Signing and key erasure run offline. Read operations and fee quotes use JSON-RPC through an optional `provider` or `transport`. Broadcast always goes through the caller's `submitter`.

## Why

EVM accounts sign with secp256k1. A large enough quantum computer could recover those private keys from the public keys that every sent transaction reveals. EVM transactions have no field for a post-quantum signature, but a Safe can accept a contract as an owner, and that contract can check any signature scheme.

This module derives keys, computes preview hashes, meters local signing requests, performs Safe-scoped JSON-RPC reads, and produces signature envelopes. Deployment also requires an SLH-DSA verifier and a Safe owner contract that adapts the envelope to the verifier. The [Glaux verifier](https://github.com/glaux-eth/slh-dsa-verifier) provides the underlying SLH-DSA primitive. The companion package `wdk-safe-erc7913-owner` provides the owner contract, `SafeErc7913SlhOwner.sol`.

```text
 seed ── HKDF-SHA256, one label per path ──> SLH-DSA key ──> WalletAccountEvmPq
                                                                   |
        request ──> chain ID check ──> preview check ──> spending limit ──> sign
                                                                   |
                          +----------------------------------------+
                          v                                        v
                 ERC-7913 envelope                          ERC-8569 ballot
                 one key, one signature                     one vote in a quorum
                          |                                        |
                          +------> Safe owner contract <-----------+
```

## Use

The package is not on npm. Copy its directory, then run `npm install` inside it to fetch the dependencies.

```js
import WalletManagerEvmPq, { NATIVE_ASSET, PolicyBridge } from '@glaux-eth/wdk-wallet-evm-pq'

const wallet = new WalletManagerEvmPq(seedBytes, {
  chainId: 11155111,
  provider: 'https://rpc.example',
  verifiers: { erc7913: '0x…' },
  safe: '0x…',
  policy: new PolicyBridge({ budgets: { [NATIVE_ASSET]: 10n ** 17n, [token]: 500_000_000n } }),
  submitter: async ({ provider, safe, transaction, envelope }) => ({ hash, fee })
})

const account = await wallet.getAccount(0)
const { safeTxHash } = await account.simulateTransaction({ chainId: 11155111, to, value: 1n, nonce: 0 })
await account.sendTransaction({ chainId: 11155111, to, value: 1n, nonce: 0, safeTxHash })
wallet.dispose()
```

`WalletManagerEvmPq` accepts a BIP-39 phrase, a 16-to-64-byte seed, or a caller-owned derivable `PqSigner`. Additional external signers can be registered with `addSigner(name, signer)` and retrieved with `getAccount(name)` or `getAccount(index, { signerName })`.

| Option | Required | Meaning |
| --- | --- | --- |
| `chainId` | yes | Every signature is bound to this chain. |
| `provider` | no | Optional RPC URL (`https`, or `http` on a loopback host), RPC function, or `{ request }` object. Used for JSON-RPC reads, quotes, and passed to `submitter`. A URL with an embedded username or password is refused; use a function that adds the credentials. Missing RPC causes read and quote methods to throw `ProviderRequiredError`. |
| `transport` | no | Optional RPC function or `{ request }` object that overrides `provider` for JSON-RPC reads without changing the `provider` argument passed to `submitter`. |
| `verifiers.erc7913` | yes | ERC-7913 verifier contract. The zero address is refused. |
| `verifiers.erc8569` | for ballots | ERC-8569 quorum verifier. Validated when set. Without it, `signErc8569Ballot` fails with `UNSUPPORTED`. |
| `safe` | for Safe signing, reads, and policy evaluation | The Safe address, or a function `({ index, path, chainId, signer }) => address`. Each account shares its first successful resolution with its read-only views. |
| `backend` | no | SLH-DSA implementation. Defaults to the in-process signer. |
| `submitter` | to send | Assembles and broadcasts the Safe transaction, then returns a 32-byte `hash` and an unsigned integer `fee`, the cost of the outer transaction in wei. The wallet returns `fee` as a `bigint`. It receives the active cap as `maxFee` and must not broadcast above it. |
| `policy` | no | A `PolicyBridge`. Without one there is no local spending limit. It works with or without `WdkPolicies`. |
| `validateMnemonic` | no | Extra seed-phrase check run before `WalletManager` validates the BIP-39 phrase. |
| `transactionMaxFee`, `transferMaxFee` | no | Fee caps in wei for the outer Safe transaction. See [Fees](#fees). |
| `quoteOuterFee` | no | A function `({ chainId, provider, safe, transaction, safeTxHash }) => fee` that returns the outer transaction fee in wei. Replaces the built-in estimate. |

Unknown options are rejected, so a misspelled safeguard is never ignored silently.

An SLH-DSA key has no address of its own. `getAddress` returns the Safe, or fails if none is set. It never derives an address from the key, because funds sent there would be lost. To set up a new Safe, read `getErc7913Signer()` first; it needs no Safe.

## Safeguards

- **Chain binding.** Safe transactions, typed data, `signSafeMessage` requests, and ballots must state the configured chain ID. `sign(message)` defaults to that chain. Safe hashes include the chain ID and Safe address.
- **Preview check.** `signSafeMessage` requires the message ID the user saw, and `signErc8569Ballot` requires the ballot digest. Both are recomputed from the content, and a mismatch stops before the signer runs. `sign`, `signTypedData`, and the transaction methods check a `messageId` or `safeTxHash` when passed.
- **Typed data shows what it signs.** A message field missing from the EIP-712 type is refused, because the signature would not cover it.
- **Key erasure and disposal.** `dispose()` overwrites the owned wallet seed, every owned account seed, and every expanded key buffer. Paths are HKDF labels, so no intermediate BIP-32 nodes are left behind. In-flight key and signature results are dropped on disposal. Account access and signing calls on disposed objects throw `DisposalError`. Caller-owned external signers remain usable.
- **Checked signatures.** The configured backend verifies each signature before release. The wallet checks that the expanded key embeds the original account seed. Custom backends must implement key derivation and verification faithfully.
- **Error hierarchy.** `WdkPqError` extends `@tetherto/wdk-wallet`'s `ValueError` and exposes a `code` from `ERROR_CODES`. Untyped errors from backend key generation, signing, and verification or from external signer derivation, public-key, signing, and disposal calls become `WdkPqError` with code `SIGNER_FAULT`. Untyped failures from `quoteOuterFee` use `QUOTE_FAILED`, and those from a `safe` function use `ADDRESS_UNAVAILABLE`. These wrappers use fixed messages and omit the original cause. Existing `WdkError` instances from these callbacks pass through unchanged. RPC and submission failures use standard WDK classes and omit external error details.
- **Read-only accounts.** `toReadOnlyAccount()` returns a view with the public key for verification and JSON-RPC reads. Its signing methods always refuse. `account.config` exposes only public settings (`chainId`, `verifiers`, `transactionMaxFee`, `transferMaxFee`).

## Fees

The transaction that reaches the chain is `Safe.execTransaction`, which verifies an SLH-DSA signature. A plain ETH transfer costs about 21,000 gas on its own and 1,105,830 gas through a 1-of-1 Safe. Quotes and caps therefore use the outer cost:

- **Built-in estimate.** `(1,105,830 + inner gas above 21,000) × eth_gasPrice`, where the inner gas comes from `eth_estimateGas`. The constant is exported as `SAFE_SLH_OUTER_GAS`. It was measured for one owner, `SafeErc7913SlhOwner`, on Safe 1.5.0. It excludes further owners, Safe guards and modules, priority-fee changes, and rollup data fees.
- **Your own quote.** Set `quoteOuterFee` for any other setup. Its result is used as is, so it must cover the whole outer transaction. An invalid result stops the request.
- **Before signing.** If the quote exceeds the cap, `sendTransaction` or `transfer` throws `MaximumFeeExceededError`. Nothing is signed, sent, or charged. A cap without an RPC endpoint or `quoteOuterFee` throws `ProviderRequiredError`.
- **After broadcast.** If the submitter reports a fee above the cap, the call throws `TransactionError` or `TransferError` with reason `MAX_FEE_EXCEEDED`, the `hash`, and `notBroadcast: false`. The transaction was sent, so do not retry it blindly.

The cap is a check on an estimate. Only the submitter can enforce it on chain, by keeping `gasLimit × maxFeePerGas` at or below `maxFee`. The wallet cannot tell whether a reported fee is true.

## Spending limit

`PolicyBridge` limits the value authorized by local signing and submission per account, chain, and asset over a rolling 24 hours. The window starts when the wallet commits the reservation. A Safe transaction can execute later, and an ERC-20 allowance can be used after that window.

| Step | Effect |
| --- | --- |
| `reserve(context)` | Holds the amount, or fails with `BUDGET_EXCEEDED`. |
| `commit(id)` | Makes the charge permanent and starts its 24 hours. |
| `rollback(id)` | Returns the amount. Only for spends that can no longer happen. |
| `run(context, operation)` | Does all three around one operation. |

Requests for one account are measured and admitted one at a time, in call order. Charges are exact integers with their own timestamps, so nothing is rounded. With `isSimulation: true` a request gets the same answer and holds nothing. `reserve` copies its context when called, so `measure` sees the transaction whose `safeTxHash` was checked even if the caller changes the object later.

The rules lean toward keeping a charge:

- A reservation that is never settled stays charged until the process restarts.
- A timeout or invalid receipt after submission keeps the charge. A submitter rejection can carry `notBroadcast: true` when the signed transaction is guaranteed to be unavailable for broadcast.
- `signTransaction` is charged like a send, because anyone holding the signature can execute it.
- One Safe transaction is one charge. Passing the result of `signTransaction` to `sendTransaction`, or retrying the same `safeTxHash`, adds nothing and restarts the 24 hours. A later `notBroadcast: true` does not return a charge that `signTransaction` committed. After the charge has left the window, sending the transaction is charged again. If a custom `measure` returns a higher amount or a new asset for the same hash, the difference is charged and must fit the budget.
- An ERC-20 approval is charged when its signature is released or submitted, using the allowance amount.
- The default measurement counts native value and canonical `transfer` and `approve` calls to budgeted token addresses, including calls with a zero amount. Configure token budgets only for trusted ERC-20 contracts. Measurement uses calldata and cannot establish the target contract's behavior. Typed data and ballots require a custom `measure`.

### With WdkPolicies

`config.policy` and `WdkPolicies` are separate layers, and both can be active:

| Layer | Set on | Decides |
| --- | --- | --- |
| `WalletConfigEvmPq.policy` | the wallet config, as a `PolicyBridge` | How much value can be authorized. Runs inside the account and settles after the submission. |
| `WdkPolicies` | the WDK instance, as rules | Which operations are allowed. Runs before the account method. |

A `WdkPolicies` rule with `operation: '*'` also governs methods it does not know. Five methods of this package release no signature, so exclude them to keep previews and verification available:

```js
import WdkPolicies from '@tetherto/wdk-policies'
import { WDK_PQ_POLICY_EXCLUSIONS } from '@glaux-eth/wdk-wallet-evm-pq'

const policies = new WdkPolicies({ policyExclusions: [...WDK_PQ_POLICY_EXCLUSIONS] })
```

The list holds `getPublicKey`, `getErc7913Signer`, `getMessageId`, `verifyDigest`, and `simulateTransaction`. Never add a name from `SIGNING_OPERATIONS`.

Do not use `PolicyBridge.hooks()` as a `WdkPolicies` condition. The hooks are for an engine that passes `{ chainId, account, ... }` with an address and reports the outcome to `onSuccess` or `onFailure`. `WdkPolicies` passes an account object and reports no outcome, so a reservation could never be settled. `condition` throws `UNSUPPORTED` in that case and nothing is signed. Use `config.policy`.

`test/wdk-real-integration.test.mjs` covers these cases with the real `@tetherto/wdk` and `@tetherto/wdk-policies`. `test/wdk-wallet-evm-pq.test.mjs` tests the hooks against a mock engine.

## Encodings

- **ERC-7913.** The signer is `verifier || key`, 52 bytes. The package envelope is `abi.encode(bytes signer, bytes signature)`, 8,064 bytes. The Safe owner contract decodes it and calls the ERC-7913 verifier with an empty SLH-DSA context.
- **Safe ERC-1271.** `previewDigest(content)` returns the `bytes32` argument for Safe's `isValidSignature(bytes32,bytes)`. `safeMessageId` hashes `SafeMessage(abi.encode(previewDigest))` in the chain and Safe domain, as Safe's compatibility fallback handler does. The package envelope is the dynamic payload for the contract owner's Safe signature entry. The caller or `submitter` assembles the Safe signature bytes with the contract owner address, dynamic offset, and `v = 0`, and supplies any other required owner signatures. See [Safe signatures](https://docs.safe.global/advanced/smart-account-signatures).
- **ERC-8569.** Interface `0xcf61b5e4`. Policies, ballots, and proofs follow Glaux's direct SLH-DSA quorum adapter, `CounterfactualQuorumPqErc8569Adapter`, which accepts at most four ballots. Its context differs from the ERC-7913 profile. The tests compare the encoded proof with the Rust and Solidity fixture and verify its signatures.

Decoders accept only the canonical encoding.

## Signer backends

| Backend | Behavior |
| --- | --- |
| `createSoftwareBackend()` (default) | FIPS 205 over `crypto.hash`, or over `@noble/hashes` SHA-256 on runtimes without it. Blocks the event loop while it signs. |
| `createOpenSslBackend({ binary })` | Node.js 22.3 or later only. It loads the Node builtins it needs through `process.getBuiltinModule` when called, so importing the package never requires them. Signs with OpenSSL 3.5 or later. Writes the secret key to a temporary `0600` file for each signature, and fails the signature if that file cannot be overwritten and removed. |
| Your own | An object with `algorithm`, `keygen`, `sign`, and `verify`. |

`@glaux-eth/sdk` can be connected as a custom backend or inside `submitter`. This package does not import it, and no adapter for it has been written or tested.

## WDK compatibility

The package extends `@tetherto/wdk-wallet` directly. The `@tetherto` packages are pinned to exact beta versions, because betas can change their interfaces:

- `WalletManagerEvmPq extends WalletManager`
- `WalletAccountReadOnlyEvmPq extends WalletAccountReadOnly`
- `WalletAccountEvmPq extends WalletAccountReadOnlyEvmPq`
- `WdkPqError extends ValueError`
- Re-exports `@tetherto/wdk-wallet` and `WalletManager`

`test/wdk-real-integration.test.mjs` registers `WalletManagerEvmPq` inside `@tetherto/wdk` (`1.0.0-beta.24`) with `@tetherto/wdk-policies` (`1.0.0-beta.3`).

Package exports under `.` map `types` to `./types/index.d.ts`, `bare` to `./bare.js`, and `default` to `./src/index.mjs`. The manifest is exported as `./package` and `./package.json`. `bare.js` imports `bare-wdk-runtime/global` and `bare-structured-clone/global` and re-exports `./src/index.mjs` with `{ imports: 'bare-wdk-runtime/imports' }`. Runtime dependencies are `@tetherto/wdk-wallet`, `@noble/hashes`, `bare-wdk-runtime`, and `bare-structured-clone`.

| Area | Behavior |
| --- | --- |
| `sendTransaction`, `transfer` | Need an explicit `chainId` and the Safe's `nonce`. Broadcast through `submitter`. |
| `sign(message)` | Same call. Returns an ERC-7913 envelope over a Safe message on the configured chain. |
| `signTransaction` | Returns the signed Safe transaction object (`SignedSafeTransaction`), not raw transaction bytes. |
| `getBalance`, `getTokenBalance`, `getTransactionReceipt`, `getTransaction`, `waitForTransaction` | Call JSON-RPC through the configured `provider` or `transport` and throw `ProviderRequiredError` without one. If the node does not know the `finalized` block tag, `getTransaction` reports an included transaction as `confirmed`. Internal errors and rate limits on that query throw `ProviderError`. |
| `wallet.getFeeRates()` | Manager method that returns `normal = eth_gasPrice` and `fast = normal * 2n`. It remains available after disposal and throws `ProviderRequiredError` without `provider` or `transport`. |
| `quoteSendTransaction`, `quoteTransfer` | Return the outer Safe transaction fee. See [Fees](#fees). Require `provider`, `transport`, or `quoteOuterFee`. |
| `keyPair` | Returns `null` on `WalletAccountEvmPq` (and is omitted by the `WdkPolicies` proxy), so private keys are not exposed. |
| `dispose()` | Erases owned key material. Existing read-only accounts continue to support verification and RPC reads. |

## Grant overview

**Goal.** Let WDK integrators offer post-quantum Safe accounts without changing how their applications open wallets, request signatures, or apply policies.

**In this prototype.** Direct `@tetherto/wdk-wallet` inheritance, key derivation and erasure (`DisposalError`), both signature envelopes, preview checks, a transactional spending limit, optional JSON-RPC reads, outer-transaction quotes and fee caps, `bare.js` entrypoint, TypeScript declarations (`types/index.d.ts`), and integration tests with real `@tetherto/wdk` and `@tetherto/wdk-policies`. The companion package `wdk-safe-erc7913-owner` contains the Safe owner contract, `SafeErc7913SlhOwner.sol`, which decodes the ERC-7913 envelope and calls the verifier.

**Remaining work:**

1. Run `bare.js` on an actual Bare runtime. Only its syntax and the package's static imports are checked here.
2. Write a `submitter` for a public testnet and compare its fees with the quotes.
3. Store budgets durably, so a restart does not reset them.
4. Commission an independent review of the cryptography, key handling, and contracts.

**Cost to expect.** One signature is 7,856 bytes. The companion package measures these figures in Foundry for one signature with `SafeErc7913SlhOwner.sol` and Safe 1.5.0:

| Operation | Gas |
| --- | ---: |
| Owner `isValidSignature`, execution only | 816,407 |
| Safe `isValidSignature`, execution only | 870,022 |
| Safe `execTransaction` with an ETH transfer, full transaction | 1,105,830 |

That suits treasury and high-value accounts more than small daily payments.

## Limits

- **The Safe decides.** The module does not read the Safe's owners or threshold. Another owner with a classical key can weaken the whole account.
- **Off-chain verification only.** `verify` checks the signature, not whether the Safe would accept it.
- **Quotes are estimates.** The built-in quote models one SLH-DSA owner and does not simulate `execTransaction`. `getFeeRates` derives `fast` simply as `2 * eth_gasPrice`.
- **One key, one owner.** Register each account's key with only one owner contract per Safe. Safe counts owner addresses, so a reused key can fill several places in the threshold.
- **Bare entrypoint untested at runtime.** `bare.js` passes syntax checks and the package's only static `node:` import is `node:crypto`, but it has not been executed on a Bare runtime. `createOpenSslBackend` requires Node.js.
- **Erasure is best effort.** It cannot reach a seed phrase held as a string or copies inside Node and OpenSSL.
- **No side-channel hardening** in the software backend.
- **Plain calls only.** Safe `DELEGATECALL`, batching, and gas refunds are refused.
- **Budgets live in memory.** A restart clears them, and two processes do not share them.

## Tests

From `wdk-wallet-evm-pq/`:

```sh
npm install
npm test
```

This runs 119 tests across 16 suites: unit and SLH-DSA parity tests in `test/wdk-wallet-evm-pq.test.mjs`, spending-limit regression tests in `test/policy-bridge.test.mjs`, and real `@tetherto/wdk` and `@tetherto/wdk-policies` integration tests in `test/wdk-real-integration.test.mjs`.

Most unit tests use a fast stand-in signer defined in the test file. The last suite runs real SLH-DSA. Set `OPENSSL` to an OpenSSL 3.5 or later executable to require the byte-for-byte comparison. With `OPENSSL` unset, the test looks for `openssl` on `PATH` and skips the comparison if it lacks SLH-DSA support. The OpenSSL tests need a writable temporary directory. Set `TMPDIR` if your sandbox restricts the default directory.

The ERC-8569 parity test reads `test/fixtures/pq_erc8569.bin` and fails if the fixture is missing.

To check code style, `bare.js` syntax, the TypeScript declarations, and the consumer usage example (`test/types.mts`):

```sh
npm run lint
```

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE)

AI tools assisted with implementation and review.
