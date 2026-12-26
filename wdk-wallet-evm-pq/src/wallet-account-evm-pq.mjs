// SPDX-License-Identifier: MIT
import {
  DisposalError, MaximumFeeExceededError, TransactionError, TransferError, WalletAccountReadOnly
} from '@tetherto/wdk-wallet'
import * as rpc from './internal/rpc.mjs'
import { normalizeConfig } from './config.mjs'
import { Erc7913PqSigner, decodeErc7913Envelope, encodeErc7913Envelope, encodeErc7913Signer } from './erc7913-pq-signer.mjs'
import { ERC8569_SLH_CONTEXT, quorumBallotDigest } from './erc8569-quorum.mjs'
import { ERROR_CODES, WdkPqError, callWithSafeError, disposeSigner, fail } from './errors.mjs'
import { assertKnownKeys, concat, toBytes, toHex, toUint, word } from './internal/bytes.mjs'
import { addressWord, normalizeNonZeroAddress, parseInteger, selector } from './internal/ethereum.mjs'
import { previewDigest, safeMessageId, safeTransactionHash } from './safe-hash.mjs'

/** Every method that releases a signature. A policy layer must gate all of them. */
export const SIGNING_OPERATIONS = Object.freeze([
  'sign', 'signTypedData', 'signSafeMessage', 'signTransaction', 'sendTransaction', 'transfer', 'signErc8569Ballot'
])

/**
 * Methods this package adds that release no signature. WDK does not know them, so a wildcard rule
 * in `WdkPolicies` governs them like signing calls unless they are passed as `policyExclusions`.
 */
export const WDK_PQ_POLICY_EXCLUSIONS = Object.freeze([
  'getPublicKey', 'getErc7913Signer', 'getMessageId', 'verifyDigest', 'simulateTransaction'
])

const TX_KEYS = ['chainId', 'to', 'value', 'data', 'nonce', 'safeTxHash']
const always = () => true

/** The stated digest must be present and equal to the one computed from the request's own content. */
function assertDigest (stated, computed, name) {
  if (stated === undefined || stated === null) {
    fail(ERROR_CODES.DIGEST_REQUIRED, `${name} is required, so the request can be checked against its preview.`)
  }
  if (toHex(toBytes(stated, 32, name)) !== computed) {
    fail(ERROR_CODES.DIGEST_MISMATCH, `${name} does not match the content of the request. Nothing was signed.`)
  }
}

function snapshotMessage (message) {
  if (typeof message === 'string') return message
  if (message instanceof Uint8Array) return toBytes(message)
  fail(ERROR_CODES.INVALID_ARGUMENT, 'message must be a string or a Uint8Array.')
}

function transferCall (options) {
  assertKnownKeys(options, ['chainId', 'token', 'recipient', 'amount', 'nonce', 'safeTxHash'], 'transfer')
  const { chainId, token, recipient, amount, nonce, safeTxHash } = options
  normalizeNonZeroAddress(recipient, 'recipient')
  const data = toHex(concat(
    selector('transfer(address,uint256)'), addressWord(recipient, 'recipient'), word(amount, 'amount')))
  return { chainId, to: token, data, nonce, safeTxHash }
}

function callFields (tx) {
  return {
    to: normalizeNonZeroAddress(tx.to, 'to'),
    value: toUint(tx.value ?? 0n, 'value'),
    data: toHex(toBytes(tx.data ?? '0x', undefined, 'data'))
  }
}

/** Public view of an account: addresses, keys and verification. It holds no secret. */
export class WalletAccountReadOnlyEvmPq extends WalletAccountReadOnly {
  /**
   * Creates a new read-only wallet account.
   * @param {ReadOnlyAccountOptions} options - Public identity and Safe configuration.
   * @throws {WdkPqError} If the key or configuration is invalid.
   */
  constructor ({ config, index, path, publicKey }) {
    const normalized = normalizeConfig(config)
    super(typeof normalized.safe === 'string' ? normalized.safe : undefined, normalized)
    this._index = index ?? null
    this._path = path ?? null
    // Only the signing subclass may omit the key, because it derives it on demand.
    this._publicKey = publicKey === undefined && new.target !== WalletAccountReadOnlyEvmPq
      ? null
      : toHex(toBytes(publicKey, 32, 'publicKey'))
  }

  /** Public settings omit credentials, mutable policy state and signing capabilities. */
  get config () {
    const { chainId, verifiers, transactionMaxFee, transferMaxFee } = this._config
    return Object.freeze({ chainId, verifiers, transactionMaxFee, transferMaxFee })
  }

  get index () {
    return this._index
  }

  get path () {
    return this._path
  }

  get chainId () {
    return this._config.chainId
  }

  /** PK.seed || PK.root as hex. */
  async getPublicKey () {
    return this._publicKey
  }

  /** ERC-7913 signer bytes, `verifier || key`. Register these with the Safe's signer contract. */
  async getErc7913Signer () {
    return encodeErc7913Signer(this._config.verifiers.erc7913, await this.getPublicKey())
  }

  /**
   * Returns the account's address. Only the configured Safe can receive funds.
   * @returns {Promise<string>} The checksummed Safe address.
   * @throws {WdkPqError} If no Safe is configured or its resolver fails.
   * @throws {DisposalError} If the signing account has been disposed.
   */
  async getAddress () {
    this._assertLive()
    if (this._address) return super.getAddress()
    this._safeAddress ??= this._resolveAddress().catch(error => {
      this._safeAddress = undefined
      throw error
    })
    const address = await this._safeAddress
    this._assertLive()
    return address
  }

  /** @private */
  async _resolveAddress () {
    const { safe, chainId } = this._config
    if (safe === undefined) {
      fail(ERROR_CODES.ADDRESS_UNAVAILABLE, 'Set config.safe: a post-quantum key has no address of its own.')
    }
    const request = { index: this._index, path: this._path, chainId, signer: await this.getErc7913Signer() }
    // A resolver can read from an RPC endpoint, so its raw error may quote credentials.
    const address = await callWithSafeError(() => safe(request),
      ERROR_CODES.ADDRESS_UNAVAILABLE, 'Safe address lookup failed.')
    return normalizeNonZeroAddress(address, 'safe')
  }

  /** @private */
  _assertLive () {
    if (this.disposed) throw new DisposalError('The account has been disposed.')
  }

  /** @private */
  _assertChain (chainId) {
    if (chainId === undefined || chainId === null) {
      fail(ERROR_CODES.CHAIN_ID_REQUIRED, 'An explicit chainId is required. Nothing was signed.')
    }
    if (parseInteger(chainId) !== this._config.chainId) {
      fail(ERROR_CODES.CHAIN_ID_MISMATCH, `This wallet signs only for chain ${this._config.chainId}.`)
    }
  }

  /**
   * Returns the account's native token balance.
   * @returns {Promise<bigint>} The Safe balance in wei at the latest block.
   * @throws {ProviderRequiredError} If no RPC endpoint was configured.
   * @throws {ProviderError} If the balance request fails.
   */
  async getBalance () {
    rpc.requireProvider(this._config)
    return rpc.balance(this._config, await this.getAddress())
  }

  /**
   * Returns the account balance for a specific token.
   * @param {string} tokenAddress - ERC-20 contract to query.
   * @returns {Promise<bigint>} The Safe balance in token base units.
   * @throws {ValueError} If the token address is invalid.
   * @throws {InvalidTokenError} If the contract cannot answer balanceOf.
   * @throws {ProviderRequiredError} If no RPC endpoint was configured.
   * @throws {ProviderError} If the call fails.
   */
  async getTokenBalance (tokenAddress) {
    rpc.requireProvider(this._config)
    const token = normalizeNonZeroAddress(tokenAddress, 'tokenAddress')
    return rpc.balance(this._config, await this.getAddress(), token)
  }

  /**
   * Returns a transaction's receipt.
   * @param {string} hash - Outer transaction hash from the submitter.
   * @returns {Promise<RpcReceipt | null>} Raw receipt or null before inclusion.
   * @throws {ValueError} If the hash is invalid.
   * @throws {ProviderRequiredError} If no RPC endpoint was configured.
   * @throws {ProviderError} If the receipt request fails.
   */
  async getTransactionReceipt (hash) {
    this._assertLive()
    return rpc.receipt(this._config, hash)
  }

  /**
   * Returns a normalized, finality-based receipt for a transaction.
   * @param {string} hash - Outer transaction hash from the submitter.
   * @returns {Promise<EvmReceipt>} WDK status with the underlying receipt.
   * @throws {ValueError} If the hash is invalid.
   * @throws {NoSuchElementError} If the provider has no record of the hash.
   * @throws {ProviderRequiredError} If no RPC endpoint was configured.
   * @throws {ProviderError} If the provider fails to return transaction data.
   */
  async getTransaction (hash) {
    this._assertLive()
    return rpc.transaction(this._config, hash)
  }

  /**
   * Quotes the costs of a send transaction operation. The fee covers the outer Safe transaction and
   * its SLH-DSA verification: `config.quoteOuterFee` if set, else an estimate for a 1-of-1 Safe.
   * @param {QuoteRequest | SignedSafeTransaction} tx - Inner Safe call to estimate.
   * @returns {Promise<FeeQuote>} Estimated outer transaction cost in wei.
   * @throws {ValueError} If the call, supplied preview or custom quote is invalid.
   * @throws {ProviderRequiredError} If neither an RPC endpoint nor `quoteOuterFee` was configured.
   * @throws {ProviderError} If estimation fails.
   * @throws {TransactionError} If the call cannot execute.
   */
  async quoteSendTransaction (tx) {
    return this._quote(tx, false)
  }

  /**
   * Quotes the costs of a transfer operation, including the outer Safe transaction.
   * @param {TransferQuoteRequest} options - Token, recipient and amount in base units.
   * @returns {Promise<FeeQuote>} Estimated outer transaction cost in wei.
   * @throws {ValueError} If the transfer, supplied preview or custom quote is invalid.
   * @throws {ProviderRequiredError} If neither an RPC endpoint nor `quoteOuterFee` was configured.
   * @throws {ProviderError} If estimation fails.
   * @throws {TransferError} If the transfer cannot execute.
   */
  async quoteTransfer (options) {
    this._requireQuoteSource()
    return this._quote(transferCall(options), true)
  }

  /** @private */
  _requireQuoteSource () {
    if (this._config.quoteOuterFee === undefined) rpc.requireProvider(this._config)
  }

  /** @private */
  async _quote (tx, transfer) {
    this._requireQuoteSource()
    if (tx?.transaction !== undefined || tx?.safeTxHash !== undefined) {
      return this._quoteOuter(await this._prepareTransaction(tx, true), transfer)
    }
    assertKnownKeys(tx, TX_KEYS, 'transaction')
    if (tx.chainId !== undefined) this._assertChain(tx.chainId)
    const transaction = callFields(tx)
    if (tx.nonce !== undefined) transaction.nonce = toUint(tx.nonce, 'nonce')
    return this._quoteOuter({ safe: await this.getAddress(), transaction: Object.freeze(transaction) }, transfer)
  }

  /** Prices the transaction that reaches the chain, never the inner call alone. @private */
  async _quoteOuter ({ safe, transaction, safeTxHash }, transfer) {
    const { chainId, provider, quoteOuterFee } = this._config
    if (quoteOuterFee === undefined) return rpc.quote(this._config, safe, transaction, transfer)
    const request = Object.freeze({ chainId, provider, safe, transaction, safeTxHash })
    const fee = await callWithSafeError(() => quoteOuterFee(request),
      ERROR_CODES.QUOTE_FAILED, 'The custom outer fee quote failed.')
    this._assertLive()
    return { fee: toUint(fee, 'The quoteOuterFee result') }
  }

  /** @private */
  async _prepareTransaction (tx, allowSigned = false) {
    this._assertLive()
    this._assertChain(tx?.chainId)
    const { chainId } = this._config
    const signed = allowSigned && tx.transaction !== undefined
    if (signed) {
      assertKnownKeys(tx, ['chainId', 'safe', 'transaction', 'safeTxHash', 'signer', 'signature', 'envelope'], 'signed transaction')
      assertKnownKeys(tx.transaction, ['to', 'value', 'data', 'nonce'], 'Safe call')
    } else assertKnownKeys(tx, TX_KEYS, 'transaction')
    const call = signed ? tx.transaction : tx
    const transaction = Object.freeze({ ...callFields(call), nonce: toUint(call.nonce, 'nonce') })
    const stated = tx.safeTxHash == null ? tx.safeTxHash : toHex(toBytes(tx.safeTxHash, 32, 'safeTxHash'))
    const fields = signed && {
      safe: normalizeNonZeroAddress(tx.safe, 'safe'),
      signer: toHex(toBytes(tx.signer, 52, 'signer')),
      signature: toHex(toBytes(tx.signature)),
      envelope: toHex(toBytes(tx.envelope))
    }
    const safe = await this.getAddress()
    const safeTxHash = safeTransactionHash({ chainId, safe, transaction })
    if (signed || stated !== undefined) assertDigest(stated, safeTxHash, 'safeTxHash')
    const prepared = { chainId, safe, transaction, safeTxHash }
    if (!signed) return prepared
    if (fields.safe !== safe || fields.signer !== await this.getErc7913Signer() ||
      decodeErc7913Envelope(fields.envelope).signature !== fields.signature ||
      !await this.verifyDigest(safeTxHash, fields.envelope)) {
      fail(ERROR_CODES.INVALID_ARGUMENT, 'Invalid signed Safe transaction.')
    }
    return Object.freeze({ ...prepared, ...fields })
  }

  /** Safe message ID of a text, byte or typed-data message, as the user should see it in a preview. */
  async getMessageId (content) {
    return this._messageId(previewDigest(content))
  }

  /** Checks an envelope returned by `sign` or `signTypedData`. Malformed input returns false. */
  async verify (content, envelope) {
    let digest
    try {
      digest = previewDigest(content)
    } catch (error) {
      if (error instanceof WdkPqError && error.code === ERROR_CODES.INVALID_ARGUMENT) return false
      throw error
    }
    return this.verifyDigest(await this._messageId(digest), envelope)
  }

  /** Checks an envelope over a digest such as a `safeTxHash`. Off-chain only: Safe owners are not read. */
  async verifyDigest (digest, envelope) {
    let message
    let decoded
    try {
      message = toBytes(digest, 32, 'digest')
      decoded = decodeErc7913Envelope(envelope)
    } catch (error) {
      if (error instanceof WdkPqError) return false
      throw error
    }
    const { backend, verifiers } = this._config
    if (decoded.verifier !== verifiers.erc7913 || decoded.publicKey !== await this.getPublicKey()) return false
    const request = {
      publicKey: toBytes(decoded.publicKey),
      message,
      context: new Uint8Array(0),
      signature: toBytes(decoded.signature)
    }
    return await callWithSafeError(() => backend.verify(request),
      ERROR_CODES.SIGNER_FAULT, 'The backend could not verify the signature.') === true
  }

  async _messageId (digest) {
    return safeMessageId({ chainId: this._config.chainId, safe: await this.getAddress(), digest })
  }
}

function refuse (names, code, describe) {
  for (const name of names) {
    Object.defineProperty(WalletAccountReadOnlyEvmPq.prototype, name, {
      configurable: true,
      writable: true,
      value: async function () { fail(code, describe(name)) }
    })
  }
}
refuse(SIGNING_OPERATIONS, ERROR_CODES.READ_ONLY, name => `${name} needs a signing key; this account is read-only.`)

/**
 * A Safe owner that releases verified SLH-DSA-SHA2-128s signatures.
 * @implements {IWalletAccount<SignedSafeTransaction>}
 */
export class WalletAccountEvmPq extends WalletAccountReadOnlyEvmPq {
  /**
   * Creates an account with an owned seed or an external PQ signer.
   * @param {SigningAccountOptions} options - Account identity, key source and safeguards.
   * @throws {WdkPqError} If the configuration or seed is invalid.
   */
  constructor ({ seed, index, path, config, signer, ownsSigner = false }) {
    super({ config, index, path })
    const { verifiers, backend } = this._config
    this._signer = signer ?? new Erc7913PqSigner({ seed, verifier: verifiers.erc7913, backend })
    this._ownsSigner = !signer || ownsSigner
    this._external = Boolean(signer)
    this._disposed = false
  }

  /** No key material is exposed through WDK. */
  get keyPair () {
    return null
  }

  get disposed () {
    return this._disposed || this._signer.disposed
  }

  /** Returns the 32-byte SLH-DSA public key as hex. */
  async getPublicKey () {
    this._assertLive()
    this._publicKey ??= toHex(toBytes(await callWithSafeError(() => this._signer.getPublicKey(),
      ERROR_CODES.SIGNER_FAULT, 'The signer could not provide a public key.'), 32, 'publicKey'))
    this._assertLive()
    return this._publicKey
  }

  /** @private */
  async _signDigest (digest, context = '') {
    this._assertLive()
    if (!this._external) return this._signer.sign(digest, { context })
    const publicKey = toBytes(await this.getPublicKey())
    this._assertLive()
    const produced = await callWithSafeError(() => this._signer.signDigest(digest, { context }),
      ERROR_CODES.SIGNER_FAULT, 'The external signer could not sign.')
    const signature = toBytes(produced, 7856, 'signature')
    const request = {
      publicKey, signature: signature.slice(), message: toBytes(digest), context: new TextEncoder().encode(context)
    }
    const valid = await callWithSafeError(() => this._config.backend.verify(request),
      ERROR_CODES.SIGNER_FAULT, 'The backend could not verify the signature.')
    this._assertLive()
    if (valid !== true) fail(ERROR_CODES.SIGNER_FAULT, 'The external signature does not verify.')
    return toHex(signature)
  }

  /** @private */
  async _signEnvelope (digest) {
    const signature = await this._signDigest(digest)
    const publicKey = await this.getPublicKey()
    this._assertLive()
    return { signature, envelope: encodeErc7913Envelope({ verifier: this._config.verifiers.erc7913, publicKey, signature }) }
  }

  /**
   * Signs a text or byte message as a Safe message and returns the ERC-7913 envelope. WDK callers
   * pass only `message`: the digest always binds the wallet's chain. `chainId` and `messageId` are
   * checked when given.
   */
  async sign (message, { chainId = this._config.chainId, messageId } = {}) {
    this._assertLive()
    this._assertChain(chainId)
    return (await this._signMessage('sign', { message: snapshotMessage(message) }, messageId, false)).envelope
  }

  /** Signs EIP-712 data as a Safe message. `domain.chainId` is mandatory. */
  async signTypedData (typedData, { messageId } = {}) {
    this._assertLive()
    const snapshot = this._snapshotTypedData(typedData)
    return (await this._signMessage('signTypedData', { typedData: snapshot }, messageId, false)).envelope
  }

  /**
   * Signs a Safe message that was previewed elsewhere, such as in the Safe interface. The message ID
   * is recomputed from the content and must equal `messageId`.
   *
   * @param {object} request
   * @param {bigint | number} request.chainId
   * @param {string} request.messageId The ID shown by the preview.
   * @param {string | Uint8Array} [request.message] Either this
   * @param {object} [request.typedData] or this.
   */
  async signSafeMessage (request) {
    this._assertLive()
    assertKnownKeys(request, ['chainId', 'messageId', 'message', 'typedData'], 'message request')
    const { chainId, messageId, message, typedData } = request
    this._assertChain(chainId)
    if ((message === undefined) === (typedData === undefined)) {
      fail(ERROR_CODES.INVALID_ARGUMENT, 'Pass either message or typedData.')
    }
    const content = message === undefined
      ? { typedData: this._snapshotTypedData(typedData) }
      : { message: snapshotMessage(message) }
    return this._signMessage('signSafeMessage', content, messageId, true)
  }

  /**
   * Signs a Safe transaction: a CALL with no gas refund. EVM transactions have no post-quantum
   * signature field, so this key never signs one, with or without a chain ID.
   *
   * @param {object} tx `{ chainId, to, nonce, value?, data?, safeTxHash? }`. `nonce` is the Safe's.
   *   A `safeTxHash` from a preview must match the one computed here.
   */
  async signTransaction (tx) {
    const prepared = await this._prepareTransaction(tx)
    // The signature can be executed by anyone who holds it, so releasing it counts as the spend.
    // The policy recognizes the hash when the result goes to sendTransaction and does not charge twice.
    const { transaction, safeTxHash } = prepared
    return this._guard('signTransaction', { transaction, safeTxHash },
      () => this._signPrepared(prepared), { shouldRollback: always })
  }

  /** Signs a Safe transaction and hands it to `config.submitter`. Resolves to `{ hash, fee }`. */
  async sendTransaction (tx) {
    return this._send('sendTransaction', tx)
  }

  /** ERC-20 transfer: `{ chainId, token, recipient, amount, nonce, safeTxHash? }`. */
  async transfer (options) {
    this._assertLive()
    this._assertChain(options?.chainId)
    return this._send('transfer', transferCall(options))
  }

  /**
   * Previews a transaction and asks the policy whether it would fit. Signs, sends and reserves
   * nothing. `charges` is null when no policy is configured, and empty when this Safe transaction is
   * already charged.
   */
  async simulateTransaction (tx) {
    const { transaction, safeTxHash } = await this._prepareTransaction(tx)
    const { policy } = this._config
    const charges = policy === undefined
      ? null
      : (await policy.reserve(await this._context('sendTransaction', { transaction, safeTxHash }, true))).charges
    return { safeTxHash, transaction, charges }
  }

  /**
   * Signs one ERC-8569 ballot for `verifiers.erc8569`. `subject` is opaque, so `digest` must be the
   * ballot digest obtained independently, for example from the adapter's `ballotDigest` view.
   * Refused with `UNSUPPORTED` when that verifier is not configured.
   */
  async signErc8569Ballot (request) {
    this._assertLive()
    assertKnownKeys(
      request, ['chainId', 'consumer', 'rosterRoot', 'policy', 'subject', 'index', 'mask', 'digest'], 'ballot')
    const { chainId, digest, mask = 1n, consumer, rosterRoot, policy, subject, index } = request
    this._assertChain(chainId)
    const verifier = this._config.verifiers.erc8569
    if (verifier === undefined) fail(ERROR_CODES.UNSUPPORTED, 'signErc8569Ballot needs config.verifiers.erc8569.')
    const ballot = Object.freeze({
      consumer,
      policy,
      index,
      mask,
      verifier,
      rosterRoot: toHex(toBytes(rosterRoot, 32, 'rosterRoot')),
      subject: toHex(toBytes(subject, 32, 'subject'))
    })
    const computed = quorumBallotDigest({ ...ballot, chainId: this._config.chainId })
    assertDigest(digest, computed, 'digest')
    const signature = await this._guard('signErc8569Ballot', { ballot },
      () => this._signDigest(computed, ERC8569_SLH_CONTEXT), { shouldRollback: always })
    return { index: Number(ballot.index), mask: BigInt(mask), signature }
  }

  /** A view without key, policy or submitter. It keeps working after `dispose()`. */
  async toReadOnlyAccount () {
    this._assertLive()
    const { chainId, provider, transport, verifiers, backend, quoteOuterFee } = this._config
    const safe = this._config.safe === undefined ? undefined : await this.getAddress()
    const publicKey = await this.getPublicKey()
    this._assertLive()
    return new WalletAccountReadOnlyEvmPq({
      config: { chainId, provider, transport, verifiers, safe, backend, quoteOuterFee },
      index: this._index,
      path: this._path,
      publicKey
    })
  }

  /** Overwrites the account's key buffers. Idempotent. */
  dispose () {
    if (this._disposed) return
    this._disposed = true
    if (this._ownsSigner) disposeSigner(this._signer)
  }

  /** Copied, so the caller cannot change the data between the checks and the signature. */
  _snapshotTypedData (typedData) {
    let snapshot
    try {
      snapshot = structuredClone(typedData)
    } catch {
      fail(ERROR_CODES.INVALID_ARGUMENT, 'Typed data must be structured-cloneable.')
    }
    const chainId = snapshot?.domain?.chainId
    this._assertChain(typeof chainId === 'string' ? parseInteger(chainId) : chainId)
    return snapshot
  }

  async _signMessage (operation, content, messageId, required) {
    const stated = messageId == null ? messageId : toHex(toBytes(messageId, 32, 'messageId'))
    const digest = previewDigest(content.message ?? content.typedData)
    const computed = await this._messageId(digest)
    if (required || stated !== undefined) assertDigest(stated, computed, 'messageId')
    const signed = await this._guard(operation, content,
      () => this._signEnvelope(computed), { shouldRollback: always })
    return { messageId: computed, ...signed }
  }

  /** @private */
  async _signPrepared (prepared) {
    const signed = await this._signEnvelope(prepared.safeTxHash)
    const signer = await this.getErc7913Signer()
    this._assertLive()
    return Object.freeze({ ...prepared, signer, ...signed })
  }

  /** @private */
  async _send (operation, tx) {
    const prepared = await this._prepareTransaction(tx, true)
    const { submitter, provider, transactionMaxFee, transferMaxFee } = this._config
    if (submitter === undefined) fail(ERROR_CODES.UNSUPPORTED, `${operation} needs config.submitter.`)
    const transfer = operation === 'transfer'
    const maxFee = transfer ? transferMaxFee : transactionMaxFee
    if (maxFee !== undefined) {
      const { fee } = await this._quoteOuter(prepared, transfer)
      if (fee > maxFee) throw new MaximumFeeExceededError('The estimated fee exceeds the configured maximum.')
    }
    let submitted = false
    let rejectedBeforeBroadcast = false
    const { transaction, safeTxHash } = prepared
    return this._guard(operation, { transaction, safeTxHash }, async () => {
      const signed = prepared.envelope ? prepared : await this._signPrepared(prepared)
      this._assertLive()
      submitted = true
      let receipt
      try {
        receipt = await submitter({ provider, ...signed, maxFee })
      } catch (cause) {
        rejectedBeforeBroadcast = cause?.notBroadcast === true
        const reason = rejectedBeforeBroadcast ? 'NOT_BROADCAST' : 'BROADCAST_UNKNOWN'
        const hash = cause?.hash
        throw submissionError(transfer, reason, prepared,
          typeof hash === 'string' && /^0x[0-9a-f]{64}$/i.test(hash) ? hash : undefined)
      }
      let hash
      let result
      try {
        hash = toHex(toBytes(receipt?.hash, 32, 'transaction hash'))
        result = { hash, fee: toUint(receipt.fee, 'fee') }
      } catch {
        throw submissionError(transfer, 'INVALID_RECEIPT', prepared, hash)
      }
      // Already broadcast, so this is not a MaximumFeeExceededError: that one means nothing was sent.
      if (maxFee !== undefined && result.fee > maxFee) {
        throw submissionError(transfer, 'MAX_FEE_EXCEEDED', prepared, result.hash)
      }
      return result
    }, {
      // Only a guaranteed refusal can undo a charge after handing out a signature.
      shouldRollback: () => !submitted || rejectedBeforeBroadcast
    })
  }

  /** @private */
  async _context (operation, details, isSimulation) {
    return Object.freeze({
      operation, chainId: this._config.chainId, account: await this.getAddress(), ...details, isSimulation
    })
  }

  async _guard (operation, details, action, options) {
    const { policy } = this._config
    if (policy === undefined) return action()
    return policy.run(await this._context(operation, details, false), action, options)
  }
}

function submissionError (transfer, reason, { safeTxHash }, hash) {
  const Failure = transfer ? TransferError : TransactionError
  const notBroadcast = reason === 'NOT_BROADCAST'
  const message = {
    NOT_BROADCAST: 'The submitter rejected the request before broadcast.',
    MAX_FEE_EXCEEDED: 'The transaction was submitted, but its fee exceeds the configured maximum.'
  }[reason] ?? 'Check the submission before retrying.'
  return Object.assign(new Failure(message, { reason }), { hash, safeTxHash, notBroadcast })
}
