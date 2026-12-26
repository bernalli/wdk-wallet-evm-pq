// SPDX-License-Identifier: MIT
import { DisposalError } from '@tetherto/wdk-wallet'
import { ERROR_CODES, callWithSafeError, fail } from './errors.mjs'
import {
  concat, dynamicBytes, equalBytes, secretCopy, toBytes, toHex, utf8, word, zeroize
} from './internal/bytes.mjs'
import { normalizeAddress, normalizeNonZeroAddress } from './internal/ethereum.mjs'
import { assertBackend } from './slh-dsa-backends.mjs'

export const SLH_PK_BYTES = 32
export const SLH_SIG_BYTES = 7856
export const SLH_SEED_BYTES = 48
export const SLH_SK_BYTES = 64

/** `verify(bytes,bytes32,bytes)`: both the ERC-7913 selector and its success value. */
export const ERC7913_MAGIC = '0x024ad318'
/** abi.encode(bytes signer, bytes signature) for a 52-byte signer and a 7,856-byte signature. */
export const ERC7913_ENVELOPE_BYTES = 8064

/** ERC-7913 signer: `bytes.concat(verifier, key)`, here 20 + 32 bytes. */
export function encodeErc7913Signer (verifier, publicKey) {
  return toHex(concat(
    toBytes(normalizeNonZeroAddress(verifier, 'verifier')),
    toBytes(publicKey, SLH_PK_BYTES, 'publicKey')
  ))
}

export function decodeErc7913Signer (signer) {
  const bytes = toBytes(signer, 20 + SLH_PK_BYTES, 'signer')
  return {
    verifier: normalizeNonZeroAddress(toHex(bytes.subarray(0, 20)), 'verifier'),
    publicKey: toHex(bytes.subarray(20))
  }
}

/**
 * `abi.encode(bytes signer, bytes signature)`.
 *
 * ERC-7913 standardizes the signer bytes and the verifier call. This two-field container is this
 * package's own transport format, so the contract that receives it must decode it the same way.
 */
export function encodeErc7913Envelope ({ verifier, publicKey, signature }) {
  const signer = dynamicBytes(toBytes(encodeErc7913Signer(verifier, publicKey)))
  return toHex(concat(
    word(0x40),
    word(0x40 + signer.length),
    signer,
    dynamicBytes(toBytes(signature, SLH_SIG_BYTES, 'signature'))
  ))
}

/** Strict inverse of `encodeErc7913Envelope`. Rejects every non-canonical encoding. */
export function decodeErc7913Envelope (envelope) {
  const bytes = toBytes(envelope, undefined, 'envelope')
  if (bytes.length !== ERC7913_ENVELOPE_BYTES) {
    fail(ERROR_CODES.INVALID_ENCODING, `An ERC-7913 envelope is ${ERC7913_ENVELOPE_BYTES} bytes.`)
  }
  const result = {
    verifier: normalizeAddress(toHex(bytes.subarray(96, 116))),
    publicKey: toHex(bytes.subarray(116, 148)),
    signature: toHex(bytes.subarray(192, 192 + SLH_SIG_BYTES))
  }
  if (bytes.subarray(96, 116).every(byte => byte === 0) ||
    !equalBytes(toBytes(encodeErc7913Envelope(result)), bytes)) {
    fail(ERROR_CODES.INVALID_ENCODING, 'The ERC-7913 envelope is not canonical.')
  }
  return result
}

/** Calldata for `IERC7913SignatureVerifier.verify(key, hash, signature)`. */
export function encodeErc7913VerifyCall ({ publicKey, hash, signature }) {
  const key = dynamicBytes(toBytes(publicKey, SLH_PK_BYTES, 'publicKey'))
  return toHex(concat(
    toBytes(ERC7913_MAGIC),
    word(0x60),
    toBytes(hash, 32, 'hash'),
    word(0x60 + key.length),
    key,
    dynamicBytes(toBytes(signature, SLH_SIG_BYTES, 'signature'))
  ))
}

/**
 * Owns one account's key buffers and drives a stateless backend. The key is expanded on first use.
 */
export class Erc7913PqSigner {
  /**
   * @param {object} options
   * @param {Uint8Array} options.seed SK.seed || SK.prf || PK.seed, 48 bytes. Copied.
   * @param {string} options.verifier ERC-7913 verifier contract.
   * @param {object} options.backend See `assertBackend`.
   */
  constructor ({ seed, verifier, backend }) {
    if (!(seed instanceof Uint8Array) || seed.length !== SLH_SEED_BYTES) {
      fail(ERROR_CODES.INVALID_ARGUMENT, `seed must be ${SLH_SEED_BYTES} bytes.`)
    }
    this._backend = assertBackend(backend)
    this._verifier = normalizeNonZeroAddress(verifier, 'verifier')
    this._seed = secretCopy(seed)
    this._secretKey = null
    this._keygen = null
    this._keygenSeed = null
    this._disposed = false
  }

  get disposed () {
    return this._disposed
  }

  _live () {
    if (this._disposed) throw new DisposalError('The post-quantum signer has been disposed.')
  }

  /** Expands the key once, however many calls are waiting for it. */
  async _key () {
    this._live()
    if (this._secretKey !== null) return this._secretKey
    this._keygen ??= this._expand().finally(() => { this._keygen = null })
    await this._keygen
    this._live()
    return this._secretKey
  }

  async _expand () {
    const seed = secretCopy(this._seed)
    this._keygenSeed = seed
    let produced
    try {
      produced = await callWithSafeError(() => this._backend.keygen(seed),
        ERROR_CODES.SIGNER_FAULT, 'The backend could not generate a key.')
      this._live()
      // A key that does not embed the seed could not be derived again from the wallet backup.
      if (!(produced instanceof Uint8Array) || produced.length !== SLH_SK_BYTES ||
        !equalBytes(produced.subarray(0, SLH_SEED_BYTES), this._seed)) {
        fail(ERROR_CODES.SIGNER_FAULT, 'The backend returned a key that was not derived from the account seed.')
      }
      this._secretKey = secretCopy(produced)
    } finally {
      zeroize(seed)
      this._keygenSeed = null
      if (produced instanceof Uint8Array) zeroize(produced)
    }
  }

  /** PK.seed || PK.root as hex. */
  async getPublicKey () {
    const secretKey = await this._key()
    this._live()
    return toHex(secretKey.subarray(32))
  }

  async getSigner () {
    return encodeErc7913Signer(this._verifier, await this.getPublicKey())
  }

  /**
   * Signs a 32-byte digest that already binds chain, account and purpose. ERC-7913 signatures use
   * the empty SLH-DSA context, so the on-chain verifier must also pass an empty context.
   */
  async sign (digest, { context = '' } = {}) {
    const message = toBytes(digest, 32, 'digest')
    if (typeof context !== 'string') fail(ERROR_CODES.INVALID_ARGUMENT, 'context must be a string.')
    const ctx = utf8(context)
    if (ctx.length > 255) fail(ERROR_CODES.INVALID_ARGUMENT, 'context must be at most 255 bytes.')
    const secretKey = await this._key()
    this._live()
    const publicKey = Uint8Array.from(secretKey.subarray(32))
    const produced = await callWithSafeError(
      () => this._backend.sign({ secretKey, message: message.slice(), context: ctx.slice() }),
      ERROR_CODES.SIGNER_FAULT, 'The backend could not sign.')
    // After dispose() the backend may have read an erased key, so its output is dropped.
    this._live()
    // A faulty hash-based signature can leak one-time key material, so none leaves unchecked.
    if (!(produced instanceof Uint8Array) || produced.length !== SLH_SIG_BYTES) {
      fail(ERROR_CODES.SIGNER_FAULT, 'The backend returned a signature with an invalid size.')
    }
    const signature = Uint8Array.from(produced)
    const valid = await callWithSafeError(
      () => this._backend.verify({ publicKey, message, context: ctx, signature: signature.slice() }),
      ERROR_CODES.SIGNER_FAULT, 'The backend could not verify the signature.')
    this._live()
    if (!valid) fail(ERROR_CODES.SIGNER_FAULT, 'The backend produced a signature that does not verify.')
    return toHex(signature)
  }

  /** Signs a digest and wraps the result with `encodeErc7913Envelope`. */
  async signEnvelope (digest) {
    const signature = await this.sign(digest)
    const publicKey = await this.getPublicKey()
    this._live()
    return { signature, envelope: encodeErc7913Envelope({ verifier: this._verifier, publicKey, signature }) }
  }

  /** Overwrites every key buffer. Idempotent. */
  dispose () {
    this._disposed = true
    zeroize(this._seed, this._keygenSeed, this._secretKey)
  }
}
