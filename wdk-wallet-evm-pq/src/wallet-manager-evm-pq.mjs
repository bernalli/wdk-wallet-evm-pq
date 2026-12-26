// SPDX-License-Identifier: MIT
import WalletManager, { DisposalError, InvalidSignerError } from '@tetherto/wdk-wallet'
import { extract, expand } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha2'
import { normalizeConfig } from './config.mjs'
import { SLH_SEED_BYTES } from './erc7913-pq-signer.mjs'
import { ERROR_CODES, callWithSafeError, disposeSigner, fail } from './errors.mjs'
import { secretCopy, utf8, zeroize } from './internal/bytes.mjs'
import { feeRates } from './internal/rpc.mjs'
import { PQ_ALGORITHM } from './slh-dsa-backends.mjs'
import { WalletAccountEvmPq } from './wallet-account-evm-pq.mjs'

/** @typedef {import('@tetherto/wdk-wallet').FeeRates} FeeRates */
/** @typedef {import('../types/index.js').WalletConfigEvmPq} WalletConfigEvmPq */
/** @typedef {import('../types/index.js').AccountOptions} AccountOptions */
/** @typedef {import('../types/index.js').PqSigner} PqSigner */

export const BIP_44_ETH_PREFIX = "m/44'/60'"

const PQ_SALT = utf8('GLAUX_WDK_PQ_SEED_V1')
const MAX_INDEX = 2 ** 31

function checkSigner (signer) {
  if (signer?.algorithm !== PQ_ALGORITHM || typeof signer.signDigest !== 'function' ||
    typeof signer.getPublicKey !== 'function' || typeof signer.dispose !== 'function' ||
    (signer.isDerivable && typeof signer.derive !== 'function')) {
    throw new InvalidSignerError('The signer must support SLH-DSA-SHA2-128s digest signing.')
  }
  if (signer.disposed) throw new DisposalError('The signer has been disposed.')
  return signer
}

function managerInput (input, config) {
  if (input instanceof Uint8Array) {
    if (input.length < 16 || input.length > 64) fail(ERROR_CODES.INVALID_ARGUMENT, 'A seed is 16 to 64 bytes.')
    return secretCopy(input)
  }
  if (typeof input === 'string') {
    if (config.validateMnemonic && config.validateMnemonic(input) !== true) {
      fail(ERROR_CODES.INVALID_ARGUMENT, 'The seed phrase is invalid.')
    }
    return input // WalletManager validates BIP-39 and expands the phrase.
  }
  if (input && typeof input === 'object') return checkSigner(input)
  fail(ERROR_CODES.INVALID_ARGUMENT, 'Expected a BIP-39 phrase, seed bytes or a PQ signer.')
}

function pathIndex (path) {
  if (typeof path !== 'string' || !/^(?:0|[1-9]\d*)'?(?:\/(?:0|[1-9]\d*)'?)*$/.test(path)) {
    fail(ERROR_CODES.INVALID_ARGUMENT, `Invalid path; expected a path relative to ${BIP_44_ETH_PREFIX}.`)
  }
  const steps = path.split('/').map(step => Number.parseInt(step, 10))
  if (steps.some(step => step >= MAX_INDEX)) fail(ERROR_CODES.INVALID_ARGUMENT, 'A path index must be below 2^31.')
  return steps.at(-1)
}

/** A WDK wallet with one SLH-DSA key per Safe owner path. */
export class WalletManagerEvmPq extends WalletManager {
  /**
   * Creates a new wallet manager from a seed.
   * @overload
   * @param {string | Uint8Array} seed - BIP-39 phrase or 16 to 64 bytes copied on construction.
   * @param {WalletConfigEvmPq} config - Safe, verifiers and signing safeguards.
   * @throws {ValueError} If the seed or wallet configuration is invalid.
   */
  /**
   * Creates a new wallet manager from a default signer.
   * @overload
   * @param {PqSigner} signer - Caller-owned derivable PQ signer.
   * @param {WalletConfigEvmPq} config - Safe, verifiers and signing safeguards.
   * @throws {InvalidSignerError} If the signer cannot derive PQ accounts.
   * @throws {DisposalError} If the signer has been disposed.
   * @throws {ValueError} If the configuration is invalid.
   */
  constructor (seedOrSigner, config) {
    const normalized = normalizeConfig(config)
    super(managerInput(seedOrSigner, normalized), normalized)
    /** @private Accounts of external signers: root signer, then path (undefined for the root itself). */
    this._external = new Map()
  }

  /**
   * Registers a signer with the given name.
   * @param {string} signerName - Name for subsequent account lookups.
   * @param {PqSigner} signer - Caller-owned PQ signing device or implementation.
   * @returns {this} This manager for chaining.
   * @throws {ValueError} If the name is blank.
   * @throws {InvalidSignerError} If the signer cannot sign PQ digests.
   * @throws {DisposalError} If the manager or signer has been disposed.
   */
  addSigner (signerName, signer) {
    this._assertLive()
    return super.addSigner(signerName, checkSigner(signer))
  }

  /**
   * Returns the wallet account at a specific index.
   * @overload
   * @param {number} [index] - Final path component, defaulting to zero.
   * @param {AccountOptions} [options] - Select a registered signer for derivation.
   * @returns {Promise<WalletAccountEvmPq>} The cached account at the requested index.
   * @throws {ValueError} If the index is outside the non-hardened range.
   * @throws {NoSuchElementError} If the requested signer is missing.
   * @throws {InvalidSignerError} If the signer cannot derive PQ accounts.
   * @throws {DisposalError} If the manager or signer has been disposed.
   */
  /**
   * Returns the wallet account associated with a registered signer.
   * @overload
   * @param {string} signerName - Registered name to use without derivation.
   * @returns {Promise<WalletAccountEvmPq>} The signer's root account.
   * @throws {NoSuchElementError} If the signer is missing.
   * @throws {DisposalError} If the manager or signer has been disposed.
   */
  async getAccount (index = 0, options = {}) {
    this._assertLive()
    if (typeof index === 'string') return this._externalAccount(this.getSigner(index))
    if (!Number.isInteger(index) || index < 0 || index >= MAX_INDEX) {
      fail(ERROR_CODES.INVALID_ARGUMENT, 'index must be an integer in [0, 2^31).')
    }
    return this.getAccountByPath(`0'/0/${index}`, options)
  }

  /**
   * Returns the wallet account at a specific derivation path.
   * @param {string} path - Path relative to m/44'/60', used as an HKDF label for seed wallets.
   * @param {AccountOptions} [options] - Select a registered signer for derivation.
   * @returns {Promise<WalletAccountEvmPq>} The cached account until it is disposed.
   * @throws {ValueError} If the path is invalid.
   * @throws {NoSuchElementError} If the requested signer is missing.
   * @throws {InvalidSignerError} If the signer cannot derive PQ accounts.
   * @throws {DisposalError} If the manager or signer has been disposed.
   */
  async getAccountByPath (path, { signerName } = {}) {
    this._assertLive()
    const index = pathIndex(path)
    if (signerName !== undefined || this._defaultSigner) {
      return this._externalAccount(this.getSigner(signerName), path, index)
    }
    if (!this._accounts[path] || this._accounts[path].disposed) {
      const fullPath = `${BIP_44_ETH_PREFIX}/${path}`
      const info = utf8(`${PQ_ALGORITHM}|${fullPath}`)
      const prk = extract(sha256, this.seed, PQ_SALT)
      let seed
      try {
        seed = expand(sha256, prk, info, SLH_SEED_BYTES)
        this._accounts[path] = new WalletAccountEvmPq({ seed, index, path: fullPath, config: this._config })
      } finally {
        zeroize(prk, seed)
      }
    }
    return this._accounts[path]
  }

  /** @private */
  async _externalAccount (root, path, index = null) {
    checkSigner(root)
    if (path !== undefined && !root.isDerivable) throw new InvalidSignerError('The signer cannot derive accounts.')
    // Cached like seed accounts, so repeated lookups neither derive again nor pile up live keys.
    const accounts = this._external.get(root) ?? new Map()
    this._external.set(root, accounts)
    const cached = () => {
      const account = accounts.get(path)
      return account === undefined || account.disposed ? undefined : account
    }
    const existing = cached()
    if (existing !== undefined) return existing
    const signer = path === undefined
      ? root
      : checkSigner(await callWithSafeError(() => root.derive(path),
        ERROR_CODES.SIGNER_FAULT, 'The signer could not derive an account.'))
    const disposed = this.disposed || root.disposed
    // A concurrent lookup of the same path may have finished during the derivation. Its account stays.
    const winner = disposed ? undefined : cached()
    if (disposed || winner !== undefined) {
      if (signer !== root && signer !== winner?._signer) disposeSigner(signer)
      if (disposed) throw new DisposalError('The manager or signer was disposed during derivation.')
      return winner
    }
    const account = new WalletAccountEvmPq({
      config: this._config, index, path: signer.path, signer, ownsSigner: signer !== root
    })
    accounts.set(path, account)
    return account
  }

  /**
   * Returns a public view of an indexed account.
   * @param {number} [index] - Final path component, defaulting to zero.
   * @returns {Promise<WalletAccountReadOnlyEvmPq>} An independently usable verification account.
   * @throws {ValueError} If the index or resolved Safe is invalid.
   * @throws {DisposalError} If the manager or signer has been disposed.
   */
  async toReadOnlyAccount (index = 0) {
    return (await this.getAccount(index)).toReadOnlyAccount()
  }

  /**
   * Returns the current fee rates.
   * @returns {Promise<FeeRates>} Normal and fast prices in wei per gas.
   * @throws {ProviderRequiredError} If no RPC endpoint was configured.
   * @throws {ProviderError} If the gas price request fails.
   */
  async getFeeRates () {
    return feeRates(this._config)
  }

  /** Disposes cached accounts and erases the owned master seed. Caller-owned signers survive. */
  dispose () {
    if (this.disposed) return
    // WDK drops its cache and only disposes accounts exposing a private key, so they are listed first.
    const accounts = Object.values(this._accounts)
    for (const derived of this._external.values()) accounts.push(...derived.values())
    // Read first: the base class may drop its reference without overwriting the buffer.
    const seedRef = this.seed
    let failure
    try {
      super.dispose()
    } finally {
      zeroize(seedRef)
      this._external.clear()
      for (const account of accounts) {
        try {
          account.dispose()
        } catch (error) {
          // One signer that fails to dispose must not leave the remaining keys in memory.
          failure ??= error
        }
      }
    }
    if (failure !== undefined) throw failure
  }

  /** @private */
  _assertLive () {
    if (this.disposed) throw new DisposalError('The wallet manager has been disposed.')
  }
}
