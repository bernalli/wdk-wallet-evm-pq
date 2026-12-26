// SPDX-License-Identifier: MIT
import { ERROR_CODES, fail } from './errors.mjs'
import { assertKnownKeys, toUint } from './internal/bytes.mjs'
import { normalizeNonZeroAddress, parseInteger } from './internal/ethereum.mjs'
import { assertBackend, createSoftwareBackend } from './slh-dsa-backends.mjs'

const CONFIG_KEYS = [
  'chainId', 'provider', 'transport', 'verifiers', 'safe', 'backend', 'submitter', 'policy',
  'validateMnemonic', 'transactionMaxFee', 'transferMaxFee', 'quoteOuterFee'
]
const LOOPBACK = ['localhost', '127.0.0.1', '[::1]']
const invalid = message => fail(ERROR_CODES.INVALID_CONFIG, message)
const isTransport = value => typeof value === 'function' || typeof value?.request === 'function'

function validateProvider (provider) {
  if (provider === undefined || isTransport(provider)) return
  // An endpoint can contain a credential. Never repeat it in diagnostics.
  let url
  try {
    if (typeof provider === 'string') url = new URL(provider)
  } catch {
    invalid('provider must be an RPC URL.')
  }
  // fetch refuses such URLs on every request, so fail here instead.
  if (url?.username || url?.password) {
    invalid('provider must not embed a username or password. Pass a transport that adds the credentials.')
  }
  if (!url || (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOOPBACK.includes(url.hostname)))) {
    invalid('provider must use https, or http on a loopback host.')
  }
}

/** @internal */
export function normalizeConfig (config) {
  assertKnownKeys(config, CONFIG_KEYS, 'config', ERROR_CODES.INVALID_CONFIG)
  const { safe, submitter, policy, validateMnemonic, verifiers, provider, transport, quoteOuterFee } = config
  validateProvider(provider)
  if (transport !== undefined && !isTransport(transport)) invalid('transport must implement RPC requests.')
  assertKnownKeys(verifiers, ['erc7913', 'erc8569'], 'verifiers', ERROR_CODES.INVALID_CONFIG)
  for (const [name, value] of Object.entries({ submitter, validateMnemonic, quoteOuterFee })) {
    if (value !== undefined && typeof value !== 'function') invalid(`${name} must be a function.`)
  }
  if (policy !== undefined && (typeof policy?.run !== 'function' || typeof policy.reserve !== 'function')) {
    invalid('policy must be a PolicyBridge.')
  }
  try {
    const chainId = toUint(parseInteger(config.chainId), 'chainId')
    if (!chainId) invalid('chainId must be positive.')
    return Object.freeze({
      chainId,
      provider,
      transport,
      verifiers: Object.freeze({
        erc7913: normalizeNonZeroAddress(verifiers.erc7913, 'verifiers.erc7913'),
        // Only ballots need this verifier. Signing one without it is refused.
        ...(verifiers.erc8569 !== undefined && {
          erc8569: normalizeNonZeroAddress(verifiers.erc8569, 'verifiers.erc8569')
        })
      }),
      safe: safe === undefined || typeof safe === 'function' ? safe : normalizeNonZeroAddress(safe, 'safe'),
      backend: config.backend === undefined ? createSoftwareBackend() : assertBackend(config.backend),
      transactionMaxFee: config.transactionMaxFee === undefined ? undefined : toUint(config.transactionMaxFee, 'transactionMaxFee'),
      transferMaxFee: config.transferMaxFee === undefined ? undefined : toUint(config.transferMaxFee, 'transferMaxFee'),
      quoteOuterFee,
      submitter,
      policy,
      validateMnemonic
    })
  } catch (error) {
    if (error.code === ERROR_CODES.INVALID_ARGUMENT) invalid(error.message)
    throw error
  }
}
