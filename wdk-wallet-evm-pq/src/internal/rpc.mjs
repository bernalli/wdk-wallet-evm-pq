// SPDX-License-Identifier: MIT
import {
  InvalidTokenError, NoSuchElementError, ProviderError, ProviderErrorReason, ProviderRequiredError,
  TransactionError, TransferError, ValueError
} from '@tetherto/wdk-wallet'

const reasons = ProviderErrorReason
const safeProviderReasons = new Set([...Object.values(reasons), 'INVALID_RESPONSE'])
const statuses = { 401: reasons.UNAUTHORIZED, 403: reasons.FORBIDDEN, 408: reasons.REQUEST_TIMEOUT, 504: reasons.REQUEST_TIMEOUT }
let sequence = 0

/**
 * Full transaction gas measured for one 1-of-1 Safe 1.5.0 `execTransaction` that sends ETH and is
 * signed through SafeErc7913SlhOwner. It includes the intrinsic, calldata and verification gas.
 */
export const SAFE_SLH_OUTER_GAS = 1_105_830n
// eth_estimateGas already includes the intrinsic gas, which the measured figure counts too.
const INTRINSIC_GAS = 21_000n

function malformed () {
  throw new ProviderError('Invalid JSON-RPC response.', { reason: 'INVALID_RESPONSE' })
}

function quantity (value) {
  if (typeof value !== 'string' || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(value)) malformed()
  return BigInt(value)
}

async function post (url, { method, params }) {
  const id = ++sequence
  let response
  let body
  try {
    response = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      redirect: 'error',
      signal: AbortSignal.timeout(30000)
    })
    if (response.ok) body = await response.json()
  } catch (cause) {
    // A fetch failure can quote the endpoint, credentials included, and a parse failure quotes the
    // response body. Neither is kept as the cause.
    let reason = reasons.NETWORK_ERROR
    if (cause?.name === 'TimeoutError') reason = reasons.REQUEST_TIMEOUT
    else if (cause instanceof SyntaxError) reason = 'INVALID_RESPONSE'
    throw new ProviderError(`RPC request failed for ${method}.`, { reason })
  }
  if (!response.ok) {
    throw new ProviderError(`RPC request failed (HTTP ${response.status}).`, {
      reason: statuses[response.status] ?? reasons.INTERNAL_SERVER_ERROR
    })
  }
  if (body?.jsonrpc !== '2.0' || body.id !== id) malformed()
  if (body.error) throw body.error
  if (!Object.hasOwn(body, 'result')) malformed()
  return body.result
}

/** @internal */
export function requireProvider ({ transport, provider }) {
  const endpoint = transport ?? provider
  if (!endpoint) throw new ProviderRequiredError('An EVM RPC provider is required.')
  return endpoint
}

// -32602 is invalid params, and the tag is the only parameter a node can reject here. -39001 is the
// execution API's "unknown block". The -3200x codes also cover unrelated faults, so they need a
// message about the block or its tag. Internal errors and rate limits are never a refusal.
const TAG_REFUSED = new Set([-32602, -39001])
const TAG_MAYBE_REFUSED = new Set([-32000, -32001, -32002])
const TAG_MESSAGE = new RegExp([
  /\b(?:unknown|unsupported|unrecognized|invalid|not support)\b.*\b(?:finalized|block|tag|param\w*|argument)\b/,
  /\b(?:finalized|block|header|tag)\b.*\b(?:not found|not supported|unknown|unsupported|invalid)\b/
].map(({ source }) => source).join('|'), 'i')

/** Whether a node's error means that it does not know the `finalized` block tag. */
const isTagRefusal = error => TAG_REFUSED.has(error?.code) ||
  (TAG_MAYBE_REFUSED.has(error?.code) && TAG_MESSAGE.test(String(error.message ?? '')))

/** An error for which `isRefusal` returns true resolves to null. Every other failure throws. */
async function request (config, method, params = [], OperationError, isRefusal) {
  const endpoint = requireProvider(config)
  const input = { method, params }
  try {
    if (typeof endpoint === 'string') return await post(endpoint, input)
    if (typeof endpoint === 'function') return await endpoint(input)
    return await endpoint.request(input)
  } catch (cause) {
    const failureMessage = `RPC request failed for ${method}.`
    if (cause instanceof ProviderError) {
      // Only ProviderErrors created by post() already have safe messages and reasons.
      if (typeof endpoint === 'string') throw cause
      const { reason } = cause
      throw new ProviderError(failureMessage, {
        reason: safeProviderReasons.has(reason) ? reason : reasons.NETWORK_ERROR
      })
    }
    if (isRefusal?.(cause)) return null
    // Reached by JSON-RPC error objects and by failures of a caller's own transport: `post` has
    // already replaced fetch failures. Use remote text to classify failures and discard the cause.
    const message = String(cause?.message ?? '')
    if (cause?.code === 3 || /execution reverted/i.test(message)) {
      if (OperationError) throw new OperationError('The call reverted.', { reason: 'REVERTED' })
      if (method === 'eth_call') throw new InvalidTokenError('The token balance call reverted.')
    }
    if (OperationError && /insufficient funds/i.test(message)) {
      throw new OperationError('Insufficient funds for the call.', { reason: 'INSUFFICIENT_BALANCE' })
    }
    let reason = reasons.NETWORK_ERROR
    if (cause?.name === 'TimeoutError' || cause?.code === 'ETIMEDOUT') reason = reasons.REQUEST_TIMEOUT
    else if (cause instanceof SyntaxError) reason = 'INVALID_RESPONSE'
    else if (typeof cause?.code === 'number') reason = statuses[cause.code] ?? reasons.INTERNAL_SERVER_ERROR
    throw new ProviderError(failureMessage, { reason })
  }
}

/** @internal */
export async function balance (config, address, token) {
  if (!token) return quantity(await request(config, 'eth_getBalance', [address, 'latest']))
  const data = '0x70a08231' + address.slice(2).toLowerCase().padStart(64, '0')
  const result = await request(config, 'eth_call', [{ to: token, data }, 'latest'])
  if (result === '0x') throw new InvalidTokenError('The token returned no balance data.')
  if (typeof result !== 'string' || !/^0x[0-9a-f]{64}$/i.test(result)) malformed()
  return BigInt(result)
}

/** @internal */
export async function feeRates (config) {
  const normal = quantity(await request(config, 'eth_gasPrice'))
  return { normal, fast: normal * 2n }
}

/**
 * Prices the outer Safe transaction. The node estimates the inner call, and the measured Safe and
 * SLH-DSA gas replaces that estimate's intrinsic part, so the result never drops below it.
 * @internal
 */
export async function quote (config, from, { to, value, data }, transfer) {
  const call = { from, to, value: '0x' + value.toString(16), data }
  const inner = quantity(await request(config, 'eth_estimateGas', [call], transfer ? TransferError : TransactionError))
  const { normal } = await feeRates(config)
  const gas = SAFE_SLH_OUTER_GAS + (inner > INTRINSIC_GAS ? inner - INTRINSIC_GAS : 0n)
  return { fee: gas * normal }
}

function checkHash (hash) {
  if (typeof hash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(hash)) {
    throw new ValueError('A transaction hash must be 32 bytes of hex.')
  }
}

function checkRecord (record, hash) {
  if (typeof record !== 'string' || record.toLowerCase() !== hash.toLowerCase()) malformed()
}

/** @internal */
export async function receipt (config, hash) {
  requireProvider(config)
  checkHash(hash)
  const result = await request(config, 'eth_getTransactionReceipt', [hash])
  if (result !== null) checkRecord(result?.transactionHash, hash)
  return result
}

/** @internal */
export async function transaction (config, hash) {
  const result = await receipt(config, hash)
  if (result === null) {
    const tx = await request(config, 'eth_getTransactionByHash', [hash])
    if (tx === null) throw new NoSuchElementError(`No transaction found for '${hash}'.`)
    checkRecord(tx?.hash, hash)
    return { hash, finality: 'pending', receipt: null }
  }
  const block = Number(quantity(result.blockNumber))
  if (!Number.isSafeInteger(block) || !['0x0', '0x1'].includes(result.status)) malformed()
  // A node may not know the `finalized` tag. Inclusion is then all that can be claimed.
  const finalized = await request(config, 'eth_getBlockByNumber', ['finalized', false], undefined, isTagRefusal)
  const finality = finalized !== null && quantity(finalized?.number) >= block ? 'final' : 'confirmed'
  const normalized = { hash, block, finality, success: result.status === '0x1', receipt: result }
  if (result.gasUsed != null && result.effectiveGasPrice != null) {
    normalized.fee = quantity(result.gasUsed) * quantity(result.effectiveGasPrice)
  }
  return normalized
}
