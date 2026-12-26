// SPDX-License-Identifier: MIT

import { ValueError, WdkError } from '@tetherto/wdk-wallet'

export const ERROR_CODES = Object.freeze({
  INVALID_CONFIG: 'INVALID_CONFIG',
  INVALID_ARGUMENT: 'INVALID_ARGUMENT',
  INVALID_ENCODING: 'INVALID_ENCODING',
  CHAIN_ID_REQUIRED: 'CHAIN_ID_REQUIRED',
  CHAIN_ID_MISMATCH: 'CHAIN_ID_MISMATCH',
  DIGEST_REQUIRED: 'DIGEST_REQUIRED',
  DIGEST_MISMATCH: 'DIGEST_MISMATCH',
  ADDRESS_UNAVAILABLE: 'ADDRESS_UNAVAILABLE',
  SIGNER_FAULT: 'SIGNER_FAULT',
  QUOTE_FAILED: 'QUOTE_FAILED',
  READ_ONLY: 'READ_ONLY',
  UNSUPPORTED: 'UNSUPPORTED',
  BUDGET_EXCEEDED: 'BUDGET_EXCEEDED',
  NO_BUDGET: 'NO_BUDGET',
  UNMEASURED_SPEND: 'UNMEASURED_SPEND',
  INVALID_CLOCK: 'INVALID_CLOCK',
  RESERVATION_NOT_FOUND: 'RESERVATION_NOT_FOUND',
  RESERVATION_CONFLICT: 'RESERVATION_CONFLICT',
  DUPLICATE_EVALUATION: 'DUPLICATE_EVALUATION'
})

/** A PQ operation failure. `code` is one of `ERROR_CODES`. */
export class WdkPqError extends ValueError {
  constructor (code, message, options) {
    super(message, options)
    this.name = 'WdkPqError'
    this.code = code
  }
}

/** A spend that does not fit in the rolling window. Amounts are in the asset's smallest unit. */
export class BudgetExceededError extends WdkPqError {
  constructor (asset, requested, available) {
    super(ERROR_CODES.BUDGET_EXCEEDED, `Requested ${requested} of ${asset}, but only ${available} is available.`)
    this.name = 'BudgetExceededError'
    this.asset = asset
    this.requested = requested
    this.available = available
  }
}

export function fail (code, message, options) {
  throw new WdkPqError(code, message, options)
}

/** Call an extension without exposing untyped error details. @internal */
export async function callWithSafeError (call, code, message) {
  try {
    return await call()
  } catch (error) {
    if (error instanceof WdkError) throw error
    fail(code, message)
  }
}

/** Dispose a signer, which may be external, without exposing untyped error details. @internal */
export function disposeSigner (signer) {
  try {
    signer.dispose()
  } catch (error) {
    if (error instanceof WdkError) throw error
    fail(ERROR_CODES.SIGNER_FAULT, 'The signer could not be disposed.')
  }
}
