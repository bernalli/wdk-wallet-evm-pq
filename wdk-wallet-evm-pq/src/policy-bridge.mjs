// SPDX-License-Identifier: MIT
import { randomUUID } from 'node:crypto'
import { BudgetExceededError, ERROR_CODES, WdkPqError, fail } from './errors.mjs'
import { assertKnownKeys, bytesToBigInt, toBytes, toHex, toUint } from './internal/bytes.mjs'
import { normalizeAddress, normalizeNonZeroAddress, parseInteger } from './internal/ethereum.mjs'
import { safeTransactionHash } from './safe-hash.mjs'

export const DAY_MS = 86_400_000
/** Budget key for the chain's native currency. Tokens use their contract address. */
export const NATIVE_ASSET = 'native'

const PENDING = 'pending'
const COMMITTED = 'committed'
const ROLLED_BACK = 'rolled-back'

const SPEND_SELECTORS = new Set([
  '0xa9059cbb', // transfer(address,uint256)
  '0x095ea7b3' // approve(address,uint256): an allowance is charged when it is granted
])
const DENIALS = new Set([ERROR_CODES.BUDGET_EXCEEDED, ERROR_CODES.NO_BUDGET, ERROR_CODES.UNMEASURED_SPEND])

/**
 * Default spend measurement. Returns `[{ asset, amount }]`, or throws `UNMEASURED_SPEND` for
 * anything whose cost it cannot read: other calldata, typed data (which includes token permits)
 * and quorum ballots.
 */
export function measureSpend ({ transaction, message, typedData, ballot }) {
  if (transaction === undefined) {
    // An EIP-191 personal message cannot be a transaction or a typed-data permit.
    if (typedData === undefined && ballot === undefined &&
      (typeof message === 'string' || message instanceof Uint8Array)) return []
    fail(ERROR_CODES.UNMEASURED_SPEND, 'The spend of this signature cannot be measured.')
  }
  const charges = []
  const value = toUint(transaction.value ?? 0n, 'value')
  if (value > 0n) charges.push({ asset: NATIVE_ASSET, amount: value })
  const data = toBytes(transaction.data ?? '0x', undefined, 'data')
  if (data.length === 0) return charges
  if (data.length !== 68 || !SPEND_SELECTORS.has(toHex(data.subarray(0, 4))) ||
    data.subarray(4, 16).some(byte => byte !== 0)) {
    fail(ERROR_CODES.UNMEASURED_SPEND, 'The spend of this contract call cannot be measured.')
  }
  charges.push({ asset: normalizeNonZeroAddress(transaction.to, 'token'), amount: bytesToBigInt(data.subarray(36)) })
  return charges
}

const isUnbroadcast = error => error?.notBroadcast === true
const normalizeAsset = asset => asset === NATIVE_ASSET ? asset : normalizeNonZeroAddress(asset, 'asset')

function accountKeyOf ({ chainId, account }) {
  return `${toUint(chainId, 'chainId')}:${normalizeAddress(account, 'account')}`
}

/** Deep-copies own fields not in `skip`, so the caller cannot change them later. */
const copyFields = (source, skip = new Set()) => Object.fromEntries(Object.entries(source)
  .filter(([key]) => !skip.has(key))
  .map(([key, value]) => [key, snapshotStructure(value, key)]))

/** These are validated and copied one by one. */
const CONTEXT_FIELDS = new Set([
  'chainId', 'account', 'isSimulation', 'transaction', 'safeTxHash', 'message', 'typedData', 'ballot'
])
const TRANSACTION_FIELDS = new Set(['to', 'value', 'data', 'nonce'])

/** The fields a Safe hash covers are read by name, so values behind class getters are not lost. */
function snapshotTransaction (transaction) {
  if (transaction === undefined) return undefined
  if (transaction === null || typeof transaction !== 'object') {
    fail(ERROR_CODES.INVALID_ARGUMENT, 'transaction must be an object.')
  }
  rejectSharedBuffer(transaction, 'transaction')
  const { to, value, data, nonce } = transaction
  const snapshot = copyFields(transaction, TRANSACTION_FIELDS)
  snapshot.value = toUint(parseInteger(value ?? 0n), 'value')
  snapshot.data = toHex(toBytes(data ?? '0x', undefined, 'data'))
  // A null `to` or `nonce` is kept as stated.
  if (to !== undefined) snapshot.to = to === null ? to : normalizeAddress(to, 'to')
  if (nonce !== undefined) snapshot.nonce = nonce === null ? nonce : toUint(parseInteger(nonce), 'nonce')
  return Object.freeze(snapshot)
}

function snapshotStructure (value, name) {
  try {
    // Copies only the viewed bytes. A structured clone would copy the whole buffer behind them.
    if (value instanceof Uint8Array) return new Uint8Array(copyViewBuffer(value))
    return detachSharedBuffers(structuredClone(value), name, new WeakMap())
  } catch (error) {
    if (error instanceof WdkPqError) throw error
    return fail(ERROR_CODES.INVALID_ARGUMENT, `${name} must be structured-cloneable.`)
  }
}

function rejectSharedBuffer (value, name) {
  if (typeof SharedArrayBuffer !== 'undefined' && value instanceof SharedArrayBuffer) {
    fail(ERROR_CODES.INVALID_ARGUMENT, `${name} must not contain a SharedArrayBuffer.`)
  }
}

function copyViewBuffer (view) {
  const copy = new ArrayBuffer(view.byteLength)
  new Uint8Array(copy).set(new Uint8Array(view.buffer, view.byteOffset, view.byteLength))
  return copy
}

/** A structured clone of a shared view still reads the caller's backing memory. */
function detachSharedBuffers (node, name, seen) {
  if (node === null || typeof node !== 'object') return node
  if (seen.has(node)) return seen.get(node)
  rejectSharedBuffer(node, name)

  if (ArrayBuffer.isView(node)) {
    const copy = copyViewBuffer(node)
    const View = typeof Buffer !== 'undefined' && Buffer.isBuffer(node) ? Uint8Array : node.constructor
    const view = node instanceof DataView ? new DataView(copy) : new View(copy)
    seen.set(node, view)
    return view
  }

  seen.set(node, node)
  if (node instanceof Map) {
    const entries = [...node]
    node.clear()
    for (const [key, value] of entries) {
      node.set(detachSharedBuffers(key, name, seen), detachSharedBuffers(value, name, seen))
    }
  } else if (node instanceof Set) {
    const values = [...node]
    node.clear()
    for (const value of values) node.add(detachSharedBuffers(value, name, seen))
  } else {
    // Includes the non-enumerable `cause` of an Error. Only replaced values are written, because the
    // characters of a String object are read-only.
    for (const key of Object.getOwnPropertyNames(node)) {
      const value = node[key]
      const detached = detachSharedBuffers(value, name, seen)
      if (detached !== value) node[key] = detached
    }
  }
  return node
}

/**
 * A stated `safeTxHash` lets a request share an earlier charge, so it must belong to the
 * transaction being measured. Otherwise a stale or wrong hash would make a new spend free.
 */
function readSafeTxHash (safeTxHash, { chainId, account, transaction }) {
  if (safeTxHash === undefined) return undefined
  if (transaction === undefined) fail(ERROR_CODES.INVALID_ARGUMENT, 'safeTxHash needs its transaction.')
  const { to, value, data, nonce } = transaction
  const computed = safeTransactionHash({ chainId, safe: account, transaction: { to, value, data, nonce } })
  if (toHex(toBytes(safeTxHash, 32, 'safeTxHash')) !== computed) {
    fail(ERROR_CODES.DIGEST_MISMATCH, 'safeTxHash does not match the transaction.')
  }
  return computed
}

/**
 * Validates a context and copies it synchronously. Measurement can wait in the queue, and it must
 * see the transaction whose `safeTxHash` was checked here, whatever the caller does meanwhile.
 */
function readContext (context) {
  if (context === null || typeof context !== 'object') {
    fail(ERROR_CODES.INVALID_ARGUMENT, 'context must be an object.')
  }
  rejectSharedBuffer(context, 'context')
  const { chainId, account, isSimulation = false, transaction, safeTxHash, message, typedData, ballot } = context
  if (typeof isSimulation !== 'boolean') fail(ERROR_CODES.INVALID_ARGUMENT, 'isSimulation must be a boolean.')
  if (account !== null && typeof account === 'object') {
    fail(ERROR_CODES.UNSUPPORTED,
      'PolicyBridge needs an account address, not a WDK account object. Set the bridge as the wallet config.policy.')
  }
  const accountKey = accountKeyOf({ chainId, account })
  const known = {
    chainId,
    account,
    isSimulation,
    transaction: snapshotTransaction(transaction),
    message: snapshotStructure(message, 'message'),
    typedData: snapshotStructure(typedData, 'typedData'),
    ballot: snapshotStructure(ballot, 'ballot')
  }
  known.safeTxHash = readSafeTxHash(safeTxHash, known)
  // Absent fields stay absent, so a custom `measure` can test for them with `in`.
  const present = Object.entries(known).filter(([, value]) => value !== undefined)
  const snapshot = Object.freeze({ ...copyFields(context, CONTEXT_FIELDS), ...Object.fromEntries(present) })
  return { accountKey, isSimulation, safeTxHash: known.safeTxHash, snapshot }
}

/**
 * Splits `measured` into what the `shared` holds already charge and what is left to charge. `used`
 * has only the holds needed for that cover, oldest first, so a later increment that this request does
 * not need can still be rolled back. A new asset counts even at zero.
 */
function planSharedCharges (measured, shared) {
  const used = []
  const charges = []
  for (const { asset, amount } of measured) {
    const held = shared.filter(hold => hold.asset === asset)
    let covered = 0n
    for (const hold of held) {
      if (amount > 0n && covered >= amount) break
      // A zero hold covers nothing, and a zero amount must not keep a real charge alive.
      if ((hold.amount > 0n) !== (amount > 0n)) continue
      used.push(hold)
      covered += hold.amount
    }
    if (held.length === 0 || covered < amount) charges.push(Object.freeze({ asset, amount: amount - covered }))
  }
  return { used, charges: Object.freeze(charges) }
}

/** Runs tasks for the same key one at a time, in call order. Different keys do not wait. */
class KeyedQueue {
  constructor () {
    this._tails = new Map()
  }

  run (key, task) {
    const result = (this._tails.get(key) ?? Promise.resolve()).then(task)
    // The tail never rejects, so one failed task cannot block or fail the next one.
    const tail = result.then(() => {}, () => {}).then(() => {
      if (this._tails.get(key) === tail) this._tails.delete(key)
    })
    this._tails.set(key, tail)
    return result
  }
}

/**
 * Transactional spending limit over a rolling window, per account, chain and asset.
 *
 * Every charge is kept with its own timestamp and summed as a bigint, so nothing is rounded and no
 * budget comes back early. A reservation counts as spent while it is open, for as long as it stays
 * open. `commit` restarts its window, because the spend can happen at any time up to the commit.
 * This accounts for local signing and submission decisions. Settlement on-chain can occur later.
 *
 * A Safe transaction can execute only once, so contexts that carry its `safeTxHash` share a single
 * charge per account: signing it and then sending the result is one spend. Each further commit
 * restarts the window of that charge. It is released only if no reservation sharing it was
 * committed. Once it has left the window, using the transaction again is charged again.
 *
 * Only what is already charged is shared. If a custom `measure` later returns more for the same
 * hash, or another asset, the difference must fit the budget and is held as a separate charge, which
 * a rollback can return on its own.
 *
 * State is in memory: a restart forgets it, and two processes do not share it.
 */
export class PolicyBridge {
  /**
   * @param {object} options
   * @param {Record<string, bigint>} options.budgets Limit per asset. An asset without one is denied.
   * @param {number} [options.windowMs]
   * @param {Function} [options.measure] `(context) => [{ asset, amount }]`, sync or async. Receives a
   *   frozen copy of the context taken when `reserve` was called, with `transaction` normalized.
   * @param {() => number} [options.clock] Time in whole milliseconds.
   */
  constructor (options) {
    assertKnownKeys(options, ['budgets', 'windowMs', 'measure', 'clock'], 'policy', ERROR_CODES.INVALID_CONFIG)
    const { budgets, windowMs = DAY_MS, measure = measureSpend, clock = Date.now } = options
    if (budgets === null || typeof budgets !== 'object') fail(ERROR_CODES.INVALID_CONFIG, 'budgets must be an object.')
    if (!Number.isSafeInteger(windowMs) || windowMs <= 0) {
      fail(ERROR_CODES.INVALID_CONFIG, 'windowMs must be a positive safe integer.')
    }
    if (typeof measure !== 'function' || typeof clock !== 'function') {
      fail(ERROR_CODES.INVALID_CONFIG, 'measure and clock must be functions.')
    }
    this._budgets = new Map()
    for (const [name, limit] of Object.entries(budgets)) {
      const asset = normalizeAsset(name)
      if (typeof limit !== 'bigint' || limit < 0n) fail(ERROR_CODES.INVALID_CONFIG, 'A budget must be a non-negative bigint.')
      if (this._budgets.has(asset)) fail(ERROR_CODES.INVALID_CONFIG, `Duplicate budget for ${asset}.`)
      this._budgets.set(asset, limit)
    }
    this._windowMs = windowMs
    this._measure = measure
    this._clock = clock
    this._queue = new KeyedQueue()
    this._accounts = new Map()
    this._records = new Map()
  }

  /** What `{ chainId, account }` could spend of `asset` now. Changes nothing. */
  available ({ chainId, account, asset = NATIVE_ASSET }) {
    const state = this._accounts.get(accountKeyOf({ chainId, account }))
    return this._availableAt(state, normalizeAsset(asset), this._now(state))
  }

  /**
   * Measures a request and holds its budget until `commit` or `rollback`. Requests for one account
   * are measured and admitted in call order. With `isSimulation: true` the answer is the same but
   * nothing is held, and the returned `id` is null. The returned `charges` are what this request adds:
   * none if its `safeTxHash` is already charged for at least the measured amounts, otherwise only the
   * difference.
   *
   * @param {object} context `{ chainId, account, isSimulation?, transaction?, safeTxHash?, message?, ... }`
   */
  async reserve (context) {
    const { accountKey, isSimulation, safeTxHash, snapshot } = readContext(context)
    return this._queue.run(accountKey, async () => {
      const measured = this._readCharges(await this._measure(snapshot))
      const state = this._accounts.get(accountKey) ?? { lastSeen: 0, holds: [], records: [] }
      const now = this._now(state)
      const shared = safeTxHash === undefined
        ? []
        : state.holds.filter(hold => hold.safeTxHash === safeTxHash && this._isHeld(hold, now))
      const { used, charges } = planSharedCharges(measured, shared)
      for (const { asset, amount } of charges) {
        if (!this._budgets.has(asset)) fail(ERROR_CODES.NO_BUDGET, `No budget is configured for ${asset}.`)
        const available = this._availableAt(state, asset, now)
        if (amount > available) throw new BudgetExceededError(asset, amount, available)
      }
      // The reservation keeps alive the shared holds it needs, plus its own for what it adds. Each hold
      // has one asset, so sharing one asset of a request does not retain the others.
      const holds = [...used, ...charges.map(charge => ({ ...charge, safeTxHash, open: 0, committed: false, at: now }))]
      const id = isSimulation ? null : this._admit(accountKey, state, holds, now)
      return Object.freeze({ id, accountKey, charges, reservedAt: now, isSimulation })
    })
  }

  /** Makes a reservation permanent. Resolves to false if it already was. */
  async commit (id) {
    return this._settle(id, COMMITTED)
  }

  /**
   * Returns the budget. Call it only if the spend can no longer happen. Resolves to false if nothing
   * was returned: it already was, or another reservation of the same Safe transaction holds it.
   */
  async rollback (id) {
    return this._settle(id, ROLLED_BACK)
  }

  /**
   * Reserves, runs the operation, then commits. A failed operation keeps its charge unless
   * `shouldRollback(error)` returns true, because an error may follow a successful broadcast. By
   * default that takes `error.notBroadcast === true`. The queue is not held during the operation.
   */
  async run (context, operation, { shouldRollback = isUnbroadcast } = {}) {
    const { id } = await this.reserve(context)
    if (id === null) fail(ERROR_CODES.INVALID_ARGUMENT, 'A simulation cannot run an operation.')
    let result
    try {
      result = await operation()
    } catch (error) {
      await this._settleFailure(id, error, shouldRollback)
      throw error
    }
    // A clock fault leaves the reservation open, which still counts as spent. Throwing here would
    // report a completed spend as failed and invite a second one.
    await this.commit(id).catch(() => {})
    return result
  }

  /**
   * Condition and settlement hooks for a policy engine. `condition` resolves to true and holds a
   * reservation if the request fits, so it belongs in an allow rule. The engine must pass the same
   * context object to exactly one hook afterwards: `onSuccess`, or `onFailure` with an error whose
   * `notBroadcast` is true if nothing was sent.
   *
   * Contexts use the `reserve` shape. `WdkPolicies` instead passes a WDK account object and has no
   * settlement callbacks, so `condition` throws `UNSUPPORTED` there and reserves nothing. With WDK,
   * set the bridge as the wallet's `config.policy`.
   */
  hooks () {
    const open = new WeakMap()
    const take = async context => {
      const pending = open.get(context)
      open.delete(context)
      // A failed reservation was already reported by the condition.
      return pending?.catch(() => undefined)
    }
    return Object.freeze({
      condition: async context => {
        const { isSimulation } = readContext(context)
        if (!isSimulation && open.has(context)) {
          fail(ERROR_CODES.DUPLICATE_EVALUATION, 'This context already holds an unsettled reservation.')
        }
        const pending = this.reserve(context)
        // Registered before the first await, so a concurrent second evaluation is caught.
        if (!isSimulation) open.set(context, pending)
        try {
          await pending
          return true
        } catch (error) {
          if (open.get(context) === pending) open.delete(context)
          if (error instanceof WdkPqError && DENIALS.has(error.code)) return false
          throw error
        }
      },
      onSuccess: async context => {
        const reservation = await take(context)
        return reservation === undefined ? false : this.commit(reservation.id)
      },
      onFailure: async (context, error) => {
        const reservation = await take(context)
        return reservation === undefined ? false : this._settleFailure(reservation.id, error, isUnbroadcast)
      }
    })
  }

  /** Whether a charge counts as spent. One exactly a window old still does, so the bound holds for closed windows. */
  _isHeld ({ open, committed, at }, now) {
    return open > 0 || (committed && now - at <= this._windowMs)
  }

  _admit (accountKey, state, holds, now) {
    state.lastSeen = now
    state.holds = state.holds.filter(other => this._isHeld(other, now))
    state.records = state.records.filter(record => {
      const kept = record.status === PENDING || now - record.at <= this._windowMs
      if (!kept) this._records.delete(record.id)
      return kept
    })
    for (const hold of holds) {
      if (!state.holds.includes(hold)) state.holds.push(hold)
      hold.open++
    }
    const record = { id: randomUUID(), accountKey, holds, status: PENDING, at: now }
    state.records.push(record)
    this._accounts.set(accountKey, state)
    this._records.set(record.id, record)
    return record.id
  }

  async _settle (id, status) {
    const record = this._records.get(id)
    if (record === undefined) fail(ERROR_CODES.RESERVATION_NOT_FOUND, 'Unknown reservation.')
    return this._queue.run(record.accountKey, () => {
      if (record.status === status) return false
      if (record.status !== PENDING) {
        fail(ERROR_CODES.RESERVATION_CONFLICT, `The reservation is already ${record.status}.`)
      }
      const state = this._accounts.get(record.accountKey)
      const now = this._now(state)
      state.lastSeen = now
      record.at = now
      record.status = status
      for (const hold of record.holds) {
        hold.open--
        if (status === COMMITTED) {
          hold.committed = true
          hold.at = now
        }
      }
      // A reservation without holds has nothing that another one could retain.
      return status === COMMITTED || record.holds.length === 0 || record.holds.some(hold => !this._isHeld(hold, now))
    })
  }

  /** Never throws, because that would hide the operation's own error. Doubt keeps the charge. */
  async _settleFailure (id, error, shouldRollback) {
    try {
      if (shouldRollback(error) === true) return await this.rollback(id)
      await this.commit(id)
    } catch {
      // The reservation stays open and still counts as spent.
    }
    return false
  }

  /** Validates and merges repeated assets. Zero amounts still require a configured asset. */
  _readCharges (measured) {
    if (!Array.isArray(measured)) fail(ERROR_CODES.UNMEASURED_SPEND, 'measure must return an array of charges.')
    const totals = new Map()
    for (const charge of measured) {
      if (charge === null || typeof charge !== 'object') {
        fail(ERROR_CODES.UNMEASURED_SPEND, 'Each measured charge must be an object.')
      }
      const { asset, amount } = charge
      if (typeof amount !== 'bigint' || amount < 0n) {
        fail(ERROR_CODES.UNMEASURED_SPEND, 'A charge must be a non-negative bigint.')
      }
      const key = normalizeAsset(asset)
      totals.set(key, (totals.get(key) ?? 0n) + amount)
    }
    return Object.freeze([...totals].map(([asset, amount]) => Object.freeze({ asset, amount })))
  }

  /** Never moves backwards for an account: a clock step back freezes its window instead. */
  _now (state) {
    const now = this._clock()
    if (!Number.isSafeInteger(now) || now < 0) fail(ERROR_CODES.INVALID_CLOCK, 'The clock returned an invalid time.')
    return Math.max(now, state?.lastSeen ?? 0)
  }

  _availableAt (state, asset, now) {
    let left = this._budgets.get(asset) ?? 0n
    for (const hold of state?.holds ?? []) {
      if (hold.asset === asset && this._isHeld(hold, now)) left -= hold.amount
    }
    return left
  }
}
