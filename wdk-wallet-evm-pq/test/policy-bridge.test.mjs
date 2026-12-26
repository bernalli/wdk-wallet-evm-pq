// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ERROR_CODES, WdkPqError } from '../src/errors.mjs'
import { NATIVE_ASSET, PolicyBridge } from '../src/policy-bridge.mjs'
import { safeTransactionHash } from '../src/safe-hash.mjs'

const identity = { chainId: 1n, account: '0x' + '11'.repeat(20) }
const recipient = '0x' + '22'.repeat(20)
const TOKEN = '0x' + '33'.repeat(20)
const transaction = { to: recipient, value: 60n, data: '0x', nonce: 1n }
const safeTxHash = safeTransactionHash({ chainId: identity.chainId, safe: identity.account, transaction })
const safeRequest = { ...identity, transaction, safeTxHash }

test('a shared request retains only the charges it needs from a mixed reservation', async () => {
  const native = amount => ({ asset: NATIVE_ASSET, amount })
  const token = amount => ({ asset: TOKEN, amount })
  for (const [held, measured, added, nativeLeft] of [
    [[native(0n), token(60n)], [native(60n)], [native(60n)], 40n],
    [[native(0n), token(60n)], [native(60n), token(0n)], [native(60n)], 40n],
    [[native(10n), token(60n)], [native(10n)], [], 90n],
    [[native(10n), token(60n)], [native(30n)], [native(20n)], 70n],
    [[native(10n), token(60n)], [native(0n)], [], 100n]
  ]) {
    const policy = new PolicyBridge({
      budgets: { [NATIVE_ASSET]: 100n, [TOKEN]: 100n },
      measure: ({ charges }) => charges
    })
    const first = await policy.reserve({ ...safeRequest, charges: held })
    const second = await policy.reserve({ ...safeRequest, charges: measured })
    assert.deepEqual(second.charges, added)
    assert.equal(await policy.commit(second.id), true)
    assert.equal(policy.available({ ...identity, asset: TOKEN }), 40n)
    assert.equal(await policy.rollback(first.id), true)

    assert.equal(policy.available({ ...identity, asset: TOKEN }), 100n)
    assert.equal(policy.available({ ...identity, asset: NATIVE_ASSET }), nativeLeft)
  }
})

test('two zero-amount charges for the same asset share a hold', async () => {
  const charges = [{ asset: NATIVE_ASSET, amount: 0n }]
  const policy = new PolicyBridge({ budgets: { [NATIVE_ASSET]: 100n }, measure: () => charges })
  const first = await policy.reserve(safeRequest)
  const second = await policy.reserve(safeRequest)

  assert.deepEqual(first.charges, charges)
  assert.deepEqual(second.charges, [])
  assert.equal(await policy.rollback(first.id), false)
  assert.equal(await policy.rollback(second.id), true)
})

test('queued measurement sees private copies of byte views', async () => {
  const { promise: gate, resolve: release } = Promise.withResolvers()
  const { promise: started, resolve: start } = Promise.withResolvers()
  const seen = []
  const policy = new PolicyBridge({
    budgets: {},
    async measure (snapshot) {
      if (snapshot.wait) {
        start()
        await gate
      } else {
        seen.push(snapshot)
      }
      return []
    }
  })
  const original = [1, 2, 3, 4, 5, 6, 7, 8]
  const shared = new SharedArrayBuffer(original.length)
  const bytes = new Uint8Array(shared)
  bytes.set(original)
  const words = new Uint16Array(shared, 2, 2)
  const data = new DataView(shared)
  const extra = { views: [bytes, words], label: Object('ab'), error: new Error('failed', { cause: bytes }) }
  extra.self = extra

  const earlier = policy.reserve({ ...identity, wait: true })
  await started
  const pending = policy.reserve({
    ...identity,
    extra,
    transaction: { extra: new Map([[words, data], ['words', words]]) },
    typedData: { nested: new Set([data]) },
    ballot: { data },
    message: new Uint8Array(shared, 1, 3)
  })
  bytes.fill(0)
  const parent = Buffer.from([9, 10, 11, 12])
  const buffered = policy.reserve({ ...identity, message: parent.slice(1, 3) })
  parent.fill(0)
  release()
  await Promise.all([earlier, pending, buffered])

  const [snapshot, bufferSnapshot] = seen
  assert.equal(snapshot.extra.self, snapshot.extra)
  assert.equal(String(snapshot.extra.label), 'ab')
  // Some runtimes drop `cause` when they clone an Error.
  const { cause } = snapshot.extra.error
  if (cause !== undefined) assert.deepEqual([...cause], original)
  const [[key, value]] = snapshot.transaction.extra
  const [typedDataView] = snapshot.typedData.nested
  assert.equal(snapshot.transaction.extra.get('words'), key)
  for (const [view, View, expected] of [
    [snapshot.extra.views[0], Uint8Array, original],
    [snapshot.extra.views[1], Uint16Array, original.slice(2, 6)],
    [key, Uint16Array, original.slice(2, 6)],
    [value, DataView, original],
    [typedDataView, DataView, original],
    [snapshot.ballot.data, DataView, original],
    [snapshot.message, Uint8Array, original.slice(1, 4)],
    [bufferSnapshot.message, Uint8Array, [10, 11]]
  ]) {
    assert.ok(view instanceof View)
    assert.ok(view.buffer instanceof ArrayBuffer)
    assert.equal(view.byteOffset, 0)
    assert.deepEqual([...new Uint8Array(view.buffer)], expected)
  }
  assert.equal(Buffer.isBuffer(bufferSnapshot.message), false)
})

test('raw shared buffers and detached views are rejected in the policy input', async () => {
  const shared = new SharedArrayBuffer(8)
  const policy = new PolicyBridge({ budgets: {}, measure: () => assert.fail('invalid input reached measurement') })
  for (const [context, name] of [
    [shared, 'context'],
    [{ ...identity, extra: shared }, 'extra'],
    [{ ...identity, extra: { nested: shared } }, 'extra'],
    [{ ...identity, transaction: shared }, 'transaction'],
    [{ ...identity, transaction: { extra: new Map([[shared, 'data']]) } }, 'extra'],
    [{ ...identity, typedData: shared }, 'typedData'],
    [{ ...identity, typedData: new Set([shared]) }, 'typedData'],
    [{ ...identity, ballot: shared }, 'ballot'],
    [{ ...identity, ballot: { nested: [shared] } }, 'ballot'],
    [{ ...identity, message: shared }, 'message'],
    [{ ...identity, message: { nested: shared } }, 'message']
  ]) {
    await assert.rejects(policy.reserve(context), error => {
      assert.ok(error instanceof WdkPqError)
      assert.equal(error.code, ERROR_CODES.INVALID_ARGUMENT)
      assert.equal(error.message, `${name} must not contain a SharedArrayBuffer.`)
      return true
    })
  }

  const detached = new Uint8Array(4)
  structuredClone(detached.buffer, { transfer: [detached.buffer] })
  for (const field of ['message', 'extra']) {
    await assert.rejects(policy.reserve({ ...identity, [field]: detached }), { code: ERROR_CODES.INVALID_ARGUMENT })
  }
})
