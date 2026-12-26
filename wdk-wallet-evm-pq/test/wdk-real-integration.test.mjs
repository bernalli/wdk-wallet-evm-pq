// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import WDK from '@tetherto/wdk'
import WdkPolicies, { PolicyConfigurationError, PolicyViolationError } from '@tetherto/wdk-policies'
import WalletManager, { DisposalError, WalletAccountReadOnly } from '@tetherto/wdk-wallet'
import WalletManagerEvmPq, {
  createSoftwareBackend, decodeErc7913Envelope, encodeErc7913Signer, encodeQuorumPolicy, ERC8569_SLH_CONTEXT,
  PolicyBridge, previewDigest, quorumBallotDigest, safeMessageId, safeTransactionHash, WalletAccountReadOnlyEvmPq,
  WDK_PQ_POLICY_EXCLUSIONS
} from '@glaux-eth/wdk-wallet-evm-pq'

const SEED = 'cook voyage document eight skate token alien guide drink uncle term abuse'
const WALLET = 'ethereum-pq'
const CHAIN = 11155111n
const SAFE = '0x' + '11'.repeat(20)
const TO = '0x' + '22'.repeat(20)
const TOKEN = '0x' + '33'.repeat(20)
const VERIFIERS = { erc7913: '0x' + '44'.repeat(20), erc8569: '0x' + '55'.repeat(20) }
const HASH = '0x' + 'ab'.repeat(32)
const TX = { chainId: CHAIN, to: TO, value: 5n, nonce: 2 }
const MESSAGE = 'Testnet Safe owner'
const PREVIEW = { chainId: CHAIN, message: MESSAGE, messageId: safeMessageId({ chainId: CHAIN, safe: SAFE, digest: previewDigest(MESSAGE) }) }
const BALLOT = {
  chainId: CHAIN,
  consumer: TO,
  rosterRoot: '0x' + '67'.repeat(32),
  subject: '0x' + '89'.repeat(32),
  policy: encodeQuorumPolicy({ mode: 1, actionCount: 1, threshold: 1n }),
  index: 0,
  mask: 1n
}
const DIGEST = quorumBallotDigest({ ...BALLOT, verifier: VERIFIERS.erc8569 })
const TYPED_DATA = {
  domain: { name: 'Testnet note', chainId: CHAIN },
  types: { Note: [{ name: 'text', type: 'string' }] },
  primaryType: 'Note',
  message: { text: 'Testnet Safe owner' }
}
const DUMMY_RECEIPT = { transactionHash: HASH, blockNumber: '0x10', status: '0x1', gasUsed: '0x5208', effectiveGasPrice: '0xa' }
const bytes = hex => Buffer.from(hex.slice(2), 'hex')

// The observer forwards every call to the real FIPS 205 implementation. It holds
// references, never copies, so both disposal paths can be checked in place.
async function open (t, action, conditions = [], { policyOptions = {}, policy } = {}) {
  const keys = []
  const sent = []
  const calls = []
  const software = createSoftwareBackend()
  const config = {
    chainId: CHAIN,
    safe: SAFE,
    verifiers: VERIFIERS,
    policy,
    backend: {
      ...software,
      sign (request) {
        keys.push(request.secretKey)
        return software.sign(request)
      }
    },
    async transport (request) {
      calls.push(request)
      return {
        eth_getBalance: '0x2a',
        eth_getTransactionReceipt: DUMMY_RECEIPT,
        eth_getBlockByNumber: { number: '0xf' },
        eth_gasPrice: '0xa'
      }[request.method]
    },
    async submitter (request) {
      sent.push(request)
      return { hash: HASH, fee: 210000n }
    }
  }
  const wdk = new WDK(SEED).registerWallet(WALLET, WalletManagerEvmPq, config)
  const policies = new WdkPolicies(policyOptions).attach(wdk, WALLET).register({
    id: 'safe',
    name: 'Safe owner',
    scope: 'project',
    wallet: WALLET,
    rules: [{ name: 'owner', operation: '*', action, conditions }]
  })
  t.after(() => {
    wdk.dispose()
    policies.dispose()
  })
  return { wdk, account: await wdk.getAccount(WALLET), keys, sent, calls }
}

function expectDisposed (error) {
  assert.ok(error instanceof DisposalError)
  assert.equal(error.message, 'The account has been disposed.')
  assert.equal(error.reason, undefined)
  return true
}

describe('@glaux-eth/wdk-wallet-evm-pq through WDK and WdkPolicies', () => {
  it('blocks valid PQ requests before signing and keeps WDK reads available', async t => {
    const { wdk, account, sent, keys, calls } = await open(t, 'DENY')
    assert.ok(WalletManagerEvmPq.prototype instanceof WalletManager)
    assert.ok(account instanceof WalletAccountReadOnly)
    assert.equal(account.keyPair, undefined)
    assert.equal(account._signer, undefined)
    assert.equal(account._config, undefined)
    assert.equal(account.config.backend, undefined)
    assert.equal(Reflect.ownKeys(account).some(k => String(k).startsWith('_')), false)
    const view = await account.toReadOnlyAccount()
    assert.ok(view instanceof WalletAccountReadOnlyEvmPq)
    assert.equal(await account.getAddress(), SAFE)
    assert.equal(await account.verify(MESSAGE, '0x'), false)
    assert.equal(await account.getBalance(), 42n)
    assert.deepEqual(await wdk.getFeeRates(WALLET), { normal: 10n, fast: 20n })
    const expected = { hash: HASH, finality: 'confirmed', block: 16, fee: 210000n, success: true, receipt: DUMMY_RECEIPT }
    assert.deepEqual(await account.getTransaction(HASH), expected)
    assert.deepEqual(await account.waitForTransaction(HASH), expected)
    const polling = [
      { method: 'eth_getTransactionReceipt', params: [HASH] },
      { method: 'eth_getBlockByNumber', params: ['finalized', false] }
    ]
    assert.deepEqual(calls, [
      { method: 'eth_getBalance', params: [SAFE, 'latest'] },
      { method: 'eth_gasPrice', params: [] },
      ...polling, ...polling
    ])
    for (const [operation, request] of [
      ['sendTransaction', TX],
      ['transfer', { chainId: CHAIN, token: TOKEN, recipient: TO, amount: 1n, nonce: 0 }],
      ['signSafeMessage', PREVIEW],
      ['signErc8569Ballot', { ...BALLOT, digest: DIGEST }]
    ]) {
      await assert.rejects(account[operation](request), error => {
        assert.ok(error instanceof PolicyViolationError)
        assert.equal(error.operation, operation)
        assert.equal(error.code, 'RULE_DENIED')
        assert.equal(error.reason, 'owner')
        assert.equal(error.message, 'Policy violation: safe/owner')
        return true
      })
    }
    const byPath = await wdk.getAccountByPath(WALLET, "0'/0/0")
    await assert.rejects(byPath.sign(MESSAGE), PolicyViolationError)
    assert.deepEqual(keys, [])
    assert.deepEqual(sent, [])
  })

  it('snapshots governed inputs, verifies all five allowed signatures and erases both accounts', async t => {
    const evaluated = []
    const { wdk, account, keys, sent } = await open(t, 'ALLOW', [context => {
      evaluated.push([context.operation, structuredClone(context.args)])
      if (context.operation === 'sendTransaction') context.args[0].value = 100n
      return context.account instanceof WalletAccountReadOnlyEvmPq && Object.isFrozen(context.args)
    }])
    const view = await account.toReadOnlyAccount()
    const publicKey = bytes(await view.getPublicKey())
    const software = createSoftwareBackend()
    const check = (digest, signature, context = '') => {
      assert.equal(software.verify({
        publicKey, message: bytes(digest), signature: bytes(signature), context: Buffer.from(context)
      }), true)
    }
    await assert.rejects(account.sendTransaction({ ...TX, callback: () => {} }), PolicyConfigurationError)
    assert.deepEqual(evaluated, [])
    const envelope = await account.sign(MESSAGE)
    assert.equal(await account.verify(MESSAGE, envelope), true)
    check(PREVIEW.messageId, decodeErc7913Envelope(envelope).signature)
    const expectedHash = safeTransactionHash({
      chainId: CHAIN, safe: SAFE, transaction: { to: TO, value: 5n, nonce: 2n, data: '0x' }
    })
    const signed = await account.signTransaction(TX)
    assert.equal(signed.safeTxHash, expectedHash)
    check(expectedHash, signed.signature)
    const mutable = { ...TX }
    const result = account.sendTransaction(mutable)
    mutable.value = 101n
    assert.deepEqual(await result, { hash: HASH, fee: 210000n })
    assert.equal(sent.length, 1)
    assert.equal(sent[0].transaction.value, 5n)
    check(expectedHash, decodeErc7913Envelope(sent[0].envelope).signature)
    const message = await account.signSafeMessage(PREVIEW)
    assert.equal(message.messageId, PREVIEW.messageId)
    check(PREVIEW.messageId, message.signature)
    const request = { ...BALLOT, digest: DIGEST }
    const ballot = await account.signErc8569Ballot(request)
    check(DIGEST, ballot.signature, ERC8569_SLH_CONTEXT)
    assert.deepEqual(evaluated, [
      ['sign', [MESSAGE]], ['signTransaction', [TX]], ['sendTransaction', [TX]],
      ['signSafeMessage', [PREVIEW]], ['signErc8569Ballot', [request]]
    ])
    assert.equal(keys.length, 5)
    assert.equal(keys[0].some(byte => byte !== 0), true)
    account.dispose()
    assert.deepEqual([...keys[0]], Array(64).fill(0))
    await assert.rejects(account.sign(MESSAGE), expectDisposed)
    const reopened = await wdk.getAccount(WALLET)
    assert.equal(await reopened.verify(MESSAGE, await reopened.sign(MESSAGE)), true)
    assert.equal(keys[5].some(byte => byte !== 0), true)
    wdk.dispose()
    assert.deepEqual([...keys[5]], Array(64).fill(0))
    await assert.rejects(reopened.signTransaction(TX), expectDisposed)
    await assert.rejects(reopened.getAddress(), expectDisposed)
    await assert.rejects(reopened.toReadOnlyAccount(), expectDisposed)
    assert.equal(await view.verify(MESSAGE, envelope), true)
  })

  const policyOptions = { policyExclusions: [...WDK_PQ_POLICY_EXCLUSIONS] }

  it('denies signTypedData and keeps the five excluded methods available', async t => {
    const { account, keys } = await open(t, 'DENY', [], { policyOptions })
    await assert.rejects(account.signTypedData(TYPED_DATA), error => {
      assert.ok(error instanceof PolicyViolationError)
      assert.equal(error.operation, 'signTypedData')
      return true
    })
    const publicKey = await account.getPublicKey()
    assert.equal(publicKey, await (await account.toReadOnlyAccount()).getPublicKey())
    assert.equal(await account.getErc7913Signer(), encodeErc7913Signer(VERIFIERS.erc7913, publicKey))
    assert.equal(await account.getMessageId(MESSAGE), PREVIEW.messageId)
    assert.equal(await account.verifyDigest(PREVIEW.messageId, '0x'), false)
    const preview = await account.simulateTransaction(TX)
    assert.equal(preview.safeTxHash, safeTransactionHash({ chainId: CHAIN, safe: SAFE, transaction: preview.transaction }))
    assert.equal(preview.charges, null)
    // Excluding the views must not open a signing method.
    await assert.rejects(account.signTransaction(TX), PolicyViolationError)
    assert.deepEqual(keys, [])
  })

  it('allows signTypedData and verifies its digest through the governed account', async t => {
    const { account, keys } = await open(t, 'ALLOW', [], { policyOptions })
    const envelope = await account.signTypedData(TYPED_DATA)
    assert.equal(await account.verify(TYPED_DATA, envelope), true)
    assert.equal(await account.verifyDigest(await account.getMessageId(TYPED_DATA), envelope), true)
    assert.equal(keys.length, 1)
  })

  it('meters a two-step send once with config.policy beside WdkPolicies', async t => {
    const policy = new PolicyBridge({ budgets: { native: 100n } })
    const { account, sent } = await open(t, 'ALLOW', [], { policyOptions, policy })
    const signed = await account.signTransaction(TX)
    assert.equal(policy.available({ chainId: CHAIN, account: SAFE }), 95n)
    await account.sendTransaction(signed)
    assert.equal(sent.length, 1)
    assert.equal(policy.available({ chainId: CHAIN, account: SAFE }), 95n)
  })

  it('signs nothing when PolicyBridge.hooks() is used as a WdkPolicies condition', async t => {
    const policy = new PolicyBridge({ budgets: { native: 100n } })
    const { account, keys, sent } = await open(t, 'ALLOW', [policy.hooks().condition], { policyOptions })
    await assert.rejects(account.sign(MESSAGE))
    await assert.rejects(account.sendTransaction(TX))
    assert.deepEqual(keys, [])
    assert.deepEqual(sent, [])
    assert.equal(policy.available({ chainId: CHAIN, account: SAFE }), 100n)
  })
})
