// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict'
import crypto, { createHash } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'
import { describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import {
  DisposalError, InvalidSignerError, InvalidTokenError, MaximumFeeExceededError, NoSuchElementError,
  ProviderError, ProviderErrorReason, ProviderRequiredError, TransactionError, TransferError, ValueError, WdkError
} from '@tetherto/wdk-wallet'
import * as pkg from '../src/index.mjs'
import { concat, toBytes, toHex, utf8, word } from '../src/internal/bytes.mjs'
import { addressWord, hashTypedData, selector } from '../src/internal/ethereum.mjs'
import { keccak256 } from '../src/internal/keccak.mjs'

const { DAY_MS, ERROR_CODES, PolicyBridge, WalletAccountReadOnlyEvmPq, WalletManagerEvmPq, WdkPqError } = pkg

const CHAIN_ID = 11155111n
const VERIFIER = '0x' + '11'.repeat(20)
const QUORUM_VERIFIER = '0x' + '22'.repeat(20)
const SAFE = '0x' + '33'.repeat(20)
const RECIPIENT = '0x' + '44'.repeat(20)
const TOKEN = '0x' + '55'.repeat(20)
const CONSUMER = '0x' + '66'.repeat(20)
const TX_HASH = '0x' + 'ab'.repeat(32)
const EMPTY = new Uint8Array(0)

const pad = value => '0x' + BigInt(value).toString(16).padStart(64, '0')
const isZeroed = bytes => bytes.length > 0 && bytes.every(byte => byte === 0)
const code = expected => error => {
  assert.ok(error instanceof WdkPqError, `expected a WdkPqError, got ${error?.stack}`)
  assert.equal(error.code, expected, error.message)
  return true
}
const EXTERNAL_SECRET = 'fixture-secret-marker'
const assertRedacted = error => {
  assert.equal(error.cause, undefined)
  assert.ok(!error.message.includes(EXTERNAL_SECRET))
  assert.ok(!error.stack.includes(EXTERNAL_SECRET))
  return true
}
const redactedPqError = (expected, message) => error => {
  code(expected)(error)
  assert.equal(error.message, message)
  return assertRedacted(error)
}
const disposed = (subject = 'account') => error => {
  assert.ok(error instanceof DisposalError)
  assert.equal(error.message, `The ${subject} has been disposed.`)
  assert.equal(error.reason, undefined)
  return true
}
const flip = (hex, at) => {
  const bytes = toBytes(hex)
  bytes[at] ^= 1
  return toHex(bytes)
}

/**
 * TEST DOUBLE. It has the shape of an SLH-DSA backend, but anyone can forge its signatures. It keeps
 * the suite fast; the last group of tests runs the real algorithm.
 */
function fakeBackend (overrides = {}) {
  const calls = { keygen: 0, sign: [] }
  const tag = (publicKey, message, context) => Buffer.alloc(pkg.SLH_SIG_BYTES, createHash('sha256')
    .update(publicKey).update(Uint8Array.of(context.length)).update(context).update(message).digest())
  return {
    calls,
    algorithm: pkg.PQ_ALGORITHM,
    keygen (seed) {
      calls.keygen++
      return concat(seed, createHash('sha256').update('root').update(seed).digest().subarray(0, 16))
    },
    sign ({ secretKey, message, context }) {
      calls.sign.push({ secretKey, message: toHex(message), context: Buffer.from(context).toString() })
      return tag(secretKey.subarray(32), message, context)
    },
    verify: ({ publicKey, message, context, signature }) =>
      Buffer.compare(tag(publicKey, message, context), signature) === 0,
    ...overrides
  }
}

const config = (overrides = {}) => ({
  chainId: CHAIN_ID,
  provider: 'https://rpc.example/key',
  verifiers: { erc7913: VERIFIER, erc8569: QUORUM_VERIFIER },
  safe: SAFE,
  backend: fakeBackend(),
  ...overrides
})
const seedBytes = (fill = 7) => new Uint8Array(32).fill(fill)
const manager = overrides => new WalletManagerEvmPq(seedBytes(), config(overrides))
const payment = (overrides = {}) => ({ chainId: CHAIN_ID, to: RECIPIENT, value: 5n, nonce: 0, ...overrides })

const MAIL = {
  domain: {
    name: 'Ether Mail', version: '1', chainId: 1, verifyingContract: '0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC'
  },
  types: {
    Person: [{ name: 'name', type: 'string' }, { name: 'wallet', type: 'address' }],
    Mail: [{ name: 'from', type: 'Person' }, { name: 'to', type: 'Person' }, { name: 'contents', type: 'string' }]
  },
  primaryType: 'Mail',
  message: {
    from: { name: 'Cow', wallet: '0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826' },
    to: { name: 'Bob', wallet: '0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB' },
    contents: 'Hello, Bob!'
  }
}
const mailOn = chainId => ({ ...MAIL, domain: { ...MAIL.domain, chainId } })

describe('hashing against published values', () => {
  const hash = text => toHex(keccak256(utf8(text)))

  it('matches Keccak-256, selector and Safe type-hash constants', () => {
    assert.equal(hash(''), '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
    assert.equal(toHex(selector('verify(bytes,bytes32,bytes)')), pkg.ERC7913_MAGIC)
    assert.equal(toHex(selector('verifyQuorum(bytes32,bytes32,uint256,bytes)')), pkg.ERC8569_INTERFACE_ID)
    assert.equal(toHex(selector('transfer(address,uint256)')), '0xa9059cbb')
    assert.equal(toHex(selector('approve(address,uint256)')), '0x095ea7b3')
    assert.equal(hash('EIP712Domain(uint256 chainId,address verifyingContract)'),
      '0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218')
    assert.equal(hash('SafeMessage(bytes message)'),
      '0x60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca')
  })

  it('matches the EIP-712 specification example', () => {
    assert.equal(toHex(hashTypedData(MAIL)), '0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2')
  })

  it('builds Safe hashes from the on-chain type hashes', () => {
    const separator = keccak256(concat(
      toBytes('0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218'),
      word(CHAIN_ID), addressWord(SAFE)))
    const digest = pad(9)
    const message = keccak256(concat(
      toBytes('0x60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca'), keccak256(toBytes(digest))))
    assert.equal(pkg.safeMessageId({ chainId: CHAIN_ID, safe: SAFE, digest }),
      toHex(keccak256(concat([0x19, 0x01], separator, message))))

    const transaction = { to: RECIPIENT, value: 5n, data: '0x1234', nonce: 3n }
    const struct = keccak256(concat(
      toBytes('0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8'),
      addressWord(RECIPIENT), word(5n), keccak256(toBytes('0x1234')),
      new Uint8Array(32 * 6), word(3n)))
    assert.equal(pkg.safeTransactionHash({ chainId: CHAIN_ID, safe: SAFE, transaction }),
      toHex(keccak256(concat([0x19, 0x01], separator, struct))))
  })

  it('rejects typed data that shows a field the signature would not cover', () => {
    const message = { ...MAIL.message, warning: 'not hashed' }
    assert.throws(() => pkg.previewDigest({ ...MAIL, message }), code(ERROR_CODES.INVALID_ARGUMENT))
  })

  it('rejects malformed or ambiguous EIP-712 values and schemas', () => {
    const data = (type, value) => ({
      domain: {}, types: { Test: [{ name: 'value', type }] }, message: { value }
    })
    const person = MAIL.types.Person
    const cycle = { values: [] }
    cycle.values.push(cycle)
    for (const invalid of [
      data('bytes32[]', Array(1)), data('uint08', 1), data('uint256[0]', []),
      data('bytes', new Uint8Array(new SharedArrayBuffer(1))),
      { ...MAIL, types: { ...MAIL.types, Person: [...person, person[0]] } },
      { ...MAIL, types: { ...MAIL.types, Person: null } },
      { ...MAIL, types: { ...MAIL.types, string: [] } },
      { ...MAIL, types: { ...MAIL.types, EIP712Domain: [] } },
      { ...data('uint256', 1), message: Object.create({ value: 1 }) },
      { domain: {}, types: { Test: [{ name: 'values', type: 'Test[]' }] }, primaryType: 'Test', message: cycle }
    ]) assert.throws(() => pkg.previewDigest(invalid), code(ERROR_CODES.INVALID_ARGUMENT))

    const declared = [
      { name: 'name', type: 'string' }, { name: 'version', type: 'string' },
      { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }
    ]
    assert.equal(
      pkg.previewDigest({ ...MAIL, types: { ...MAIL.types, EIP712Domain: declared } }), pkg.previewDigest(MAIL))
  })

  it('requires a chain and Safe address in both Safe domains and a bytes32 message digest', () => {
    const domain = { chainId: CHAIN_ID, safe: SAFE }
    for (const change of [{ chainId: undefined }, { safe: undefined }, { safe: '0x' + '00'.repeat(20) }]) {
      assert.throws(() => pkg.safeMessageId({ ...domain, ...change, digest: pad(1) }), code(ERROR_CODES.INVALID_ARGUMENT))
      assert.throws(() => pkg.safeTransactionHash({ ...domain, ...change, transaction: payment({ data: '0x' }) }),
        code(ERROR_CODES.INVALID_ARGUMENT))
    }
    assert.throws(() => pkg.safeMessageId({ ...domain, digest: '0xab' }), code(ERROR_CODES.INVALID_ARGUMENT))
  })
})

describe('account derivation and lifecycle', () => {
  it('derives the same accounts from the same seed and different ones per index', async () => {
    const [first, second] = [manager(), manager()]
    const keys = []
    for (const index of [0, 1, 2]) {
      const key = await (await first.getAccount(index)).getPublicKey()
      assert.equal(await (await second.getAccount(index)).getPublicKey(), key)
      keys.push(key)
    }
    assert.equal(new Set(keys).size, 3)
    const other = new WalletManagerEvmPq(seedBytes(8), config())
    assert.notEqual(await (await other.getAccount(0)).getPublicKey(), keys[0])
  })

  it('resolves getAccount through getAccountByPath and caches the instance', async () => {
    const wallet = manager()
    const account = await wallet.getAccount(3)
    assert.equal(await wallet.getAccountByPath("0'/0/3"), account)
    assert.equal(account.index, 3)
    assert.equal(account.path, "m/44'/60'/0'/0/3")
    account.dispose()
    const reopened = await wallet.getAccount(3)
    assert.notEqual(reopened, account)
    assert.equal(reopened.disposed, false)
  })

  it('rejects invalid indices, paths and seeds', async () => {
    const wallet = manager()
    for (const index of [-1, 1.5, 2 ** 31, null]) {
      await assert.rejects(wallet.getAccount(index), code(ERROR_CODES.INVALID_ARGUMENT))
    }
    await assert.rejects(wallet.getAccount('0'), NoSuchElementError)
    for (const path of ['', 'm/0', '0//1', '00/1', "0''", '2147483648', undefined]) {
      await assert.rejects(wallet.getAccountByPath(path), code(ERROR_CODES.INVALID_ARGUMENT))
    }
    for (const seed of [new Uint8Array(15), new Uint8Array(65), 42, undefined]) {
      assert.throws(() => new WalletManagerEvmPq(seed, config()), code(ERROR_CODES.INVALID_ARGUMENT))
    }
  })

  it('checks BIP-39 even with a custom validator and accepts stricter validation', async () => {
    const phrase = 'cook voyage document eight skate token alien guide drink uncle term abuse'
    assert.throws(() => manager({ validateMnemonic: 42 }), code(ERROR_CODES.INVALID_CONFIG))
    assert.throws(() => new WalletManagerEvmPq('invalid phrase', config({ validateMnemonic: () => true })),
      { name: ValueError.name, message: 'Invalid seed phrase.' })
    assert.throws(() => new WalletManagerEvmPq(phrase, config({ validateMnemonic: () => false })),
      code(ERROR_CODES.INVALID_ARGUMENT))
    const wallet = new WalletManagerEvmPq(phrase, config({ validateMnemonic: value => value === phrase }))
    const derivedSeed = wallet.seed
    assert.equal(derivedSeed.length, 64)
    assert.ok(derivedSeed.some(byte => byte !== 0))
    wallet.dispose()
    assert.ok(isZeroed(derivedSeed))
  })

  it('copies the caller seed and leaves the caller buffer alone', async () => {
    const seed = seedBytes()
    const wallet = new WalletManagerEvmPq(seed, config())
    seed.fill(9)
    assert.equal(await (await wallet.getAccount()).getPublicKey(), await (await manager().getAccount()).getPublicKey())
    wallet.dispose()
    assert.ok(seed.every(byte => byte === 9))
  })

  it('zeroes every seed and key buffer on dispose', async () => {
    const backend = fakeBackend()
    const wallet = manager({ backend })
    const used = await wallet.getAccount(0)
    const unused = await wallet.getAccount(1)
    await used.sign('hello')
    const buffers = [wallet._seed, used._signer._seed, used._signer._secretKey, unused._signer._seed]
    const seenByBackend = backend.calls.sign[0].secretKey
    assert.ok(buffers.every(buffer => buffer.some(byte => byte !== 0)))

    wallet.dispose()
    wallet.dispose()
    for (const buffer of [...buffers, seenByBackend]) assert.ok(isZeroed(buffer))
    assert.ok(wallet.disposed && used.disposed && unused.disposed)
    await assert.rejects(wallet.getAccount(0), disposed('wallet manager'))
    await assert.rejects(used.sign('hello'), disposed())
    await assert.rejects(used.signTransaction(payment()), disposed())
    await assert.rejects(unused.getPublicKey(), disposed())
  })

  it('drops results that arrive after dispose', async () => {
    const real = fakeBackend()
    const produced = []
    const slowKeygen = await manager({
      backend: fakeBackend({
        async keygen (seed) {
          const key = real.keygen(seed)
          produced.push(key)
          await delay(5)
          return key
        }
      })
    }).getAccount()
    const key = slowKeygen.getPublicKey()
    slowKeygen.dispose()
    await assert.rejects(key, disposed('post-quantum signer'))
    assert.ok(isZeroed(produced[0]))
    assert.equal(slowKeygen._signer._secretKey, null)

    let signing
    const started = new Promise(resolve => { signing = resolve })
    const slowSign = await manager({
      backend: fakeBackend({
        async sign (request) {
          const signature = real.sign(request)
          signing()
          await delay(5)
          return signature
        }
      })
    }).getAccount()
    const signature = slowSign.sign('hello')
    const rejected = assert.rejects(signature, disposed('post-quantum signer'))
    await started
    slowSign.dispose()
    await rejected
  })

  it('expands the key once for concurrent callers', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend }).getAccount()
    await Promise.all([account.getPublicKey(), account.sign('a'), account.sign('b')])
    assert.equal(backend.calls.keygen, 1)
  })

  it('refuses a backend that ignores the seed or returns an invalid signature', async () => {
    const random = await manager({ backend: fakeBackend({ keygen: () => new Uint8Array(64).fill(1) }) }).getAccount()
    await assert.rejects(random.getPublicKey(), code(ERROR_CODES.SIGNER_FAULT))
    for (const signature of [new Uint8Array(pkg.SLH_SIG_BYTES), new Uint8Array(3), null]) {
      const faulty = await manager({ backend: fakeBackend({ sign: () => signature }) }).getAccount()
      await assert.rejects(faulty.sign('hello'), code(ERROR_CODES.SIGNER_FAULT))
    }
  })

  it('redacts backend key generation, signing, and verification failures and preserves WdkError instances', async () => {
    const raw = new Error(EXTERNAL_SECRET, { cause: new Error(EXTERNAL_SECRET) })
    const typed = new WdkError('Backend unavailable.')
    for (const [method, operation, message] of [
      ['keygen', 'getPublicKey', 'The backend could not generate a key.'],
      ['sign', 'sign', 'The backend could not sign.'],
      ['verify', 'sign', 'The backend could not verify the signature.']
    ]) {
      for (const failure of [raw, typed]) {
        const backend = fakeBackend({ async [method] () { throw failure } })
        const account = await manager({ backend }).getAccount()
        await assert.rejects(account[operation]('hello'), failure === raw
          ? redactedPqError(ERROR_CODES.SIGNER_FAULT, message)
          : error => error === typed)
        if (method === 'keygen') assert.equal(account._signer._keygenSeed, null)
      }
    }
  })

  it('redacts external signer failures and preserves WdkError instances', async () => {
    const raw = new Error(EXTERNAL_SECRET)
    const typed = new WdkError('External signer unavailable.')
    for (const [method, operation, message] of [
      ['getPublicKey', 'getPublicKey', 'The signer could not provide a public key.'],
      ['signDigest', 'sign', 'The external signer could not sign.']
    ]) {
      for (const failure of [raw, typed]) {
        const wallet = manager()
        wallet.addSigner('external', {
          algorithm: pkg.PQ_ALGORITHM,
          isDerivable: false,
          getPublicKey: () => pad(1),
          signDigest: () => new Uint8Array(pkg.SLH_SIG_BYTES),
          dispose () {},
          [method] () { throw failure }
        })
        const account = await wallet.getAccount('external')
        await assert.rejects(account[operation]('hello'), failure === raw
          ? redactedPqError(ERROR_CODES.SIGNER_FAULT, message)
          : error => error === typed)
      }
    }

    const signer = overrides => ({
      algorithm: pkg.PQ_ALGORITHM,
      isDerivable: false,
      getPublicKey: () => pad(1),
      signDigest: () => new Uint8Array(pkg.SLH_SIG_BYTES),
      dispose () {},
      ...overrides
    })
    for (const failure of [raw, typed]) {
      const expected = message => failure === raw
        ? redactedPqError(ERROR_CODES.SIGNER_FAULT, message)
        : error => error === typed
      const wallet = manager()
      wallet.addSigner('underivable', signer({ isDerivable: true, async derive () { throw failure } }))
      await assert.rejects(wallet.getAccount(0, { signerName: 'underivable' }),
        expected('The signer could not derive an account.'))

      const child = signer({ dispose () { throw failure } })
      wallet.addSigner('undisposable', signer({ isDerivable: true, derive: async () => child }))
      const account = await wallet.getAccount(0, { signerName: 'undisposable' })
      assert.throws(() => account.dispose(), expected('The signer could not be disposed.'))
      assert.equal(account.disposed, true)
    }
  })

  it('redacts backend verification failures for external signatures and read-only accounts', async () => {
    const wallet = manager()
    const account = await wallet.getAccount()
    const publicKey = await account.getPublicKey()
    const envelope = await account.sign('hello')
    const signature = pkg.decodeErc7913Envelope(envelope).signature
    const raw = new Error(EXTERNAL_SECRET)
    const typed = new WdkError('Verifier unavailable.')
    for (const failure of [raw, typed]) {
      const verifying = manager({ backend: fakeBackend({ verify () { throw failure } }) })
      verifying.addSigner('external', {
        algorithm: pkg.PQ_ALGORITHM,
        isDerivable: false,
        getPublicKey: () => publicKey,
        signDigest: () => signature,
        dispose () {}
      })
      const external = await verifying.getAccount('external')
      const view = await external.toReadOnlyAccount()
      const expected = failure === raw
        ? redactedPqError(ERROR_CODES.SIGNER_FAULT, 'The backend could not verify the signature.')
        : error => error === typed
      await assert.rejects(external.sign('hello'), expected)
      await assert.rejects(view.verify('hello', envelope), expected)
    }
  })

  it('checks generated keys and signatures against the original inputs', async () => {
    const reference = fakeBackend()
    let seenSeed
    const mutatedKey = await manager({
      backend: fakeBackend({
        keygen (seed) {
          seenSeed = seed
          seed[0] ^= 1
          return reference.keygen(seed)
        }
      })
    }).getAccount()
    await assert.rejects(mutatedKey.getPublicKey(), code(ERROR_CODES.SIGNER_FAULT))
    assert.ok(isZeroed(seenSeed))
    for (const field of ['message', 'context']) {
      const backend = fakeBackend({
        sign (input) {
          input[field][0] ^= 1
          return reference.sign(input)
        }
      })
      const account = await manager({ backend }).getAccount()
      await assert.rejects(account._signer.sign(pad(1), { context: 'ballot' }), code(ERROR_CODES.SIGNER_FAULT))
    }
  })

  it('never sends a cached key to a backend after disposal', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend }).getAccount()
    await account.getPublicKey()
    const signing = account._signer.sign(pad(1))
    account.dispose()
    await assert.rejects(signing, disposed('post-quantum signer'))
    assert.equal(backend.calls.sign.length, 0)
  })

  it('caches external PqSigner accounts, verifies signatures, and disposes only derived signers', async () => {
    const backend = fakeBackend()
    function makeExternalSigner ({ label, derivable = true, path = null, delayMs = 0 }) {
      const secretKey = backend.keygen(concat(utf8(label.padEnd(48, '0')).subarray(0, 48)))
      const derived = []
      let deriveCalls = 0
      let isDisposed = false
      const signer = {
        algorithm: pkg.PQ_ALGORITHM,
        isDerivable: derivable,
        keyPair: null,
        path,
        get disposed () { return isDisposed },
        get deriveCalls () { return deriveCalls },
        get derived () { return derived },
        async getPublicKey () {
          if (isDisposed) throw new DisposalError('The signer has been disposed.')
          return toHex(secretKey.subarray(32))
        },
        async signDigest (digest, { context = '' } = {}) {
          if (isDisposed) throw new DisposalError('The signer has been disposed.')
          return backend.sign({ secretKey, message: toBytes(digest, 32, 'digest'), context: utf8(context) })
        },
        async getAddress () { return SAFE },
        async sign () { throw new Error('unused') },
        dispose () { isDisposed = true }
      }
      if (derivable) {
        signer.derive = async relPath => {
          deriveCalls++
          if (delayMs > 0) await delay(delayMs)
          const child = makeExternalSigner({
            label: `${label}|${relPath}`, derivable: false, path: `${pkg.BIP_44_ETH_PREFIX}/${relPath}`
          })
          derived.push(child)
          return child
        }
      }
      return signer
    }

    const root = makeExternalSigner({ label: 'root', derivable: true, delayMs: 5 })
    const wallet = new WalletManagerEvmPq(root, config({ backend }))
    const first = await wallet.getAccount(0)
    assert.equal(await wallet.getAccountByPath("0'/0/0"), first)
    assert.equal(root.deriveCalls, 1)
    const envelope = await first.sign('hello')
    assert.equal(await first.verify('hello', envelope), true)

    const [a, b] = await Promise.all([wallet.getAccount(1), wallet.getAccount(1)])
    assert.equal(a, b)
    assert.equal(root.derived.length, 3)
    const winners = root.derived.slice(1).filter(child => !child.disposed)
    assert.equal(winners.length, 1)

    first.dispose()
    assert.equal(root.derived[0].disposed, true)
    assert.equal(root.disposed, false)
    const reopened = await wallet.getAccount(0)
    assert.notEqual(reopened, first)
    assert.equal(root.deriveCalls, 4)

    const hw = makeExternalSigner({ label: 'hw', derivable: false })
    const hsm = makeExternalSigner({ label: 'hsm', derivable: true })
    wallet.addSigner('hw', hw).addSigner('hsm', hsm)
    const hwAccount = await wallet.getAccount('hw')
    assert.equal(await wallet.getAccount('hw'), hwAccount)
    await assert.rejects(wallet.getAccount(0, { signerName: 'hw' }), InvalidSignerError)
    const hsmAccount = await wallet.getAccount(0, { signerName: 'hsm' })
    assert.equal(await wallet.getAccountByPath("0'/0/0", { signerName: 'hsm' }), hsmAccount)
    assert.equal(hsm.deriveCalls, 1)

    wallet.dispose()
    assert.equal(wallet.disposed, true)
    assert.equal(reopened.disposed, true)
    assert.equal(a.disposed, true)
    assert.equal(hwAccount.disposed, true)
    assert.equal(hsmAccount.disposed, true)
    assert.ok(root.derived.every(child => child.disposed))
    assert.ok(hsm.derived.every(child => child.disposed))
    assert.equal(root.disposed, false)
    assert.equal(hw.disposed, false)
    assert.equal(hsm.disposed, false)
  })

  it('wipes all remaining accounts and the seed even when an account dispose throws', async () => {
    const backend = fakeBackend()
    const wallet = manager({ backend })
    const a0 = await wallet.getAccount(0)
    const a1 = await wallet.getAccount(1)
    let childDisposed = false
    const extRoot = {
      algorithm: pkg.PQ_ALGORITHM,
      isDerivable: true,
      keyPair: null,
      path: null,
      disposed: false,
      async getPublicKey () { return toHex(new Uint8Array(32).fill(1)) },
      async signDigest () { return new Uint8Array(pkg.SLH_SIG_BYTES) },
      async getAddress () { return SAFE },
      async sign () { throw new Error('unused') },
      dispose () {},
      async derive (relPath) {
        return {
          algorithm: pkg.PQ_ALGORITHM,
          isDerivable: false,
          keyPair: null,
          path: `${pkg.BIP_44_ETH_PREFIX}/${relPath}`,
          get disposed () { return childDisposed },
          async getPublicKey () { return toHex(new Uint8Array(32).fill(2)) },
          async signDigest () { return new Uint8Array(pkg.SLH_SIG_BYTES) },
          async getAddress () { return SAFE },
          async sign () { throw new Error('unused') },
          dispose () {
            childDisposed = true
            throw new Error('second dispose failure')
          }
        }
      }
    }
    wallet.addSigner('ext', extRoot)
    const extAccount = await wallet.getAccount(0, { signerName: 'ext' })

    const masterSeed = wallet.seed
    const a1Seed = a1._signer._seed
    const firstBoom = new Error('first dispose failure')
    a0.dispose = () => { throw firstBoom }

    assert.throws(() => wallet.dispose(), error => error === firstBoom)
    assert.equal(wallet.disposed, true)
    assert.ok(isZeroed(masterSeed))
    assert.ok(isZeroed(a1Seed))
    assert.equal(a1.disposed, true)
    assert.equal(extAccount.disposed, true)
    assert.equal(childDisposed, true)
    assert.doesNotThrow(() => wallet.dispose())
  })

  it('erases the master seed even if the base class drops its reference first', () => {
    const wallet = manager()
    const seed = wallet.seed
    assert.ok(seed.some(byte => byte !== 0))
    Object.defineProperty(wallet, 'seed', { get () { return this.disposed ? undefined : seed } })
    wallet.dispose()
    assert.equal(wallet.seed, undefined)
    assert.ok(isZeroed(seed))
  })

  it('reports a missing index and path as null', async () => {
    const publicKey = await (await manager().getAccount()).getPublicKey()
    const requests = []
    const safe = request => { requests.push(request); return SAFE }
    const view = new WalletAccountReadOnlyEvmPq({ config: config({ safe }), publicKey })
    assert.equal(view.index, null)
    assert.equal(view.path, null)
    await view.getAddress()
    assert.equal(requests[0].index, null)
    assert.equal(requests[0].path, null)
  })
})

describe('configuration', () => {
  it('fails closed on missing or invalid settings', () => {
    const cases = {
      chainId: [undefined, null, 0, 0n, -1, 1.5, '0', NaN],
      provider: ['', 'not a url', 'ftp://rpc.example', 'http://rpc.example', 42],
      quoteOuterFee: [null, 1n],
      verifiers: [
        undefined, {}, { erc8569: QUORUM_VERIFIER }, { erc7913: VERIFIER, erc8569: null },
        { erc7913: VERIFIER, erc8569: '0x1234' }, { erc7913: VERIFIER, erc8569: '0x' + '00'.repeat(20) },
        { erc7913: '0x1234', erc8569: QUORUM_VERIFIER },
        { erc7913: '0x' + '00'.repeat(20), erc8569: QUORUM_VERIFIER },
        { erc7913: VERIFIER, erc8569: QUORUM_VERIFIER, extra: VERIFIER }
      ],
      safe: ['0x', '0x' + '00'.repeat(20), 7],
      backend: [null, {}, { ...fakeBackend(), algorithm: 'ML-DSA-44' }],
      submitter: ['https://relay.example'],
      policy: [null, {}],
      chainID: [1]
    }
    for (const [key, values] of Object.entries(cases)) {
      for (const value of values) {
        assert.throws(() => manager({ [key]: value }), code(ERROR_CODES.INVALID_CONFIG), `${key}: ${String(value)}`)
      }
    }
    assert.throws(() => new WalletManagerEvmPq(seedBytes()), code(ERROR_CODES.INVALID_CONFIG))
    assert.doesNotThrow(() => manager({ provider: 'http://127.0.0.1:8545' }))
  })

  it('never puts the RPC URL in an error message', () => {
    assert.throws(() => manager({ provider: 'http://rpc.example/secret-key' }),
      error => !error.message.includes('secret-key'))
  })

  it('refuses credentials embedded in the RPC URL without repeating them', () => {
    for (const provider of [
      'https://alice:hunter2@rpc.example', 'https://alice@rpc.example', 'https://:hunter2@rpc.example',
      'http://alice:hunter2@127.0.0.1:8545'
    ]) {
      assert.throws(() => manager({ provider }), error => {
        code(ERROR_CODES.INVALID_CONFIG)(error)
        assert.match(error.message, /must not embed a username or password/)
        assert.doesNotMatch(error.message, /alice|hunter2|rpc\.example/)
        return true
      })
    }
  })

  it('works without an ERC-8569 verifier but refuses ballots', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend, verifiers: { erc7913: VERIFIER } }).getAccount()
    assert.deepEqual(account.config.verifiers, { erc7913: VERIFIER })
    assert.equal(await account.verify('hello', await account.sign('hello')), true)
    assert.equal(backend.calls.sign.length, 1)
    const fields = {
      chainId: CHAIN_ID,
      consumer: CONSUMER,
      rosterRoot: pad(3),
      subject: pad(4),
      index: 0,
      policy: pkg.encodeQuorumPolicy({ mode: 1, actionCount: 1, threshold: 1n })
    }
    const digest = pkg.quorumBallotDigest({ ...fields, verifier: QUORUM_VERIFIER, mask: 1n })
    await assert.rejects(account.signErc8569Ballot({ ...fields, digest }), code(ERROR_CODES.UNSUPPORTED))
    assert.equal(backend.calls.sign.length, 1)
  })

  it('redacts fetch and JSON parse causes so RPC credentials never leak in ProviderError', async () => {
    const secretUrl = 'https://rpc.example/v1/secret-pass'
    const wallet = manager({ provider: secretUrl })
    const originalFetch = globalThis.fetch
    const assertRedacted = expectedReason => error => {
      assert.ok(error instanceof ProviderError, `expected ProviderError, got ${error?.stack}`)
      assert.equal(error.reason, expectedReason)
      assert.equal(error.cause, undefined)
      assert.doesNotMatch(error.message, /secret-pass|rpc\.example|html-body/i)
      return true
    }
    try {
      globalThis.fetch = async () => {
        throw new TypeError(`fetch failed for ${secretUrl}`, {
          cause: new Error(`connect ECONNREFUSED ${secretUrl}`)
        })
      }
      await assert.rejects(wallet.getFeeRates(), assertRedacted(ProviderErrorReason.NETWORK_ERROR))

      globalThis.fetch = async () => {
        throw Object.assign(new Error(`timeout contacting ${secretUrl}`), { name: 'TimeoutError' })
      }
      await assert.rejects(wallet.getFeeRates(), assertRedacted(ProviderErrorReason.REQUEST_TIMEOUT))

      globalThis.fetch = async () => ({
        ok: true,
        status: 200,
        async json () {
          throw new SyntaxError(`Unexpected token '<' in html-body from ${secretUrl}`)
        }
      })
      await assert.rejects(wallet.getFeeRates(), assertRedacted('INVALID_RESPONSE'))
    } finally {
      globalThis.fetch = originalFetch
    }
  })

  it('has no address without a Safe, and resolves one per account', async () => {
    const unbound = await manager({ safe: undefined }).getAccount()
    assert.equal(await unbound.getErc7913Signer(), VERIFIER + (await unbound.getPublicKey()).slice(2))
    await assert.rejects(unbound.getAddress(), code(ERROR_CODES.ADDRESS_UNAVAILABLE))
    await assert.rejects(unbound.sign('hello'), code(ERROR_CODES.ADDRESS_UNAVAILABLE))

    const requests = []
    const wallet = manager({ safe: async request => { requests.push(request); return request.index ? SAFE : CONSUMER } })
    const account = await wallet.getAccount(1)
    assert.equal(await account.getAddress(), SAFE)
    assert.equal(await account.getAddress(), SAFE)
    assert.deepEqual(requests, [{
      index: 1, path: account.path, chainId: CHAIN_ID, signer: await account.getErc7913Signer()
    }])
  })

  it('shares one successful Safe resolution across concurrent callers and the read-only view', async () => {
    let calls = 0
    const account = await manager({
      safe: async () => {
        const attempt = ++calls
        await delay(1)
        if (attempt === 1) throw new Error(EXTERNAL_SECRET, { cause: new Error(EXTERNAL_SECRET) })
        return attempt === 2 ? SAFE : CONSUMER
      }
    }).getAccount()
    await assert.rejects(account.getAddress(),
      redactedPqError(ERROR_CODES.ADDRESS_UNAVAILABLE, 'Safe address lookup failed.'))
    const typed = new WdkError('Resolver unavailable.')
    const failing = await manager({ safe: () => { throw typed } }).getAccount()
    await assert.rejects(failing.getAddress(), error => error === typed)
    const [address, preview, view] = await Promise.all([
      account.getAddress(), account.simulateTransaction(payment()), account.toReadOnlyAccount()
    ])
    assert.equal(address, SAFE)
    assert.equal(await view.getAddress(), SAFE)
    assert.equal(preview.safeTxHash, pkg.safeTransactionHash({ chainId: CHAIN_ID, safe: SAFE, transaction: preview.transaction }))
    assert.equal(calls, 2)
  })
})

describe('chain binding', () => {
  it('refuses transactions without a chain ID, including legacy ones', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend, submitter: async () => ({ hash: TX_HASH, fee: 0n }) }).getAccount()
    const legacy = { to: RECIPIENT, value: 1n, nonce: 0, gasPrice: 1n, gasLimit: 21000n }
    for (const tx of [legacy, { ...legacy, type: 0 }, payment({ chainId: undefined }), payment({ chainId: null }), null]) {
      await assert.rejects(account.signTransaction(tx), code(ERROR_CODES.CHAIN_ID_REQUIRED))
      await assert.rejects(account.sendTransaction(tx), code(ERROR_CODES.CHAIN_ID_REQUIRED))
    }
    await assert.rejects(account.transfer({ token: TOKEN, recipient: RECIPIENT, amount: 1n, nonce: 0 }),
      code(ERROR_CODES.CHAIN_ID_REQUIRED))
    await assert.rejects(account.signSafeMessage({ message: 'x', messageId: pad(1) }),
      code(ERROR_CODES.CHAIN_ID_REQUIRED))
    assert.equal(backend.calls.sign.length, 0)
  })

  it('refuses another chain and any EVM envelope field', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend }).getAccount()
    await assert.rejects(account.signTransaction(payment({ chainId: 1 })), code(ERROR_CODES.CHAIN_ID_MISMATCH))
    await assert.rejects(account.signTransaction(payment({ chainId: 0 })), code(ERROR_CODES.CHAIN_ID_MISMATCH))
    await assert.rejects(account.sign('hello', { chainId: 1 }), code(ERROR_CODES.CHAIN_ID_MISMATCH))
    for (const extra of [{ gasPrice: 1n }, { type: 0 }, { type: 2 }, { operation: 1 }]) {
      await assert.rejects(account.signTransaction(payment(extra)), code(ERROR_CODES.INVALID_ARGUMENT))
    }
    await assert.rejects(account.signTransaction(payment({ nonce: undefined })), code(ERROR_CODES.INVALID_ARGUMENT))
    assert.equal(backend.calls.sign.length, 0)
  })

  it('requires the chain ID inside typed data', async () => {
    const account = await manager().getAccount()
    await assert.rejects(account.signTypedData(mailOn(undefined)), code(ERROR_CODES.CHAIN_ID_REQUIRED))
    await assert.rejects(account.signTypedData(MAIL), code(ERROR_CODES.CHAIN_ID_MISMATCH))
    const envelope = await account.signTypedData(mailOn(CHAIN_ID))
    assert.equal(await account.verify(mailOn(CHAIN_ID), envelope), true)
    assert.equal(await account.signTypedData(mailOn(CHAIN_ID.toString())), envelope)
  })

  it('checks the chain ID of the exact typed-data snapshot it would sign', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend }).getAccount()
    let reads = 0
    const typedData = { ...MAIL, domain: { ...MAIL.domain, get chainId () { return ++reads === 1 ? CHAIN_ID : 1n } } }
    const envelope = await account.signTypedData(typedData)
    assert.equal(await account.verify(mailOn(CHAIN_ID), envelope), true)
    assert.equal(reads, 1)
    assert.equal(backend.calls.sign.length, 1)
    await assert.rejects(account.signTypedData({ ...MAIL, message: () => {} }), code(ERROR_CODES.INVALID_ARGUMENT))
  })

  it('makes a signature useless on another chain', async () => {
    const [here, there] = await Promise.all([manager(), manager({ chainId: 1 })].map(wallet => wallet.getAccount()))
    assert.equal(await here.getPublicKey(), await there.getPublicKey())
    const envelope = await here.sign('hello')
    assert.equal(await here.verify('hello', envelope), true)
    assert.equal(await there.verify('hello', envelope), false)
  })
})

describe('Safe preview parity', () => {
  it('signs when the previewed message ID matches', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend }).getAccount()
    for (const content of [{ message: 'hello' }, { message: utf8('hello') }, { typedData: mailOn(CHAIN_ID) }]) {
      const messageId = await account.getMessageId(content.message ?? content.typedData)
      const signed = await account.signSafeMessage({ chainId: CHAIN_ID, messageId, ...content })
      assert.equal(signed.messageId, messageId)
      assert.equal(backend.calls.sign.at(-1).message, messageId)
      assert.equal(await account.verifyDigest(messageId, signed.envelope), true)
    }
  })

  it('refuses a missing or different message ID before the signer runs', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend }).getAccount()
    const messageId = await account.getMessageId('approve 1 USDT')
    const request = { chainId: CHAIN_ID, message: 'approve 1000000 USDT' }
    await assert.rejects(account.signSafeMessage({ ...request, messageId }), code(ERROR_CODES.DIGEST_MISMATCH))
    await assert.rejects(account.signSafeMessage(request), code(ERROR_CODES.DIGEST_REQUIRED))
    await assert.rejects(account.signSafeMessage({ ...request, messageId: '0x12' }), code(ERROR_CODES.INVALID_ARGUMENT))
    await assert.rejects(account.sign(request.message, { messageId }), code(ERROR_CODES.DIGEST_MISMATCH))
    await assert.rejects(account.signTypedData(mailOn(CHAIN_ID), { messageId }), code(ERROR_CODES.DIGEST_MISMATCH))
    await assert.rejects(
      account.signSafeMessage({ ...request, messageId, typedData: mailOn(CHAIN_ID) }), code(ERROR_CODES.INVALID_ARGUMENT))
    assert.equal(backend.calls.sign.length, 0)
  })

  it('checks a previewed safeTxHash and signs exactly that hash', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend }).getAccount()
    const { safeTxHash } = await account.simulateTransaction(payment())
    const signed = await account.signTransaction(payment({ safeTxHash }))
    assert.equal(signed.safeTxHash, safeTxHash)
    assert.equal(signed.safe, SAFE)
    assert.equal(await account.verifyDigest(safeTxHash, signed.envelope), true)
    assert.equal(backend.calls.sign.length, 1)
    for (const change of [{ value: 6n }, { nonce: 1 }, { to: TOKEN }, { data: '0x00' }]) {
      await assert.rejects(account.signTransaction(payment({ safeTxHash, ...change })), code(ERROR_CODES.DIGEST_MISMATCH))
    }
    assert.equal(backend.calls.sign.length, 1)
  })

  it('copies mutable preview hashes and message content before awaiting policy or Safe resolution', async () => {
    const seen = []
    const policy = new PolicyBridge({
      budgets: { native: 100n },
      measure (context) {
        if (context.message !== undefined) seen.push(toHex(context.message))
        return pkg.measureSpend(context)
      }
    })
    const account = await manager({ policy, safe: async () => { await delay(1); return SAFE } }).getAccount()
    const message = utf8('hello')
    const messageId = toBytes(pkg.safeMessageId({ chainId: CHAIN_ID, safe: SAFE, digest: pkg.previewDigest(message) }))
    const tx = payment({ data: '0x' })
    const safeTxHash = toBytes(pkg.safeTransactionHash({ chainId: CHAIN_ID, safe: SAFE, transaction: tx }))
    const pending = [account.sign(message, { messageId }), account.signTransaction({ ...tx, safeTxHash })]
    message.fill(0)
    messageId.fill(0)
    safeTxHash.fill(0)
    const [envelope] = await Promise.all(pending)
    assert.equal(await account.verify('hello', envelope), true)
    assert.deepEqual(seen, [toHex(utf8('hello'))])
  })
})

describe('ERC-7913 envelope', () => {
  const value = {
    verifier: VERIFIER, publicKey: '0x' + 'ab'.repeat(32), signature: '0x' + 'cd'.repeat(pkg.SLH_SIG_BYTES)
  }

  it('round-trips the signer and the envelope', () => {
    const signer = pkg.encodeErc7913Signer(VERIFIER, value.publicKey)
    assert.equal(signer, VERIFIER + 'ab'.repeat(32))
    assert.deepEqual(pkg.decodeErc7913Signer(signer), { verifier: VERIFIER, publicKey: value.publicKey })
    const envelope = pkg.encodeErc7913Envelope(value)
    assert.equal(toBytes(envelope).length, pkg.ERC7913_ENVELOPE_BYTES)
    assert.deepEqual(pkg.decodeErc7913Envelope(envelope), value)
    const call = toBytes(pkg.encodeErc7913VerifyCall({ ...value, hash: pad(1) }))
    assert.equal(call.length, 4 + 96 + 64 + 32 + 7872)
    assert.equal(toHex(call.subarray(0, 4)), pkg.ERC7913_MAGIC)
    assert.deepEqual(call.subarray(4, 196), concat(
      word(96), word(1), word(160), word(32), toBytes(value.publicKey), word(pkg.SLH_SIG_BYTES)))
    assert.equal(toHex(call.subarray(196, 196 + pkg.SLH_SIG_BYTES)), value.signature)
  })

  it('rejects every structural mutation', () => {
    const envelope = pkg.encodeErc7913Envelope(value)
    // Both offsets, both lengths, and both padding areas.
    for (const at of [31, 63, 95, 150, 191, 8063]) {
      assert.throws(() => pkg.decodeErc7913Envelope(flip(envelope, at)), code(ERROR_CODES.INVALID_ENCODING), `byte ${at}`)
    }
    for (const bytes of [envelope + '00', envelope.slice(0, -2), '0x']) {
      assert.throws(() => pkg.decodeErc7913Envelope(bytes), code(ERROR_CODES.INVALID_ENCODING))
    }
    const zeroVerifier = envelope.slice(0, 2 + 96 * 2) + '00'.repeat(20) + envelope.slice(2 + 116 * 2)
    assert.throws(() => pkg.decodeErc7913Envelope(zeroVerifier), code(ERROR_CODES.INVALID_ENCODING))
    assert.throws(() => pkg.encodeErc7913Envelope({ ...value, signature: '0x00' }), code(ERROR_CODES.INVALID_ARGUMENT))
    assert.throws(() => pkg.encodeErc7913Signer('0x' + '00'.repeat(20), value.publicKey), code(ERROR_CODES.INVALID_ARGUMENT))
  })

  it('fails verification when verifier, key, signature or message changes', async () => {
    const account = await manager().getAccount()
    const envelope = await account.sign('hello')
    assert.equal(await account.verify('hello', envelope), true)
    assert.equal(await account.verify('hello!', envelope), false)
    // Verifier, public key and signature payload, then a structural byte.
    for (const at of [100, 120, 5000, 31]) assert.equal(await account.verify('hello', flip(envelope, at)), false, `byte ${at}`)
    const other = await manager().getAccount(1)
    assert.equal(await other.verify('hello', envelope), false)
    assert.equal(await account.verify(null, envelope), false)
    assert.equal(await account.verifyDigest('0x', envelope), false)
  })
})

describe('ERC-8569 envelope', () => {
  const members = [1, 2, 3].map(i => ({ publicKey: pad(i), weight: BigInt(i) }))
  const ballots = [0, 2].map(index => ({
    index, mask: 1n, signature: '0x' + `0${index + 1}`.repeat(pkg.SLH_SIG_BYTES)
  }))
  const proof = { actionsHash: pad(0), winner: 0, members, ballots }

  it('round-trips policy words and rejects reserved bits', () => {
    const policy = { mode: pkg.QUORUM_MODE_COUNTERFACTUAL, actionCount: 3, threshold: 4n, epoch: 7n }
    const encoded = pkg.encodeQuorumPolicy(policy)
    assert.deepEqual(pkg.decodeQuorumPolicy(encoded), policy)
    for (const bit of [0n, 47n, 224n, 249n]) {
      assert.throws(() => pkg.decodeQuorumPolicy(encoded ^ (1n << bit)), code(ERROR_CODES.INVALID_ENCODING), `bit ${bit}`)
    }
  })

  it('round-trips proofs and rejects every structural mutation', () => {
    const encoded = pkg.encodeErc8569Proof(proof)
    assert.equal(toBytes(encoded).length, 192 + 64 * 3 + 8032 * 2)
    assert.deepEqual(pkg.decodeErc8569Proof(encoded), proof)
    const ballotsAt = 0xa0 + 64 * 3
    const tuple = ballotsAt + 32 + 64
    const structural = [
      0x5f, 0x7f, 0x9f, ballotsAt + 31, ballotsAt + 63, tuple + 0x5f, tuple + 0x7f, tuple + 0x80 + pkg.SLH_SIG_BYTES
    ]
    for (const at of structural) {
      assert.throws(() => pkg.decodeErc8569Proof(flip(encoded, at)), code(ERROR_CODES.INVALID_ENCODING), `byte ${at}`)
    }
    for (const bytes of ['0x', encoded.slice(0, -2), encoded + '00'.repeat(32)]) {
      assert.throws(() => pkg.decodeErc8569Proof(bytes), code(ERROR_CODES.INVALID_ENCODING))
    }
    assert.notDeepEqual(pkg.decodeErc8569Proof(flip(encoded, tuple + 0x80)), proof)
    const call = pkg.encodeErc8569VerifyCall({
      rosterRoot: pkg.quorumRosterRoot(members), actionDigest: pad(5), policy: 1n, proof: encoded
    })
    assert.ok(call.startsWith(pkg.ERC8569_INTERFACE_ID))
  })

  it('refuses rosters and ballots the adapter would reject', () => {
    const encode = change => () => pkg.encodeErc8569Proof({ ...proof, ...change })
    const six = Array.from({ length: 6 }, (_, i) => ({ publicKey: pad(i + 1), weight: 1n }))
    const five = Array.from({ length: 5 }, (_, index) => ({ ...ballots[0], index }))
    for (const change of [
      { members: [members[1], members[0], members[2]] },
      { members: [{ ...members[0], weight: 0n }, ...members.slice(1)] },
      { ballots: [ballots[1], ballots[0]] },
      { ballots: [ballots[0], ballots[0]] },
      { members: Array(1) },
      { ballots: Array(1) },
      { ballots: [] },
      { members: six, ballots: five }
    ]) assert.throws(encode(change), code(ERROR_CODES.INVALID_ENCODING))
    assert.equal(pkg.isQuorumReachable(six, 4n), true)
    assert.equal(pkg.isQuorumReachable(six, 5n), false)
    assert.throws(() => pkg.isQuorumReachable(six, 0n), code(ERROR_CODES.INVALID_ENCODING))
  })

  it('signs a ballot only with a matching digest, for its own chain and verifier', async () => {
    const backend = fakeBackend()
    const account = await manager({ backend }).getAccount()
    const roster = [{ publicKey: await account.getPublicKey(), weight: 1n }]
    const policy = pkg.encodeQuorumPolicy({ mode: pkg.QUORUM_MODE_SINGLE_ACTION, actionCount: 1, threshold: 1n })
    const fields = {
      chainId: CHAIN_ID, consumer: CONSUMER, rosterRoot: pkg.quorumRosterRoot(roster), policy, subject: pad(5), index: 0
    }
    const digest = pkg.quorumBallotDigest({ ...fields, verifier: QUORUM_VERIFIER, mask: 1n })
    for (const change of [{ chainId: undefined }, { verifier: undefined }]) {
      assert.throws(() => pkg.quorumBallotDigest({ ...fields, verifier: QUORUM_VERIFIER, mask: 1n, ...change }),
        code(ERROR_CODES.INVALID_ARGUMENT))
    }

    await assert.rejects(account.signErc8569Ballot(fields), code(ERROR_CODES.DIGEST_REQUIRED))
    await assert.rejects(account.signErc8569Ballot({ ...fields, digest, subject: pad(6) }), code(ERROR_CODES.DIGEST_MISMATCH))
    await assert.rejects(account.signErc8569Ballot({ ...fields, digest, chainId: 1 }), code(ERROR_CODES.CHAIN_ID_MISMATCH))
    await assert.rejects(account.signErc8569Ballot({ ...fields, digest, chainId: undefined }), code(ERROR_CODES.CHAIN_ID_REQUIRED))
    await assert.rejects(account.signErc8569Ballot({ ...fields, digest, mask: 2n }), code(ERROR_CODES.INVALID_ENCODING))
    const foreign = pkg.quorumBallotDigest({ ...fields, verifier: VERIFIER, mask: 1n })
    await assert.rejects(account.signErc8569Ballot({ ...fields, digest: foreign }), code(ERROR_CODES.DIGEST_MISMATCH))
    assert.equal(backend.calls.sign.length, 0)

    const ballot = await account.signErc8569Ballot({ ...fields, digest })
    assert.equal(backend.calls.sign[0].message, digest)
    assert.equal(backend.calls.sign[0].context, pkg.ERC8569_SLH_CONTEXT)
    const decoded = pkg.decodeErc8569Proof(pkg.encodeErc8569Proof({ members: roster, ballots: [ballot] }))
    assert.deepEqual(decoded.ballots, [ballot])
  })

  it('passes the signed ballot values to the policy despite caller buffer changes', async () => {
    let seen
    const policy = new PolicyBridge({ budgets: {}, measure ({ ballot }) { seen = ballot; return [] } })
    const account = await manager({ policy }).getAccount()
    const fields = {
      chainId: CHAIN_ID,
      index: 0,
      mask: 1n,
      consumer: CONSUMER,
      rosterRoot: pad(3),
      subject: pad(4),
      policy: pkg.encodeQuorumPolicy({ mode: 1, actionCount: 1, threshold: 1n })
    }
    const digest = pkg.quorumBallotDigest({ ...fields, verifier: QUORUM_VERIFIER })
    const rosterRoot = toBytes(fields.rosterRoot)
    const subject = toBytes(fields.subject)
    const pending = account.signErc8569Ballot({ ...fields, rosterRoot, subject, digest })
    rosterRoot.fill(0)
    subject.fill(0)
    await pending
    assert.equal(seen.rosterRoot, fields.rosterRoot)
    assert.equal(seen.subject, fields.subject)
  })

  it('agrees with the Rust and Solidity fixture, including its real signatures', () => {
    const data = readFileSync(new URL('./fixtures/pq_erc8569.bin', import.meta.url))
    const records = []
    for (let at = 0; at < data.length;) {
      const length = data.readUInt32BE(at)
      records.push(toHex(data.subarray(at + 4, at + 4 + length)))
      at += 4 + length
    }
    const [, root, single, counterfactual] = records
    // CREATE address of the fixture deployer 0x5555...55 at nonce 0.
    const adapter = toHex(keccak256(concat([0xd6, 0x94], new Uint8Array(20).fill(0x55), [0x80])).slice(12))
    const backend = pkg.createSoftwareBackend()
    for (const { encoding, mode, actionCount, subject } of [
      { encoding: single, mode: 1, actionCount: 1, subject: '0x' + 'cd'.repeat(32) },
      { encoding: counterfactual, mode: 2, actionCount: 3, subject: '0x' + 'ab'.repeat(32) }
    ]) {
      const decoded = pkg.decodeErc8569Proof(encoding)
      assert.equal(pkg.encodeErc8569Proof(decoded), encoding)
      assert.equal(pkg.quorumRosterRoot(decoded.members), root)
      for (const { index, mask, signature } of decoded.ballots) {
        const message = pkg.quorumBallotDigest({
          chainId: 42161,
          verifier: adapter,
          consumer: '0x' + '22'.repeat(20),
          rosterRoot: root,
          policy: pkg.encodeQuorumPolicy({ mode, actionCount, threshold: 4n, epoch: 7n }),
          subject,
          index,
          mask
        })
        const query = {
          publicKey: toBytes(decoded.members[index].publicKey), message: toBytes(message), signature: toBytes(signature)
        }
        assert.equal(backend.verify({ ...query, context: utf8(pkg.ERC8569_SLH_CONTEXT) }), true)
        assert.equal(backend.verify({ ...query, context: EMPTY }), false)
      }
    }
  })
})

describe('transactional budget', () => {
  const identity = { chainId: CHAIN_ID, account: SAFE }
  const spend = (value, extra) => ({ ...identity, transaction: { to: RECIPIENT, value, data: '0x' }, ...extra })
  const bridge = (options = {}) => new PolicyBridge({ budgets: { native: 100n }, ...options })
  const tokenCall = (signature, amount) =>
    toHex(concat(selector(signature), addressWord(RECIPIENT), word(amount)))

  it('charges on reserve, keeps on commit and returns on rollback', async () => {
    const policy = bridge()
    const kept = await policy.reserve(spend(60n))
    assert.equal(policy.available(identity), 40n)
    assert.equal(await policy.commit(kept.id), true)
    assert.equal(policy.available(identity), 40n)
    const returned = await policy.reserve(spend(40n))
    assert.equal(policy.available(identity), 0n)
    assert.equal(await policy.rollback(returned.id), true)
    assert.equal(policy.available(identity), 40n)

    assert.equal(await policy.commit(kept.id), false)
    assert.equal(await policy.rollback(returned.id), false)
    await assert.rejects(policy.rollback(kept.id), code(ERROR_CODES.RESERVATION_CONFLICT))
    await assert.rejects(policy.commit(returned.id), code(ERROR_CODES.RESERVATION_CONFLICT))
    await assert.rejects(policy.commit('unknown'), code(ERROR_CODES.RESERVATION_NOT_FOUND))
    assert.equal(policy.available(identity), 40n)
  })

  it('reports what was requested and what is left', async () => {
    const policy = bridge()
    await policy.reserve(spend(70n))
    await assert.rejects(policy.reserve(spend(31n)), error => {
      assert.ok(error instanceof pkg.BudgetExceededError)
      assert.deepEqual([error.asset, error.requested, error.available], ['native', 31n, 30n])
      return true
    })
    await policy.reserve(spend(30n))
  })

  it('returns a charge only after a full window, to the unit and millisecond', async () => {
    let now = 1_000_000
    const budget = 10n ** 30n + 7n
    const policy = bridge({ budgets: { native: budget }, clock: () => now })
    const start = now
    await policy.commit((await policy.reserve(spend(1n))).id)
    now = start + 1
    await policy.commit((await policy.reserve(spend(budget - 1n))).id)
    for (const [time, expected] of [
      [start + DAY_MS / 2, 0n], [start + DAY_MS, 0n], [start + DAY_MS + 1, 1n], [start + DAY_MS + 2, budget]
    ]) {
      now = time
      assert.equal(policy.available(identity), expected, `at +${time - start} ms`)
    }
  })

  it('counts open reservations indefinitely and restarts the window at commit', async () => {
    let now = 0
    const policy = bridge({ clock: () => now })
    const { id } = await policy.reserve(spend(100n))
    now = 3 * DAY_MS
    assert.equal(policy.available(identity), 0n)
    await policy.commit(id)
    now += DAY_MS
    assert.equal(policy.available(identity), 0n)
    now += 1
    assert.equal(policy.available(identity), 100n)
  })

  it('answers simulations without holding anything', async () => {
    const policy = bridge()
    const dryRun = await policy.reserve(spend(100n, { isSimulation: true }))
    assert.equal(dryRun.id, null)
    assert.deepEqual(dryRun.charges, [{ asset: 'native', amount: 100n }])
    assert.equal(policy.available(identity), 100n)
    await policy.reserve(spend(80n))
    await assert.rejects(policy.reserve(spend(21n, { isSimulation: true })), code(ERROR_CODES.BUDGET_EXCEEDED))
    assert.equal(policy.available(identity), 20n)
    await assert.rejects(policy.reserve(spend(1n, { isSimulation: 'yes' })), code(ERROR_CODES.INVALID_ARGUMENT))
    await assert.rejects(policy.run(spend(1n, { isSimulation: true }), () => 1), code(ERROR_CODES.INVALID_ARGUMENT))
  })

  it('never oversubscribes under concurrent reservations', async () => {
    const policy = bridge()
    const results = await Promise.allSettled(Array.from({ length: 10 }, () => policy.reserve(spend(30n))))
    assert.deepEqual(results.map(({ status }) => status),
      [...Array(3).fill('fulfilled'), ...Array(7).fill('rejected')])
    for (const { reason } of results.slice(3)) code(ERROR_CODES.BUDGET_EXCEEDED)(reason)
    assert.equal(policy.available(identity), 10n)
  })

  it('admits one account in call order while other accounts proceed', async () => {
    const order = []
    const policy = bridge({
      measure: async context => {
        await delay(context.wait)
        order.push(context.name)
        return pkg.measureSpend(context)
      }
    })
    const slow = policy.reserve(spend(60n, { name: 'slow', wait: 40 }))
    const fast = policy.reserve(spend(60n, { name: 'fast', wait: 0 }))
    const other = policy.reserve(spend(60n, { name: 'other', wait: 0, account: CONSUMER }))
    const results = await Promise.allSettled([slow, fast, other])
    assert.deepEqual(results.map(({ status }) => status), ['fulfilled', 'rejected', 'fulfilled'])
    assert.deepEqual(order, ['other', 'slow', 'fast'])
  })

  it('separates chains and assets but not spellings of one address', async () => {
    const policy = bridge({ budgets: { native: 100n, [TOKEN]: 50n } })
    await policy.reserve(spend(100n))
    assert.equal(policy.available({ ...identity, chainId: 1 }), 100n)
    assert.equal(policy.available({ ...identity, asset: TOKEN }), 50n)
    const mixed = '0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826'
    await policy.reserve(spend(10n, { account: mixed }))
    assert.equal(policy.available({ chainId: CHAIN_ID, account: mixed.toLowerCase() }), 90n)
  })

  it('does not release budget when the clock steps back or fails', async () => {
    let now = 5 * DAY_MS
    const policy = bridge({ clock: () => now })
    await policy.commit((await policy.reserve(spend(100n))).id)
    now = 0
    assert.equal(policy.available(identity), 0n)
    await assert.rejects(policy.reserve(spend(1n)), code(ERROR_CODES.BUDGET_EXCEEDED))
    now = NaN
    await assert.rejects(policy.reserve(spend(1n)), code(ERROR_CODES.INVALID_CLOCK))
  })

  it('measures native value, transfers and approvals, and denies the rest', async () => {
    const policy = bridge({ budgets: { native: 100n, [TOKEN]: 50n } })
    const call = (to, data, value = 0n) => ({ ...identity, transaction: { to, value, data } })
    const both = await policy.reserve(call(TOKEN, tokenCall('transfer(address,uint256)', 20n), 5n))
    assert.deepEqual(both.charges, [{ asset: 'native', amount: 5n }, { asset: TOKEN, amount: 20n }])
    await policy.reserve(call(TOKEN, tokenCall('approve(address,uint256)', 30n)))
    assert.equal(policy.available({ ...identity, asset: TOKEN }), 0n)

    // One asset that does not fit denies the whole request.
    const native = policy.available(identity)
    await assert.rejects(
      policy.reserve(call(TOKEN, tokenCall('transfer(address,uint256)', 1n), 1n)), code(ERROR_CODES.BUDGET_EXCEEDED))
    assert.equal(policy.available(identity), native)

    const unknownToken = call(CONSUMER, tokenCall('transfer(address,uint256)', 1n))
    await assert.rejects(policy.reserve(unknownToken), code(ERROR_CODES.NO_BUDGET))
    for (const data of [
      '0xdeadbeef', tokenCall('increaseAllowance(address,uint256)', 1n), tokenCall('transfer(address,uint256)', 1n) + '00'
    ]) await assert.rejects(policy.reserve(call(TOKEN, data)), code(ERROR_CODES.UNMEASURED_SPEND))
    await assert.rejects(policy.reserve({ ...identity, typedData: MAIL }), code(ERROR_CODES.UNMEASURED_SPEND))
  })

  it('requires a budget for zero-amount token calls and rejects dirty ABI address words', async () => {
    const policy = bridge({ budgets: { native: 100n, [TOKEN]: 50n } })
    const approval = tokenCall('approve(address,uint256)', 0n)
    const context = (to, data) => spend(0n, { transaction: { to, data } })
    await assert.rejects(policy.reserve(context(CONSUMER, approval)), code(ERROR_CODES.NO_BUDGET))
    await assert.rejects(policy.reserve(context(TOKEN, flip(approval, 4))), code(ERROR_CODES.UNMEASURED_SPEND))
    await policy.reserve(context(TOKEN, approval))
    assert.equal(policy.available({ ...identity, asset: TOKEN }), 50n)
    await assert.rejects(policy.reserve({ ...identity, message: 'label', typedData: MAIL }), code(ERROR_CODES.UNMEASURED_SPEND))
  })

  it('serves a policy engine through its hooks', async () => {
    const policy = bridge()
    const { condition, onSuccess, onFailure } = policy.hooks()
    const contexts = [spend(40n), spend(40n), spend(20n)]
    assert.deepEqual(await Promise.all(contexts.map(condition)), [true, true, true])
    assert.equal(await condition(spend(1n)), false)
    await assert.rejects(condition(contexts[0]), code(ERROR_CODES.DUPLICATE_EVALUATION))

    assert.equal(await onSuccess(contexts[0]), true)
    assert.equal(await onFailure(contexts[1], new Error('timeout')), false)
    assert.equal(policy.available(identity), 0n)
    assert.equal(await onFailure(contexts[2], { notBroadcast: true }), true)
    assert.equal(policy.available(identity), 20n)
    assert.equal(await onSuccess(contexts[0]), false)

    const dryRun = spend(20n, { isSimulation: true })
    assert.equal(await condition(dryRun), true)
    assert.equal(await onSuccess(dryRun), false)
    assert.equal(policy.available(identity), 20n)
  })

  it('refuses WDK account objects in every entry point without holding anything', async () => {
    const policy = bridge()
    const account = await manager().getAccount()
    const context = Object.freeze({ operation: 'sendTransaction', account, args: Object.freeze([payment()]) })
    const { condition, onSuccess, onFailure } = policy.hooks()
    await assert.rejects(condition(context), error => {
      code(ERROR_CODES.UNSUPPORTED)(error)
      assert.match(error.message, /config\.policy/)
      return true
    })
    await assert.rejects(policy.reserve(context), code(ERROR_CODES.UNSUPPORTED))
    await assert.rejects(policy.run(context, () => assert.fail('must not run')), code(ERROR_CODES.UNSUPPORTED))
    assert.equal(await onSuccess(context), false)
    assert.equal(await onFailure(context, new Error('denied')), false)
    assert.equal(policy.available(identity), 100n)
  })

  describe('requests that share a safeTxHash', () => {
    const transaction = { to: RECIPIENT, value: 60n, data: '0x', nonce: 1n }
    const safeTxHash = pkg.safeTransactionHash({ chainId: CHAIN_ID, safe: SAFE, transaction })
    const context = { ...identity, transaction, safeTxHash }

    it('are charged once, and a committed charge survives a later rollback', async () => {
      const policy = bridge()
      const signed = await policy.reserve(context)
      assert.deepEqual(signed.charges, [{ asset: 'native', amount: 60n }])
      await policy.commit(signed.id)
      const sent = await policy.reserve(context)
      assert.deepEqual(sent.charges, [])
      assert.equal(policy.available(identity), 40n)
      assert.equal(await policy.rollback(sent.id), false)
      assert.equal(policy.available(identity), 40n)
      assert.equal(await policy.commit((await policy.reserve(context)).id), true)
      assert.equal(policy.available(identity), 40n)

      const next = { ...transaction, nonce: 2n }
      const other = pkg.safeTransactionHash({ chainId: CHAIN_ID, safe: SAFE, transaction: next })
      await assert.rejects(policy.reserve({ ...context, transaction: next, safeTxHash: other }),
        code(ERROR_CODES.BUDGET_EXCEEDED))
    })

    it('release an uncommitted charge only when the last one rolls back', async () => {
      const policy = bridge()
      const [first, second] = await Promise.all([policy.reserve(context), policy.reserve(context)])
      assert.equal(policy.available(identity), 40n)
      assert.equal(await policy.rollback(first.id), false)
      assert.equal(policy.available(identity), 40n)
      assert.equal(await policy.rollback(second.id), true)
      assert.equal(policy.available(identity), 100n)
      assert.deepEqual((await policy.reserve(context)).charges, [{ asset: 'native', amount: 60n }])
    })

    it('restart the window on each commit and are charged again after it', async () => {
      let now = 0
      const policy = bridge({ clock: () => now })
      await policy.commit((await policy.reserve(context)).id)
      now = DAY_MS / 2
      await policy.commit((await policy.reserve(context)).id)
      now += DAY_MS
      assert.equal(policy.available(identity), 40n)
      now += 1
      assert.equal(policy.available(identity), 100n)
      assert.deepEqual((await policy.reserve(context)).charges, [{ asset: 'native', amount: 60n }])
      assert.equal(policy.available(identity), 40n)
    })

    it('must state the hash of the measured transaction', async () => {
      const policy = bridge()
      await policy.commit((await policy.reserve(context)).id)
      for (const change of [{ value: 1n }, { nonce: 2n }, { to: TOKEN }]) {
        await assert.rejects(policy.reserve({ ...context, transaction: { ...transaction, ...change } }),
          code(ERROR_CODES.DIGEST_MISMATCH))
      }
      await assert.rejects(policy.reserve({ ...context, account: CONSUMER }), code(ERROR_CODES.DIGEST_MISMATCH))
      await assert.rejects(policy.reserve({ ...identity, message: 'hello', safeTxHash }),
        code(ERROR_CODES.INVALID_ARGUMENT))
      assert.equal(policy.available(identity), 40n)
    })

    describe('and a custom measure', () => {
      /** Returns the given measurements in turn, one per reservation. */
      const metered = (measurements, options) => {
        const queue = measurements.map(charges =>
          Object.entries(charges).map(([asset, amount]) => ({ asset, amount })))
        return bridge({ measure: () => queue.shift(), ...options })
      }

      it('deny a higher amount that exceeds the remaining budget', async () => {
        const policy = metered([{ native: 60n }, { native: 101n }, { native: 101n }])
        await policy.commit((await policy.reserve(context)).id)
        for (const isSimulation of [false, true]) {
          await assert.rejects(policy.reserve({ ...context, isSimulation }), error => {
            assert.ok(error instanceof pkg.BudgetExceededError)
            assert.deepEqual([error.asset, error.requested, error.available], ['native', 41n, 40n])
            return true
          })
        }
        assert.equal(policy.available(identity), 40n)
      })

      it('charge a higher amount by its difference and roll that back separately', async () => {
        const policy = metered([{ native: 60n }, { native: 80n }, { native: 80n }, { native: 80n }])
        await policy.commit((await policy.reserve(context)).id)
        const higher = await policy.reserve(context)
        assert.deepEqual(higher.charges, [{ asset: 'native', amount: 20n }])
        assert.equal(policy.available(identity), 20n)
        assert.equal(await policy.rollback(higher.id), true)
        assert.equal(policy.available(identity), 40n)

        const again = await policy.reserve(context)
        assert.deepEqual(again.charges, [{ asset: 'native', amount: 20n }])
        await policy.commit(again.id)
        // The committed difference now counts as covered.
        assert.deepEqual((await policy.reserve(context)).charges, [])
        assert.equal(policy.available(identity), 20n)
      })

      it('release an increment that a later, smaller commit does not need', async () => {
        const policy = metered([{ native: 60n }, { native: 80n }, { native: 60n }])
        await policy.reserve(context)
        const higher = await policy.reserve(context)
        assert.deepEqual(higher.charges, [{ asset: 'native', amount: 20n }])
        const lower = await policy.reserve(context)
        assert.deepEqual(lower.charges, [])
        assert.equal(await policy.commit(lower.id), true)
        assert.equal(policy.available(identity), 20n)
        assert.equal(await policy.rollback(higher.id), true)
        assert.equal(policy.available(identity), 40n)
      })

      it('keep the full amount held while the higher reservation is open', async () => {
        const policy = metered([{ native: 60n }, { native: 80n }])
        const first = await policy.reserve(context)
        const higher = await policy.reserve(context)
        assert.equal(await policy.rollback(first.id), false)
        assert.equal(policy.available(identity), 20n)
        assert.equal(await policy.rollback(higher.id), true)
        assert.equal(policy.available(identity), 100n)
      })

      it('require and enforce a budget for a new asset', async () => {
        for (const amount of [0n, 1n]) {
          const unbudgeted = metered([{ native: 60n }, { native: 60n, [TOKEN]: amount }])
          await unbudgeted.reserve(context)
          await assert.rejects(unbudgeted.reserve(context), code(ERROR_CODES.NO_BUDGET))
          assert.equal(unbudgeted.available(identity), 40n)
        }

        const policy = metered(
          [{ native: 60n }, { native: 60n, [TOKEN]: 51n }, { native: 60n, [TOKEN]: 30n }],
          { budgets: { native: 100n, [TOKEN]: 50n } })
        await policy.reserve(context)
        await assert.rejects(policy.reserve(context), code(ERROR_CODES.BUDGET_EXCEEDED))
        assert.equal(policy.available({ ...identity, asset: TOKEN }), 50n)
        assert.deepEqual((await policy.reserve(context)).charges, [{ asset: TOKEN, amount: 30n }])
        assert.equal(policy.available({ ...identity, asset: TOKEN }), 20n)
        assert.equal(policy.available(identity), 40n)
      })

      it('add nothing for an equal or smaller amount', async () => {
        const policy = metered([{ native: 60n }, { native: 60n }, { native: 10n }, {}])
        await policy.commit((await policy.reserve(context)).id)
        for (let i = 0; i < 3; i++) {
          const repeated = await policy.reserve(context)
          assert.deepEqual(repeated.charges, [])
          await policy.commit(repeated.id)
          assert.equal(policy.available(identity), 40n)
        }
      })
    })
  })

  it('measures the transaction whose safeTxHash was checked, despite later caller changes', async () => {
    const seen = []
    let release
    const gate = new Promise(resolve => { release = resolve })
    const policy = bridge({
      budgets: { native: 100n, [TOKEN]: 50n },
      measure: async context => {
        if (context.wait) await gate
        seen.push(context)
        return pkg.measureSpend(context)
      }
    })
    const earlier = policy.reserve(spend(1n, { wait: true }))

    const transaction = { to: TOKEN, value: 5n, data: toBytes(tokenCall('transfer(address,uint256)', 20n)), nonce: 1n }
    const safeTxHash = pkg.safeTransactionHash({ chainId: CHAIN_ID, safe: SAFE, transaction })
    const request = { ...identity, transaction, safeTxHash: toBytes(safeTxHash) }
    const pending = policy.reserve(request)
    transaction.value = 0n
    transaction.to = RECIPIENT
    transaction.nonce = 2n
    transaction.data.fill(0)
    request.safeTxHash.fill(0)
    request.transaction = { to: RECIPIENT, value: 0n, data: '0x', nonce: 3n }
    request.account = CONSUMER
    release()
    await earlier

    assert.deepEqual((await pending).charges, [{ asset: 'native', amount: 5n }, { asset: TOKEN, amount: 20n }])
    const measured = seen[1]
    assert.ok(Object.isFrozen(measured) && Object.isFrozen(measured.transaction))
    assert.equal(measured.account, SAFE)
    assert.equal(measured.safeTxHash, safeTxHash)
    assert.equal(
      pkg.safeTransactionHash({ chainId: CHAIN_ID, safe: SAFE, transaction: measured.transaction }), safeTxHash)
    assert.equal(policy.available(identity), 94n)
    assert.equal(policy.available({ ...identity, asset: TOKEN }), 30n)
  })

  it('copies messages before queueing and still charges values behind class getters', async () => {
    let seen
    const policy = bridge({ measure: context => { seen = context; return pkg.measureSpend(context) } })
    const message = utf8('hello')
    const pending = policy.reserve({ ...identity, message })
    message.fill(0)
    await pending
    assert.equal(toHex(seen.message), toHex(utf8('hello')))
    assert.equal('transaction' in seen, false)

    class Payment {
      get to () { return RECIPIENT }
      get value () { return 60n }
    }
    const { charges } = await policy.reserve({ ...identity, transaction: new Payment() })
    assert.deepEqual(charges, [{ asset: 'native', amount: 60n }])
    await assert.rejects(policy.reserve({ ...identity, transaction: null }), code(ERROR_CODES.INVALID_ARGUMENT))
  })

  it('deep-copies custom fields before queueing', async () => {
    let seen
    const policy = bridge({ measure: context => { seen = context; return pkg.measureSpend(context) } })
    const meta = { nested: { fee: 10n } }
    const transaction = { to: RECIPIENT, value: 1n, data: '0x', meta: { nested: { fee: 10n } } }
    const request = { ...identity, transaction, meta }
    const pending = policy.reserve(request)
    request.meta.nested.fee = 999n
    transaction.meta.nested.fee = 999n
    await pending
    assert.equal(seen.meta.nested.fee, 10n)
    assert.equal(seen.transaction.meta.nested.fee, 10n)
    await assert.rejects(policy.reserve({ ...identity, message: 'x', meta: () => {} }),
      code(ERROR_CODES.INVALID_ARGUMENT))
  })

  it('rejects invalid budgets', () => {
    for (const options of [
      {}, { budgets: null }, { budgets: { native: 1 } }, { budgets: { native: -1n } }, { budgets: {}, windowMs: 0 },
      { budgets: {}, limit: 1n }
    ]) assert.throws(() => new PolicyBridge(options), code(ERROR_CODES.INVALID_CONFIG))
    assert.throws(() => new PolicyBridge({ budgets: { USDT: 1n } }), code(ERROR_CODES.INVALID_ARGUMENT))
  })
})

describe('accounts under a policy', () => {
  const identity = { chainId: CHAIN_ID, account: SAFE }
  const open = async (overrides = {}) => {
    const policy = new PolicyBridge({ budgets: { native: 100n, [TOKEN]: 50n } })
    const sent = []
    const submitter = async request => {
      sent.push(request)
      return { hash: TX_HASH, fee: 3n }
    }
    return { policy, sent, account: await manager({ policy, submitter, ...overrides }).getAccount() }
  }

  it('sends a signed Safe transaction and commits its budget', async () => {
    const { account, policy, sent } = await open()
    assert.deepEqual(await account.sendTransaction(payment({ value: 60n })), { hash: TX_HASH, fee: 3n })
    assert.equal(policy.available(identity), 40n)
    const [request] = sent
    assert.equal(request.chainId, CHAIN_ID)
    assert.equal(request.provider, 'https://rpc.example/key')
    assert.equal(request.signer, await account.getErc7913Signer())
    assert.equal(await account.verifyDigest(request.safeTxHash, request.envelope), true)
    await assert.rejects(account.sendTransaction(payment({ value: 41n })), code(ERROR_CODES.BUDGET_EXCEEDED))
    assert.equal(sent.length, 1)
  })

  it('encodes and charges ERC-20 transfers', async () => {
    const { account, policy, sent } = await open()
    await account.transfer({ chainId: CHAIN_ID, token: TOKEN, recipient: RECIPIENT, amount: 20n, nonce: 1 })
    assert.equal(sent[0].transaction.to, TOKEN)
    assert.equal(sent[0].transaction.value, 0n)
    assert.equal(sent[0].transaction.data, '0xa9059cbb' + '00'.repeat(12) + '44'.repeat(20) + pad(20).slice(2))
    assert.equal(policy.available({ ...identity, asset: TOKEN }), 30n)
  })

  it('returns the budget only when nothing can have been sent', async () => {
    const failing = await open({ backend: fakeBackend({ sign: () => { throw new Error(EXTERNAL_SECRET) } }) })
    await assert.rejects(failing.account.sendTransaction(payment({ value: 60n })),
      redactedPqError(ERROR_CODES.SIGNER_FAULT, 'The backend could not sign.'))
    assert.equal(failing.policy.available(identity), 100n)

    const refused = await open({
      submitter: async () => { throw Object.assign(new Error('rejected'), { notBroadcast: true }) }
    })
    await assert.rejects(refused.account.sendTransaction(payment({ value: 60n })), /rejected/)
    assert.equal(refused.policy.available(identity), 100n)

    for (const submitter of [async () => { throw new Error('timeout') }, async () => ({ hash: 'garbage' })]) {
      const uncertain = await open({ submitter })
      await assert.rejects(uncertain.account.sendTransaction(payment({ value: 60n })))
      assert.equal(uncertain.policy.available(identity), 40n)
    }
  })

  it('redacts submission failures while retaining broadcast status and a valid hash', async () => {
    for (const [notBroadcast, hash, reason] of [
      [false, TX_HASH, 'BROADCAST_UNKNOWN'],
      [true, EXTERNAL_SECRET, 'NOT_BROADCAST']
    ]) {
      const submitter = () => {
        throw Object.assign(new Error(EXTERNAL_SECRET, { cause: new Error(EXTERNAL_SECRET) }), { notBroadcast, hash })
      }
      const { account } = await open({ submitter })
      await assert.rejects(account.sendTransaction(payment()), error => {
        assert.ok(error instanceof TransactionError)
        assert.equal(error.reason, reason)
        assert.equal(error.notBroadcast, notBroadcast)
        assert.equal(error.hash, notBroadcast ? undefined : TX_HASH)
        return assertRedacted(error)
      })
    }
  })

  it('keeps the charge when a successful submission returns a malformed receipt', async () => {
    for (const receipt of [{ hash: TX_HASH }, { hash: TX_HASH, fee: -1n }, {
      get hash () { throw Object.assign(new Error(EXTERNAL_SECRET), { notBroadcast: true }) }
    }]) {
      const { account, policy } = await open({ submitter: async () => receipt })
      await assert.rejects(account.sendTransaction(payment({ value: 60n })), error => {
        assert.ok(error instanceof TransactionError)
        assert.equal(error.reason, 'INVALID_RECEIPT')
        assert.equal(error.notBroadcast, false)
        return assertRedacted(error)
      })
      assert.equal(policy.available(identity), 40n)
    }
  })

  it('charges a released signature and denies what it cannot measure', async () => {
    const { account, policy } = await open()
    await account.signTransaction(payment({ value: 60n }))
    assert.equal(policy.available(identity), 40n)
    await account.sign('hello')
    assert.equal(policy.available(identity), 40n)
    await assert.rejects(account.signTypedData(mailOn(CHAIN_ID)), code(ERROR_CODES.UNMEASURED_SPEND))
    await assert.rejects(account.signTransaction(payment({ data: '0xdeadbeef' })), code(ERROR_CODES.UNMEASURED_SPEND))
  })

  it('charges signTransaction followed by sendTransaction once', async () => {
    const { account, policy, sent } = await open()
    const signed = await account.signTransaction(payment({ value: 60n }))
    assert.equal(policy.available(identity), 40n)
    assert.deepEqual((await account.simulateTransaction(payment({ value: 60n }))).charges, [])
    assert.deepEqual(await account.sendTransaction(signed), { hash: TX_HASH, fee: 3n })
    assert.equal(sent[0].envelope, signed.envelope)
    assert.equal(policy.available(identity), 40n)
    await assert.rejects(account.sendTransaction(payment({ value: 60n, nonce: 1 })), code(ERROR_CODES.BUDGET_EXCEEDED))
  })

  it('keeps the signTransaction charge when the later submission is not broadcast', async () => {
    let offline = true
    const { account, policy } = await open({
      submitter: async () => {
        if (offline) throw Object.assign(new Error('rejected'), { notBroadcast: true })
        return { hash: TX_HASH, fee: 3n }
      }
    })
    const signed = await account.signTransaction(payment({ value: 60n }))
    await assert.rejects(account.sendTransaction(signed), error => {
      assert.ok(error instanceof TransactionError)
      assert.equal(error.notBroadcast, true)
      return true
    })
    // The released signature can still be executed by whoever holds it.
    assert.equal(policy.available(identity), 40n)
    offline = false
    await account.sendTransaction(signed)
    assert.equal(policy.available(identity), 40n)
  })

  it('requires typed Safe messages to pass the typed-data policy', async () => {
    const backend = fakeBackend()
    const { account } = await open({ backend })
    const typedData = mailOn(CHAIN_ID)
    const messageId = await account.getMessageId(typedData)
    const request = { chainId: CHAIN_ID, messageId }
    await assert.rejects(account.signSafeMessage({ ...request, message: typedData }), code(ERROR_CODES.INVALID_ARGUMENT))
    await assert.rejects(account.signSafeMessage({ ...request, typedData }), code(ERROR_CODES.UNMEASURED_SPEND))
    assert.equal(backend.calls.sign.length, 0)
  })

  it('simulates without signing, sending or reserving', async () => {
    const backend = fakeBackend()
    const { account, policy, sent } = await open({ backend })
    const preview = await account.simulateTransaction(payment({ value: 60n }))
    assert.deepEqual(preview.charges, [{ asset: 'native', amount: 60n }])
    await assert.rejects(account.simulateTransaction(payment({ value: 101n })), code(ERROR_CODES.BUDGET_EXCEEDED))
    assert.equal(policy.available(identity), 100n)
    assert.equal(sent.length, 0)
    assert.equal(backend.calls.sign.length, 0)
  })

  it('refuses to send without a submitter', async () => {
    const { account, policy } = await open({ submitter: undefined })
    await assert.rejects(account.sendTransaction(payment()), code(ERROR_CODES.UNSUPPORTED))
    assert.equal(policy.available(identity), 100n)
  })
})

describe('RPC reads, quotes and fee caps', () => {
  const GAS_PRICE = 10n
  const OUTER_FEE = 1_105_830n * GAS_PRICE
  const refuse = (code, message = 'refused') => () => { throw Object.assign(new Error(message), { code }) }
  const transfer = { chainId: CHAIN_ID, token: TOKEN, recipient: RECIPIENT, amount: 20n, nonce: 1 }
  const transferData = '0xa9059cbb' + '00'.repeat(12) + '44'.repeat(20) + pad(20).slice(2)

  /** Answers are values, or functions that may throw as a transport would. */
  const open = async (answers = {}, overrides = {}) => {
    const calls = []
    const sent = []
    const backend = fakeBackend()
    const policy = new PolicyBridge({ budgets: { native: 100n, [TOKEN]: 100n } })
    const account = await manager({
      backend,
      policy,
      transport: async ({ method, params }) => {
        calls.push({ method, params })
        const answer = { eth_gasPrice: '0xa', eth_estimateGas: '0x5208', ...answers }[method]
        return typeof answer === 'function' ? answer() : answer
      },
      submitter: async request => { sent.push(request); return { hash: TX_HASH, fee: OUTER_FEE } },
      ...overrides
    }).getAccount()
    const assertNothingReleased = () => {
      assert.equal(backend.calls.sign.length, 0)
      assert.equal(sent.length, 0)
      assert.equal(policy.available({ chainId: CHAIN_ID, account: SAFE }), 100n)
      assert.equal(policy.available({ chainId: CHAIN_ID, account: SAFE, asset: TOKEN }), 100n)
    }
    return { account, calls, sent, policy, assertNothingReleased }
  }

  it('quotes the outer Safe transaction, not only its inner call', async () => {
    assert.equal(pkg.SAFE_SLH_OUTER_GAS, 1_105_830n)
    const { account, calls } = await open()
    assert.deepEqual(await account.quoteSendTransaction({ to: RECIPIENT, value: 5n }), { fee: OUTER_FEE })
    assert.deepEqual(calls, [
      { method: 'eth_estimateGas', params: [{ from: SAFE, to: RECIPIENT, value: '0x5', data: '0x' }] },
      { method: 'eth_gasPrice', params: [] }
    ])
    calls.length = 0
    const { token, recipient, amount } = transfer
    assert.deepEqual(await account.quoteTransfer({ token, recipient, amount }), { fee: OUTER_FEE })
    assert.deepEqual(calls[0].params, [{ from: SAFE, to: TOKEN, value: '0x0', data: transferData }])

    // Inner gas beyond the 21,000 intrinsic part is added on top.
    const heavier = await open({ eth_estimateGas: '0xea60' })
    const heavierFee = OUTER_FEE + 39_000n * GAS_PRICE
    assert.deepEqual(await heavier.account.quoteSendTransaction(payment()), { fee: heavierFee })
    const signed = await heavier.account.signTransaction(payment())
    assert.deepEqual(await heavier.account.quoteSendTransaction(signed), { fee: heavierFee })
  })

  it('reports calls that cannot execute, bad previews and a missing provider', async () => {
    const reverting = await open({ eth_estimateGas: refuse(3) })
    await assert.rejects(reverting.account.quoteSendTransaction(payment()), error => {
      assert.ok(error instanceof TransactionError)
      assert.equal(error.reason, 'REVERTED')
      return true
    })
    await assert.rejects(reverting.account.quoteTransfer(transfer), TransferError)
    await assert.rejects(reverting.account.quoteSendTransaction(payment({ safeTxHash: pad(1) })),
      code(ERROR_CODES.DIGEST_MISMATCH))
    const offline = await open({}, { provider: undefined, transport: undefined })
    await assert.rejects(offline.account.quoteSendTransaction(payment()), ProviderRequiredError)
    await assert.rejects(offline.account.quoteTransfer(transfer), ProviderRequiredError)
  })

  it('redacts transport failures while preserving classified RPC reasons', async () => {
    const cases = [
      ['eth_estimateGas', refuse(3, EXTERNAL_SECRET), account => account.quoteSendTransaction(payment()),
        TransactionError, 'REVERTED'],
      ['eth_estimateGas', refuse(-32000, `insufficient funds: ${EXTERNAL_SECRET}`),
        account => account.quoteTransfer(transfer), TransferError, 'INSUFFICIENT_BALANCE'],
      ['eth_call', refuse(3, EXTERNAL_SECRET), account => account.getTokenBalance(TOKEN), InvalidTokenError, undefined],
      ['eth_getBalance', refuse(401, EXTERNAL_SECRET), account => account.getBalance(),
        ProviderError, ProviderErrorReason.UNAUTHORIZED],
      ['eth_getBalance', () => {
        throw new ProviderError(EXTERNAL_SECRET, {
          reason: ProviderErrorReason.REQUEST_TIMEOUT, cause: new Error(EXTERNAL_SECRET)
        })
      }, account => account.getBalance(), ProviderError, ProviderErrorReason.REQUEST_TIMEOUT]
    ]
    for (const [method, answer, operation, Failure, reason] of cases) {
      const { account } = await open({ [method]: answer })
      await assert.rejects(operation(account), error => {
        assert.ok(error instanceof Failure)
        assert.equal(error.reason, reason)
        return assertRedacted(error)
      })
    }
  })

  it('reads fee rates on the manager after disposal', async () => {
    const wallet = manager({
      transport: ({ method }) => {
        assert.equal(method, 'eth_gasPrice')
        return '0xa'
      }
    })
    const view = await wallet.toReadOnlyAccount()
    assert.deepEqual(await wallet.getFeeRates(), { normal: 10n, fast: 20n })
    wallet.dispose()
    assert.deepEqual(await wallet.getFeeRates(), { normal: 10n, fast: 20n })
    assert.equal(typeof view.getFeeRates, 'undefined')
  })

  it('reads token balances and rejects contracts that cannot answer', async () => {
    const { account, calls } = await open({ eth_call: pad(42) })
    assert.equal(await account.getTokenBalance(TOKEN), 42n)
    assert.deepEqual(calls, [{
      method: 'eth_call', params: [{ to: TOKEN, data: '0x70a08231' + '00'.repeat(12) + '33'.repeat(20) }, 'latest']
    }])
    for (const [answer, expected] of [
      ['0x', InvalidTokenError], [refuse(3), InvalidTokenError], ['0x2a', ProviderError], [refuse(-32000), ProviderError]
    ]) {
      const failing = await open({ eth_call: answer })
      await assert.rejects(failing.account.getTokenBalance(TOKEN), expected)
    }
    await assert.rejects(account.getTokenBalance('0x1234'), ValueError)
  })

  for (const [operation, option, request] of [
    ['sendTransaction', 'transactionMaxFee', payment()], ['transfer', 'transferMaxFee', transfer]
  ]) {
    it(`enforces ${option} against the outer fee before ${operation} signs`, async () => {
      // The first cap covers the inner call (210,000 wei) but not the Safe transaction around it.
      for (const cap of [1_000_000n, OUTER_FEE - 1n, 0n]) {
        const capped = await open({}, { [option]: cap })
        await assert.rejects(capped.account[operation](request), MaximumFeeExceededError)
        capped.assertNothingReleased()
      }
      const exact = await open({}, { [option]: OUTER_FEE })
      assert.deepEqual(await exact.account[operation](request), { hash: TX_HASH, fee: OUTER_FEE })
      assert.equal(exact.sent[0].maxFee, OUTER_FEE)

      const unquoted = await open({}, { [option]: OUTER_FEE, provider: undefined, transport: undefined })
      await assert.rejects(unquoted.account[operation](request), ProviderRequiredError)
      unquoted.assertNothingReleased()
    })
  }

  it('applies each cap only to its own operation', async () => {
    const { account } = await open({}, { transferMaxFee: 0n })
    await account.sendTransaction(payment())
    await assert.rejects(account.transfer(transfer), MaximumFeeExceededError)
  })

  it('uses quoteOuterFee instead of the built-in estimate and fails closed on a bad result', async () => {
    const requests = []
    const offline = { provider: undefined, transport: undefined }
    const quoteOuterFee = async request => { requests.push(request); return 700n }
    const { account } = await open({}, { ...offline, quoteOuterFee, transactionMaxFee: 700n, transferMaxFee: 699n })
    assert.deepEqual(await account.quoteSendTransaction({ to: RECIPIENT, value: 5n }), { fee: 700n })
    assert.deepEqual(requests[0], {
      chainId: CHAIN_ID,
      provider: undefined,
      safe: SAFE,
      transaction: { to: RECIPIENT, value: 5n, data: '0x' },
      safeTxHash: undefined
    })
    await assert.rejects(account.transfer(transfer), MaximumFeeExceededError)
    assert.equal(requests[1].transaction.data, transferData)
    assert.equal(requests[1].transaction.nonce, 1n)
    assert.equal(requests[1].safeTxHash, pkg.safeTransactionHash({
      chainId: CHAIN_ID, safe: SAFE, transaction: requests[1].transaction
    }))
    assert.deepEqual(await (await account.toReadOnlyAccount()).quoteTransfer(transfer), { fee: 700n })

    for (const result of [undefined, null, -1n, 1.5, '700', NaN]) {
      const invalid = await open({}, { ...offline, quoteOuterFee: () => result, transactionMaxFee: 10n ** 18n })
      await assert.rejects(invalid.account.sendTransaction(payment()), code(ERROR_CODES.INVALID_ARGUMENT))
      invalid.assertNothingReleased()
    }
  })

  it('redacts quoteOuterFee failures and preserves WdkError instances', async () => {
    const raw = new Error(EXTERNAL_SECRET, { cause: new Error(EXTERNAL_SECRET) })
    const typed = new WdkError('Quote unavailable.')
    for (const failure of [raw, typed]) {
      const { account, assertNothingReleased } = await open({}, {
        transactionMaxFee: 10n,
        async quoteOuterFee () { throw failure }
      })
      const expected = failure === raw
        ? redactedPqError(ERROR_CODES.QUOTE_FAILED, 'The custom outer fee quote failed.')
        : error => error === typed
      await assert.rejects(account.quoteSendTransaction(payment()), expected)
      await assert.rejects(account.sendTransaction(payment()), expected)
      assertNothingReleased()
    }
  })

  it('reports a fee above the cap after broadcast without calling it unsent', async () => {
    const submitter = async () => ({ hash: TX_HASH, fee: OUTER_FEE + 1n })
    for (const [operation, option, request, Failure, asset] of [
      ['sendTransaction', 'transactionMaxFee', payment(), TransactionError, 'native'],
      ['transfer', 'transferMaxFee', transfer, TransferError, TOKEN]
    ]) {
      const { account, policy } = await open({}, { submitter, [option]: OUTER_FEE })
      await assert.rejects(account[operation](request), error => {
        assert.ok(error instanceof Failure)
        assert.equal(error.reason, 'MAX_FEE_EXCEEDED')
        assert.equal(error.hash, TX_HASH)
        assert.equal(error.notBroadcast, false)
        return true
      })
      assert.ok(policy.available({ chainId: CHAIN_ID, account: SAFE, asset }) < 100n)
    }
  })

  it('falls back to confirmed when the node does not support the finalized tag', async () => {
    const receipt = { transactionHash: TX_HASH, blockNumber: '0x10', status: '0x1' }
    const expected = { hash: TX_HASH, block: 16, success: true, receipt }
    for (const [finalized, finality] of [
      [{ number: '0x10' }, 'final'], [{ number: '0xf' }, 'confirmed'], [null, 'confirmed'],
      [refuse(-32602, 'invalid argument 0: finalized block tag not supported'), 'confirmed'],
      [refuse(-32602), 'confirmed'], [refuse(-39001, 'Unknown block'), 'confirmed'],
      [refuse(-32000, 'finalized block not found'), 'confirmed'], [refuse(-32000, 'header not found'), 'confirmed'],
      [refuse(-32001, 'Unknown block'), 'confirmed'],
      [refuse(-32002, 'The node does not support finalized blocks'), 'confirmed']
    ]) {
      const { account } = await open({ eth_getTransactionReceipt: receipt, eth_getBlockByNumber: finalized })
      assert.deepEqual(await account.getTransaction(TX_HASH), { ...expected, finality })
    }
    // A failed request says nothing about finality, so it is still an error.
    for (const failure of [refuse('ECONNRESET'), refuse(503)]) {
      const { account } = await open({ eth_getTransactionReceipt: receipt, eth_getBlockByNumber: failure })
      await assert.rejects(account.getTransaction(TX_HASH), ProviderError)
    }
  })

  it('reports server errors on the finalized query instead of downgrading to confirmed', async () => {
    const receipt = { transactionHash: TX_HASH, blockNumber: '0x10', status: '0x1' }
    for (const failure of [
      refuse(-32603, 'Internal error'), refuse(-32603, 'finalized block not found'), refuse(-32005, 'limit exceeded'),
      refuse(-32000), refuse(-32000, 'too many requests'), refuse(-32002, 'resource unavailable'), refuse(-32601)
    ]) {
      const { account } = await open({ eth_getTransactionReceipt: receipt, eth_getBlockByNumber: failure })
      await assert.rejects(account.getTransaction(TX_HASH), ProviderError)
    }
  })
})

describe('read-only accounts', () => {
  it('keep the policy exclusions apart from every signing method', () => {
    assert.deepEqual(pkg.WDK_PQ_POLICY_EXCLUSIONS,
      ['getPublicKey', 'getErc7913Signer', 'getMessageId', 'verifyDigest', 'simulateTransaction'])
    assert.ok(Object.isFrozen(pkg.WDK_PQ_POLICY_EXCLUSIONS))
    for (const name of pkg.WDK_PQ_POLICY_EXCLUSIONS) {
      assert.equal(typeof pkg.WalletAccountEvmPq.prototype[name], 'function')
      assert.equal(pkg.SIGNING_OPERATIONS.includes(name), false)
    }
  })

  it('refuse every signing method and carry no secret', async () => {
    const wallet = manager({ provider: undefined, submitter: async () => ({ hash: TX_HASH, fee: 0n }) })
    const account = await wallet.getAccount()
    const view = await wallet.toReadOnlyAccount(0)
    for (const name of pkg.SIGNING_OPERATIONS) {
      assert.equal(typeof account[name], 'function')
      await assert.rejects(view[name](payment()), code(ERROR_CODES.READ_ONLY), name)
    }
    assert.equal(view._signer, undefined)
    assert.equal(view._config.submitter, undefined)
    await assert.rejects(view.getBalance(), ProviderRequiredError)
    assert.throws(() => new WalletAccountReadOnlyEvmPq({ config: config(), index: 0, path: 'x' }),
      code(ERROR_CODES.INVALID_ARGUMENT))
  })

  it('keep verifying after the wallet is disposed', async () => {
    const wallet = manager()
    const account = await wallet.getAccount()
    const envelope = await account.sign('hello')
    const view = await account.toReadOnlyAccount()
    const [address, signer] = [await account.getAddress(), await account.getErc7913Signer()]
    wallet.dispose()
    assert.equal(await view.getAddress(), address)
    assert.equal(await view.getErc7913Signer(), signer)
    assert.equal(await view.verify('hello', envelope), true)
    assert.equal(await view.verify('hello', '0x1234'), false)
    await assert.rejects(account.toReadOnlyAccount(), disposed())
  })
})

describe('runtimes other than Node', () => {
  it('imports no Node builtin statically except node:crypto', () => {
    const root = fileURLToPath(new URL('../src/', import.meta.url))
    const files = readdirSync(root, { recursive: true }).filter(name => name.endsWith('.mjs'))
    assert.ok(files.length > 10)
    for (const name of files) {
      const builtins = [...readFileSync(root + name, 'utf8').matchAll(/from '(node:[^']+)'/g)].map(match => match[1])
      assert.deepEqual(builtins.filter(builtin => builtin !== 'node:crypto'), [], name)
    }
  })

  it('refuses the OpenSSL backend when Node builtins are unavailable', () => {
    const original = process.getBuiltinModule
    try {
      process.getBuiltinModule = undefined
      assert.throws(() => pkg.createOpenSslBackend(), code(ERROR_CODES.UNSUPPORTED))
      assert.equal(pkg.openSslSupportsSlhDsa('openssl'), false)
    } finally {
      process.getBuiltinModule = original
    }
  })

  it('derives the same key and verifies signatures without crypto.hash', async () => {
    const software = pkg.createSoftwareBackend({ deterministic: true })
    const original = crypto.hash
    let fallback
    try {
      crypto.hash = undefined
      // The query loads a second instance, which selects its hash function now.
      fallback = await import('../src/internal/slh-dsa.mjs?without-crypto-hash')
    } finally {
      crypto.hash = original
    }
    const seed = Uint8Array.from({ length: 48 }, (_, i) => i)
    const secretKey = software.keygen(seed)
    assert.deepEqual(fallback.keygen(seed), secretKey)
    const message = toBytes(pad(7))
    const signature = software.sign({ secretKey, message, context: EMPTY })
    const publicKey = secretKey.subarray(32)
    assert.equal(fallback.verify(publicKey, message, EMPTY, signature), true)
    signature[0] ^= 1
    assert.equal(fallback.verify(publicKey, message, EMPTY, signature), false)
  })
})

describe('real SLH-DSA-SHA2-128s', () => {
  it('signs and verifies a Safe transaction with the default backend', async () => {
    const wallet = manager({ backend: undefined })
    const account = await wallet.getAccount()
    const { safeTxHash, envelope } = await account.signTransaction(payment())
    const view = await account.toReadOnlyAccount()
    wallet.dispose()
    assert.equal(await view.verifyDigest(safeTxHash, envelope), true)
    assert.equal(await view.verifyDigest(flip(safeTxHash, 0), envelope), false)
    // Randomizer, FORS secret, FORS path, WOTS+ chain and last XMSS path.
    for (const at of [0, 16, 40, 2928, 7855]) {
      assert.equal(await view.verifyDigest(safeTxHash, flip(envelope, 192 + at)), false, `signature byte ${at}`)
    }
  })

  const binary = process.env.OPENSSL ?? (pkg.openSslSupportsSlhDsa('openssl') ? 'openssl' : undefined)

  it('validates OpenSSL inputs and reports failed signing without subprocess details', async () => {
    const backend = pkg.createOpenSslBackend({ binary: 'wdk-pq-unavailable-openssl' })
    const request = { secretKey: new Uint8Array(64), message: toBytes(pad(1)), context: EMPTY }
    await assert.rejects(backend.sign({ ...request, context: new Uint8Array(256) }), code(ERROR_CODES.INVALID_ARGUMENT))
    await assert.rejects(backend.sign(request), error => {
      code(ERROR_CODES.SIGNER_FAULT)(error)
      assert.equal(error.cause, undefined)
      assert.doesNotMatch(error.message, /wdk-pq-unavailable-openssl/)
      return true
    })
  })

  it('matches OpenSSL byte for byte', {
    skip: binary ? false : 'no OpenSSL 3.5+ binary found; set OPENSSL to run this test'
  }, async () => {
    // An explicit OPENSSL that lacks the algorithm is a failure, not a skip.
    assert.ok(pkg.openSslSupportsSlhDsa(binary), 'The specified OpenSSL does not offer SLH-DSA-SHA2-128s')
    const software = pkg.createSoftwareBackend({ deterministic: true })
    const openssl = pkg.createOpenSslBackend({ binary, deterministic: true })
    const secretKey = software.keygen(Uint8Array.from({ length: 48 }, (_, i) => i))
    try {
      const digest = keccak256(utf8('wdk-wallet-evm-pq'))
      for (const [message, context] of [
        [digest, EMPTY], [digest, utf8(pkg.ERC8569_SLH_CONTEXT)], [EMPTY, Uint8Array.of(0, 0xff)]
      ]) {
        const request = { secretKey, message, context }
        const signature = await openssl.sign(request)
        assert.deepEqual(signature, software.sign(request))
        assert.equal(openssl.verify({ ...request, publicKey: secretKey.subarray(32), signature }), true)
      }
    } finally {
      secretKey.fill(0)
    }
  })
})
