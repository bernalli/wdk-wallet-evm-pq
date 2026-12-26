// SPDX-License-Identifier: MIT
import { randomBytes } from 'node:crypto'
import { ERROR_CODES, fail } from './errors.mjs'
import { concat, toBytes, toHex, zeroize } from './internal/bytes.mjs'
import * as slh from './internal/slh-dsa.mjs'

export const PQ_ALGORITHM = 'SLH-DSA-SHA2-128s'

// The optional OpenSSL backend is specific to Node. Its modules load on use, because a static import
// that Bare cannot resolve would stop the whole package from loading there.
const nodeModule = name => globalThis.process?.getBuiltinModule?.(name)
const TIMEOUT_MS = 60_000

// DER header for OID 2.16.840.1.101.3.4.3.20 (id-slh-dsa-sha2-128s), followed by the 64-byte key.
const PKCS8_PREFIX = toBytes('0x3052020100300b06096086480165030403140440')
const KEY_FILE = 'key.der'

/**
 * Overwrites the key file and removes its directory. Both steps always run and nothing is thrown:
 * the result says whether the key is gone, so the caller decides what a failed erasure means.
 */
async function eraseKeyFile ({ rm, writeFile }, directory, keyFile, length) {
  let erased = true
  try {
    await writeFile(keyFile, new Uint8Array(length), { flag: 'r+' })
  } catch (error) {
    // ENOENT: signing failed before the key file was written, so there is nothing to overwrite.
    if (error?.code !== 'ENOENT') erased = false
  }
  try {
    await rm(directory, { recursive: true, force: true })
  } catch {
    erased = false
  }
  return erased
}

/**
 * A signer backend is a plain object:
 *
 *   algorithm                                              'SLH-DSA-SHA2-128s'
 *   keygen(seed)                                           64-byte secret key, SK.seed || SK.prf || PK.seed || PK.root
 *   sign({ secretKey, message, context })                  7,856-byte Pure signature
 *   verify({ publicKey, message, context, signature })     boolean
 *
 * All values are Uint8Arrays and every method may be async. A backend holds no key: the wallet owns
 * the `seed` and `secretKey` buffers and erases them, so a backend must not keep copies.
 */
export function assertBackend (backend) {
  const methods = ['keygen', 'sign', 'verify']
  if (backend === null || typeof backend !== 'object' || methods.some(name => typeof backend[name] !== 'function')) {
    fail(ERROR_CODES.INVALID_CONFIG, 'backend must provide keygen, sign and verify.')
  }
  if (backend.algorithm !== PQ_ALGORITHM) {
    fail(ERROR_CODES.INVALID_CONFIG, `backend.algorithm must be ${PQ_ALGORITHM}.`)
  }
  return backend
}

/** In-process signer. Key generation and signing block the event loop while they run. */
export function createSoftwareBackend ({ deterministic = false } = {}) {
  return Object.freeze({
    algorithm: PQ_ALGORITHM,
    keygen: seed => slh.keygen(seed),
    sign: ({ secretKey, message, context }) =>
      slh.sign(secretKey, message, context, deterministic ? undefined : randomBytes(16)),
    verify: ({ publicKey, message, context, signature }) => slh.verify(publicKey, message, context, signature)
  })
}

/** Whether `binary` is an OpenSSL build that offers SLH-DSA-SHA2-128s (3.5 or later). */
export function openSslSupportsSlhDsa (binary) {
  try {
    return /SLH-DSA-SHA2-128s/i.test(nodeModule('child_process').execFileSync(binary, ['list', '-signature-algorithms'], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: TIMEOUT_MS
    }))
  } catch {
    return false
  }
}

/**
 * Signs with an external OpenSSL 3.5+ binary. Keys are still derived and checked in process.
 *
 * `pkeyutl` reads keys from files, so each signature writes the secret key to a 0600 file in a
 * private temporary directory, then overwrites and removes it. Journaling or copy-on-write storage
 * may retain it. Prefer the software backend when that matters.
 */
export function createOpenSslBackend ({ binary = 'openssl', deterministic = false } = {}) {
  const [childProcess, files, os, path, util] = ['child_process', 'fs/promises', 'os', 'path', 'util'].map(nodeModule)
  if (!childProcess || !files || !os || !path || !util) {
    fail(ERROR_CODES.UNSUPPORTED, 'The OpenSSL backend requires Node.js 22.3 or later.')
  }
  const { mkdtemp, readFile, writeFile } = files
  const { join } = path
  const run = util.promisify(childProcess.execFile)
  return Object.freeze({
    ...createSoftwareBackend(),
    async sign ({ secretKey, message, context }) {
      if (!(secretKey instanceof Uint8Array) || secretKey.length !== slh.SK_BYTES ||
        !(message instanceof Uint8Array) || !(context instanceof Uint8Array) || context.length > 255) {
        fail(ERROR_CODES.INVALID_ARGUMENT, 'OpenSSL signing requires a 64-byte key, byte message and context up to 255 bytes.')
      }
      const der = concat(PKCS8_PREFIX, secretKey)
      // pkeyutl's one-shot input reader rejects empty files. Supply the Pure framing ourselves in that case.
      const empty = message.length === 0
      const input = empty ? slh.encodeMessage(message, context) : toBytes(message)
      const contextHex = toHex(context).slice(2)
      let directory
      let signature
      try {
        directory = await mkdtemp(join(os.tmpdir(), 'wdk-pq-'))
        const keyFile = join(directory, KEY_FILE)
        const messageFile = join(directory, 'message')
        const signatureFile = join(directory, 'signature')
        await writeFile(keyFile, der, { mode: 0o600, flag: 'wx' })
        await writeFile(messageFile, input, { mode: 0o600 })
        const args = ['pkeyutl', '-sign', '-rawin', '-keyform', 'DER', '-inkey', keyFile,
          '-in', messageFile, '-out', signatureFile]
        if (empty) args.push('-pkeyopt', 'message-encoding:0')
        else if (contextHex.length > 0) args.push('-pkeyopt', `hexcontext-string:${contextHex}`)
        if (deterministic) args.push('-pkeyopt', 'deterministic:1')
        await run(binary, args, { timeout: TIMEOUT_MS })
        signature = toBytes(await readFile(signatureFile), slh.SIG_BYTES, 'signature')
      } catch {
        // Child-process errors include arguments, paths and arbitrary stderr, so none is kept.
      } finally {
        zeroize(der)
      }
      // Erasure runs on every path. A key file that could not be erased fails the signature too.
      const erased = directory === undefined ||
        await eraseKeyFile(files, directory, join(directory, KEY_FILE), der.length)
      if (signature === undefined || !erased) {
        fail(ERROR_CODES.SIGNER_FAULT, 'OpenSSL could not sign with SLH-DSA-SHA2-128s.')
      }
      return signature
    }
  })
}
