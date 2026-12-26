// SPDX-License-Identifier: MIT
// Pure FIPS 205 SLH-DSA-SHA2-128s over the runtime's one-shot SHA-256.
// n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, w = 16.
// Not hardened against power, electromagnetic or cache side channels.
import crypto from 'node:crypto'
import { sha256 as nobleSha256 } from '@noble/hashes/sha2'
import { concat, zeroize } from './bytes.mjs'

const N = 16
const LAYERS = 7
const XMSS_HEIGHT = 9
const FORS_HEIGHT = 12
const FORS_TREES = 14
const CHAINS = 35

export const PK_BYTES = 32
export const SK_BYTES = 64
export const SEED_BYTES = 48
export const SIG_BYTES = N * (1 + FORS_TREES * (1 + FORS_HEIGHT) + LAYERS * (CHAINS + XMSS_HEIGHT))

const WOTS_HASH = 0
const WOTS_PK = 1
const TREE = 2
const FORS_TREE = 3
const FORS_ROOTS = 4
const WOTS_PRF = 5
const FORS_PRF = 6

const ADRS = 64
const DATA = 86

// One-shot hashing avoids allocating a Hash stream for each of about two million calls. Runtimes
// without `crypto.hash`, such as Bare, use the JavaScript implementation.
const sha256 = typeof crypto.hash === 'function'
  ? data => crypto.hash('sha256', data, 'buffer')
  : nobleSha256

function copyNode (from, fromOffset, to, toOffset) {
  for (let i = 0; i < N; i++) to[toOffset + i] = from[fromOffset + i]
}

/** One reusable frame: PK.seed || 0^48 || compressed ADRS (22 bytes) || payload. */
class Tweaker {
  constructor (pkSeed) {
    this.frame = Buffer.alloc(DATA + CHAINS * N)
    this.frame.set(pkSeed)
    this.one = this.frame.subarray(0, DATA + N)
    this.two = this.frame.subarray(0, DATA + 2 * N)
  }

  position (layer, tree) {
    this.frame[ADRS] = layer
    this.frame.writeBigUInt64BE(tree, ADRS + 1)
  }

  address (type, keyPair, second, third) {
    this.frame[ADRS + 9] = type
    this.frame.writeUInt32BE(keyPair, ADRS + 10)
    this.frame.writeUInt32BE(second, ADRS + 14)
    this.frame.writeUInt32BE(third, ADRS + 18)
  }

  /** Hashes one node and leaves the result in the payload slot. */
  step () {
    copyNode(sha256(this.one), 0, this.frame, DATA)
  }

  load (source, offset) {
    copyNode(source, offset, this.frame, DATA)
  }

  store (target, offset) {
    copyNode(this.frame, DATA, target, offset)
  }

  parent (left, leftOffset, right, rightOffset, target, offset) {
    copyNode(left, leftOffset, this.frame, DATA)
    copyNode(right, rightOffset, this.frame, DATA + N)
    copyNode(sha256(this.two), 0, target, offset)
  }

  compress (nodes, target, offset) {
    this.frame.set(nodes, DATA)
    copyNode(sha256(this.frame.subarray(0, DATA + nodes.length)), 0, target, offset)
  }

  erase () {
    zeroize(this.frame)
  }
}

/** 32 message digits followed by the three checksum digits. */
function wotsDigits (node, offset) {
  const digits = new Uint8Array(CHAINS)
  let checksum = 0
  for (let i = 0; i < 32; i++) {
    const byte = node[offset + (i >> 1)]
    digits[i] = i & 1 ? byte & 15 : byte >> 4
    checksum += 15 - digits[i]
  }
  digits[32] = checksum >> 8
  digits[33] = (checksum >> 4) & 15
  digits[34] = checksum & 15
  return digits
}

/** Computes a WOTS+ public key. With `digits`, also writes the signature chains along the way. */
function wotsLeaf (h, skSeed, keyPair, target, offset, digits, sig, sigOffset) {
  const tips = new Uint8Array(CHAINS * N)
  for (let chain = 0; chain < CHAINS; chain++) {
    h.address(WOTS_PRF, keyPair, chain, 0)
    h.load(skSeed, 0)
    h.step()
    h.address(WOTS_HASH, keyPair, chain, 0)
    for (let j = 0; j < 15; j++) {
      if (digits !== undefined && digits[chain] === j) h.store(sig, sigOffset + chain * N)
      h.frame[DATA - 1] = j
      h.step()
    }
    if (digits !== undefined && digits[chain] === 15) h.store(sig, sigOffset + chain * N)
    h.store(tips, chain * N)
  }
  h.address(WOTS_PK, keyPair, 0, 0)
  h.compress(tips, target, offset)
}

/**
 * Folds 2^height leaves to a root. `target` is the leaf index inside this subtree and `first` is
 * the index of its leftmost leaf in the enclosing address space.
 */
function subtree (h, height, type, keyPair, first, target, writeLeaf, path, pathOffset) {
  const nodes = new Uint8Array(N << height)
  for (let i = 0; i < 1 << height; i++) writeLeaf(i, nodes, i * N)
  for (let level = 0; level < height; level++) {
    if (path !== undefined) copyNode(nodes, ((target >> level) ^ 1) * N, path, pathOffset + level * N)
    const width = 1 << (height - level - 1)
    const base = first >> (level + 1)
    for (let i = 0; i < width; i++) {
      h.address(type, keyPair, level + 1, base + i)
      h.parent(nodes, 2 * i * N, nodes, (2 * i + 1) * N, nodes, i * N)
    }
  }
  return nodes.slice(0, N)
}

function xmssRoot (h, skSeed, layer, tree, target, digits, sig, sigOffset) {
  h.position(layer, tree)
  const signing = digits !== undefined
  return subtree(h, XMSS_HEIGHT, TREE, 0, 0, target, (i, nodes, offset) => {
    if (signing && i === target) wotsLeaf(h, skSeed, i, nodes, offset, digits, sig, sigOffset)
    else wotsLeaf(h, skSeed, i, nodes, offset)
  }, signing ? sig : undefined, sigOffset + CHAINS * N)
}

function climb (h, type, keyPair, index, node, path, pathOffset, height) {
  for (let level = 0; level < height; level++) {
    const sibling = pathOffset + level * N
    const right = index & 1
    index >>= 1
    h.address(type, keyPair, level + 1, index)
    if (right) h.parent(path, sibling, node, 0, node, 0)
    else h.parent(node, 0, path, sibling, node, 0)
  }
}

export function encodeMessage (message, context) {
  if (context.length > 255) throw new RangeError('An SLH-DSA context is at most 255 bytes.')
  return concat([0, context.length], context, message)
}

/** H_msg and the split into 14 FORS indices, a 54-bit tree index and a 9-bit leaf index. */
function messageIndices (randomizer, pk, encoded) {
  const inner = sha256(concat(randomizer, pk, encoded))
  // The fallback returns a plain Uint8Array, which lacks the readers used below.
  const digest = Buffer.from(sha256(concat(randomizer, pk.subarray(0, N), inner, [0, 0, 0, 0])))
  const indices = Array.from({ length: FORS_TREES }, (_, i) => {
    const pair = digest.readUInt16BE((i * 3) >> 1)
    return i & 1 ? pair & 4095 : pair >> 4
  })
  return {
    indices,
    tree: digest.readBigUInt64BE(20) & ((1n << 54n) - 1n),
    leaf: digest.readUInt16BE(28) & 511
  }
}

/** Expands SK.seed || SK.prf || PK.seed into the 64-byte FIPS 205 secret key. */
export function keygen (seed) {
  if (seed.length !== SEED_BYTES) throw new RangeError(`An SLH-DSA seed is ${SEED_BYTES} bytes.`)
  const h = new Tweaker(seed.subarray(32, 48))
  try {
    const root = xmssRoot(h, seed.subarray(0, N), LAYERS - 1, 0n, 0, undefined, undefined, 0)
    return concat(seed, root)
  } finally {
    h.erase()
  }
}

/** Signs in Pure mode. Without `randomness` the deterministic variant uses PK.seed. */
export function sign (sk, message, context, randomness) {
  if (sk.length !== SK_BYTES) throw new RangeError(`An SLH-DSA secret key is ${SK_BYTES} bytes.`)
  const encoded = encodeMessage(message, context)
  const skSeed = sk.subarray(0, 16)
  const pk = sk.subarray(32, 64)
  const sig = new Uint8Array(SIG_BYTES)

  const mac = crypto.createHmac('sha256', sk.subarray(16, 32))
  copyNode(mac.update(randomness ?? pk.subarray(0, N)).update(encoded).digest(), 0, sig, 0)
  let { indices, tree, leaf } = messageIndices(sig.subarray(0, N), pk, encoded)

  const h = new Tweaker(pk.subarray(0, N))
  try {
    let offset = N
    h.position(0, tree)
    const roots = new Uint8Array(FORS_TREES * N)
    indices.forEach((target, i) => {
      const first = i << FORS_HEIGHT
      const secretOffset = offset
      const root = subtree(h, FORS_HEIGHT, FORS_TREE, leaf, first, target, (j, nodes, at) => {
        h.address(FORS_PRF, leaf, 0, first + j)
        h.load(skSeed, 0)
        h.step()
        if (j === target) h.store(sig, secretOffset)
        h.address(FORS_TREE, leaf, 0, first + j)
        h.step()
        h.store(nodes, at)
      }, sig, offset + N)
      roots.set(root, i * N)
      offset += N * (1 + FORS_HEIGHT)
    })
    let node = new Uint8Array(N)
    h.address(FORS_ROOTS, leaf, 0, 0)
    h.compress(roots, node, 0)

    for (let layer = 0; layer < LAYERS; layer++) {
      node = xmssRoot(h, skSeed, layer, tree, leaf, wotsDigits(node, 0), sig, offset)
      offset += N * (CHAINS + XMSS_HEIGHT)
      leaf = Number(tree & 511n)
      tree >>= 9n
    }
    return sig
  } finally {
    h.erase()
  }
}

/** Verifies a Pure signature. Wrong lengths return false. */
export function verify (pk, message, context, sig) {
  if (pk.length !== PK_BYTES || sig.length !== SIG_BYTES || context.length > 255) return false
  let { indices, tree, leaf } = messageIndices(sig.subarray(0, N), pk, encodeMessage(message, context))
  const h = new Tweaker(pk.subarray(0, N))
  const node = new Uint8Array(N)

  let offset = N
  h.position(0, tree)
  const roots = new Uint8Array(FORS_TREES * N)
  indices.forEach((target, i) => {
    const index = (i << FORS_HEIGHT) + target
    h.address(FORS_TREE, leaf, 0, index)
    h.load(sig, offset)
    h.step()
    h.store(node, 0)
    climb(h, FORS_TREE, leaf, index, node, sig, offset + N, FORS_HEIGHT)
    roots.set(node, i * N)
    offset += N * (1 + FORS_HEIGHT)
  })
  h.address(FORS_ROOTS, leaf, 0, 0)
  h.compress(roots, node, 0)

  const tips = new Uint8Array(CHAINS * N)
  for (let layer = 0; layer < LAYERS; layer++) {
    h.position(layer, tree)
    const digits = wotsDigits(node, 0)
    for (let chain = 0; chain < CHAINS; chain++) {
      h.address(WOTS_HASH, leaf, chain, 0)
      h.load(sig, offset + chain * N)
      for (let j = digits[chain]; j < 15; j++) {
        h.frame[DATA - 1] = j
        h.step()
      }
      h.store(tips, chain * N)
    }
    h.address(WOTS_PK, leaf, 0, 0)
    h.compress(tips, node, 0)
    climb(h, TREE, 0, leaf, node, sig, offset + CHAINS * N, XMSS_HEIGHT)
    offset += N * (CHAINS + XMSS_HEIGHT)
    leaf = Number(tree & 511n)
    tree >>= 9n
  }

  let difference = 0
  for (let i = 0; i < N; i++) difference |= node[i] ^ pk[N + i]
  return difference === 0
}
