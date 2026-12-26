// SPDX-License-Identifier: MIT
import { ERROR_CODES, fail } from '../errors.mjs'

const HEX = /^0x(?:[0-9a-fA-F]{2})*$/
const encoder = new TextEncoder()

export const utf8 = text => encoder.encode(text)

export function toHex (bytes) {
  return '0x' + Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('hex')
}

/** Copies hex or bytes into a fresh Uint8Array, optionally enforcing an exact length. */
export function toBytes (value, length, name = 'value') {
  let bytes
  if (value instanceof Uint8Array) {
    bytes = Uint8Array.from(value)
  } else if (typeof value === 'string' && HEX.test(value)) {
    bytes = Uint8Array.from(Buffer.from(value.slice(2), 'hex'))
  } else {
    fail(ERROR_CODES.INVALID_ARGUMENT, `${name} must be a Uint8Array or a 0x-prefixed hex string.`)
  }
  if (length !== undefined && bytes.length !== length) {
    fail(ERROR_CODES.INVALID_ARGUMENT, `${name} must be exactly ${length} bytes, got ${bytes.length}.`)
  }
  return bytes
}

export function concat (...parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

export function equalBytes (a, b) {
  return a.length === b.length && a.every((byte, i) => byte === b[i])
}

export function bytesToBigInt (bytes) {
  return bytes.length === 0 ? 0n : BigInt(toHex(bytes))
}

/** Accepts a non-negative bigint or safe integer that fits in `bits`. */
export function toUint (value, name = 'value', bits = 256) {
  if (typeof value !== 'bigint' && !Number.isSafeInteger(value)) {
    fail(ERROR_CODES.INVALID_ARGUMENT, `${name} must be a bigint or a safe integer.`)
  }
  const result = BigInt(value)
  if (result < 0n || result >> BigInt(bits) !== 0n) {
    fail(ERROR_CODES.INVALID_ARGUMENT, `${name} must fit in uint${bits}.`)
  }
  return result
}

/** 32-byte big-endian ABI word. */
export function word (value, name, bits) {
  return Uint8Array.from(Buffer.from(toUint(value, name, bits).toString(16).padStart(64, '0'), 'hex'))
}

export function padRight32 (bytes) {
  const out = new Uint8Array(Math.ceil(bytes.length / 32) * 32)
  out.set(bytes)
  return out
}

/** ABI tail of a dynamic `bytes` value: length, then the zero-padded payload. */
export const dynamicBytes = bytes => concat(word(bytes.length), padRight32(bytes))

/** Copies a secret into a dedicated allocation, outside Node's shared buffer pool. */
export function secretCopy (bytes) {
  const copy = Buffer.alloc(bytes.length)
  copy.set(bytes)
  return copy
}

/** Overwrites buffers in place. Copies made by the runtime are outside its reach. */
export function zeroize (...buffers) {
  for (const buffer of buffers) buffer?.fill(0)
}

export function assertKnownKeys (value, keys, name, code = ERROR_CODES.INVALID_ARGUMENT) {
  if (value === null || typeof value !== 'object') fail(code, `${name} must be an object.`)
  const unknown = Object.keys(value).find(key => !keys.includes(key))
  if (unknown !== undefined) fail(code, `Unsupported ${name} field: ${unknown}.`)
}
