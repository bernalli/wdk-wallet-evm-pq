// SPDX-License-Identifier: MIT
import { ERROR_CODES, fail } from '../errors.mjs'
import { assertKnownKeys, concat, padRight32, toBytes, toHex, toUint, utf8, word } from './bytes.mjs'
import { keccak256 } from './keccak.mjs'

const invalid = message => fail(ERROR_CODES.INVALID_ARGUMENT, message)

export const selector = signature => keccak256(utf8(signature)).slice(0, 4)

/** Returns the EIP-55 form. A mixed-case input must carry a correct checksum. */
export function normalizeAddress (value, name = 'address') {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(value)) {
    invalid(`${name} must be a 20-byte hex address.`)
  }
  const body = value.slice(2)
  const lower = body.toLowerCase()
  const hash = toHex(keccak256(utf8(lower))).slice(2)
  const result = '0x' + [...lower].map((c, i) => parseInt(hash[i], 16) >= 8 ? c.toUpperCase() : c).join('')
  const uniform = body === lower || body === body.toUpperCase()
  if (!uniform && result !== value) invalid(`${name} has an invalid EIP-55 checksum.`)
  return result
}

export function normalizeNonZeroAddress (value, name) {
  const result = normalizeAddress(value, name)
  if (/^0x0{40}$/.test(result)) invalid(`${name} must not be the zero address.`)
  return result
}

export const addressWord = (value, name) => concat(new Uint8Array(12), toBytes(normalizeAddress(value, name)))

/** These protocols always include a chain and a deployed contract in their domain. */
export function contractDomain (chainId, verifyingContract) {
  const chain = toUint(parseInteger(chainId), 'chainId')
  if (chain === 0n) invalid('chainId must be positive.')
  return { chainId: chain, verifyingContract: normalizeNonZeroAddress(verifyingContract, 'verifyingContract') }
}

/** EIP-191 personal-message digest. */
export function hashMessage (message) {
  const bytes = typeof message === 'string' ? utf8(message) : message
  if (!(bytes instanceof Uint8Array)) invalid('message must be a string or a Uint8Array.')
  return keccak256(concat(utf8(`\x19Ethereum Signed Message:\n${bytes.length}`), bytes))
}

// EIP-712

const DOMAIN_FIELDS = [
  ['name', 'string'], ['version', 'string'], ['chainId', 'uint256'],
  ['verifyingContract', 'address'], ['salt', 'bytes32']
]
const baseType = type => type.replace(/(\[\d*\])+$/, '')
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/
const FIELD_TYPE = /^[A-Za-z_$][\w$]*(?:\[(?:[1-9]\d*)?\])*$/
const FIXED_BYTES_TYPE = /^bytes([1-9]|[12]\d|3[0-2])$/
const INTEGER_TYPE = /^(u?)int([1-9]\d{0,2})$/

function integerBits (type) {
  const bits = Number(INTEGER_TYPE.exec(type)?.[2])
  return bits >= 8 && bits <= 256 && bits % 8 === 0 ? bits : 0
}

function isAtomicType (type) {
  return ['address', 'bool', 'string', 'bytes'].includes(type) || FIXED_BYTES_TYPE.test(type) || integerBits(type) > 0
}

function isRecord (value) {
  if (value === null || typeof value !== 'object') return false
  const prototype = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}

function validateTypes (types) {
  for (const [name, fields] of Object.entries(types)) {
    if (!IDENTIFIER.test(name) || isAtomicType(name) || !Array.isArray(fields)) {
      invalid('Invalid EIP-712 struct definition.')
    }
    const seen = new Set()
    for (const field of fields) {
      if (!isRecord(field) || typeof field.name !== 'string' || !IDENTIFIER.test(field.name) ||
        typeof field.type !== 'string' || !FIELD_TYPE.test(field.type) || seen.has(field.name)) {
        invalid(`Invalid or duplicate EIP-712 field in ${name}.`)
      }
      const base = baseType(field.type)
      if (!isAtomicType(base) && !Object.hasOwn(types, base)) invalid(`Unsupported EIP-712 type: ${base}.`)
      seen.add(field.name)
    }
  }
}

/** Typed-data JSON commonly carries integers as decimal or hex strings. */
export function parseInteger (value) {
  if (typeof value === 'string' && /^(?:0x[0-9a-fA-F]+|-?\d+)$/.test(value)) return BigInt(value)
  if (typeof value === 'bigint' || Number.isSafeInteger(value)) return BigInt(value)
  return invalid('An integer must be a bigint, a safe integer or an integer string.')
}

function encodeType (primary, types) {
  const dependencies = new Set()
  const visit = name => {
    if (dependencies.has(name) || !Object.hasOwn(types, name)) return
    dependencies.add(name)
    for (const field of types[name]) visit(baseType(field.type))
  }
  visit(primary)
  dependencies.delete(primary)
  return [primary, ...[...dependencies].sort()]
    .map(name => `${name}(${types[name].map(field => `${field.type} ${field.name}`).join(',')})`)
    .join('')
}

function typedBytes (value, length) {
  if (value instanceof Uint8Array && value.buffer instanceof SharedArrayBuffer) {
    invalid('EIP-712 bytes must not use shared memory.')
  }
  return toBytes(value, length)
}

function encodeValue (type, value, types, active) {
  if (value === undefined || value === null) invalid(`Missing value for EIP-712 type ${type}.`)
  const array = /^(.*)\[(\d*)\]$/.exec(type)
  if (array) {
    if (!Array.isArray(value) || (array[2] !== '' && value.length !== Number(array[2]))) {
      invalid(`Invalid EIP-712 array for ${type}.`)
    }
    const words = new Uint8Array(32 * value.length)
    for (let i = 0; i < value.length; i++) {
      if (!Object.hasOwn(value, i)) invalid(`Missing array element for EIP-712 type ${type}.`)
      words.set(encodeValue(array[1], value[i], types, active), 32 * i)
    }
    return keccak256(words)
  }
  if (Object.hasOwn(types, type)) return hashStruct(type, value, types, active)
  if (type === 'string') {
    if (typeof value !== 'string') invalid('An EIP-712 string must be a string.')
    return keccak256(utf8(value))
  }
  if (type === 'bytes') return keccak256(typedBytes(value))
  if (type === 'address') return addressWord(value)
  if (type === 'bool') {
    if (typeof value !== 'boolean') invalid('An EIP-712 bool must be a boolean.')
    return word(value ? 1n : 0n)
  }
  const fixed = FIXED_BYTES_TYPE.exec(type)
  if (fixed) return padRight32(typedBytes(value, Number(fixed[1])))
  const bits = integerBits(type)
  if (bits > 0) {
    const number = parseInteger(value)
    if (type.startsWith('u')) return word(number, type, bits)
    if (BigInt.asIntN(bits, number) !== number) invalid(`Value exceeds ${type}.`)
    return word(BigInt.asUintN(256, number))
  }
  return invalid(`Unsupported EIP-712 type: ${type}.`)
}

function hashStruct (name, value, types, active = new WeakSet()) {
  if (!isRecord(value)) invalid(`${name} must be an object.`)
  if (active.has(value)) invalid(`EIP-712 value for ${name} contains a cycle.`)
  // A field outside the type would be shown to the user but not covered by the signature.
  const unknown = Object.keys(value).find(key => !types[name].some(field => field.name === key))
  if (unknown !== undefined) invalid(`${name}.${unknown} is not part of the signed type.`)
  active.add(value)
  const words = types[name].map(field => {
    if (!Object.hasOwn(value, field.name)) invalid(`Missing signed field ${name}.${field.name}.`)
    return encodeValue(field.type, value[field.name], types, active)
  })
  const hash = keccak256(concat(
    keccak256(utf8(encodeType(name, types))),
    ...words
  ))
  active.delete(value)
  return hash
}

function inferPrimaryType (types) {
  const referenced = new Set(Object.values(types).flat().map(field => baseType(field.type)))
  const roots = Object.keys(types).filter(name => !referenced.has(name))
  if (roots.length !== 1) invalid('primaryType is ambiguous; pass it explicitly.')
  return roots[0]
}

/** EIP-712 digest of `{ domain, types, message, primaryType? }`. */
export function hashTypedData (typedData) {
  assertKnownKeys(typedData, ['domain', 'types', 'message', 'primaryType'], 'typed data')
  const { domain, types, message, primaryType } = typedData
  if (!isRecord(domain) || !isRecord(types)) invalid('Typed data needs a domain and types.')
  const structs = Object.fromEntries(Object.entries(types).filter(([name]) => name !== 'EIP712Domain'))
  validateTypes(structs)
  const primary = primaryType ?? inferPrimaryType(structs)
  if (typeof primary !== 'string' || !Object.hasOwn(structs, primary)) invalid('Unknown EIP-712 primaryType.')
  const present = Object.fromEntries(Object.entries(domain).filter(([, value]) => value !== undefined))
  const domainType = DOMAIN_FIELDS
    .filter(([name]) => Object.hasOwn(present, name))
    .map(([name, type]) => ({ name, type }))
  if (Object.hasOwn(types, 'EIP712Domain')) {
    const declared = types.EIP712Domain
    if (!Array.isArray(declared) || declared.length !== domainType.length ||
      domainType.some(({ name, type }, i) => declared[i]?.name !== name || declared[i]?.type !== type)) {
      invalid('EIP712Domain does not match the domain fields in standard order.')
    }
  }
  return keccak256(concat(
    [0x19, 0x01],
    hashStruct('EIP712Domain', present, { EIP712Domain: domainType }),
    hashStruct(primary, message, structs)
  ))
}
