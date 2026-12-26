// SPDX-License-Identifier: MIT
// ERC-8569 leaves policy and proof formats to the verifier. These are the formats of the direct
// SLH-DSA adapter, CounterfactualQuorumPqErc8569Adapter.
import { SLH_PK_BYTES, SLH_SIG_BYTES } from './erc7913-pq-signer.mjs'
import { ERROR_CODES, fail } from './errors.mjs'
import { bytesToBigInt, concat, dynamicBytes, equalBytes, toBytes, toHex, toUint, word } from './internal/bytes.mjs'
import { contractDomain, hashTypedData } from './internal/ethereum.mjs'
import { keccak256 } from './internal/keccak.mjs'

/** `verifyQuorum(bytes32,bytes32,uint256,bytes)`: both the selector and the interface ID. */
export const ERC8569_INTERFACE_ID = '0xcf61b5e4'
/** SLH-DSA context string enforced by the adapter. */
export const ERC8569_SLH_CONTEXT = 'GLAUX_CQ_PQ_ERC8569_V1'

export const QUORUM_MODE_SINGLE_ACTION = 1
export const QUORUM_MODE_COUNTERFACTUAL = 2
export const MAX_QUORUM_MEMBERS = 32
/** The adapter's MAX_BALLOTS. It returns false for larger proofs. */
export const MAX_QUORUM_BALLOTS = 4

const TUPLE_BYTES = 8000
const ZERO_WORD = '0x' + '00'.repeat(32)

function check (condition, message) {
  if (!condition) fail(ERROR_CODES.INVALID_ENCODING, message)
}

/** Packs the policy word: version, mode, actionCount, threshold and epoch. */
export function encodeQuorumPolicy ({ mode, actionCount, threshold, epoch = 0n }) {
  const count = toUint(actionCount, 'actionCount', 8)
  const weight = toUint(threshold, 'threshold', 112)
  check(weight > 0n, 'threshold must be positive.')
  check(
    (mode === QUORUM_MODE_SINGLE_ACTION && count === 1n) ||
    (mode === QUORUM_MODE_COUNTERFACTUAL && count >= 1n && count <= 64n),
    'Mode 1 needs one action; mode 2 needs 1 to 64.'
  )
  return (1n << 248n) | (BigInt(mode) << 240n) | (count << 232n) | (weight << 112n) |
    (toUint(epoch, 'epoch', 64) << 48n)
}

export function decodeQuorumPolicy (policy) {
  const value = toUint(policy, 'policy')
  const result = {
    mode: Number((value >> 240n) & 0xffn),
    actionCount: Number((value >> 232n) & 0xffn),
    threshold: (value >> 112n) & ((1n << 112n) - 1n),
    epoch: (value >> 48n) & ((1n << 64n) - 1n)
  }
  check(encodeQuorumPolicy(result) === value, 'The policy word has an invalid version or reserved bits.')
  return result
}

function encodeMembers (members) {
  check(
    Array.isArray(members) && members.length >= 1 && members.length <= MAX_QUORUM_MEMBERS,
    `A roster has 1 to ${MAX_QUORUM_MEMBERS} members.`
  )
  let previous = 0n
  return concat(word(members.length), ...Array.from(members, member => {
    check(member !== null && typeof member === 'object', 'Each roster member must be an object.')
    const { publicKey, weight } = member
    const key = toBytes(publicKey, SLH_PK_BYTES, 'publicKey')
    const order = bytesToBigInt(key)
    check(order > previous, 'Roster keys must be nonzero and strictly increasing.')
    previous = order
    check(toUint(weight, 'weight', 96) > 0n, 'Member weights must be positive.')
    return concat(key, word(weight))
  }))
}

/** `keccak256(abi.encode(members))`. */
export const quorumRosterRoot = members => toHex(keccak256(concat(word(0x20), encodeMembers(members))))

/** Whether the heaviest members that fit in one proof can reach the threshold. */
export function isQuorumReachable (members, threshold) {
  encodeMembers(members)
  const target = toUint(threshold, 'threshold', 112)
  check(target > 0n, 'threshold must be positive.')
  const weights = members.map(({ weight }) => BigInt(weight)).sort((a, b) => a < b ? 1 : a > b ? -1 : 0)
  return weights.slice(0, MAX_QUORUM_BALLOTS).reduce((sum, w) => sum + w, 0n) >= target
}

/**
 * EIP-712 digest that each member signs with `ERC8569_SLH_CONTEXT`. Refuses ballots that the
 * adapter could never count.
 */
export function quorumBallotDigest ({ chainId, verifier, consumer, rosterRoot, policy, subject, index, mask }) {
  const { mode, actionCount } = decodeQuorumPolicy(policy)
  const approvals = toUint(mask, 'mask', 64)
  check(toUint(index, 'index', 8) < BigInt(MAX_QUORUM_MEMBERS), 'index is outside any roster.')
  check(approvals >> BigInt(actionCount) === 0n, 'mask approves an action outside the policy.')
  check(mode !== QUORUM_MODE_SINGLE_ACTION || approvals === 1n, 'A single-action ballot has mask 1.')
  return toHex(hashTypedData({
    domain: { name: 'CounterfactualQuorumPqErc8569', version: '1', ...contractDomain(chainId, verifier) },
    types: {
      QuorumBallot: [
        { name: 'consumer', type: 'address' },
        { name: 'rosterRoot', type: 'bytes32' },
        { name: 'policy', type: 'uint256' },
        { name: 'subject', type: 'bytes32' },
        { name: 'index', type: 'uint8' },
        { name: 'mask', type: 'uint64' }
      ]
    },
    primaryType: 'QuorumBallot',
    message: { consumer, rosterRoot, policy, subject, index, mask }
  }))
}

/**
 * Canonical proof bytes: `abi.encode(actionsHash, winner, members, ballots)`, exactly
 * `192 + 64N + 8032k` bytes. Omit `actionsHash` and `winner` in single-action mode.
 */
export function encodeErc8569Proof ({ members, ballots, actionsHash = ZERO_WORD, winner = 0 }) {
  const roster = encodeMembers(members)
  check(
    Array.isArray(ballots) && ballots.length >= 1 &&
    ballots.length <= Math.min(members.length, MAX_QUORUM_BALLOTS),
    `A proof has 1 to min(members, ${MAX_QUORUM_BALLOTS}) ballots.`
  )
  check(toUint(winner, 'winner', 8) < 64n, 'winner must be below 64.')

  let next = 0
  const tuples = Array.from(ballots, ballot => {
    check(ballot !== null && typeof ballot === 'object', 'Each ballot must be an object.')
    const { index, mask, signature } = ballot
    check(
      Number.isInteger(index) && index >= next && index < members.length,
      'Ballot indices must be strictly increasing and inside the roster.'
    )
    next = index + 1
    return concat(
      word(index), word(mask, 'mask', 64), word(0x60), dynamicBytes(toBytes(signature, SLH_SIG_BYTES, 'signature')))
  })
  return toHex(concat(
    toBytes(actionsHash, 32, 'actionsHash'),
    word(winner),
    word(0x80),
    word(0x80 + roster.length),
    roster,
    word(ballots.length),
    ...ballots.map((_, i) => word(32 * ballots.length + TUPLE_BYTES * i)),
    ...tuples
  ))
}

/** Strict inverse of `encodeErc8569Proof`. Rejects every non-canonical encoding. */
export function decodeErc8569Proof (proof) {
  const bytes = toBytes(proof, undefined, 'proof')
  const read = offset => {
    check(offset + 32 <= bytes.length, 'The proof is truncated.')
    return bytesToBigInt(bytes.subarray(offset, offset + 32))
  }
  const memberCount = read(0x80)
  check(
    memberCount >= 1n && memberCount <= BigInt(MAX_QUORUM_MEMBERS), `A roster has 1 to ${MAX_QUORUM_MEMBERS} members.`)
  const n = Number(memberCount)
  const ballotsAt = 0xa0 + 64 * n
  const ballotCount = read(ballotsAt)
  check(
    ballotCount >= 1n && ballotCount <= BigInt(MAX_QUORUM_BALLOTS), `A proof has 1 to ${MAX_QUORUM_BALLOTS} ballots.`)
  const k = Number(ballotCount)
  check(bytes.length === 192 + 64 * n + 8032 * k, 'The proof length is not canonical.')

  const result = {
    actionsHash: toHex(bytes.subarray(0, 32)),
    winner: Number(read(0x20)),
    members: Array.from({ length: n }, (_, i) => ({
      publicKey: toHex(bytes.subarray(0xa0 + 64 * i, 0xc0 + 64 * i)),
      weight: read(0xc0 + 64 * i)
    })),
    ballots: Array.from({ length: k }, (_, i) => {
      const at = ballotsAt + 32 + 32 * k + TUPLE_BYTES * i
      return {
        index: Number(read(at)),
        mask: read(at + 0x20),
        signature: toHex(bytes.subarray(at + 0x80, at + 0x80 + SLH_SIG_BYTES))
      }
    })
  }
  let canonical
  try {
    canonical = toBytes(encodeErc8569Proof(result))
  } catch (error) {
    fail(ERROR_CODES.INVALID_ENCODING, `The proof is invalid: ${error.message}`, { cause: error })
  }
  check(equalBytes(canonical, bytes), 'The ERC-8569 proof is not canonical.')
  return result
}

/** Calldata for `IQuorumVerifier.verifyQuorum(rosterRoot, actionDigest, policy, proof)`. */
export function encodeErc8569VerifyCall ({ rosterRoot, actionDigest, policy, proof }) {
  return toHex(concat(
    toBytes(ERC8569_INTERFACE_ID),
    toBytes(rosterRoot, 32, 'rosterRoot'),
    toBytes(actionDigest, 32, 'actionDigest'),
    word(policy, 'policy'),
    word(0x80),
    dynamicBytes(toBytes(proof, undefined, 'proof'))
  ))
}
