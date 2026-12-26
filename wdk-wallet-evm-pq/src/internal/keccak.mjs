// SPDX-License-Identifier: MIT
// Ethereum Keccak-256 (0x01 delimiter). Node's OpenSSL exposes SHA3-256 only.

const RATE = 136
const MASK = (1n << 64n) - 1n

const ROTATIONS = [
  [0n, 1n, 62n, 28n, 27n],
  [36n, 44n, 6n, 55n, 20n],
  [3n, 10n, 43n, 25n, 39n],
  [41n, 45n, 15n, 21n, 8n],
  [18n, 2n, 61n, 56n, 14n]
]

const ROUND_CONSTANTS = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
]

const rotate = (lane, shift) => ((lane << shift) | (lane >> (64n - shift))) & MASK

function permute (state) {
  const parity = new Array(5)
  const moved = new Array(25)
  for (const constant of ROUND_CONSTANTS) {
    for (let x = 0; x < 5; x++) {
      parity[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
    }
    for (let x = 0; x < 5; x++) {
      const delta = parity[(x + 4) % 5] ^ rotate(parity[(x + 1) % 5], 1n)
      for (let y = 0; y < 5; y++) {
        moved[y + 5 * ((2 * x + 3 * y) % 5)] = rotate(state[x + 5 * y] ^ delta, ROTATIONS[y][x])
      }
    }
    for (let row = 0; row < 25; row += 5) {
      for (let x = 0; x < 5; x++) {
        state[row + x] = moved[row + x] ^ (~moved[row + (x + 1) % 5] & moved[row + (x + 2) % 5])
      }
    }
    state[0] ^= constant
  }
}

export function keccak256 (data) {
  const padded = new Uint8Array((Math.floor(data.length / RATE) + 1) * RATE)
  padded.set(data)
  padded[data.length] = 0x01
  padded[padded.length - 1] |= 0x80

  const view = new DataView(padded.buffer)
  const state = new Array(25).fill(0n)
  for (let block = 0; block < padded.length; block += RATE) {
    for (let lane = 0; lane < RATE / 8; lane++) {
      state[lane] ^= view.getBigUint64(block + 8 * lane, true)
    }
    permute(state)
  }

  const out = new Uint8Array(32)
  const outView = new DataView(out.buffer)
  for (let lane = 0; lane < 4; lane++) outView.setBigUint64(8 * lane, state[lane], true)
  return out
}
