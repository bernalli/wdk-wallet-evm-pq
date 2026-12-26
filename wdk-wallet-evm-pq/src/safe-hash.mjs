// SPDX-License-Identifier: MIT
import { toBytes, toHex } from './internal/bytes.mjs'
import { contractDomain, hashMessage, hashTypedData } from './internal/ethereum.mjs'

const ZERO_ADDRESS = '0x' + '00'.repeat(20)

export const SAFE_MESSAGE_TYPES = Object.freeze({
  SafeMessage: [{ name: 'message', type: 'bytes' }]
})

export const SAFE_TX_TYPES = Object.freeze({
  SafeTx: [
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'data', type: 'bytes' },
    { name: 'operation', type: 'uint8' },
    { name: 'safeTxGas', type: 'uint256' },
    { name: 'baseGas', type: 'uint256' },
    { name: 'gasPrice', type: 'uint256' },
    { name: 'gasToken', type: 'address' },
    { name: 'refundReceiver', type: 'address' },
    { name: 'nonce', type: 'uint256' }
  ]
})

/** Digest of the content a user previews: EIP-191 for text or bytes, EIP-712 for typed data. */
export const previewDigest = content => toHex(
  typeof content === 'string' || content instanceof Uint8Array ? hashMessage(content) : hashTypedData(content))

/** Safe message ID: the EIP-712 `SafeMessage` hash over a 32-byte preview digest. */
export const safeMessageId = ({ chainId, safe, digest }) => toHex(hashTypedData({
  domain: contractDomain(chainId, safe),
  types: SAFE_MESSAGE_TYPES,
  primaryType: 'SafeMessage',
  message: { message: toBytes(digest, 32, 'digest') }
}))

/** `safeTxHash` for a CALL without gas refund. */
export const safeTransactionHash = ({ chainId, safe, transaction: { to, value, data, nonce } }) => toHex(hashTypedData({
  domain: contractDomain(chainId, safe),
  types: SAFE_TX_TYPES,
  primaryType: 'SafeTx',
  message: {
    to,
    value,
    data,
    operation: 0,
    safeTxGas: 0,
    baseGas: 0,
    gasPrice: 0,
    gasToken: ZERO_ADDRESS,
    refundReceiver: ZERO_ADDRESS,
    nonce
  }
}))
