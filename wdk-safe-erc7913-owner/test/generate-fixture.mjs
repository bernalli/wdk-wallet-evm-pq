// SPDX-License-Identifier: MIT
import { writeFile } from 'node:fs/promises'
import { Erc7913PqSigner } from '../../wdk-wallet-evm-pq/src/erc7913-pq-signer.mjs'
import { previewDigest, safeMessageId, safeTransactionHash } from '../../wdk-wallet-evm-pq/src/safe-hash.mjs'
import { createSoftwareBackend } from '../../wdk-wallet-evm-pq/src/slh-dsa-backends.mjs'

// CREATE nonces 0 and 1 from the Foundry test's deployer, address(0x1234).
const safe = '0xFa0F05A76eBcbf400856cCcCF29FF66d8acC843f'
const verifier = '0x79d9A6d750690dba4E2F862f38b712188E3E567D'
const recipient = '0x0000000000000000000000000000000000001000'
const chainId = 31337
const value = 10 ** 15
const txHash = safeTransactionHash({
  chainId,
  safe,
  transaction: { to: recipient, value: BigInt(value), data: '0x', nonce: 0n }
})
const preview = previewDigest('Safe ERC-7913 owner fixture')
const messageId = safeMessageId({ chainId, safe, digest: preview })

const signer = new Erc7913PqSigner({
  seed: Uint8Array.from({ length: 48 }, (_, index) => index), // Public fixture seed.
  verifier,
  backend: createSoftwareBackend({ deterministic: true })
})

try {
  const publicKey = await signer.getPublicKey()
  const { envelope: txEnvelope } = await signer.signEnvelope(txHash)
  const { envelope: messageEnvelope } = await signer.signEnvelope(messageId)
  const fixture = { safe, verifier, recipient, chainId, value, publicKey, txHash, txEnvelope, preview, messageId, messageEnvelope }
  await writeFile(new URL('./fixtures/safe-signatures.json', import.meta.url), JSON.stringify(fixture, null, 2) + '\n')
} finally {
  signer.dispose()
}
