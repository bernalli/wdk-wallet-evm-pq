// SPDX-License-Identifier: MIT
import WDK from '@tetherto/wdk'
import Manager, {
  type Bytes, type HexBytes, type IWalletAccount, type OuterFeeRequest, type SignedSafeTransaction,
  type WalletConfigEvmPq, SAFE_SLH_OUTER_GAS, WDK_PQ_POLICY_EXCLUSIONS
} from '@glaux-eth/wdk-wallet-evm-pq'

declare const seed: Uint8Array
declare const config: WalletConfigEvmPq
new WDK(seed).registerWallet('ethereum-pq', Manager, config)
const manager = new Manager(seed, config)
const account: IWalletAccount<SignedSafeTransaction> = await manager.getAccount()
await account.verify('test', await account.sign('test'))

// ERC-8569 is optional, and a custom outer quote sees the bound Safe call.
const minimal: WalletConfigEvmPq = {
  chainId: 11155111,
  verifiers: { erc7913: '0x' + '11'.repeat(20) },
  transactionMaxFee: 10n ** 16n,
  quoteOuterFee: ({ transaction }: OuterFeeRequest) => SAFE_SLH_OUTER_GAS * (transaction.value > 0n ? 2n : 1n)
}
new Manager(seed, minimal)
const exclusions: string[] = [...WDK_PQ_POLICY_EXCLUSIONS]
exclusions.includes('getPublicKey')

// `Bytes` is the v0.3.0 name of `HexBytes`. Both directions must stay assignable.
const legacyBytes: Bytes[] = ['0x', new Uint8Array(32)]
const hexBytes: HexBytes[] = legacyBytes
const roundTrip: Bytes[] = hexBytes
roundTrip.includes('0x')
