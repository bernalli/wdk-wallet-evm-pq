// SPDX-License-Identifier: MIT
import WalletManager, {
  WalletAccountReadOnly, ValueError, type WalletConfig, type FeeRates, type IWalletAccount,
  type ISigner, type Transaction, type TransactionReceipt, type TransactionResult, type TransferOptions,
  type TransferResult, type WaitForTransactionOptions
} from '@tetherto/wdk-wallet'

export * from '@tetherto/wdk-wallet'
export { WalletManager }
export default WalletManagerEvmPq

/** Raw bytes, or a `0x`-prefixed hex string that is decoded to bytes. */
export type HexBytes = string | Uint8Array
/** Backwards-compatible alias of `HexBytes`, the name used in v0.3.0. */
export type Bytes = HexBytes
/** Message content. A string is signed as UTF-8 text, even when it looks like hex. */
export type MessageContent = string | Uint8Array
export type Uint = number | bigint
export type ChainId = Uint | string
export type MaybePromise<T> = T | Promise<T>
export const BIP_44_ETH_PREFIX: "m/44'/60'"
export const PQ_ALGORITHM: 'SLH-DSA-SHA2-128s'
export const SLH_PK_BYTES: 32
export const SLH_SIG_BYTES: 7856
export const ERC7913_MAGIC: '0x024ad318'
export const ERC7913_ENVELOPE_BYTES: 8064
export const ERC8569_INTERFACE_ID: '0xcf61b5e4'
export const ERC8569_SLH_CONTEXT: 'GLAUX_CQ_PQ_ERC8569_V1'
export const MAX_QUORUM_MEMBERS: 32
export const MAX_QUORUM_BALLOTS: 4
export const QUORUM_MODE_SINGLE_ACTION: 1
export const QUORUM_MODE_COUNTERFACTUAL: 2
export const NATIVE_ASSET: 'native'
export const DAY_MS: 86400000
export type SigningOperation = 'sign' | 'signTypedData' | 'signSafeMessage' | 'signTransaction'
  | 'sendTransaction' | 'transfer' | 'signErc8569Ballot'
export const SIGNING_OPERATIONS: readonly SigningOperation[]
export type PolicyExclusion = 'getPublicKey' | 'getErc7913Signer' | 'getMessageId' | 'verifyDigest'
  | 'simulateTransaction'
/** Methods without a signature that a wildcard `WdkPolicies` rule would otherwise govern. */
export const WDK_PQ_POLICY_EXCLUSIONS: readonly PolicyExclusion[]
/** Gas of one measured 1-of-1 Safe 1.5.0 ETH transfer signed with SLH-DSA. Quotes start from it. */
export const SAFE_SLH_OUTER_GAS: bigint

export type PqErrorCode = 'INVALID_CONFIG' | 'INVALID_ARGUMENT' | 'INVALID_ENCODING'
  | 'CHAIN_ID_REQUIRED' | 'CHAIN_ID_MISMATCH' | 'DIGEST_REQUIRED' | 'DIGEST_MISMATCH'
  | 'ADDRESS_UNAVAILABLE' | 'SIGNER_FAULT' | 'QUOTE_FAILED' | 'READ_ONLY' | 'UNSUPPORTED' | 'BUDGET_EXCEEDED'
  | 'NO_BUDGET' | 'UNMEASURED_SPEND' | 'INVALID_CLOCK' | 'RESERVATION_NOT_FOUND'
  | 'RESERVATION_CONFLICT' | 'DUPLICATE_EVALUATION'
export const ERROR_CODES: { readonly [K in PqErrorCode]: K }
export class WdkPqError extends ValueError {
  constructor(code: PqErrorCode, message: string, options?: ErrorOptions)
  code: PqErrorCode
}
export class BudgetExceededError extends WdkPqError {
  constructor(asset: string, requested: bigint, available: bigint)
  asset: string
  requested: bigint
  available: bigint
}

export interface SignInput { secretKey: Uint8Array; message: Uint8Array; context: Uint8Array }
export interface VerifyInput extends Omit<SignInput, 'secretKey'> { publicKey: Uint8Array; signature: Uint8Array }
export interface SlhDsaBackend {
  readonly algorithm: typeof PQ_ALGORITHM
  keygen(seed: Uint8Array): MaybePromise<Uint8Array>
  sign(input: SignInput): MaybePromise<Uint8Array>
  verify(input: VerifyInput): MaybePromise<boolean>
}
export interface SoftwareBackend extends SlhDsaBackend {
  keygen(seed: Uint8Array): Uint8Array
  sign(input: SignInput): Uint8Array
  verify(input: VerifyInput): boolean
}
export interface OpenSslBackend extends SlhDsaBackend {
  keygen(seed: Uint8Array): Uint8Array
  sign(input: SignInput): Promise<Uint8Array>
  verify(input: VerifyInput): boolean
}
export interface SoftwareOptions { deterministic?: boolean }
export interface OpenSslOptions extends SoftwareOptions { binary?: string }
export function createSoftwareBackend(options?: SoftwareOptions): SoftwareBackend
export function createOpenSslBackend(options?: OpenSslOptions): OpenSslBackend
export function openSslSupportsSlhDsa(binary: string): boolean

export interface SignerOptions { seed: Uint8Array; verifier: string; backend: SlhDsaBackend }
export interface DigestOptions { context?: string }
export interface PqSigner extends ISigner {
  readonly algorithm: typeof PQ_ALGORITHM
  derive(path: string): Promise<PqSigner>
  getPublicKey(): MaybePromise<HexBytes>
  signDigest(digest: string, options: DigestOptions): MaybePromise<HexBytes>
}
export interface Erc7913Signer { verifier: string; publicKey: string }
export interface Erc7913Envelope extends Erc7913Signer { signature: string }
export interface EnvelopeInput { verifier: string; publicKey: HexBytes; signature: HexBytes }
export interface VerifyCall { publicKey: HexBytes; hash: HexBytes; signature: HexBytes }
export interface EnvelopeSignature { signature: string; envelope: string }
export function encodeErc7913Signer(verifier: string, publicKey: HexBytes): string
export function decodeErc7913Signer(signer: HexBytes): Erc7913Signer
export function encodeErc7913Envelope(fields: EnvelopeInput): string
export function decodeErc7913Envelope(envelope: HexBytes): Erc7913Envelope
export function encodeErc7913VerifyCall(fields: VerifyCall): string
export class Erc7913PqSigner {
  constructor(options: SignerOptions)
  readonly disposed: boolean
  getPublicKey(): Promise<string>
  getSigner(): Promise<string>
  /** @throws {DisposalError} If disposed. @throws {WdkPqError} If signing or self-verification fails. */
  sign(digest: HexBytes, options?: DigestOptions): Promise<string>
  signEnvelope(digest: HexBytes): Promise<EnvelopeSignature>
  dispose(): void
}

export interface QuorumPolicy { mode: 1 | 2; actionCount: Uint; threshold: Uint; epoch?: Uint }
export interface DecodedQuorumPolicy extends QuorumPolicy { actionCount: number; threshold: bigint; epoch: bigint }
export interface QuorumMember { publicKey: HexBytes; weight: Uint }
export interface DecodedQuorumMember extends QuorumMember { publicKey: string; weight: bigint }
export interface Ballot { index: number; mask: Uint; signature: HexBytes }
export interface SignedBallot extends Ballot { mask: bigint; signature: string }
export interface BallotFields {
  consumer: string
  rosterRoot: HexBytes
  subject: HexBytes
  index: Uint
  mask: Uint
  policy: Uint
}
export interface BallotDomain extends BallotFields { chainId: ChainId; verifier: string }
export interface BallotRequest extends Omit<BallotFields, 'mask'> { chainId: ChainId; mask?: Uint; digest: HexBytes }
export interface QuorumProof { members: QuorumMember[]; ballots: Ballot[]; actionsHash?: HexBytes; winner?: Uint }
export interface DecodedQuorumProof extends QuorumProof {
  members: DecodedQuorumMember[]
  ballots: SignedBallot[]
  actionsHash: string
  winner: number
}
export interface QuorumVerifyCall { rosterRoot: HexBytes; actionDigest: HexBytes; policy: Uint; proof: HexBytes }
export function encodeQuorumPolicy(policy: QuorumPolicy): bigint
export function decodeQuorumPolicy(policy: Uint): DecodedQuorumPolicy
export function quorumRosterRoot(members: QuorumMember[]): string
export function isQuorumReachable(members: QuorumMember[], threshold: Uint): boolean
export function quorumBallotDigest(fields: BallotDomain): string
export function encodeErc8569Proof(proof: QuorumProof): string
export function decodeErc8569Proof(proof: HexBytes): DecodedQuorumProof
export function encodeErc8569VerifyCall(fields: QuorumVerifyCall): string

export interface TypedField { name: string; type: string }
export interface TypedDomain {
  name?: string
  version?: string
  chainId?: ChainId
  verifyingContract?: string
  salt?: HexBytes
}
export interface TypedData {
  domain: TypedDomain
  types: Record<string, TypedField[]>
  primaryType: string
  message: Record<string, unknown>
}
export interface SafeDomain { chainId: ChainId; safe: string }
export interface SafeMessageDigest extends SafeDomain { digest: HexBytes }
export interface MessageOptions { messageId?: HexBytes }
export interface SignOptions extends MessageOptions { chainId?: ChainId }
export interface MessagePreview { chainId: ChainId; messageId: HexBytes }
export interface TextPreview extends MessagePreview { message: MessageContent; typedData?: never }
export interface TypedPreview extends MessagePreview { typedData: TypedData; message?: never }
export type SafeMessageRequest = TextPreview | TypedPreview
export interface SignedSafeMessage extends EnvelopeSignature { messageId: string }
export interface QuoteRequest {
  chainId?: ChainId
  to: string
  value?: Uint
  data?: HexBytes
  nonce?: Uint
  safeTxHash?: HexBytes
}
export interface SafeTransaction extends QuoteRequest { chainId: ChainId; nonce: Uint }
export interface TransferQuoteRequest extends TransferOptions { chainId?: ChainId; nonce?: Uint; safeTxHash?: HexBytes }
export interface SafeTransfer extends TransferQuoteRequest { chainId: ChainId; nonce: Uint }
export interface SafeCall { to: string; value: bigint; data: string; nonce: bigint }
export interface SafeHashInput extends SafeDomain { transaction: Required<Pick<QuoteRequest, 'to' | 'data' | 'value' | 'nonce'>> }
export interface SignedSafeTransaction extends SafeDomain, EnvelopeSignature {
  chainId: bigint
  transaction: Readonly<SafeCall>
  safeTxHash: string
  signer: string
}
export function previewDigest(content: MessageContent | TypedData): string
export function safeMessageId(input: SafeMessageDigest): string
export function safeTransactionHash(input: SafeHashInput): string

export interface RpcRequest { method: string; params: unknown[] }
export type RpcTransport = (request: RpcRequest) => MaybePromise<unknown>
export interface RpcProvider { request: RpcTransport }
export type Provider = string | RpcTransport | RpcProvider
export interface RpcReceipt extends Record<string, unknown> { transactionHash: string }
export interface EvmReceipt extends TransactionReceipt { receipt: RpcReceipt | null }
/** Cost of the outer Safe transaction in wei, including SLH-DSA verification. */
export type FeeQuote = Omit<TransactionResult, 'hash'>
/** `nonce` and `safeTxHash` are present when the quoted request states them. */
export interface OuterFeeRequest extends SafeDomain {
  readonly chainId: bigint
  readonly provider?: Provider
  readonly transaction: Readonly<Omit<SafeCall, 'nonce'> & Partial<Pick<SafeCall, 'nonce'>>>
  readonly safeTxHash?: string
}
export interface Submission extends SignedSafeTransaction {
  provider?: Provider
  /** Cap for the outer transaction in wei. The submitter must not broadcast above it. */
  maxFee?: bigint
}
/** `fee` is what the outer transaction costs in wei, not the cost of the inner call. */
export interface SubmissionResult { hash: HexBytes; fee: Uint }
export interface SubmissionFailure { safeTxHash: string; hash?: unknown; notBroadcast: boolean }
export interface Verifiers {
  erc7913: string
  /** Needed only by `signErc8569Ballot`, which refuses to sign without it. */
  erc8569?: string
}
export interface AccountPosition { index: number | null; path: string | null }
export interface SafeResolverInput extends AccountPosition { chainId: bigint; signer: string }
export interface WalletConfigEvmPq extends WalletConfig {
  chainId: ChainId
  verifiers: Verifiers
  provider?: Provider
  transport?: RpcTransport | RpcProvider
  safe?: string | ((input: SafeResolverInput) => MaybePromise<string>)
  backend?: SlhDsaBackend
  submitter?: (request: Submission) => MaybePromise<SubmissionResult>
  /** Outer transaction fee in wei. Replaces the built-in 1-of-1 estimate in quotes and fee caps. */
  quoteOuterFee?: (request: OuterFeeRequest) => MaybePromise<Uint>
  /** Spending limit enforced by the wallet itself, independently of any `WdkPolicies` rules. */
  policy?: PolicyBridge
  validateMnemonic?: (phrase: string) => boolean
}
export interface AccountOptions { signerName?: string }
export interface AccountIdentity extends AccountPosition { config: WalletConfigEvmPq }
export interface ReadOnlyAccountOptions extends AccountIdentity { publicKey: HexBytes }
export interface SeedAccountOptions extends AccountIdentity { seed: Uint8Array; signer?: never }
export interface SignerAccountOptions extends AccountIdentity { seed?: never; signer: PqSigner; ownsSigner?: boolean }
export type SigningAccountOptions = SeedAccountOptions | SignerAccountOptions
export interface PublicSettings extends Record<string, unknown> {
  chainId: bigint
  verifiers: Readonly<Verifiers>
  transactionMaxFee?: bigint
  transferMaxFee?: bigint
}
export class WalletManagerEvmPq extends WalletManager<PqSigner> {
  constructor(seed: string | Uint8Array, config: WalletConfigEvmPq)
  constructor(signer: PqSigner, config: WalletConfigEvmPq)
  /** @throws {InvalidSignerError} If the signer cannot sign PQ digests. */
  addSigner(name: string, signer: PqSigner): this
  /** @throws {DisposalError} If disposed. @throws {ValueError} If the index is invalid. */
  getAccount(index?: number, options?: AccountOptions): Promise<WalletAccountEvmPq>
  /** @throws {NoSuchElementError} If no such signer is registered. */
  getAccount(signerName: string): Promise<WalletAccountEvmPq>
  /** @throws {ValueError} If the relative derivation path is invalid. */
  getAccountByPath(path: string, options?: AccountOptions): Promise<WalletAccountEvmPq>
  toReadOnlyAccount(index?: number): Promise<WalletAccountReadOnlyEvmPq>
  /** @throws {ProviderRequiredError} Without RPC. @throws {ProviderError} On RPC failure. */
  getFeeRates(): Promise<FeeRates>
  dispose(): void
}
export class WalletAccountReadOnlyEvmPq extends WalletAccountReadOnly {
  constructor(options: ReadOnlyAccountOptions)
  readonly index: number | null
  readonly path: string | null
  readonly chainId: bigint
  get config(): Readonly<PublicSettings>
  getPublicKey(): Promise<string>
  getErc7913Signer(): Promise<string>
  /** @throws {WdkPqError} If no Safe is available. */
  getAddress(): Promise<string>
  getMessageId(content: MessageContent | TypedData): Promise<string>
  verify(content: MessageContent | TypedData, envelope: HexBytes): Promise<boolean>
  verifyDigest(digest: HexBytes, envelope: HexBytes): Promise<boolean>
  /** @throws {ProviderRequiredError} Without RPC. @throws {ProviderError} On RPC failure. */
  getBalance(): Promise<bigint>
  /** @throws {InvalidTokenError} If balanceOf is unavailable. @throws {ValueError} For an invalid address. */
  getTokenBalance(tokenAddress: string): Promise<bigint>
  /** @throws {TransactionError} If the inner call reverts. */
  quoteSendTransaction(tx: QuoteRequest | SignedSafeTransaction): Promise<FeeQuote>
  /** @throws {TransferError} If the token call reverts. */
  quoteTransfer(options: TransferQuoteRequest): Promise<FeeQuote>
  getTransactionReceipt(hash: string): Promise<RpcReceipt | null>
  /** @throws {NoSuchElementError} If no transaction exists. */
  getTransaction(hash: string): Promise<EvmReceipt>
  /** @throws {TimeoutError} If the target is not reached in time. */
  waitForTransaction(hash: string, options?: WaitForTransactionOptions): Promise<EvmReceipt>
}
export interface Simulation { safeTxHash: string; transaction: Readonly<SafeCall>; charges: readonly Charge[] | null }
export class WalletAccountEvmPq extends WalletAccountReadOnlyEvmPq implements IWalletAccount<SignedSafeTransaction> {
  constructor(options: SigningAccountOptions)
  readonly keyPair: null
  readonly disposed: boolean
  /** @throws {DisposalError} If disposed. @throws {WdkPqError} If the preview or chain fails validation. */
  sign(message: MessageContent, options?: SignOptions): Promise<string>
  signTypedData(typedData: TypedData, options?: MessageOptions): Promise<string>
  signSafeMessage(request: SafeMessageRequest): Promise<SignedSafeMessage>
  signErc8569Ballot(request: BallotRequest): Promise<SignedBallot>
  signTransaction(tx: SafeTransaction & Transaction): Promise<Readonly<SignedSafeTransaction>>
  signTransaction(tx: SafeTransaction): Promise<Readonly<SignedSafeTransaction>>
  /**
   * @throws {MaximumFeeExceededError} If the outer quote exceeds the cap. Nothing was signed or sent.
   * @throws {TransactionError} On submission failure, or with reason `MAX_FEE_EXCEEDED` if the fee
   *   reported after broadcast exceeds the cap.
   */
  sendTransaction(tx: (SafeTransaction & Transaction) | SignedSafeTransaction): Promise<TransactionResult>
  sendTransaction(tx: SafeTransaction | SignedSafeTransaction): Promise<TransactionResult>
  /** Same failures as `sendTransaction`, with `TransferError` in place of `TransactionError`. */
  transfer(options: SafeTransfer): Promise<TransferResult>
  simulateTransaction(tx: SafeTransaction): Promise<Simulation>
  toReadOnlyAccount(): Promise<WalletAccountReadOnlyEvmPq>
  dispose(): void
}

export interface BudgetIdentity { chainId: Uint; account: string }
export interface AssetBudget extends BudgetIdentity { asset?: string }
export interface Charge { readonly asset: string; readonly amount: bigint }
export interface PolicyContext extends BudgetIdentity {
  operation?: SigningOperation
  isSimulation?: boolean
  transaction?: QuoteRequest
  /** Lets requests for one Safe transaction share a charge. Must match `transaction`, `nonce` included. */
  safeTxHash?: HexBytes
  message?: MessageContent
  typedData?: TypedData
  ballot?: BallotFields
}
export interface PolicyOptions {
  budgets: Record<string, bigint>
  windowMs?: number
  clock?: () => number
  /**
   * Receives a frozen copy of the context taken when `reserve` was called, with `transaction`
   * normalized. If it returns more for a `safeTxHash` than is already charged, the difference is
   * charged and must fit the budget.
   */
  measure?: (context: PolicyContext) => MaybePromise<Charge[]>
}
export interface Reservation {
  readonly id: string | null
  readonly accountKey: string
  /**
   * What this request adds. Empty if its `safeTxHash` is already charged for at least the measured
   * amounts. Otherwise only the uncovered amounts and assets, which a rollback returns separately.
   */
  readonly charges: readonly Charge[]
  readonly reservedAt: number
  readonly isSimulation: boolean
}
export interface PolicyHooks {
  /** @throws {WdkPqError} `UNSUPPORTED` for a `WdkPolicies` context, whose `account` is an object. */
  condition(context: PolicyContext): Promise<boolean>
  onSuccess(context: PolicyContext): Promise<boolean>
  onFailure(context: PolicyContext, error: unknown): Promise<boolean>
}
export interface SettlementOptions { shouldRollback?: (error: unknown) => boolean }
export function measureSpend(context: Pick<PolicyContext, 'transaction' | 'message' | 'typedData' | 'ballot'>): Charge[]
export class PolicyBridge {
  constructor(options: PolicyOptions)
  available(identity: AssetBudget): bigint
  /**
   * Copies `context` before returning, so later changes to it have no effect.
   * @throws {BudgetExceededError} If a charge exceeds the available amount.
   */
  reserve(context: PolicyContext): Promise<Reservation>
  commit(id: string): Promise<boolean>
  rollback(id: string): Promise<boolean>
  run<T>(context: PolicyContext, operation: () => MaybePromise<T>, options?: SettlementOptions): Promise<T>
  hooks(): Readonly<PolicyHooks>
}
