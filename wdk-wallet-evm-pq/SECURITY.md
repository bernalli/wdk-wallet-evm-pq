# Security

`@glaux-eth/wdk-wallet-evm-pq` is an unaudited research prototype for testnets only. Do not use it with real funds. There is no bug bounty.

## Reporting

Email `glaux-eth@protonmail.com`. Do not open a public issue for a vulnerability. Include the version or commit, the affected function, the impact, and a minimal reproduction. Use throwaway keys and never send a real seed phrase or secret key.

## Scope

In scope: key derivation and erasure, SLH-DSA signing and verification, Safe and ERC-8569 digests, envelope encoding, chain and preview checks, `PolicyBridge` accounting, and fee caps.

Known limits are listed in the README. They include in-memory budgets, best-effort key erasure, and a software signer without side-channel hardening.
