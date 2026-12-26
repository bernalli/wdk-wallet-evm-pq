# Security

`SafeErc7913SlhOwner` is an unaudited research prototype for testnets only. Do not make it an owner of a Safe that holds real funds. There is no bug bounty.

## Reporting

Email `glaux-eth@protonmail.com`. Do not open a public issue for a vulnerability. Include the commit, the affected function, the impact, and a minimal reproduction, such as a Foundry test. Use throwaway keys.

## Scope

In scope: `src/SafeErc7913SlhOwner.sol`, including envelope parsing, verifier pinning, and ERC-1271 return values.

The contracts in `test/vendor/` and the Safe runtimes in `test/fixtures/safe-1.5.0/` are test dependencies. Report Safe vulnerabilities to the Safe project.

Read "Before deployment" in the README first. A reused public key, an unsuitable verifier address, and a caller that does not separate its hashes are integration errors that the contract cannot detect.
