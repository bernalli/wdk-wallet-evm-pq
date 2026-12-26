// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Safe contract owner for a single ERC-7913 SLH-DSA-SHA2-128s signer. Unaudited, testnets only.
/// @dev WARNING: use a distinct PUBLIC_KEY for each owner of a Safe. Safe counts owner addresses, not
/// keys, so two of these contracts with one key let a single key holder fill two places in the threshold.
/// WARNING: the caller must domain-separate the hash. This contract adds neither its own address nor
/// the chain ID, so a signature over a bare hash is valid for every caller, chain and owner contract that
/// shares the key. Safe transaction and message hashes already bind the chain and the Safe address.
contract SafeErc7913SlhOwner {
    bytes4 private constant INVALID = 0xffffffff;
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant LEGACY_MAGIC = 0x20c13b0b;
    bytes4 private constant VERIFY_SELECTOR = 0x024ad318;

    address private immutable SELF;
    address public immutable VERIFIER;
    bytes32 public immutable VERIFIER_CODEHASH;
    bytes32 public immutable PUBLIC_KEY;

    error InvalidVerifier();
    error InvalidPublicKey();

    /// @dev The constructor rejects accounts without code and EIP-7702 delegations. It cannot tell whether
    /// the code verifies signatures, or whether a proxy can change behavior behind a constant codehash.
    /// @param verifier Immutable ERC-7913 adapter such as Erc7913SlhVerifier. WARNING: never pass the raw
    /// GlauxSlhVerifier. It has no `verify(bytes,bytes32,bytes)` function, so deployment would succeed but
    /// this owner could never sign, which locks a Safe that depends on it.
    /// @param publicKey PK.seed || PK.root, distinct from the key of every other owner of the same Safe.
    constructor(address verifier, bytes32 publicKey) {
        if (verifier == address(0) || verifier.code.length == 0) revert InvalidVerifier();
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(verifier, 0, 0, 3)
            prefix := shr(232, mload(0))
        }
        if (prefix == 0xef0100) revert InvalidVerifier();
        if (publicKey == bytes32(0)) revert InvalidPublicKey();

        SELF = address(this);
        VERIFIER = verifier;
        VERIFIER_CODEHASH = verifier.codehash;
        PUBLIC_KEY = publicKey;
    }

    /// @notice ERC-1271 check of an envelope over `hash`.
    /// @param hash Digest that already binds the chain, the account and the purpose.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (address(this) != SELF) return INVALID;
        return _verify(hash, signature) ? ERC1271_MAGIC : INVALID;
    }

    /// @notice Legacy Safe check of an envelope over `keccak256(data)`.
    /// @param data Preimage that already binds the chain, the account and the purpose.
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        if (address(this) != SELF) return INVALID;
        return _verify(keccak256(data), signature) ? LEGACY_MAGIC : INVALID;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 || interfaceId == ERC1271_MAGIC || interfaceId == LEGACY_MAGIC;
    }

    function erc7913Signer() external view returns (bytes memory) {
        return abi.encodePacked(VERIFIER, PUBLIC_KEY);
    }

    function _verify(bytes32 hash, bytes calldata envelope) private view returns (bool) {
        if (envelope.length != 8064) return false;

        if (
            uint256(bytes32(envelope[:32])) != 0x40 || uint256(bytes32(envelope[32:64])) != 0xa0
                || uint256(bytes32(envelope[64:96])) != 52 || uint256(bytes32(envelope[160:192])) != 7856
                || bytes12(envelope[148:160]) != 0 || bytes16(envelope[8048:8064]) != 0
        ) return false;
        address verifier = VERIFIER;
        if (address(bytes20(envelope[96:116])) != verifier || bytes32(envelope[116:148]) != PUBLIC_KEY) return false;
        if (verifier.codehash != VERIFIER_CODEHASH) return false;

        bytes memory input =
            abi.encodeWithSelector(VERIFY_SELECTOR, abi.encodePacked(PUBLIC_KEY), hash, envelope[192:8048]);
        bytes32 expected = bytes32(VERIFY_SELECTOR);
        bool valid;
        assembly ("memory-safe") {
            // Copy at most one word and reject every noncanonical return encoding.
            let ok := staticcall(gas(), verifier, add(input, 32), mload(input), 0, 32)
            valid := and(and(ok, eq(returndatasize(), 32)), eq(mload(0), expected))
        }
        return valid;
    }
}
