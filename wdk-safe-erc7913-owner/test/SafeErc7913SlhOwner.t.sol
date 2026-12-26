// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeErc7913SlhOwner} from "../src/SafeErc7913SlhOwner.sol";
import {Erc7913SlhVerifier} from "./vendor/Erc7913SlhVerifier.sol";
import {GlauxSlhVerifier} from "./vendor/GlauxSlhVerifier.sol";

interface Vm {
    function chainId(uint256 id) external;
    function deal(address account, uint256 balance) external;
    function envOr(string calldata name, string calldata defaultValue) external view returns (string memory);
    function etch(address account, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function parseJsonAddress(string calldata json, string calldata key) external pure returns (address);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function prank(address sender) external;
    function readFile(string calldata path) external view returns (string memory);
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

interface ISafe {
    function VERSION() external view returns (string memory);
    function masterCopy() external view returns (address);
    function setup(address[] calldata, uint256, address, bytes calldata, address, address, uint256, address) external;
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function nonce() external view returns (uint256);
    function getTransactionHash(
        address,
        uint256,
        bytes calldata,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        uint256
    ) external view returns (bytes32);
    function execTransaction(
        address,
        uint256,
        bytes calldata,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        bytes calldata
    ) external payable returns (bool);
}

interface ISafeMessageHandler {
    function getMessageHash(bytes calldata message) external view returns (bytes32);
    function encodeMessageDataForSafe(ISafe safe, bytes calldata message) external view returns (bytes memory);
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

interface ILegacySignatureValidator {
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4);
}

contract FixtureRuntime {
    constructor(bytes memory runtime, address singleton, bool lockSingleton) {
        // Restore the Safe and SafeProxy constructor writes when deploying their vendored runtimes.
        assembly ("memory-safe") {
            if lockSingleton { sstore(4, 1) }
            if singleton { sstore(0, singleton) }
            return(add(runtime, 32), mload(runtime))
        }
    }
}

contract SafeErc7913SlhOwnerTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string private constant FIXTURE = "test/fixtures/safe-signatures.json";
    address private constant DEPLOYER = address(0x1234);
    bytes4 private constant INVALID = 0xffffffff;
    bytes32 private constant GLAUX_CODEHASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
    bytes32 private constant OWNER_CODEHASH = 0x60458992eba2e90e98353d63a031ced5dfe65642c305d88f92b63977b6ab96be;

    ISafe private safe;
    ISafeMessageHandler private handler;
    SafeErc7913SlhOwner private owner;
    Erc7913SlhVerifier private verifier;
    address private glaux;
    address private recipient;
    uint256 private value;
    bytes32 private publicKey;
    bytes32 private txHash;
    bytes32 private preview;
    bytes32 private messageId;

    event log_named_uint(string name, uint256 value);
    event log_named_bytes32(string name, bytes32 value);

    function setUp() public {
        string memory fixture = vm.readFile(FIXTURE);
        vm.chainId(vm.parseJsonUint(fixture, ".chainId"));
        recipient = vm.parseJsonAddress(fixture, ".recipient");
        value = vm.parseJsonUint(fixture, ".value");
        publicKey = vm.parseJsonBytes32(fixture, ".publicKey");
        txHash = vm.parseJsonBytes32(fixture, ".txHash");
        preview = vm.parseJsonBytes32(fixture, ".preview");
        messageId = vm.parseJsonBytes32(fixture, ".messageId");

        bytes memory singletonCode = vm.readFileBinary("test/fixtures/safe-1.5.0/Safe.bin");
        address singleton = address(new FixtureRuntime(singletonCode, address(0), true));
        require(singleton.codehash == 0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2);
        require(ISafe(singleton).getThreshold() == 1, "singleton locked");

        bytes memory proxyCode = vm.readFileBinary("test/fixtures/safe-1.5.0/SafeProxy.bin");
        vm.prank(DEPLOYER);
        safe = ISafe(address(new FixtureRuntime(proxyCode, singleton, false)));
        require(address(safe) == vm.parseJsonAddress(fixture, ".safe"), "Safe address");
        require(address(safe).codehash == 0x4e381985ca68b3e5d27b4425fa581c19cf33146d3f887a3cfca96f55528ea46f);
        require(safe.masterCopy() == singleton && keccak256(bytes(safe.VERSION())) == keccak256("1.5.0"));

        // Restore the solc 0.8.28 CBOR trailer used by the frozen verifier's upstream build.
        bytes memory glauxCode = bytes.concat(type(GlauxSlhVerifier).runtimeCode, hex"fea164736f6c634300081c000a");
        glaux = address(new FixtureRuntime(glauxCode, address(0), false));
        require(glaux.code.length == 2058 && glaux.codehash == GLAUX_CODEHASH, "pinned Glaux runtime");
        vm.prank(DEPLOYER);
        verifier = new Erc7913SlhVerifier(glaux, GLAUX_CODEHASH, address(0));
        require(address(verifier) == vm.parseJsonAddress(fixture, ".verifier"), "verifier address");
        owner = new SafeErc7913SlhOwner(address(verifier), publicKey);

        bytes memory handlerCode = vm.readFileBinary("test/fixtures/safe-1.5.0/CompatibilityFallbackHandler.bin");
        handler = ISafeMessageHandler(address(new FixtureRuntime(handlerCode, address(0), false)));
        require(address(handler).codehash == 0xcefd6499573d40027c4d93b42ad7a5a46df75c63d666b33c3c447738477f649c);
        address[] memory owners = new address[](1);
        owners[0] = address(owner);
        safe.setup(owners, 1, address(0), "", address(handler), address(0), 0, address(0));
        vm.deal(address(safe), value);
    }

    function testConfiguration() public {
        address[] memory owners = safe.getOwners();
        require(safe.getThreshold() == 1 && owners.length == 1 && owners[0] == address(owner), "1-of-1 owner");
        require(safe.nonce() == 0 && _safeTxHash() == txHash, "SafeTx hash");
        require(owner.VERIFIER() == address(verifier) && owner.VERIFIER_CODEHASH() == address(verifier).codehash);
        require(owner.PUBLIC_KEY() == publicKey);
        bytes memory signer = owner.erc7913Signer();
        require(signer.length == 52 && keccak256(signer) == keccak256(abi.encodePacked(address(verifier), publicKey)));
        require(owner.supportsInterface(0x01ffc9a7) && owner.supportsInterface(0x1626ba7e));
        require(owner.supportsInterface(0x20c13b0b) && !owner.supportsInterface(INVALID));
        bytes memory runtime = address(owner).code;
        require(runtime.length == 3040 && address(owner).codehash == OWNER_CODEHASH, "pinned owner runtime");
        emit log_named_uint("Owner deployed runtime bytes", runtime.length);
        emit log_named_bytes32("Owner deployed runtime SHA-256", sha256(runtime));
    }

    function testExecutionHardfork() public {
        bool osaka = keccak256(bytes(vm.envOr("FOUNDRY_CONFIG", ""))) == keccak256("foundry.osaka.toml");
        address probe = address(0xC1A2);
        // CLZ of 1 returns 255 on Osaka and halts with an invalid opcode on Prague.
        vm.etch(probe, hex"60011e5f5260205ff3");
        (bool ok, bytes memory result) = probe.staticcall{gas: 10_000}("");
        require(ok == osaka, "execution hardfork");
        if (ok) require(abi.decode(result, (uint256)) == 255, "CLZ");
    }

    function testSafeExecTransaction() public {
        bytes memory data = abi.encodeCall(
            ISafe.execTransaction,
            (recipient, value, "", 0, 0, 0, 0, address(0), address(0), _safeSignature(_txEnvelope()))
        );
        uint256 beforeBalance = recipient.balance;
        (bool ok, bytes memory result) = address(safe).call(data);
        // With --isolate, Forge executes this CALL as a transaction and reports its full gas.
        (, uint64 transactionGas,,,) = vm.lastCallGas();
        require(ok && abi.decode(result, (bool)), "Safe execution");
        require(recipient.balance == beforeBalance + value && address(safe).balance == 0, "ETH transfer");
        require(safe.nonce() == 1, "Safe nonce");
        emit log_named_uint("Safe execTransaction full transaction gas", transactionGas);
    }

    function testOwnerErc1271Signature() public {
        bytes memory envelope = _envelope(".messageEnvelope");
        bytes4 verdict = owner.isValidSignature(messageId, envelope);
        (, uint64 executionGas,,,) = vm.lastCallGas();
        require(verdict == 0x1626ba7e, "owner ERC-1271");
        emit log_named_uint("Owner isValidSignature execution gas", executionGas);
    }

    function testSafeErc1271Signature() public {
        ISafeMessageHandler account = ISafeMessageHandler(address(safe));
        require(account.getMessageHash(abi.encode(preview)) == messageId, "SafeMessage ID");
        bytes memory signature = _safeSignature(_envelope(".messageEnvelope"));
        bytes4 verdict = account.isValidSignature(preview, signature);
        (, uint64 executionGas,,,) = vm.lastCallGas();
        require(verdict == 0x1626ba7e, "Safe ERC-1271");
        emit log_named_uint("Safe isValidSignature execution gas", executionGas);
    }

    function testLegacySignature() public view {
        bytes memory data = handler.encodeMessageDataForSafe(safe, abi.encode(preview));
        require(keccak256(data) == messageId, "legacy preimage");
        bytes memory envelope = _envelope(".messageEnvelope");
        require(owner.isValidSignature(data, envelope) == 0x20c13b0b, "legacy signature");
        data[0] ^= 0x01;
        require(owner.isValidSignature(data, envelope) == INVALID, "legacy changed data");
    }

    function testRejectsChangedHash() public view {
        require(owner.isValidSignature(bytes32(uint256(txHash) ^ 1), _txEnvelope()) == INVALID, "changed hash");
    }

    function testRejectsChangedSignature() public view {
        // First and last signature bytes.
        _rejectFlip(192);
        _rejectFlip(8047);
    }

    function testRejectsWrongVerifier() public view {
        // First and last verifier address bytes.
        _rejectFlip(96);
        _rejectFlip(115);
    }

    function testRejectsWrongPublicKey() public view {
        // First and last public key bytes.
        _rejectFlip(116);
        _rejectFlip(147);
    }

    function testRejectsNoncanonicalOffsets() public view {
        // Most and least significant byte of each offset word.
        _rejectFlip(0);
        _rejectFlip(31);
        _rejectFlip(32);
        _rejectFlip(63);
    }

    function testRejectsNoncanonicalDynamicLengths() public view {
        // Most and least significant byte of each length word.
        _rejectFlip(64);
        _rejectFlip(95);
        _rejectFlip(160);
        _rejectFlip(191);
    }

    function testRejectsNonzeroPadding() public view {
        _rejectFlip(148);
        _rejectFlip(159);
        _rejectFlip(8048);
        _rejectFlip(8063);
        // The high bit of every padding byte.
        _rejectDirtyRange(148, 160);
        _rejectDirtyRange(8048, 8064);
    }

    function testRejectsTruncatedAndOversizedEnvelopes() public view {
        bytes memory envelope = _txEnvelope();
        require(owner.isValidSignature(txHash, bytes.concat(envelope, hex"00")) == INVALID, "oversized");
        assembly ("memory-safe") { mstore(envelope, sub(mload(envelope), 1)) }
        require(owner.isValidSignature(txHash, envelope) == INVALID, "truncated");
        require(owner.isValidSignature(txHash, "") == INVALID, "empty");
    }

    function testRejectsDelegatecall() public {
        bytes memory envelope = _envelope(".messageEnvelope");
        _assertFailedDelegatecall(abi.encodeWithSelector(bytes4(0x1626ba7e), messageId, envelope));
        bytes memory data = handler.encodeMessageDataForSafe(safe, abi.encode(preview));
        _assertFailedDelegatecall(abi.encodeCall(ILegacySignatureValidator.isValidSignature, (data, envelope)));
    }

    function testRejectsChangedVerifierCode() public {
        vm.etch(address(verifier), hex"63024ad31860e01b5f5260205ff3");
        require(owner.isValidSignature(txHash, _txEnvelope()) == INVALID, "changed codehash");
    }

    function testRejectsNoncanonicalVerifierResponses() public {
        _assertVerifierResponse(hex"63024ad31860e01b5f5260205ff3", 0x1626ba7e); // Canonical 32-byte word.
        _assertVerifierResponse(hex"63024ad31860e01b5f5260045ff3", INVALID); // Short.
        _assertVerifierResponse(hex"63024ad31860e01b5f5260215ff3", INVALID); // Long.
        _assertVerifierResponse(hex"63024ad31860e01b5f526001601f5360205ff3", INVALID); // Dirty padding.
        _assertVerifierResponse(hex"60015f5260205ff3", INVALID); // Wrong word.
        _assertVerifierResponse(hex"5f5ff3", INVALID); // Empty.
        _assertVerifierResponse(hex"63024ad31860e01b5f5260205ffd", INVALID); // Revert with magic.
        _assertVerifierResponse(hex"63024ad31860e01b5f52620100005ff3", INVALID); // 65,536 bytes led by the magic word.
        // Runtimes shorter than the three-byte prefix read pass the constructor and return nothing.
        _assertVerifierResponse(hex"00", INVALID);
        _assertVerifierResponse(hex"5f5f", INVALID);
    }

    function testConstructorRejectsZeroVerifier() public {
        vm.expectRevert(SafeErc7913SlhOwner.InvalidVerifier.selector);
        new SafeErc7913SlhOwner(address(0), publicKey);
    }

    function testConstructorRejectsEoa() public {
        vm.expectRevert(SafeErc7913SlhOwner.InvalidVerifier.selector);
        new SafeErc7913SlhOwner(recipient, publicKey);
    }

    function testConstructorRejectsEip7702Delegation() public {
        vm.etch(recipient, abi.encodePacked(hex"ef0100", address(verifier)));
        require(recipient.code.length == 23, "delegation designator");
        vm.expectRevert(SafeErc7913SlhOwner.InvalidVerifier.selector);
        new SafeErc7913SlhOwner(recipient, publicKey);
    }

    function testConstructorRejectsZeroPublicKey() public {
        vm.expectRevert(SafeErc7913SlhOwner.InvalidPublicKey.selector);
        new SafeErc7913SlhOwner(address(verifier), bytes32(0));
    }

    function _safeTxHash() private view returns (bytes32) {
        return safe.getTransactionHash(recipient, value, "", 0, 0, 0, 0, address(0), address(0), 0);
    }

    function _envelope(string memory key) private view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile(FIXTURE), key);
    }

    function _txEnvelope() private view returns (bytes memory) {
        return _envelope(".txEnvelope");
    }

    function _safeSignature(bytes memory envelope) private view returns (bytes memory) {
        // Safe's contract signature entry stores the owner address, dynamic offset and v = 0.
        return abi.encodePacked(uint256(uint160(address(owner))), uint256(65), uint8(0), envelope.length, envelope);
    }

    function _rejectFlip(uint256 index) private view {
        bytes memory envelope = _txEnvelope();
        envelope[index] ^= 0x01;
        require(owner.isValidSignature(txHash, envelope) == INVALID, "changed envelope byte");
    }

    function _rejectDirtyRange(uint256 start, uint256 end) private view {
        bytes memory envelope = _txEnvelope();
        for (uint256 i = start; i < end; ++i) {
            envelope[i] = 0x80;
            require(owner.isValidSignature(txHash, envelope) == INVALID, "dirty padding byte");
            envelope[i] = 0x00;
        }
    }

    function _assertFailedDelegatecall(bytes memory data) private {
        (bool ok, bytes memory result) = address(owner).delegatecall(data);
        require(ok && abi.decode(result, (bytes4)) == INVALID, "delegatecall rejected");
    }

    function _assertVerifierResponse(bytes memory runtime, bytes4 expected) private {
        address target = address(new FixtureRuntime(runtime, address(0), false));
        SafeErc7913SlhOwner responseOwner = new SafeErc7913SlhOwner(target, publicKey);
        bytes memory envelope = abi.encode(abi.encodePacked(target, publicKey), new bytes(7856));
        require(responseOwner.isValidSignature(txHash, envelope) == expected, "verifier response");
    }
}
