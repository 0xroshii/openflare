// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title OpenFlareRegistry
/// @notice Minimal, permissionless operator staking, on-chain zone key anchoring,
///         customer-funded bandwidth escrow, and fraud-proof slashing registry.
/// @dev Reference EVM contract (deployable on Base, Arbitrum, Optimism, or Ethereum).
///      Designed for zero inflationary emissions: operators earn strictly from real
///      customer zone escrows and are accountable via cryptographic fraud proofs.
contract OpenFlareRegistry {
    uint256 public constant MIN_OPERATOR_STAKE = 0.5 ether;
    uint256 public constant UNBONDING_PERIOD = 7 days;
    uint256 public constant WATCHER_BOUNTY_BPS = 5000; // 50% to fraud-proof submitter

    struct Operator {
        address owner;
        bytes32 ed25519Pubkey;
        bytes32 teeMeasurement; // AMD SEV-SNP / Intel TDX measurement (0x0 if unattested)
        string endpointUrl;
        uint256 stake;
        uint64 unstakeRequestedAt;
        bool active;
        bool slashed;
    }

    struct ZoneAnchor {
        address controller;
        bytes32 ownerEd25519Pubkey;
        bytes32 contentRoot; // BLAKE3 root CID of BundleIndex
        uint64 revision;
        uint256 escrowBalance;
    }

    /// @notice Mapping from operator Ed25519 pubkey -> Operator record.
    mapping(bytes32 => Operator) public operators;
    /// @notice Mapping from keccak256(lowercase domain) -> ZoneAnchor.
    mapping(bytes32 => ZoneAnchor) public zones;
    /// @notice Optional verifier contract for Ed25519 signature + BLAKE3 fraud proofs.
    address public fraudProofVerifier;

    event OperatorRegistered(
        bytes32 indexed ed25519Pubkey,
        address indexed owner,
        uint256 stake,
        string endpointUrl,
        bytes32 teeMeasurement
    );
    event OperatorUnstakeRequested(bytes32 indexed ed25519Pubkey, uint64 unlockAt);
    event OperatorWithdrawn(bytes32 indexed ed25519Pubkey, address indexed to, uint256 amount);
    event ZoneAnchored(
        bytes32 indexed domainHash,
        address indexed controller,
        bytes32 ownerEd25519Pubkey,
        bytes32 contentRoot,
        uint64 revision
    );
    event ZoneEscrowFunded(bytes32 indexed domainHash, address indexed funder, uint256 amount);
    event OperatorSlashed(
        bytes32 indexed ed25519Pubkey,
        bytes32 indexed domainHash,
        address indexed watcher,
        uint256 watcherBounty,
        uint256 zoneCompensation,
        bytes32 expectedFileHash,
        bytes32 servedFileHash
    );

    error InsufficientStake();
    error OperatorAlreadyRegistered();
    error NotOperatorOwner();
    error OperatorNotActive();
    error UnbondingNotReady();
    error NotZoneController();
    error RevisionRollback();
    error InvalidFraudProof();
    error TransferFailed();

    constructor(address _fraudProofVerifier) {
        fraudProofVerifier = _fraudProofVerifier;
    }

    /// @notice Permissionlessly register as an OpenFlare edge operator by bonding collateral.
    function registerOperator(
        bytes32 ed25519Pubkey,
        string calldata endpointUrl,
        bytes32 teeMeasurement
    ) external payable {
        if (msg.value < MIN_OPERATOR_STAKE) revert InsufficientStake();
        if (operators[ed25519Pubkey].owner != address(0)) revert OperatorAlreadyRegistered();

        operators[ed25519Pubkey] = Operator({
            owner: msg.sender,
            ed25519Pubkey: ed25519Pubkey,
            teeMeasurement: teeMeasurement,
            endpointUrl: endpointUrl,
            stake: msg.value,
            unstakeRequestedAt: 0,
            active: true,
            slashed: false
        });

        emit OperatorRegistered(ed25519Pubkey, msg.sender, msg.value, endpointUrl, teeMeasurement);
    }

    /// @notice Begin unbonding period before withdrawing operator collateral.
    function requestUnstake(bytes32 ed25519Pubkey) external {
        Operator storage op = operators[ed25519Pubkey];
        if (op.owner != msg.sender) revert NotOperatorOwner();
        if (!op.active) revert OperatorNotActive();

        op.active = false;
        op.unstakeRequestedAt = uint64(block.timestamp);
        emit OperatorUnstakeRequested(ed25519Pubkey, uint64(block.timestamp + UNBONDING_PERIOD));
    }

    /// @notice Withdraw collateral after unbonding cooldown passes without slashing.
    function withdrawStake(bytes32 ed25519Pubkey) external {
        Operator storage op = operators[ed25519Pubkey];
        if (op.owner != msg.sender) revert NotOperatorOwner();
        if (op.active || op.slashed || op.unstakeRequestedAt == 0) revert UnbondingNotReady();
        if (block.timestamp < uint256(op.unstakeRequestedAt) + UNBONDING_PERIOD) {
            revert UnbondingNotReady();
        }

        uint256 amount = op.stake;
        op.stake = 0;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();

        emit OperatorWithdrawn(ed25519Pubkey, msg.sender, amount);
    }

    /// @notice Anchor a zone's Ed25519 owner key and latest BLAKE3 content_root on-chain.
    ///         Revisions must strictly increase to prevent rollback attacks.
    function anchorZone(
        bytes32 domainHash,
        bytes32 ownerEd25519Pubkey,
        bytes32 contentRoot,
        uint64 revision
    ) external payable {
        ZoneAnchor storage z = zones[domainHash];
        if (z.controller == address(0)) {
            z.controller = msg.sender;
        } else if (z.controller != msg.sender) {
            revert NotZoneController();
        }
        if (revision <= z.revision) revert RevisionRollback();

        z.ownerEd25519Pubkey = ownerEd25519Pubkey;
        z.contentRoot = contentRoot;
        z.revision = revision;
        if (msg.value > 0) {
            z.escrowBalance += msg.value;
            emit ZoneEscrowFunded(domainHash, msg.sender, msg.value);
        }

        emit ZoneAnchored(domainHash, msg.sender, ownerEd25519Pubkey, contentRoot, revision);
    }

    /// @notice Top up customer-funded bandwidth escrow for a zone.
    function fundZoneEscrow(bytes32 domainHash) external payable {
        require(msg.value > 0, "zero value");
        zones[domainHash].escrowBalance += msg.value;
        emit ZoneEscrowFunded(domainHash, msg.sender, msg.value);
    }

    /// @notice Slash a bonded operator upon submitting a cryptographically verified fraud proof
    ///         showing they signed a response with `servedFileHash != expectedFileHash`.
    /// @dev Delegates Ed25519 + BLAKE3 inclusion verification to `fraudProofVerifier`
    ///      (see Issue #5 for Foundry + ZK/Ed25519 verifier integration).
    function slashForContentMismatch(
        bytes32 operatorEd25519Pubkey,
        bytes32 domainHash,
        bytes32 expectedFileHash,
        bytes32 servedFileHash,
        bytes calldata proofData
    ) external {
        Operator storage op = operators[operatorEd25519Pubkey];
        if (op.stake == 0 || op.slashed) revert OperatorNotActive();
        if (expectedFileHash == servedFileHash) revert InvalidFraudProof();

        if (fraudProofVerifier == address(0)) revert InvalidFraudProof();
        (bool ok, bytes memory ret) = fraudProofVerifier.staticcall(
            abi.encodeWithSignature(
                "verifyContentFraud(bytes32,bytes32,bytes32,bytes32,bytes32,bytes)",
                operatorEd25519Pubkey,
                zones[domainHash].ownerEd25519Pubkey,
                zones[domainHash].contentRoot,
                expectedFileHash,
                servedFileHash,
                proofData
            )
        );
        if (!ok || ret.length < 32 || !abi.decode(ret, (bool))) {
            revert InvalidFraudProof();
        }

        uint256 slashedAmount = op.stake;
        op.stake = 0;
        op.active = false;
        op.slashed = true;

        uint256 bounty = (slashedAmount * WATCHER_BOUNTY_BPS) / 10_000;
        uint256 compensation = slashedAmount - bounty;
        zones[domainHash].escrowBalance += compensation;

        (bool paid, ) = payable(msg.sender).call{value: bounty}("");
        if (!paid) revert TransferFailed();

        emit OperatorSlashed(
            operatorEd25519Pubkey,
            domainHash,
            msg.sender,
            bounty,
            compensation,
            expectedFileHash,
            servedFileHash
        );
    }
}
