// SPDX-License-Identifier: PROPRIETARY
pragma solidity 0.8.24;

/// @title TriadMerkleAnchor
/// @notice Anchors Triad SHM-WAL batched BLAKE3 Merkle state roots on-chain (Base Sepolia / Base)
///         with monotonic sequence enforcement and fail-closed E-Stop halt.
contract TriadMerkleAnchor {
    struct BatchAnchor {
        bytes32 merkleRoot;
        uint64 firstSeq;
        uint64 lastSeq;
        uint32 eventCount;
        uint64 anchoredAt;
        address submitter;
    }

    address public immutable owner;
    mapping(address => bool) public authorizedOperators;
    bool public eStopHalted;
    uint64 public latestSeq;
    uint256 public batchCount;
    mapping(uint256 => BatchAnchor) public batches;

    event OperatorUpdated(address indexed operator, bool allowed);
    event EStopChanged(bool halted, address indexed actor);
    event BatchAnchored(
        uint256 indexed batchId,
        bytes32 indexed merkleRoot,
        uint64 firstSeq,
        uint64 lastSeq,
        uint32 eventCount,
        address indexed submitter
    );

    error Unauthorized();
    error EStopActive();
    error InvalidBatch();
    error NonMonotonicSequence(uint64 expectedAfter, uint64 gotFirst);

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    constructor() {
        owner = msg.sender;
        authorizedOperators[msg.sender] = true;
        emit OperatorUpdated(msg.sender, true);
    }

    function setOperator(address operator, bool allowed) external onlyOwner {
        if (operator == address(0)) revert InvalidBatch();
        authorizedOperators[operator] = allowed;
        emit OperatorUpdated(operator, allowed);
    }

    function setEStop(bool halted) external onlyOwner {
        eStopHalted = halted;
        emit EStopChanged(halted, msg.sender);
    }

    function anchorBatch(
        bytes32 merkleRoot,
        uint64 firstSeq,
        uint64 lastSeq,
        uint32 eventCount
    ) external returns (uint256 batchId) {
        if (eStopHalted) revert EStopActive();
        if (!authorizedOperators[msg.sender]) revert Unauthorized();
        if (merkleRoot == bytes32(0) || eventCount == 0 || lastSeq < firstSeq) revert InvalidBatch();
        if (firstSeq <= latestSeq) revert NonMonotonicSequence(latestSeq, firstSeq);

        batchId = ++batchCount;
        latestSeq = lastSeq;
        batches[batchId] = BatchAnchor({
            merkleRoot: merkleRoot,
            firstSeq: firstSeq,
            lastSeq: lastSeq,
            eventCount: eventCount,
            anchoredAt: uint64(block.timestamp),
            submitter: msg.sender
        });

        emit BatchAnchored(batchId, merkleRoot, firstSeq, lastSeq, eventCount, msg.sender);
    }
}
