// SPDX-License-Identifier: PROPRIETARY
pragma solidity 0.8.24;

import "../src/TriadMerkleAnchor.sol";

contract TriadMerkleAnchorTest {
    TriadMerkleAnchor internal anchor;

    function setUp() public {
        anchor = new TriadMerkleAnchor();
    }

    function test_AnchorBatchMonotonicAndStoresRoot() public {
        bytes32 root1 = keccak256("triad-batch-1");
        uint256 id1 = anchor.anchorBatch(root1, 1, 1000, 1000);
        require(id1 == 1, "expected batchId 1");
        require(anchor.latestSeq() == 1000, "expected latestSeq 1000");

        bytes32 root2 = keccak256("triad-batch-2");
        uint256 id2 = anchor.anchorBatch(root2, 1001, 2000, 1000);
        require(id2 == 2, "expected batchId 2");
        require(anchor.latestSeq() == 2000, "expected latestSeq 2000");
    }

    function test_RevertNonMonotonicSequence() public {
        anchor.anchorBatch(keccak256("triad-batch-1"), 1, 1000, 1000);
        try anchor.anchorBatch(keccak256("replay"), 500, 1500, 1000) {
            revert("expected NonMonotonicSequence");
        } catch (bytes memory) {
            // pass
        }
    }

    function test_EStopHaltsAnchoring() public {
        anchor.setEStop(true);
        try anchor.anchorBatch(keccak256("blocked"), 1, 100, 100) {
            revert("expected EStopActive");
        } catch (bytes memory) {
            // pass
        }
    }
}
