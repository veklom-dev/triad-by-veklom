// SPDX-License-Identifier: PROPRIETARY
pragma solidity 0.8.24;

import "../src/TriadMerkleAnchor.sol";

interface Vm {
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
    function envUint(string calldata name) external view returns (uint256);
}

contract DeployTriadMerkleAnchor {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (TriadMerkleAnchor deployed) {
        uint256 pk = vm.envUint("DEPLOYER_PRIVATE_KEY");
        vm.startBroadcast(pk);
        deployed = new TriadMerkleAnchor();
        vm.stopBroadcast();
    }
}
