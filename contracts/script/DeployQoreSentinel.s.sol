// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {QoreSentinelVault} from "../src/QoreSentinelVault.sol";

interface VmDeploy {
    function envAddress(string calldata name) external view returns (address);
    function envBytes32(string calldata name) external view returns (bytes32);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// @title DeployQoreSentinel
/// @notice Deploys QoreSentinelVault to QoreChain Diana testnet (chainId 9800).
/// @dev Remember: on QoreChain Diana, open a scoped EVM window BEFORE deploying,
///      and keep `allowed_targets` empty for the deployment window (contract creation).
contract DeployQoreSentinel {
    VmDeploy internal constant vm = VmDeploy(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (QoreSentinelVault vault) {
        address owner = vm.envAddress("SENTINEL_OWNER");
        address guardian = vm.envAddress("SENTINEL_GUARDIAN");
        bytes32 ownerPqHash = vm.envBytes32("SENTINEL_OWNER_PQ_HASH");

        vm.startBroadcast();
        vault = new QoreSentinelVault(owner, guardian, ownerPqHash, "qorechain-diana", true);
        vm.stopBroadcast();
    }
}
