// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IQorePQC
/// @notice QoreChain Diana EVM post-quantum precompile interfaces.
/// @dev Precompile addresses MUST be lowercase hex to satisfy Solidity checksum rules
///      and to be detected cleanly by QoreChain's runtime-bytecode PQC scanner.
interface IQorePQC {
    /// @notice Verify a post-quantum ML-DSA-87 (Dilithium-5) signature on-chain.
    /// @dev Deployed at 0x0000000000000000000000000000000000000a01 on QoreChain Diana.
    function pqcVerify(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes calldata message
    ) external view returns (bool valid);

    /// @notice Query whether an account has a registered post-quantum key on-chain.
    /// @dev Deployed at 0x0000000000000000000000000000000000000a02 on QoreChain Diana.
    function pqcKeyStatus(address account)
        external
        view
        returns (bool registered, uint8 algorithmId, bytes memory pubkey);
}

/// @title IQoreConsensus
/// @notice QoreChain adaptive RL consensus parameters precompile (0x...0c01).
interface IQoreConsensus {
    function rlConsensusParams()
        external
        view
        returns (
            uint256 blockTime,
            uint256 baseGasPrice,
            uint256 validatorSetSize,
            uint256 epoch
        );
}

library QorePrecompiles {
    /// @notice QoreChain ML-DSA-87 signature verification precompile.
    address internal constant PQC_VERIFY = 0x0000000000000000000000000000000000000a01;

    /// @notice QoreChain PQC key registration status precompile.
    address internal constant PQC_KEY_STATUS = 0x0000000000000000000000000000000000000a02;

    /// @notice QoreChain RL consensus parameters precompile.
    address internal constant RL_CONSENSUS = 0x0000000000000000000000000000000000000C01;

    /// @notice Algorithm ID 1 = Dilithium-5 / ML-DSA-87 (NIST FIPS 204).
    uint8 internal constant ALGO_ML_DSA_87 = 1;
}
