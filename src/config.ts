import { createPublicClient, http, type Address, type Chain, type PublicClient } from "viem";
import {
  PRECOMPILE_ADDRESSES,
  QORECHAIN_REST_ENDPOINTS,
  qorechainTestnet,
} from "@qorechain/evm";
import { getNetwork, RestClient, QorClient } from "@qorechain/sdk";

export const DIANA_NETWORK = getNetwork("testnet");

export const DIANA_CONFIG = {
  chainId: DIANA_NETWORK.chainId, // "qorechain-diana"
  evmChainId: qorechainTestnet.id, // 9800
  rpcUrl: DIANA_NETWORK.endpoints.rpc, // https://rpc-testnet.qore.host
  restUrl: QORECHAIN_REST_ENDPOINTS[qorechainTestnet.id] ?? DIANA_NETWORK.endpoints.rest,
  evmRpcUrl: DIANA_NETWORK.endpoints.evmRpc, // https://evm-testnet.qore.host
  evmWsUrl: DIANA_NETWORK.endpoints.evmWs ?? "wss://evm-ws-testnet.qore.host",
  explorerUrl: "https://explore.qore.network",
  faucetUrl: "https://dashboard.qorechain.io/faucet",
  fUsdEvmAddress: "0x97143B771D34ddb9130b807b135Ae675A5a963CA" as Address,
  precompiles: {
    crossVmBridge: PRECOMPILE_ADDRESSES.crossVmBridge,
    pqcVerify: "0x0000000000000000000000000000000000000a01" as Address,
    pqcKeyStatus: "0x0000000000000000000000000000000000000a02" as Address,
    rlConsensusParams: PRECOMPILE_ADDRESSES.rlConsensusParams,
  },
} as const;

export function createDianaPublicClient(rpcUrl: string = DIANA_CONFIG.evmRpcUrl): PublicClient {
  return createPublicClient({
    chain: qorechainTestnet as unknown as Chain,
    transport: http(rpcUrl),
  });
}

export function createDianaRestClient(restUrl: string = DIANA_CONFIG.restUrl): RestClient {
  return new RestClient(restUrl);
}

export function createDianaQorClient(evmRpcUrl: string = DIANA_CONFIG.evmRpcUrl): QorClient {
  return new QorClient(evmRpcUrl);
}
