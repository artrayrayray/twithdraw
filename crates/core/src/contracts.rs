use alloy_sol_types::sol;

sol! {
    interface ITornadoInstance {
        event Deposit(bytes32 indexed commitment, uint32 leafIndex, uint256 timestamp);
        event Withdrawal(address to, bytes32 nullifierHash, address indexed relayer, uint256 fee);

        function denomination() external view returns (uint256);
        function levels() external view returns (uint32);
        function ROOT_HISTORY_SIZE() external view returns (uint32);
        function ZERO_VALUE() external view returns (uint256);
        function nextIndex() external view returns (uint32);
        function currentRootIndex() external view returns (uint32);
        function roots(uint256 i) external view returns (bytes32);
        function getLastRoot() external view returns (bytes32);
        function isKnownRoot(bytes32 root) external view returns (bool);
        function verifier() external view returns (address);
        function token() external view returns (address);
    }

    interface IVerifier {
        function verifyProof(bytes memory proof, uint256[6] memory input) external view returns (bool);
    }

    interface ITornadoRouter {
        event EncryptedNote(address indexed sender, bytes encryptedNote);

        function withdraw(
            address tornado,
            bytes calldata proof,
            bytes32 root,
            bytes32 nullifierHash,
            address payable recipient,
            address payable relayer,
            uint256 fee,
            uint256 refund
        ) external payable;
    }

    interface ITornadoProxyLight {
        event EncryptedNote(address indexed sender, bytes encryptedNote);

        function withdraw(
            address tornado,
            bytes calldata proof,
            bytes32 root,
            bytes32 nullifierHash,
            address payable recipient,
            address payable relayer,
            uint256 fee,
            uint256 refund
        ) external payable;
    }

    interface IRelayerRegistry {
        event RelayerRegistered(bytes32 relayer, string ensName, address relayerAddress, uint256 stakedAmount);
    }

    struct RelayerData {
        address owner;
        uint256 balance;
        bool isRegistered;
        string[20] records;
    }

    interface IRelayerAggregator {
        function relayersData(bytes32[] memory relayers, string[] memory subdomains) external view returns (RelayerData[] memory);
    }

    interface IEchoer {
        event Echo(address indexed who, bytes data);
    }

    interface IMulticall3 {
        struct Call3 {
            address target;
            bool allowFailure;
            bytes callData;
        }

        struct Result {
            bool success;
            bytes returnData;
        }

        function aggregate3(Call3[] calldata calls) external payable returns (Result[] memory returnData);
        function getEthBalance(address addr) external view returns (uint256 balance);
    }
}
