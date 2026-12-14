use crate::error::CoreError;
use alloy_primitives::{address, Address, U256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const TORNADO_CIRCUIT_JSON_SHA256: &str =
    "3ddd61dbff09caeec82d8edde95c674a3c34f9e66b1fe9f2c8783e72fe536f98";

pub const TORNADO_PROVING_KEY_SHA256: &str =
    "8e2d2f22beafb5a9666daebca57b13f8029c3656c65fcfbcc86e2418fa16a3af";

pub const MERKLE_TREE_HEIGHT: u32 = 20;
pub const MIN_ROOT_HISTORY_SIZE: u32 = 30;
pub const ZERO_LEAF_DECIMAL: &str =
    "21663839004416932945382355908790599225266501822907911457504978515578255421292";

pub const MAINNET_RELAYER_REGISTRY: Address = address!("58E8dCC13BE9780fC42E8723D8EaD4CF46943dF2");
pub const MAINNET_RELAYER_REGISTRY_DEPLOY_BLOCK: u64 = 14_170_000;
pub const MAINNET_RELAYER_AGGREGATOR: Address =
    address!("E8F47A78A6D52D317D0D2FFFac56739fE14D1b49");
pub const MIN_RELAYER_STAKE_TORN_WEI: u128 = 40_000_000_000_000_000_000;
pub const MULTICALL3_ADDRESS: Address = address!("cA11bde05977b3631167028862bE2a173976CA11");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SupportedChain {
    Mainnet,
    Optimism,
    Bsc,
    Polygon,
    Arbitrum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouterKind {
    MainnetRouter,
    ProxyLight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSpec {
    pub chain: SupportedChain,
    pub chain_id: u64,
    pub slug: &'static str,
    pub display_name: &'static str,
    pub native_symbol: &'static str,
    pub router_kind: RouterKind,
    pub router_address: Address,
    pub echoer_address: Address,
    pub note_account_deploy_block: u64,
    pub encrypted_notes_deploy_block: u64,
    pub ens_subdomain_key: &'static str,
    pub confirmation_depth: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolSpec {
    pub chain_id: u64,
    pub currency: &'static str,
    pub symbol: &'static str,
    pub amount: &'static str,
    pub address: Address,
    pub token_address: Option<Address>,
    pub decimals: u8,
    pub denomination_wei: u128,
    pub deployed_block: u64,
    pub is_frozen: bool,
}

impl PoolSpec {
    pub fn denomination_u256(&self) -> U256 {
        U256::from(self.denomination_wei)
    }

    pub fn is_native(&self) -> bool {
        self.token_address.is_none()
    }

    pub fn pool_slug(&self) -> String {
        format!("{}-{}", self.currency, self.amount)
    }
}

impl SupportedChain {
    pub const ALL: [SupportedChain; 5] = [
        SupportedChain::Mainnet,
        SupportedChain::Optimism,
        SupportedChain::Bsc,
        SupportedChain::Polygon,
        SupportedChain::Arbitrum,
    ];

    pub const fn chain_id(self) -> u64 {
        match self {
            SupportedChain::Mainnet => 1,
            SupportedChain::Optimism => 10,
            SupportedChain::Bsc => 56,
            SupportedChain::Polygon => 137,
            SupportedChain::Arbitrum => 42161,
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            SupportedChain::Mainnet => "mainnet",
            SupportedChain::Optimism => "optimism",
            SupportedChain::Bsc => "bsc",
            SupportedChain::Polygon => "polygon",
            SupportedChain::Arbitrum => "arbitrum",
        }
    }

    pub const fn env_rpc_key(self) -> &'static str {
        match self {
            SupportedChain::Mainnet => "RPC_ETHEREUM_ARCHIVE",
            SupportedChain::Optimism => "RPC_OPTIMISM",
            SupportedChain::Bsc => "RPC_BSC",
            SupportedChain::Polygon => "RPC_POLYGON",
            SupportedChain::Arbitrum => "RPC_ARBITRUM",
        }
    }

    pub fn from_id(chain_id: u64) -> Result<Self, CoreError> {
        match chain_id {
            1 => Ok(SupportedChain::Mainnet),
            10 => Ok(SupportedChain::Optimism),
            56 => Ok(SupportedChain::Bsc),
            137 => Ok(SupportedChain::Polygon),
            42161 => Ok(SupportedChain::Arbitrum),
            other => Err(CoreError::UnsupportedChain(other.to_string())),
        }
    }

    pub fn parse(input: &str) -> Result<Self, CoreError> {
        let normalized = input.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "1" | "mainnet" | "eth" | "ethereum" => Ok(SupportedChain::Mainnet),
            "10" | "optimism" | "op" => Ok(SupportedChain::Optimism),
            "56" | "bsc" | "bnb" => Ok(SupportedChain::Bsc),
            "137" | "polygon" | "matic" | "pol" => Ok(SupportedChain::Polygon),
            "42161" | "arbitrum" | "arb" => Ok(SupportedChain::Arbitrum),
            _ => Err(CoreError::UnsupportedChain(input.to_string())),
        }
    }

    pub fn spec(self) -> &'static ChainSpec {
        CHAIN_SPECS
            .iter()
            .find(|s| s.chain == self)
            .expect("all SupportedChain variants exist in CHAIN_SPECS")
    }
}

pub static CHAIN_SPECS: &[ChainSpec] = &[
    ChainSpec {
        chain: SupportedChain::Mainnet,
        chain_id: 1,
        slug: "mainnet",
        display_name: "Ethereum Mainnet",
        native_symbol: "ETH",
        router_kind: RouterKind::MainnetRouter,
        router_address: address!("d90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b"),
        echoer_address: address!("9B27DD5Bb15d42DC224FCD0B7caEbBe16161Df42"),
        note_account_deploy_block: 11_842_486,
        encrypted_notes_deploy_block: 14_248_730,
        ens_subdomain_key: "mainnet-tornado",
        confirmation_depth: 12,
    },
    ChainSpec {
        chain: SupportedChain::Optimism,
        chain_id: 10,
        slug: "optimism",
        display_name: "Optimism",
        native_symbol: "ETH",
        router_kind: RouterKind::ProxyLight,
        router_address: address!("0D5550d52428E7e3175bfc9550207e4ad3859b17"),
        echoer_address: address!("a75BF2815618872f155b7C4B0C81bF990f5245E4"),
        note_account_deploy_block: 2_243_694,
        encrypted_notes_deploy_block: 2_243_694,
        ens_subdomain_key: "optimism-tornado",
        confirmation_depth: 32,
    },
    ChainSpec {
        chain: SupportedChain::Bsc,
        chain_id: 56,
        slug: "bsc",
        display_name: "BNB Smart Chain",
        native_symbol: "BNB",
        router_kind: RouterKind::ProxyLight,
        router_address: address!("0D5550d52428E7e3175bfc9550207e4ad3859b17"),
        echoer_address: address!("a75BF2815618872f155b7C4B0C81bF990f5245E4"),
        note_account_deploy_block: 8_159_269,
        encrypted_notes_deploy_block: 8_159_269,
        ens_subdomain_key: "bsc-tornado",
        confirmation_depth: 15,
    },
    ChainSpec {
        chain: SupportedChain::Polygon,
        chain_id: 137,
        slug: "polygon",
        display_name: "Polygon",
        native_symbol: "MATIC",
        router_kind: RouterKind::ProxyLight,
        router_address: address!("0D5550d52428E7e3175bfc9550207e4ad3859b17"),
        echoer_address: address!("a75BF2815618872f155b7C4B0C81bF990f5245E4"),
        note_account_deploy_block: 16_257_996,
        encrypted_notes_deploy_block: 16_257_996,
        ens_subdomain_key: "polygon-tornado",
        confirmation_depth: 64,
    },
    ChainSpec {
        chain: SupportedChain::Arbitrum,
        chain_id: 42161,
        slug: "arbitrum",
        display_name: "Arbitrum One",
        native_symbol: "ETH",
        router_kind: RouterKind::ProxyLight,
        router_address: address!("0D5550d52428E7e3175bfc9550207e4ad3859b17"),
        echoer_address: address!("a75BF2815618872f155b7C4B0C81bF990f5245E4"),
        note_account_deploy_block: 3_430_605,
        encrypted_notes_deploy_block: 3_430_605,
        ens_subdomain_key: "arbitrum-tornado",
        confirmation_depth: 32,
    },
];

const DAI_TOKEN: Address = address!("6B175474E89094C44Da98b954EedeAC495271d0F");
const CDAI_TOKEN: Address = address!("5d3a536E4D6DbD6114cc1Ead35777bAB948E3643");
const USDC_TOKEN: Address = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const USDT_TOKEN: Address = address!("dAC17F958D2ee523a2206206994597C13D831ec7");
const WBTC_TOKEN: Address = address!("2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599");

pub static CANONICAL_POOLS: &[PoolSpec] = &[
    PoolSpec {
        chain_id: 1,
        currency: "eth",
        symbol: "ETH",
        amount: "0.1",
        address: address!("12D66f87A04A9E220743712cE6d9bB1B5616B8Fc"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000,
        deployed_block: 9_116_966,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "eth",
        symbol: "ETH",
        amount: "1",
        address: address!("47CE0C6eD5B0Ce3d3A51fdb1C52DC66a7c3c2936"),
        token_address: None,
        decimals: 18,
        denomination_wei: 1_000_000_000_000_000_000,
        deployed_block: 9_117_609,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "eth",
        symbol: "ETH",
        amount: "10",
        address: address!("910Cbd523D972eb0a6f4cAe4618aD62622b39DbF"),
        token_address: None,
        decimals: 18,
        denomination_wei: 10_000_000_000_000_000_000,
        deployed_block: 9_117_720,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "eth",
        symbol: "ETH",
        amount: "100",
        address: address!("A160cdAB225685dA1d56aa342Ad8841c3b53f291"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000_000,
        deployed_block: 9_161_895,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "dai",
        symbol: "DAI",
        amount: "100",
        address: address!("D4B88Df4D29F5CedD6857912842cff3b20C8Cfa3"),
        token_address: Some(DAI_TOKEN),
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000_000,
        deployed_block: 9_117_612,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "dai",
        symbol: "DAI",
        amount: "1000",
        address: address!("FD8610d20aA15b7B2E3Be39B396a1bC3516c7144"),
        token_address: Some(DAI_TOKEN),
        decimals: 18,
        denomination_wei: 1_000_000_000_000_000_000_000,
        deployed_block: 9_161_917,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "dai",
        symbol: "DAI",
        amount: "10000",
        address: address!("07687e702b410Fa43f4cB4Af7FA097918ffD2730"),
        token_address: Some(DAI_TOKEN),
        decimals: 18,
        denomination_wei: 10_000_000_000_000_000_000_000,
        deployed_block: 12_066_007,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "dai",
        symbol: "DAI",
        amount: "100000",
        address: address!("23773E65ed146A459791799d01336DB287f25334"),
        token_address: Some(DAI_TOKEN),
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000_000_000,
        deployed_block: 12_066_048,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "cdai",
        symbol: "cDAI",
        amount: "5000",
        address: address!("22aaA7720ddd5388A3c0A3333430953C68f1849b"),
        token_address: Some(CDAI_TOKEN),
        decimals: 8,
        denomination_wei: 500_000_000_000,
        deployed_block: 9_161_938,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "cdai",
        symbol: "cDAI",
        amount: "50000",
        address: address!("03893a7c7463AE47D46bc7f091665f1893656003"),
        token_address: Some(CDAI_TOKEN),
        decimals: 8,
        denomination_wei: 5_000_000_000_000,
        deployed_block: 12_069_037,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "cdai",
        symbol: "cDAI",
        amount: "500000",
        address: address!("2717c5e28cf931547B621a5dddb772Ab6A35B701"),
        token_address: Some(CDAI_TOKEN),
        decimals: 8,
        denomination_wei: 50_000_000_000_000,
        deployed_block: 12_067_606,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "cdai",
        symbol: "cDAI",
        amount: "5000000",
        address: address!("D21be7248e0197Ee08E0c20D4a96DEBdaC3D20Af"),
        token_address: Some(CDAI_TOKEN),
        decimals: 8,
        denomination_wei: 500_000_000_000_000,
        deployed_block: 12_066_053,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "usdc",
        symbol: "USDC",
        amount: "100",
        address: address!("d96f2B1c14Db8458374d9Aca76E26c3D18364307"),
        token_address: Some(USDC_TOKEN),
        decimals: 6,
        denomination_wei: 100_000_000,
        deployed_block: 9_161_958,
        is_frozen: true,
    },
    PoolSpec {
        chain_id: 1,
        currency: "usdc",
        symbol: "USDC",
        amount: "1000",
        address: address!("4736dCf1b7A3d580672CcE6E7c65cd5cc9cFBa9D"),
        token_address: Some(USDC_TOKEN),
        decimals: 6,
        denomination_wei: 1_000_000_000,
        deployed_block: 9_161_965,
        is_frozen: true,
    },
    PoolSpec {
        chain_id: 1,
        currency: "usdt",
        symbol: "USDT",
        amount: "100",
        address: address!("169AD27A470D064DEDE56a2D3ff727986b15D52B"),
        token_address: Some(USDT_TOKEN),
        decimals: 6,
        denomination_wei: 100_000_000,
        deployed_block: 9_162_005,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "usdt",
        symbol: "USDT",
        amount: "1000",
        address: address!("0836222F2B2B24A3F36f98668Ed8F0B38D1a872f"),
        token_address: Some(USDT_TOKEN),
        decimals: 6,
        denomination_wei: 1_000_000_000,
        deployed_block: 9_162_012,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "wbtc",
        symbol: "WBTC",
        amount: "0.1",
        address: address!("178169B423a011fff22B9e3F3abeA13414dDD0F1"),
        token_address: Some(WBTC_TOKEN),
        decimals: 8,
        denomination_wei: 10_000_000,
        deployed_block: 12_067_529,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "wbtc",
        symbol: "WBTC",
        amount: "1",
        address: address!("610B717796ad172B316836AC95a2ffad065CeaB4"),
        token_address: Some(WBTC_TOKEN),
        decimals: 8,
        denomination_wei: 100_000_000,
        deployed_block: 12_066_652,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 1,
        currency: "wbtc",
        symbol: "WBTC",
        amount: "10",
        address: address!("bB93e510BbCD0B7beb5A853875f9eC60275CF498"),
        token_address: Some(WBTC_TOKEN),
        decimals: 8,
        denomination_wei: 1_000_000_000,
        deployed_block: 12_067_591,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 10,
        currency: "eth",
        symbol: "ETH",
        amount: "0.1",
        address: address!("84443CFd09A48AF6eF360C6976C5392aC5023a1F"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000,
        deployed_block: 2_243_707,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 10,
        currency: "eth",
        symbol: "ETH",
        amount: "1",
        address: address!("d47438C816c9E7f2E2888E060936a499Af9582b3"),
        token_address: None,
        decimals: 18,
        denomination_wei: 1_000_000_000_000_000_000,
        deployed_block: 2_243_709,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 10,
        currency: "eth",
        symbol: "ETH",
        amount: "10",
        address: address!("330bdFADE01eE9bF63C209Ee33102DD334618e0a"),
        token_address: None,
        decimals: 18,
        denomination_wei: 10_000_000_000_000_000_000,
        deployed_block: 2_243_735,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 10,
        currency: "eth",
        symbol: "ETH",
        amount: "100",
        address: address!("1E34A77868E19A6647b1f2F47B51ed72dEDE95DD"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000_000,
        deployed_block: 2_243_749,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 56,
        currency: "bnb",
        symbol: "BNB",
        amount: "0.1",
        address: address!("84443CFd09A48AF6eF360C6976C5392aC5023a1F"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000,
        deployed_block: 8_159_279,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 56,
        currency: "bnb",
        symbol: "BNB",
        amount: "1",
        address: address!("d47438C816c9E7f2E2888E060936a499Af9582b3"),
        token_address: None,
        decimals: 18,
        denomination_wei: 1_000_000_000_000_000_000,
        deployed_block: 8_159_286,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 56,
        currency: "bnb",
        symbol: "BNB",
        amount: "10",
        address: address!("330bdFADE01eE9bF63C209Ee33102DD334618e0a"),
        token_address: None,
        decimals: 18,
        denomination_wei: 10_000_000_000_000_000_000,
        deployed_block: 8_159_290,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 56,
        currency: "bnb",
        symbol: "BNB",
        amount: "100",
        address: address!("1E34A77868E19A6647b1f2F47B51ed72dEDE95DD"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000_000,
        deployed_block: 8_159_296,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 137,
        currency: "matic",
        symbol: "MATIC",
        amount: "100",
        address: address!("1E34A77868E19A6647b1f2F47B51ed72dEDE95DD"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000_000,
        deployed_block: 16_258_013,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 137,
        currency: "matic",
        symbol: "MATIC",
        amount: "1000",
        address: address!("df231d99Ff8b6c6CBF4E9B9a945CBAcEF9339178"),
        token_address: None,
        decimals: 18,
        denomination_wei: 1_000_000_000_000_000_000_000,
        deployed_block: 16_258_032,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 137,
        currency: "matic",
        symbol: "MATIC",
        amount: "10000",
        address: address!("af4c0B70B2Ea9FB7487C7CbB37aDa259579fe040"),
        token_address: None,
        decimals: 18,
        denomination_wei: 10_000_000_000_000_000_000_000,
        deployed_block: 16_258_046,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 137,
        currency: "matic",
        symbol: "MATIC",
        amount: "100000",
        address: address!("a5C2254e4253490C54cef0a4347fddb8f75A4998"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000_000_000,
        deployed_block: 16_258_053,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 42161,
        currency: "eth",
        symbol: "ETH",
        amount: "0.1",
        address: address!("84443CFd09A48AF6eF360C6976C5392aC5023a1F"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000,
        deployed_block: 3_300_000,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 42161,
        currency: "eth",
        symbol: "ETH",
        amount: "1",
        address: address!("d47438C816c9E7f2E2888E060936a499Af9582b3"),
        token_address: None,
        decimals: 18,
        denomination_wei: 1_000_000_000_000_000_000,
        deployed_block: 3_300_000,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 42161,
        currency: "eth",
        symbol: "ETH",
        amount: "10",
        address: address!("330bdFADE01eE9bF63C209Ee33102DD334618e0a"),
        token_address: None,
        decimals: 18,
        denomination_wei: 10_000_000_000_000_000_000,
        deployed_block: 3_300_000,
        is_frozen: false,
    },
    PoolSpec {
        chain_id: 42161,
        currency: "eth",
        symbol: "ETH",
        amount: "100",
        address: address!("1E34A77868E19A6647b1f2F47B51ed72dEDE95DD"),
        token_address: None,
        decimals: 18,
        denomination_wei: 100_000_000_000_000_000_000,
        deployed_block: 3_300_000,
        is_frozen: false,
    },
];

pub fn find_pool(
    chain_id: u64,
    currency: &str,
    amount: &str,
) -> Result<&'static PoolSpec, CoreError> {
    SupportedChain::from_id(chain_id)?;
    let normalized_currency = currency.trim().to_ascii_lowercase();
    let normalized_amount = amount.trim();
    CANONICAL_POOLS
        .iter()
        .find(|p| {
            p.chain_id == chain_id
                && p.currency == normalized_currency
                && p.amount == normalized_amount
        })
        .ok_or_else(|| CoreError::UnknownPool {
            chain_id,
            currency: currency.to_string(),
            amount: amount.to_string(),
        })
}

pub fn find_pool_by_slug(chain_id: u64, slug: &str) -> Result<&'static PoolSpec, CoreError> {
    let (currency, amount) = slug.split_once('-').ok_or_else(|| CoreError::UnknownPool {
        chain_id,
        currency: slug.to_string(),
        amount: String::new(),
    })?;
    find_pool(chain_id, currency, amount)
}

pub fn find_pool_by_address(
    chain_id: u64,
    address: Address,
) -> Result<&'static PoolSpec, CoreError> {
    SupportedChain::from_id(chain_id)?;
    CANONICAL_POOLS
        .iter()
        .find(|p| p.chain_id == chain_id && p.address == address)
        .ok_or_else(|| CoreError::UnknownPoolAddress {
            chain_id,
            address: address.to_checksum(None),
        })
}

pub fn pools_for_chain(chain_id: u64) -> Result<Vec<&'static PoolSpec>, CoreError> {
    SupportedChain::from_id(chain_id)?;
    Ok(CANONICAL_POOLS
        .iter()
        .filter(|p| p.chain_id == chain_id)
        .collect())
}

pub fn verify_sha256(
    name: &'static str,
    bytes: &[u8],
    expected_hex: &'static str,
) -> Result<(), CoreError> {
    let digest = Sha256::digest(bytes);
    let actual_hex = hex::encode(digest);
    if actual_hex.eq_ignore_ascii_case(expected_hex) {
        Ok(())
    } else {
        Err(CoreError::ArtifactHashMismatch {
            name,
            expected: expected_hex,
            actual: actual_hex,
        })
    }
}
