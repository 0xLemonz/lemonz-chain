//! Node configuration and deterministic devnet bootstrap keys.

use crate::error::NodeError;
use lec_finality::BootstrapPolicy;
use lec_primitives::constants::Network;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Consensus branch id (LEC v1).
pub const DEFAULT_CONSENSUS_BRANCH: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    pub network: Network,
    pub consensus_branch: u32,
    pub data_dir: PathBuf,
    /// Loopback RPC bind address; default `127.0.0.1:<network.rpc_port()>`.
    pub rpc_bind: SocketAddr,
    /// Optional fixed genesis timestamp (tests); otherwise current UNIX time at init.
    pub genesis_time: Option<u64>,
    /// Optional 7 genesis bootstrap validator public keys. For devnet/regtest a
    /// deterministic set is derived from fixed public seeds; mainnet/testnet genesis
    /// ceremony supplies real keys.
    pub bootstrap_keys: Option<Vec<[u8; 32]>>,
    /// Snapshot every N blocks (1 = every block; maximum rollback precision).
    pub snapshot_every: u64,
}

impl NodeConfig {
    pub fn new(network: Network, data_dir: impl Into<PathBuf>) -> Self {
        NodeConfig {
            network,
            consensus_branch: DEFAULT_CONSENSUS_BRANCH,
            data_dir: data_dir.into(),
            rpc_bind: SocketAddr::from(([127, 0, 0, 1], network.rpc_port())),
            genesis_time: None,
            bootstrap_keys: None,
            snapshot_every: 1,
        }
    }

    pub fn with_genesis_time(mut self, t: u64) -> Self {
        self.genesis_time = Some(t);
        self
    }

    pub fn with_rpc_bind(mut self, bind: SocketAddr) -> Self {
        self.rpc_bind = bind;
        self
    }

    /// Resolve the 7 genesis bootstrap keys for this network.
    pub fn resolved_bootstrap_keys(&self) -> Result<Vec<[u8; 32]>, NodeError> {
        if let Some(keys) = &self.bootstrap_keys {
            // BootstrapPolicy::new performs exact-7/distinct validation.
            BootstrapPolicy::new(keys.clone())
                .map_err(|_| NodeError::InvalidConfig("bootstrap_keys must be 7 distinct keys"))?;
            return Ok(keys.clone());
        }
        if matches!(self.network, Network::Mainnet | Network::Testnet) {
            return Err(NodeError::InvalidConfig(
                "mainnet/testnet require 7 genesis bootstrap validator keys",
            ));
        }
        Ok(devnet_bootstrap_keys())
    }

    /// RPC cookie file lives next to the data dir's store.
    pub fn cookie_path(&self) -> PathBuf {
        self.data_dir.join("rpc.cookie")
    }
}

/// Deterministic devnet/regtest bootstrap signer public keys (never for mainnet).
pub fn devnet_bootstrap_keys() -> Vec<[u8; 32]> {
    (0u8..7)
        .map(|i| {
            let seed = [i.wrapping_add(1); 32];
            lec_finality::ValidatorSigner::from_seed(&seed).pubkey
        })
        .collect()
}

/// Deterministic devnet bootstrap signers (tests/validator tooling only).
pub fn devnet_bootstrap_signers() -> Vec<lec_finality::ValidatorSigner> {
    (0u8..7)
        .map(|i| lec_finality::ValidatorSigner::from_seed(&[i.wrapping_add(1); 32]))
        .collect()
}

/// Initial target per network. Devnet/regtest are maximally easy (any valid Equihash
/// solution passes the target check in tests); mainnet/testnet start with 4 leading zero
/// bits (1/16 chance per solution) for Phase B devnet-scale hardware.
pub fn initial_target(network: Network) -> [u8; 32] {
    let mut t = [0xffu8; 32];
    match network {
        Network::Devnet | Network::Regtest => {}
        Network::Mainnet | Network::Testnet => {
            t[0] = 0x0f;
        }
    }
    t
}
