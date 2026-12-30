//! `lec-node` ↔ `lec-net` adapter: wires real libp2p channels into the node engine.
//!
//! * `/lec/tx/v1` carries public fluffed tx inv/getdata/push only (strict 16,384/32,768
//!   B single-frame buckets).
//! * `/lec/dandelion/v1` carries StemTx (never exposes txid/wtxid in the clear) and
//!   FluffTx; stem txs enter only the private stempool.
//! * `/lec/block/v1` carries block announce/get/data (plain LEC1 frames).
//! * `/lec/finality/v1` carries QuorumCertificates and finality queries.
//! * `/lec/encmempool/v1` carries threshold-sealed DEX/Intent envelopes (bucket frames).

use crate::error::NodeError;
use crate::node::{now_unix, Node, SubmitResult};
use crate::tx_codec::{decode_tx, encode_tx};
use lec_finality::QuorumCertificate;
use lec_net::frame::bucket_for_actions;
use lec_net::p2p::{P2PConfig, P2PNode};
use lec_net::wire::{
    decode_block_announce, decode_block_data, decode_error, decode_get_block, decode_get_finality,
    decode_inv, decode_stem_tx, decode_tx_batch, decode_tx_push, encode_ack, encode_block_announce,
    encode_block_data, encode_error, encode_get_block, encode_inv, encode_ping, encode_status,
    encode_stem_tx, encode_tx_batch, encode_tx_push, kinds, Channel, WireMessage, Wtxid64,
};
use lec_net::{Multiaddr, PeerId};
use lec_net::{NetError, RequestHandler};
use lec_pow::header::BlockHeader;
use lec_primitives::constants::EPOCH_BLOCKS;
use lec_state::stf::StateTx;
use std::sync::{Arc, Mutex};

const QC_MAGIC: &[u8; 8] = b"LECQC1\0\0";

/// Encode a QuorumCertificate canonically for `/lec/finality/v1`.
pub fn encode_qc(cert: &QuorumCertificate) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        8 + 1 + 4 + 1 + 8 + 32 * 3 + 8 + 32 * 2 + 2 + cert.signatures.len() * 65,
    );
    out.extend_from_slice(QC_MAGIC);
    out.push(cert.network_id);
    out.extend_from_slice(&cert.epoch.to_le_bytes());
    out.push(cert.round);
    out.extend_from_slice(&cert.checkpoint_height.to_le_bytes());
    out.extend_from_slice(&cert.checkpoint_hash);
    out.extend_from_slice(&cert.parent_finalized_hash);
    out.extend_from_slice(&cert.validator_set_root);
    out.extend_from_slice(&cert.signer_bitmap.to_le_bytes());
    out.extend_from_slice(&cert.vote_digest);
    out.extend_from_slice(&cert.aggregate_sig);
    out.extend_from_slice(&(cert.signatures.len() as u16).to_le_bytes());
    for s in &cert.signatures {
        out.push(s.validator_index);
        out.extend_from_slice(&s.sig);
    }
    out
}

/// Strict decode of a QuorumCertificate wire blob.
pub fn decode_qc(bytes: &[u8]) -> Result<QuorumCertificate, NetError> {
    if bytes.len() < 8 + 1 + 4 + 1 + 8 + 32 * 5 + 8 + 2 || &bytes[..8] != QC_MAGIC {
        return Err(NetError::InvalidInput("bad QC magic/length"));
    }
    let mut p = 8usize;
    let take = |p: &mut usize, n: usize| -> Result<&[u8], NetError> {
        if *p + n > bytes.len() {
            return Err(NetError::InvalidInput("truncated QC"));
        }
        let s = &bytes[*p..*p + n];
        *p += n;
        Ok(s)
    };
    let network_id = take(&mut p, 1)?[0];
    let epoch = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
    let round = take(&mut p, 1)?[0];
    let checkpoint_height = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
    let checkpoint_hash: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
    let parent_finalized_hash: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
    let validator_set_root: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
    let signer_bitmap = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
    let vote_digest: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
    let aggregate_sig: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
    let count = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
    if count > 64 || p + count * 65 != bytes.len() {
        return Err(NetError::InvalidInput("QC signature count/length mismatch"));
    }
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        let validator_index = take(&mut p, 1)?[0];
        let sig: [u8; 64] = take(&mut p, 64)?.try_into().unwrap();
        signatures.push(lec_finality::ValidatorSignature {
            validator_index,
            sig,
        });
    }
    Ok(QuorumCertificate {
        network_id,
        epoch,
        round,
        checkpoint_height,
        checkpoint_hash,
        parent_finalized_hash,
        validator_set_root,
        signer_bitmap,
        vote_digest,
        signatures,
        aggregate_sig,
    })
}

fn bucket_for_tx(tx: &StateTx) -> usize {
    bucket_for_actions(tx.action_slots).unwrap_or(lec_primitives::constants::FRAME_BUCKET_8_BYTES)
}

fn error_msg(e: &NodeError) -> WireMessage {
    WireMessage::new(kinds::ERROR, encode_error(e.code(), &e.to_string()))
}

fn net_error_msg(e: &NetError) -> WireMessage {
    WireMessage::new(kinds::ERROR, encode_error(e.code(), &e.to_string()))
}

fn remote_error(msg: &WireMessage) -> Result<(), NetError> {
    if msg.kind == kinds::ERROR {
        let (code, text) =
            decode_error(&msg.payload).unwrap_or(("E-0702".into(), "remote error".into()));
        return Err(NetError::Transport(format!("{code}: {text}")));
    }
    Ok(())
}

/// Adapter around `lec_net::P2PNode` that serves node data and applies inbound messages.
pub struct NodeNetwork {
    pub p2p: P2PNode,
    node: Arc<Mutex<Node>>,
}

impl NodeNetwork {
    pub fn start(node: Arc<Mutex<Node>>, config: P2PConfig) -> Result<Self, NetError> {
        let node_for_handler = node.clone();
        let handler: RequestHandler = Arc::new(move |peer, channel, msg| {
            handle_inbound(&node_for_handler, peer, channel, msg)
        });
        let p2p = P2PNode::start(config, handler)?;
        Ok(NodeNetwork { p2p, node })
    }

    pub fn local_peer_id(&self) -> PeerId {
        self.p2p.local_peer_id
    }

    pub fn listen_addr(&self) -> &Multiaddr {
        self.p2p.listen_addr()
    }

    pub fn dial(&self, peer: PeerId, addr: Multiaddr) -> Result<(), NetError> {
        self.p2p.dial(peer, addr)
    }

    /// Pull a block from a peer over `/lec/block/v1`, validate and submit it to the node.
    pub fn request_and_submit_block(
        &self,
        peer: PeerId,
        height: u64,
    ) -> Result<SubmitResult, NetError> {
        let resp = self.p2p.request(
            peer,
            Channel::Block,
            WireMessage::new(kinds::GET_BLOCK, encode_get_block(height)),
        )?;
        remote_error(&resp)?;
        if resp.kind != kinds::BLOCK_DATA {
            return Err(NetError::InvalidInput("expected BLOCK_DATA"));
        }
        let (h, header_bytes, body_bytes) = decode_block_data(&resp.payload)?;
        if h != height {
            return Err(NetError::InvalidInput("block height mismatch"));
        }
        let header = BlockHeader::from_bytes(&header_bytes)
            .map_err(|_| NetError::InvalidInput("invalid block header"))?;
        let txs = crate::tx_codec::decode_txs(&body_bytes)
            .map_err(|_| NetError::InvalidInput("invalid block body"))?;
        let mut guard = self
            .node
            .lock()
            .map_err(|_| NetError::Transport("node lock poisoned".into()))?;
        guard
            .submit_block(&header, txs)
            .map_err(|e| NetError::Transport(format!("{}: {}", e.code(), e)))
    }

    /// Announce a block via `/lec/block/v1`; the peer replies ACK (known) or GET_BLOCK.
    pub fn announce_block(
        &self,
        peer: PeerId,
        height: u64,
        hash: [u8; 32],
        prev_hash: [u8; 32],
    ) -> Result<bool, NetError> {
        let resp = self.p2p.request(
            peer,
            Channel::Block,
            WireMessage::new(
                kinds::BLOCK_ANNOUNCE,
                encode_block_announce(height, hash, prev_hash),
            ),
        )?;
        remote_error(&resp)?;
        if resp.kind == kinds::GET_BLOCK {
            // Peer asked for the full block: push BLOCK_DATA to it (which validates and
            // submits it), rather than pulling from the peer.
            let guard = self
                .node
                .lock()
                .map_err(|_| NetError::Transport("node lock poisoned".into()))?;
            let block = guard
                .storage
                .block_by_height(height)
                .ok_or(NetError::InvalidInput("local block not found"))?;
            let payload = encode_block_data(height, &block.header_bytes, &block.body_bytes)?;
            drop(guard);
            let pushed = self.p2p.request(
                peer,
                Channel::Block,
                WireMessage::new(kinds::BLOCK_DATA, payload),
            )?;
            remote_error(&pushed)?;
            return Ok(pushed.kind == kinds::ACK && pushed.payload == vec![1]);
        }
        Ok(resp.kind == kinds::ACK && resp.payload == vec![0])
    }

    /// Push a public fluffed transaction over `/lec/tx/v1` (bucket-framed).
    pub fn push_public_tx(&self, peer: PeerId, tx: &StateTx) -> Result<(), NetError> {
        let bytes = encode_tx(tx);
        let key = Wtxid64::from_tx_bytes(tx.txid, &bytes);
        let payload = encode_tx_push(key, &bytes)?;
        let resp = self.p2p.request(
            peer,
            Channel::Tx,
            WireMessage::new(kinds::TX_PUSH, payload).with_bucket(bucket_for_tx(tx)),
        )?;
        remote_error(&resp)?;
        if resp.kind != kinds::ACK && resp.kind != kinds::TX_INV {
            return Err(NetError::InvalidInput("tx channel: unexpected response"));
        }
        Ok(())
    }

    /// Announce wtxid inventory over `/lec/tx/v1`; returns missing keys returned by peer.
    pub fn announce_tx_inventory(
        &self,
        peer: PeerId,
        keys: &[Wtxid64],
        bucket: usize,
    ) -> Result<Vec<Wtxid64>, NetError> {
        let resp = self.p2p.request(
            peer,
            Channel::Tx,
            WireMessage::new(kinds::TX_INV, encode_inv(keys)?).with_bucket(bucket),
        )?;
        remote_error(&resp)?;
        if resp.kind == kinds::TX_GETDATA {
            decode_inv(&resp.payload)
        } else {
            Ok(Vec::new())
        }
    }

    /// Send a Dandelion StemTx on `/lec/dandelion/v1` (private; bucket-framed).
    pub fn send_stem_tx(
        &self,
        peer: PeerId,
        tx: &StateTx,
        stem_epoch: u64,
        hop_count: u8,
        embargo_deadline: u64,
    ) -> Result<(), NetError> {
        let bytes = encode_tx(tx);
        let payload = encode_stem_tx(&bytes, stem_epoch, hop_count, embargo_deadline);
        let resp = self.p2p.request(
            peer,
            Channel::Dandelion,
            WireMessage::new(kinds::STEM_TX, payload).with_bucket(bucket_for_tx(tx)),
        )?;
        remote_error(&resp)?;
        Ok(())
    }

    /// Send FluffTx on `/lec/dandelion/v1` after embargo.
    pub fn send_fluff_tx(&self, peer: PeerId, tx: &StateTx) -> Result<(), NetError> {
        let bytes = encode_tx(tx);
        let key = Wtxid64::from_tx_bytes(tx.txid, &bytes);
        let resp = self.p2p.request(
            peer,
            Channel::Dandelion,
            WireMessage::new(kinds::FLUFF_TX, encode_tx_push(key, &bytes)?)
                .with_bucket(bucket_for_tx(tx)),
        )?;
        remote_error(&resp)?;
        Ok(())
    }

    /// Send a finality certificate on `/lec/finality/v1`.
    pub fn send_finality_cert(
        &self,
        peer: PeerId,
        cert: &QuorumCertificate,
    ) -> Result<bool, NetError> {
        let resp = self.p2p.request(
            peer,
            Channel::Finality,
            WireMessage::new(kinds::FINALITY_CERT, encode_qc(cert)),
        )?;
        remote_error(&resp)?;
        Ok(resp.kind == kinds::ACK && resp.payload == vec![1])
    }

    /// Submit an encrypted DEX/Intent envelope on `/lec/encmempool/v1` (bucket exact).
    pub fn submit_encrypted(
        &self,
        peer: PeerId,
        envelope: &crate::mempool::EncryptedEnvelope,
    ) -> Result<[u8; 32], NetError> {
        let resp = self.p2p.request(
            peer,
            Channel::EncMempool,
            WireMessage::new(kinds::ENC_SUBMIT, envelope.encode())
                .with_bucket(envelope.bucket as usize),
        )?;
        remote_error(&resp)?;
        if resp.kind != kinds::ENC_ACK || resp.payload.len() != 32 {
            return Err(NetError::InvalidInput("encmempool unexpected ack"));
        }
        let mut c = [0u8; 32];
        c.copy_from_slice(&resp.payload);
        Ok(c)
    }

    /// Push a keyper share on `/lec/encmempool/v1`.
    pub fn send_enc_share(
        &self,
        peer: PeerId,
        commitment: [u8; 32],
        keyper_index: u8,
        share: [u8; 32],
    ) -> Result<bool, NetError> {
        let mut payload = Vec::with_capacity(65);
        payload.extend_from_slice(&commitment);
        payload.push(keyper_index);
        payload.extend_from_slice(&share);
        let resp = self.p2p.request(
            peer,
            Channel::EncMempool,
            WireMessage::new(kinds::ENC_SHARE, payload).with_bucket(16_384),
        )?;
        remote_error(&resp)?;
        Ok(resp.kind == kinds::ENC_ACK && resp.payload == vec![1])
    }
}

/// Pure inbound handler used by the P2P node thread.
pub fn handle_inbound(
    node: &Arc<Mutex<Node>>,
    _peer: PeerId,
    channel: Channel,
    msg: WireMessage,
) -> WireMessage {
    let Ok(mut n) = node.lock() else {
        return WireMessage::new(kinds::ERROR, encode_error("E-0905", "node lock poisoned"));
    };
    let now = now_unix();
    match channel {
        Channel::Peer => match msg.kind {
            kinds::PING => WireMessage::new(kinds::PONG, encode_ping()),
            kinds::STATUS => {
                let tip = n.storage.tip_block().map(|b| b.height).unwrap_or(0);
                let hash = n.storage.tip_block().map(|b| b.hash).unwrap_or([0; 32]);
                let fin = n.storage.finalized_height();
                WireMessage::new(kinds::STATUS, encode_status(tip, hash, fin))
            }
            _ => WireMessage::new(kinds::ACK, encode_ack(0)),
        },
        Channel::Tx => match msg.kind {
            kinds::TX_INV => {
                let Ok(keys) = decode_inv(&msg.payload) else {
                    return net_error_msg(&NetError::InvalidInput("bad inv"));
                };
                let missing: Vec<Wtxid64> = keys.into_iter().filter(|k| !tx_known(&n, k)).collect();
                match encode_inv(&missing) {
                    Ok(p) => WireMessage::new(kinds::TX_GETDATA, p)
                        .with_bucket(msg.bucket_hint.unwrap_or(16_384)),
                    Err(e) => net_error_msg(&e),
                }
            }
            kinds::TX_GETDATA => {
                let Ok(keys) = decode_inv(&msg.payload) else {
                    return net_error_msg(&NetError::InvalidInput("bad getdata"));
                };
                let mut items = Vec::new();
                for key in keys {
                    if let Some(tx) = n.mempool.iter().find(|tx| {
                        let b = encode_tx(tx);
                        Wtxid64::from_tx_bytes(tx.txid, &b) == key
                    }) {
                        items.push((key, encode_tx(tx)));
                    }
                }
                match encode_tx_batch(&items) {
                    Ok(p) => WireMessage::new(kinds::TX_BATCH, p)
                        .with_bucket(msg.bucket_hint.unwrap_or(16_384)),
                    Err(e) => net_error_msg(&e),
                }
            }
            kinds::TX_PUSH => {
                let Ok((key, bytes)) = decode_tx_push(&msg.payload) else {
                    return net_error_msg(&NetError::InvalidInput("bad tx push"));
                };
                let Ok(tx) = decode_tx(&bytes) else {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0201", "invalid tx payload"),
                    );
                };
                if Wtxid64::from_tx_bytes(tx.txid, &bytes) != key {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0201", "wtxid mismatch"),
                    );
                }
                match n.send_raw_transaction(tx) {
                    Ok(_) => WireMessage::new(kinds::ACK, encode_ack(1)),
                    Err(e) => error_msg(&e),
                }
            }
            kinds::TX_BATCH => WireMessage::new(kinds::ACK, encode_ack(1)),
            _ => error_msg(&NodeError::InvalidRequest("unsupported tx channel message")),
        },
        Channel::Block => match msg.kind {
            kinds::GET_BLOCK => {
                let Ok(height) = decode_get_block(&msg.payload) else {
                    return net_error_msg(&NetError::InvalidInput("bad getblock"));
                };
                let Some(block) = n.storage.block_by_height(height) else {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0903", "block not found"),
                    );
                };
                match encode_block_data(height, &block.header_bytes, &block.body_bytes) {
                    Ok(p) => WireMessage::new(kinds::BLOCK_DATA, p),
                    Err(e) => net_error_msg(&e),
                }
            }
            kinds::BLOCK_ANNOUNCE => {
                let Ok((height, hash, _prev)) = decode_block_announce(&msg.payload) else {
                    return net_error_msg(&NetError::InvalidInput("bad announce"));
                };
                if let Some(block) = n.storage.block_by_height(height) {
                    if block.hash == hash {
                        return WireMessage::new(kinds::ACK, encode_ack(0));
                    }
                }
                // Unknown orphan/next block: ask sender for the full block.
                WireMessage::new(kinds::GET_BLOCK, encode_get_block(height))
            }
            kinds::BLOCK_DATA => {
                let Ok((height, header_bytes, body_bytes)) = decode_block_data(&msg.payload) else {
                    return net_error_msg(&NetError::InvalidInput("bad block data"));
                };
                let Ok(header) = BlockHeader::from_bytes(&header_bytes) else {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0606", "invalid block header"),
                    );
                };
                if header.height != height {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0606", "block height mismatch"),
                    );
                }
                let Ok(txs) = crate::tx_codec::decode_txs(&body_bytes) else {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0201", "invalid block body"),
                    );
                };
                match n.submit_block(&header, txs) {
                    Ok(_) => WireMessage::new(kinds::ACK, encode_ack(1)),
                    Err(e) => error_msg(&e),
                }
            }
            _ => error_msg(&NodeError::InvalidRequest(
                "unsupported block channel message",
            )),
        },
        Channel::Finality => match msg.kind {
            kinds::FINALITY_CERT => {
                let Ok(cert) = decode_qc(&msg.payload) else {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0702", "invalid QC encoding"),
                    );
                };
                match n.finalize_with_certificate(&cert) {
                    Ok(advanced) => {
                        WireMessage::new(kinds::ACK, encode_ack(if advanced { 1 } else { 0 }))
                    }
                    Err(e) => error_msg(&e),
                }
            }
            kinds::GET_FINALITY => {
                let Ok(epoch) = decode_get_finality(&msg.payload) else {
                    return net_error_msg(&NetError::InvalidInput("bad getfinality"));
                };
                match n.finality.certificates.get(&epoch) {
                    Some(cert) => WireMessage::new(kinds::FINALITY_DATA, encode_qc(cert)),
                    None => WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0903", "finality certificate not found"),
                    ),
                }
            }
            _ => error_msg(&NodeError::InvalidRequest(
                "unsupported finality channel message",
            )),
        },
        Channel::EncMempool => match msg.kind {
            kinds::ENC_SUBMIT => {
                let Ok(env) = crate::mempool::EncryptedEnvelope::decode(&msg.payload) else {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0201", "invalid encrypted envelope"),
                    );
                };
                let current_epoch = (n.state.tip_height / EPOCH_BLOCKS) as u32;
                match n.submit_encrypted_envelope(env, current_epoch) {
                    Ok(c) => WireMessage::new(kinds::ENC_ACK, c.to_vec())
                        .with_bucket(msg.bucket_hint.unwrap_or(16_384)),
                    Err(e) => error_msg(&e),
                }
            }
            kinds::ENC_SHARE => {
                if msg.payload.len() != 65 {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0201", "bad share length"),
                    );
                }
                let commitment: [u8; 32] = msg.payload[..32].try_into().unwrap();
                let keyper = msg.payload[32];
                let share: [u8; 32] = msg.payload[33..].try_into().unwrap();
                match n.encrypted_mempool.record_share(&commitment, keyper, share) {
                    Ok(ready) => {
                        WireMessage::new(kinds::ENC_ACK, encode_ack(if ready { 1 } else { 0 }))
                            .with_bucket(msg.bucket_hint.unwrap_or(16_384))
                    }
                    Err(e) => error_msg(&NodeError::Mempool(e)),
                }
            }
            _ => error_msg(&NodeError::InvalidRequest("unsupported encmempool message")),
        },
        Channel::Dandelion => match msg.kind {
            kinds::STEM_TX => {
                let Ok((bytes, stem_epoch, hop, deadline)) = decode_stem_tx(&msg.payload) else {
                    return net_error_msg(&NetError::InvalidInput("bad stem tx"));
                };
                let Ok(tx) = decode_tx(&bytes) else {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0201", "invalid stem tx bytes"),
                    );
                };
                match n.receive_stem_transaction(tx, stem_epoch, hop, deadline, now) {
                    Ok(_) => WireMessage::new(kinds::STEM_ACK, encode_ack(1))
                        .with_bucket(msg.bucket_hint.unwrap_or(16_384)),
                    Err(e) => error_msg(&e),
                }
            }
            kinds::FLUFF_TX => {
                let Ok((key, bytes)) = decode_tx_push(&msg.payload) else {
                    return net_error_msg(&NetError::InvalidInput("bad fluff tx"));
                };
                let Ok(tx) = decode_tx(&bytes) else {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0201", "invalid fluff tx bytes"),
                    );
                };
                if Wtxid64::from_tx_bytes(tx.txid, &bytes) != key {
                    return WireMessage::new(
                        kinds::ERROR,
                        encode_error("E-0201", "fluff wtxid mismatch"),
                    );
                }
                match n.send_raw_transaction(tx) {
                    Ok(_) => WireMessage::new(kinds::ACK, encode_ack(1)),
                    Err(e) => error_msg(&e),
                }
            }
            _ => error_msg(&NodeError::InvalidRequest("unsupported dandelion message")),
        },
    }
}

fn tx_known(node: &Node, key: &Wtxid64) -> bool {
    if node.storage.has_txid(&key.txid()) {
        return true;
    }
    if node.stempool.contains(key) {
        return true;
    }
    node.mempool.iter().any(|tx| {
        let b = encode_tx(tx);
        Wtxid64::from_tx_bytes(tx.txid, &b) == *key
    })
}

// Keep `decode_block_data` / `decode_tx_batch` referenced for completeness checks.
#[allow(dead_code)]
fn _unused_codec_refs(p: &[u8]) -> Result<(), NetError> {
    let _ = decode_block_data(p)?;
    let _ = decode_tx_batch(p)?;
    Ok(())
}
