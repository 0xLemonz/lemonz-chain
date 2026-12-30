//! Canonical node tx-summary codec for block bodies / `sendrawtransaction`.
//!
//! Blocks in Phase B carry `lec_state::StateTx` summaries (proof verification happens in
//! the surrounding verifier/wallet layer); this codec fixes a strict binary format so
//! RPC clients, miners and storage replay agree byte-for-byte. Trailing bytes, bad
//! variants or over-limit counts are rejected (`E-0201`).

use crate::error::NodeError;
use lec_primitives::constants::MAX_ACTION_SLOTS;
use lec_state::anchor::AnchorRef;
use lec_state::stf::{StateAction, StateTx, STATE_ACTION_CIPHERTEXT_PREFIX_MAX};

const TX_MAGIC: &[u8; 7] = b"LECSTX1";
const BODY_MAGIC: &[u8; 7] = b"LECSTB1";

/// Encode one `StateTx`.
pub fn encode_tx(tx: &StateTx) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(120 + tx.nullifiers.len() * 32 + tx.note_commitments.len() * 32);
    out.extend_from_slice(TX_MAGIC);
    out.extend_from_slice(&tx.txid);
    out.extend_from_slice(&tx.fee_lem.to_le_bytes());
    out.extend_from_slice(&tx.expiry_height.to_le_bytes());
    out.extend_from_slice(&tx.action_slots.to_le_bytes());
    out.extend_from_slice(&tx.transparent_inputs.to_le_bytes());
    out.extend_from_slice(&tx.transparent_outputs.to_le_bytes());
    match &tx.anchor {
        Some(a) => {
            out.push(1);
            out.extend_from_slice(&a.to_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(tx.nullifiers.len() as u16).to_le_bytes());
    for nf in &tx.nullifiers {
        out.extend_from_slice(nf);
    }
    out.extend_from_slice(&(tx.note_commitments.len() as u16).to_le_bytes());
    for cm in &tx.note_commitments {
        out.extend_from_slice(cm);
    }
    out.extend_from_slice(&(tx.actions.len() as u16).to_le_bytes());
    for a in &tx.actions {
        out.extend_from_slice(&a.cmx);
        out.extend_from_slice(&a.nullifier);
        out.extend_from_slice(&a.ephemeral_key);
        out.push(a.view_tag);
        out.extend_from_slice(&(a.enc_ciphertext_prefix.len() as u16).to_le_bytes());
        out.extend_from_slice(&a.enc_ciphertext_prefix);
    }
    out.extend_from_slice(&tx.transparent_in.to_le_bytes());
    out.extend_from_slice(&tx.transparent_out.to_le_bytes());
    out.extend_from_slice(&tx.shielded_in.to_le_bytes());
    out.extend_from_slice(&tx.shielded_out.to_le_bytes());
    out.extend_from_slice(&tx.value_balance.to_le_bytes());
    out
}

/// Strict decode one `StateTx`.
pub fn decode_tx(bytes: &[u8]) -> Result<StateTx, NodeError> {
    let mut p = 0usize;
    let take = |p: &mut usize, n: usize| -> Result<&[u8], NodeError> {
        if *p + n > bytes.len() {
            return Err(NodeError::InvalidRequest("truncated tx bytes"));
        }
        let s = &bytes[*p..*p + n];
        *p += n;
        Ok(s)
    };
    if take(&mut p, 7)? != TX_MAGIC {
        return Err(NodeError::InvalidRequest("bad tx magic"));
    }
    let txid: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
    let fee_lem = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
    let expiry_height = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
    let action_slots = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
    let transparent_inputs = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
    let transparent_outputs = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
    if action_slots as usize > MAX_ACTION_SLOTS {
        return Err(NodeError::InvalidRequest("action_slots > 8"));
    }
    let anchor = match take(&mut p, 1)?[0] {
        0 => None,
        1 => Some(
            AnchorRef::from_bytes(take(&mut p, 48)?)
                .map_err(|_| NodeError::InvalidRequest("bad anchor"))?,
        ),
        _ => return Err(NodeError::InvalidRequest("non-canonical anchor flag")),
    };
    let nf_count = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
    if nf_count > MAX_ACTION_SLOTS {
        return Err(NodeError::InvalidRequest("too many nullifiers"));
    }
    let mut nullifiers = Vec::with_capacity(nf_count);
    for _ in 0..nf_count {
        nullifiers.push(take(&mut p, 32)?.try_into().unwrap());
    }
    let cm_count = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
    if cm_count > MAX_ACTION_SLOTS {
        return Err(NodeError::InvalidRequest("too many note commitments"));
    }
    let mut note_commitments = Vec::with_capacity(cm_count);
    for _ in 0..cm_count {
        note_commitments.push(take(&mut p, 32)?.try_into().unwrap());
    }
    let action_count = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
    if action_count > MAX_ACTION_SLOTS {
        return Err(NodeError::InvalidRequest("too many compact actions"));
    }
    let mut actions = Vec::with_capacity(action_count);
    for _ in 0..action_count {
        let cmx: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        let nullifier: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        let ephemeral_key: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        let view_tag = take(&mut p, 1)?[0];
        let prefix_len = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
        if prefix_len > STATE_ACTION_CIPHERTEXT_PREFIX_MAX {
            return Err(NodeError::InvalidRequest(
                "action ciphertext prefix too long",
            ));
        }
        let prefix = take(&mut p, prefix_len)?.to_vec();
        actions.push(StateAction {
            cmx,
            nullifier,
            ephemeral_key,
            view_tag,
            enc_ciphertext_prefix: prefix,
        });
    }
    let transparent_in = u128::from_le_bytes(take(&mut p, 16)?.try_into().unwrap());
    let transparent_out = u128::from_le_bytes(take(&mut p, 16)?.try_into().unwrap());
    let shielded_in = u128::from_le_bytes(take(&mut p, 16)?.try_into().unwrap());
    let shielded_out = u128::from_le_bytes(take(&mut p, 16)?.try_into().unwrap());
    let value_balance = i64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
    if p != bytes.len() {
        return Err(NodeError::InvalidRequest("trailing tx bytes"));
    }
    if transparent_inputs as usize > 16 || transparent_outputs as usize > 16 {
        return Err(NodeError::InvalidRequest("transparent caps exceeded"));
    }
    Ok(StateTx {
        txid,
        fee_lem,
        expiry_height,
        action_slots,
        transparent_inputs,
        transparent_outputs,
        anchor,
        nullifiers,
        note_commitments,
        transparent_in,
        transparent_out,
        shielded_in,
        shielded_out,
        value_balance,
        actions,
    })
}

/// Encode a block body as `count || len-prefixed tx encodings`.
pub fn encode_txs(txs: &[StateTx]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(BODY_MAGIC);
    out.extend_from_slice(&(txs.len() as u32).to_le_bytes());
    for tx in txs {
        let b = encode_tx(tx);
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(&b);
    }
    out
}

/// Strict decode a block body.
pub fn decode_txs(bytes: &[u8]) -> Result<Vec<StateTx>, NodeError> {
    if bytes.len() < 11 || &bytes[..7] != BODY_MAGIC {
        return Err(NodeError::InvalidRequest("bad block body magic"));
    }
    let count = u32::from_le_bytes(bytes[7..11].try_into().unwrap()) as usize;
    if count > lec_primitives::constants::MAX_BLOCK_ACTIONS {
        return Err(NodeError::InvalidRequest("too many txs in block body"));
    }
    let mut p = 11usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if p + 4 > bytes.len() {
            return Err(NodeError::InvalidRequest("truncated body tx length"));
        }
        let len = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap()) as usize;
        p += 4;
        if p + len > bytes.len() {
            return Err(NodeError::InvalidRequest("truncated body tx bytes"));
        }
        out.push(decode_tx(&bytes[p..p + len])?);
        p += len;
    }
    if p != bytes.len() {
        return Err(NodeError::InvalidRequest("trailing block body bytes"));
    }
    Ok(out)
}

/// Hex convenience.
pub fn encode_tx_hex(tx: &StateTx) -> String {
    hex::encode(encode_tx(tx))
}

/// Hex strict decode.
pub fn decode_tx_hex(s: &str) -> Result<StateTx, NodeError> {
    let bytes = hex::decode(s).map_err(|_| NodeError::InvalidRequest("invalid hex"))?;
    decode_tx(&bytes)
}
