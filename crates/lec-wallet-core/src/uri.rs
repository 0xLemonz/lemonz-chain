//! ZIP-321 (`lec-uri`) handling for the wallet: strict parse + canonical build with
//! actionable errors (transparent `tu` + memo is rejected with `E-0103`, unknown
//! parameters `E-0105`, etc.).

use crate::error::WalletError;
use lec_primitives::address::Address;
use lec_primitives::constants::Network;
use lec_primitives::uri::{format_amount_lem, LecUri, UriError};

/// Parse a strict `lemonz:` ZIP-321 URI. Returns the rich `UriError` so the UI can map
/// each failure to an actionable message.
pub fn parse_zip321(uri: &str, network: Network) -> Result<LecUri, UriError> {
    LecUri::parse(uri, network)
}

/// Parse and convert to a wallet error (stable `E-xxxx` code).
pub fn parse_zip321_wallet(uri: &str, network: Network) -> Result<LecUri, WalletError> {
    LecUri::parse(uri, network).map_err(map_uri_error)
}

/// Build a canonical `lemonz:` URI from parsed parts.
pub fn build_zip321(
    address: &Address,
    amount_lem: Option<u64>,
    memo: Option<&[u8]>,
    message: Option<&str>,
) -> Result<String, WalletError> {
    if let (Some(m), true) = (memo, address.is_transparent()) {
        let _ = m;
        return Err(WalletError::InvalidUri(
            "memo is not allowed on a transparent tu… address (E-0103)",
        ));
    }
    if let Some(0) = amount_lem {
        return Err(WalletError::InvalidAmount("amount must be > 0"));
    }
    let uri = LecUri {
        address: address.clone(),
        amount_lem,
        memo: memo.map(|m| m.to_vec()),
        message: message.map(|s| s.to_string()),
        required: Vec::new(),
    };
    uri.to_uri().map_err(map_uri_error)
}

/// Map a `UriError` to the wallet taxonomy.
pub fn map_uri_error(e: UriError) -> WalletError {
    match e {
        UriError::Address(a) => WalletError::InvalidAddress(match a {
            lec_primitives::address::AddressError::WrongNetwork => {
                "URI address is for a different network"
            }
            lec_primitives::address::AddressError::InvalidChecksum => {
                "URI address checksum failed — a character was mistyped"
            }
            _ => "URI contains an invalid address",
        }),
        UriError::MemoOnTransparent => {
            WalletError::InvalidUri("memo is not allowed on a transparent tu… address (E-0103)")
        }
        UriError::InvalidMemo(_) => WalletError::InvalidUri(
            "URI memo is not valid unpadded base64url or is too large (E-0104)",
        ),
        UriError::UnknownParameter(_) => {
            WalletError::InvalidUri("URI contains an unknown or unexecutable parameter (E-0105)")
        }
        UriError::InvalidAmount(_) => WalletError::InvalidUri(
            "URI amount is invalid — use plain digits with at most 8 decimals (E-0106)",
        ),
        UriError::InvalidMessage(_) => {
            WalletError::InvalidUri("URI message is not valid UTF-8 or is too long (E-0106)")
        }
        UriError::Malformed(_) => WalletError::InvalidUri(
            "URI is malformed — it must start with lemonz: and fit in 4 KiB (E-0107)",
        ),
    }
}

/// Actionable explanation for a `UriError` (used by the wallet Send screen).
pub fn uri_error_action(e: &UriError) -> &'static str {
    match e {
        UriError::Address(a) => match a {
            lec_primitives::address::AddressError::WrongNetwork => {
                "Switch to the network in the address (e.g. zut… testnet) or paste a mainnet zu… address."
            }
            _ => "Re-copy the address from the sender; do not edit characters by hand.",
        },
        UriError::MemoOnTransparent => {
            "Transparent tu… addresses cannot carry a memo. Ask the recipient for a shielded zu… address."
        }
        UriError::InvalidMemo(_) => "Memo must be unpadded base64url and at most 1,024 bytes.",
        UriError::UnknownParameter(_) => {
            "This URI asks for a parameter this wallet does not support; do not pay it."
        }
        UriError::InvalidAmount(_) => "Enter the amount as digits like 1.25 (no +, comma, or exponent).",
        UriError::InvalidMessage(_) => "Shorten the message (max 256 bytes UTF-8).",
        UriError::Malformed(_) => "The QR/URI is damaged; ask the sender to share the address again.",
    }
}

/// Display helper for an amount in LEC with canonical trimming.
pub fn format_lec(amount_lem: u64) -> String {
    format!("{} LEC", format_amount_lem(amount_lem))
}
