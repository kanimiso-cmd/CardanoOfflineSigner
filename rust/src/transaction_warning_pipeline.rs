use cardano_serialization_lib::Bip32PublicKey;

use crate::transaction_review_presentation::prepare_transaction_review;
use crate::transaction_review_warnings::collect_review_warnings;
use crate::transaction_warning_descriptor::prepare_warning_descriptors;
use crate::transaction_warning_ffi_data::{WarningFfiData, prepare_warning_ffi_data};

// Transaction CBORからFFI警告データまでを一括生成する。
// Account XPubは呼び出し元から与えられるため、
// この関数単体ではSigner自身の鍵との一致を保証しない。
pub fn prepare_transaction_warning_data(
    tx_bytes: &[u8],
    utxo_cbor: &[u8],
    account_xpub: &Bip32PublicKey,
    account_index: u32,
) -> Result<Vec<WarningFfiData>, &'static str> {
    let review = prepare_transaction_review(tx_bytes, utxo_cbor, account_xpub, account_index)?;

    let warnings = collect_review_warnings(&review);
    let descriptors = prepare_warning_descriptors(&warnings);

    prepare_warning_ffi_data(&descriptors)
}
