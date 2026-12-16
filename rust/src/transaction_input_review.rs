use cardano_serialization_lib::{Bip32PublicKey, FixedTransaction};

use crate::eternl_utxo_cbor::parse_eternl_utxos;
use crate::input_utxo_reference::{ReportedUtxoReference, validate_input_utxo_references};
use crate::transaction_body_fields::validate_transaction_inputs;
use crate::utxo_keypath_match::{KeypathAddressMatch, verify_utxo_keypath_address};

// STEP 15-I-18
// 実Transactionとウォレット申告UTXOの統合レビュー。
// チェーン上の真正性・署名可否は判定しない。

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionInputReview {
    pub input_index: usize,
    pub reference: ReportedUtxoReference,
    pub reported_lovelace: u64,
    pub keypath_match: KeypathAddressMatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionInputReviewResult {
    pub inputs: Vec<TransactionInputReview>,
    pub reported_total_lovelace: u64,
}

pub fn review_transaction_inputs(
    tx_bytes: &[u8],
    utxo_cbor: &[u8],
    account_xpub: &Bip32PublicKey,
    account_index: u32,
) -> Result<TransactionInputReviewResult, &'static str> {
    // Transaction解析
    let tx =
        FixedTransaction::from_bytes(tx_bytes.to_vec()).map_err(|_| "Invalid Transaction CBOR")?;

    // 既存のRaw/CSL Input検証
    let inputs = validate_transaction_inputs(tx_bytes, &tx)?;

    // ウォレット申告UTXOを解析
    let utxos = parse_eternl_utxos(utxo_cbor)?;

    let references: Vec<ReportedUtxoReference> = utxos
        .iter()
        .map(|utxo| ReportedUtxoReference {
            tx_id: utxo.tx_id,
            output_index: utxo.output_index,
        })
        .collect();

    // InputとUTXOの参照が完全一致することを確認
    validate_input_utxo_references(&inputs, &references)?;

    let mut reports = Vec::with_capacity(inputs.len());
    let mut total = 0u64;

    for (index, input) in inputs.iter().enumerate() {
        // Transaction Inputの順序に対応させる
        let utxo = utxos
            .iter()
            .find(|utxo| utxo.tx_id == input.tx_id && utxo.output_index == input.output_index)
            .ok_or("UTXO not found")?;

        // 申告金額の合計
        total = total
            .checked_add(utxo.lovelace)
            .ok_or("Reported Input total overflow")?;

        // 申告パスとアドレスをAccount XPubで照合
        let keypath_match = verify_utxo_keypath_address(utxo, account_xpub, account_index)?;

        reports.push(TransactionInputReview {
            input_index: index,
            reference: ReportedUtxoReference {
                tx_id: input.tx_id,
                output_index: input.output_index,
            },
            reported_lovelace: utxo.lovelace,
            keypath_match,
        });
    }

    Ok(TransactionInputReviewResult {
        inputs: reports,
        reported_total_lovelace: total,
    })
}
