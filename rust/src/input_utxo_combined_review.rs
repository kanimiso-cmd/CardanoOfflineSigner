use cardano_serialization_lib::Bip32PublicKey;

use crate::address_ownership::AddressOwnership;
use crate::input_utxo_amount_review::{ReportedUtxoAmount, review_input_utxo_amounts};
use crate::input_utxo_ownership::{ReportedUtxo, classify_reported_input_utxos};
use crate::input_utxo_reference::ReportedUtxoReference;
use crate::transaction_body_fields::RawTransactionInput;

// STEP 15-I-8
// 同一UTXOデータを使って所有権候補と金額を検証。
// ウォレット申告情報の真正性は保証しない。

#[derive(Debug, Clone)]
pub struct ReportedInputUtxo {
    pub reference: ReportedUtxoReference,
    pub address: Vec<u8>,
    pub amount: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombinedInputReport {
    pub input_index: usize,
    pub ownership: AddressOwnership,
    pub lovelace: u64,
}

pub fn review_reported_input_utxos(
    inputs: &[RawTransactionInput],
    utxos: &[ReportedInputUtxo],
    account_xpub: &Bip32PublicKey,
) -> Result<(Vec<CombinedInputReport>, u64), &'static str> {
    // 申告UTXOから所有権照合用データを生成
    let ownership_utxos: Vec<ReportedUtxo> = utxos
        .iter()
        .map(|utxo| ReportedUtxo {
            reference: utxo.reference.clone(),
            address: utxo.address.clone(),
        })
        .collect();

    // 同じ申告UTXOから金額照合用データを生成
    let amount_utxos: Vec<ReportedUtxoAmount> = utxos
        .iter()
        .map(|utxo| ReportedUtxoAmount {
            reference: utxo.reference.clone(),
            amount: utxo.amount.clone(),
        })
        .collect();

    let ownership_reports = classify_reported_input_utxos(inputs, &ownership_utxos, account_xpub)?;

    let (amount_reports, total) = review_input_utxo_amounts(inputs, &amount_utxos)?;

    if ownership_reports.len() != amount_reports.len() {
        return Err("Input report count mismatch");
    }

    let mut combined = Vec::with_capacity(inputs.len());

    for (ownership, amount) in ownership_reports.iter().zip(amount_reports.iter()) {
        if ownership.input_index != amount.input_index {
            return Err("Input report index mismatch");
        }

        combined.push(CombinedInputReport {
            input_index: ownership.input_index,
            ownership: ownership.ownership.clone(),
            lovelace: amount.lovelace,
        });
    }

    Ok((combined, total))
}
