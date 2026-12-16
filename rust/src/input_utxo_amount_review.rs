use crate::input_utxo_reference::{ReportedUtxoReference, validate_input_utxo_references};
use crate::reported_utxo_amount::parse_reported_lovelace;
use crate::transaction_body_fields::RawTransactionInput;

// STEP 15-I-7
// 申告UTXOの参照と金額を対応付ける。
// 金額の真正性や所有権は保証しない。

#[derive(Debug, Clone)]
pub struct ReportedUtxoAmount {
    pub reference: ReportedUtxoReference,
    pub amount: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputAmountReport {
    pub input_index: usize,
    pub lovelace: u64,
}

pub fn review_input_utxo_amounts(
    inputs: &[RawTransactionInput],
    utxos: &[ReportedUtxoAmount],
) -> Result<(Vec<InputAmountReport>, u64), &'static str> {
    // 既存の参照一致検証を再利用
    let references: Vec<ReportedUtxoReference> =
        utxos.iter().map(|utxo| utxo.reference.clone()).collect();

    validate_input_utxo_references(inputs, &references)?;

    let mut reports = Vec::with_capacity(inputs.len());
    let mut total = 0u64;

    for (index, input) in inputs.iter().enumerate() {
        let utxo = utxos
            .iter()
            .find(|utxo| {
                utxo.reference.tx_id == input.tx_id
                    && utxo.reference.output_index == input.output_index
            })
            .ok_or("UTXO reference not found")?;

        let lovelace = parse_reported_lovelace(&utxo.amount)?;

        total = total
            .checked_add(lovelace)
            .ok_or("Input amount total overflow")?;

        reports.push(InputAmountReport {
            input_index: index,
            lovelace,
        });
    }

    Ok((reports, total))
}
