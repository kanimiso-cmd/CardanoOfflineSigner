use cardano_serialization_lib::Bip32PublicKey;

use crate::address_ownership::{AddressOwnership, classify_address_ownership};
use crate::input_utxo_reference::{ReportedUtxoReference, validate_input_utxo_references};
use crate::transaction_body_fields::RawTransactionInput;

// STEP 15-I-4
// ウォレット申告UTXOのアドレスを分類する。
// UTXOの存在、金額、真正性は検証しない。

#[derive(Debug, Clone)]
pub struct ReportedUtxo {
    pub reference: ReportedUtxoReference,
    pub address: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputOwnershipReport {
    pub input_index: usize,
    pub ownership: AddressOwnership,
}

pub fn classify_reported_input_utxos(
    inputs: &[RawTransactionInput],
    reported_utxos: &[ReportedUtxo],
    account_xpub: &Bip32PublicKey,
) -> Result<Vec<InputOwnershipReport>, &'static str> {
    // まずSTEP 15-I-3の完全一致検証
    let references: Vec<ReportedUtxoReference> = reported_utxos
        .iter()
        .map(|utxo| utxo.reference.clone())
        .collect();

    validate_input_utxo_references(inputs, &references)?;

    let mut reports = Vec::with_capacity(inputs.len());

    // Transaction Inputの順序に合わせて分類
    for (index, input) in inputs.iter().enumerate() {
        let reported = reported_utxos
            .iter()
            .find(|utxo| {
                utxo.reference.tx_id == input.tx_id
                    && utxo.reference.output_index == input.output_index
            })
            .ok_or("Reported UTXO not found")?;

        // 現段階ではCIP-19 Type 0だけを解析。
        // 未対応のInputアドレスは安全側でエラー。
        let ownership = classify_address_ownership(&reported.address, account_xpub)?;

        reports.push(InputOwnershipReport {
            input_index: index,
            ownership,
        });
    }

    Ok(reports)
}
