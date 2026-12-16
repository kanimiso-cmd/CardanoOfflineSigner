use std::collections::BTreeSet;

use crate::transaction_body_fields::RawTransactionInput;

// STEP 15-I-3
// Transaction Inputとウォレット申告UTXOの参照を照合。
// アドレス・金額・所有権・UTXOの実在性は未検証。

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedUtxoReference {
    pub tx_id: [u8; 32],
    pub output_index: u32,
}

pub fn validate_input_utxo_references(
    inputs: &[RawTransactionInput],
    reported_utxos: &[ReportedUtxoReference],
) -> Result<(), &'static str> {
    if inputs.is_empty() {
        return Err("Empty transaction inputs");
    }

    if inputs.len() > 256 {
        return Err("Too many transaction inputs");
    }

    if inputs.len() != reported_utxos.len() {
        return Err("Input/UTXO count mismatch");
    }

    let mut input_set = BTreeSet::new();

    for input in inputs {
        if !input_set.insert((input.tx_id, input.output_index)) {
            return Err("Duplicate transaction input");
        }
    }

    let mut utxo_set = BTreeSet::new();

    for utxo in reported_utxos {
        if !utxo_set.insert((utxo.tx_id, utxo.output_index)) {
            return Err("Duplicate reported UTXO");
        }
    }

    if input_set != utxo_set {
        return Err("Input/UTXO reference mismatch");
    }

    Ok(())
}
