use cardano_serialization_lib::FixedTransaction;

use crate::raw_multiasset_validator::{extract_csl_outputs, validate_transaction_outputs};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputAmountEvidence {
    TransactionBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputDestination {
    NotClassified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputReviewPresentation {
    pub output_index: usize,
    pub address_bytes: Vec<u8>,
    pub lovelace: u64,
    pub amount_evidence: OutputAmountEvidence,
    pub destination: OutputDestination,
}

pub fn prepare_output_review(
    tx_bytes: &[u8],
) -> Result<Vec<OutputReviewPresentation>, &'static str> {
    let tx =
        FixedTransaction::from_bytes(tx_bytes.to_vec()).map_err(|_| "Invalid Transaction CBOR")?;

    // Raw CBORとCSLによる既存のOutput検証
    validate_transaction_outputs(tx_bytes, &tx)?;

    let outputs = extract_csl_outputs(&tx)?;

    let mut rows = Vec::with_capacity(outputs.len());

    for (index, output) in outputs.iter().enumerate() {
        // 今回はADAのみを扱う。
        // Native Assetを含むOutputは黙って表示しない。
        if !output.assets.is_empty() {
            return Err("MultiAsset output requires separate review");
        }

        rows.push(OutputReviewPresentation {
            output_index: index,
            address_bytes: output.address.clone(),
            lovelace: output.lovelace,
            amount_evidence: OutputAmountEvidence::TransactionBody,
            destination: OutputDestination::NotClassified,
        });
    }

    Ok(rows)
}
