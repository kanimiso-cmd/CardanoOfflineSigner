use cardano_serialization_lib::{Bip32PublicKey, FixedTransaction};

use crate::address_ownership::{AddressOwnership, classify_address_ownership};

use crate::raw_multiasset_validator::{extract_csl_outputs, validate_transaction_outputs};

// STEP 15-H-11-B
// Transaction内の全Outputを分類する。
// この関数は署名可否を判定しない。

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputOwnershipStatus {
    Owned { role: u32, index: u32 },
    SameStakeOnly,
    Unverified,
    UnsupportedAddressType { address_type: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputOwnershipReport {
    pub output_index: usize,
    pub lovelace: u64,
    pub ownership: OutputOwnershipStatus,
}

pub fn classify_transaction_outputs(
    tx_bytes: &[u8],
    tx: &FixedTransaction,
    account_xpub: &Bip32PublicKey,
) -> Result<Vec<OutputOwnershipReport>, &'static str> {
    // STEP 15-F-2のRaw CBOR / CSL全件照合
    validate_transaction_outputs(tx_bytes, tx)?;

    let outputs = extract_csl_outputs(tx)?;

    let mut reports = Vec::with_capacity(outputs.len());

    for (index, output) in outputs.iter().enumerate() {
        let address = &output.address;

        if address.is_empty() {
            return Err("Empty output address");
        }

        let address_type = address[0] >> 4;

        let ownership = if address_type == 0 {
            match classify_address_ownership(address, account_xpub)? {
                AddressOwnership::Owned { role, index } => {
                    OutputOwnershipStatus::Owned { role, index }
                }

                AddressOwnership::SameStakeOnly => OutputOwnershipStatus::SameStakeOnly,

                AddressOwnership::Unverified => OutputOwnershipStatus::Unverified,
            }
        } else {
            // CSLで取引アドレスとして解析済みだが、
            // 現在の所有権検証はType 0だけに対応。
            OutputOwnershipStatus::UnsupportedAddressType { address_type }
        };

        reports.push(OutputOwnershipReport {
            output_index: index,
            lovelace: output.lovelace,
            ownership,
        });
    }

    Ok(reports)
}
