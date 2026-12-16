use cardano_serialization_lib::Bip32PublicKey;

use crate::address_ownership::{AddressOwnership, classify_address_ownership};

use crate::output_review_presentation::OutputReviewPresentation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputOwnershipLabel {
    OwnChangeCandidate { role: u32, index: u32 },
    SameStakeOnly,
    Unverified,
    UnsupportedAddressType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedOutputReview {
    pub output: OutputReviewPresentation,
    pub ownership: OutputOwnershipLabel,
}

pub fn classify_output_review(
    rows: &[OutputReviewPresentation],
    account_xpub: &Bip32PublicKey,
) -> Result<Vec<ClassifiedOutputReview>, &'static str> {
    let mut results = Vec::with_capacity(rows.len());

    for row in rows {
        let address = &row.address_bytes;

        // 現時点ではCIP-19 Type 0 Base Addressだけ対応。
        // 未対応形式を自分のお釣りと誤認しない。
        let ownership = if address.len() != 57 || (address[0] >> 4) != 0 {
            OutputOwnershipLabel::UnsupportedAddressType
        } else {
            match classify_address_ownership(address, account_xpub)? {
                AddressOwnership::Owned { role, index } => {
                    OutputOwnershipLabel::OwnChangeCandidate { role, index }
                }
                AddressOwnership::SameStakeOnly => OutputOwnershipLabel::SameStakeOnly,
                AddressOwnership::Unverified => OutputOwnershipLabel::Unverified,
            }
        };

        results.push(ClassifiedOutputReview {
            output: row.clone(),
            ownership,
        });
    }

    Ok(results)
}
