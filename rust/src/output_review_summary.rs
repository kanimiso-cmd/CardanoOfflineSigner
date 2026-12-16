use crate::output_ownership_presentation::{ClassifiedOutputReview, OutputOwnershipLabel};

// STEP 15-I-21-E
// Outputの分類別件数・金額を集計する。
// 所有権判定や署名許可は行わない。

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OutputReviewSummary {
    pub output_count: usize,
    pub total_lovelace: u64,

    pub own_candidate_count: usize,
    pub own_candidate_lovelace: u64,

    pub same_stake_count: usize,
    pub same_stake_lovelace: u64,

    pub unverified_count: usize,
    pub unverified_lovelace: u64,

    pub unsupported_count: usize,
    pub unsupported_lovelace: u64,
}

pub fn summarize_output_review(
    rows: &[ClassifiedOutputReview],
) -> Result<OutputReviewSummary, &'static str> {
    let mut result = OutputReviewSummary::default();

    for (index, row) in rows.iter().enumerate() {
        // 欠落・重複・順序不一致を見逃さない
        if row.output.output_index != index {
            return Err("Output index mismatch");
        }

        let amount = row.output.lovelace;

        result.output_count += 1;
        result.total_lovelace = result
            .total_lovelace
            .checked_add(amount)
            .ok_or("Output total overflow")?;

        match row.ownership {
            OutputOwnershipLabel::OwnChangeCandidate { .. } => {
                result.own_candidate_count += 1;
                result.own_candidate_lovelace = result
                    .own_candidate_lovelace
                    .checked_add(amount)
                    .ok_or("Own candidate total overflow")?;
            }

            OutputOwnershipLabel::SameStakeOnly => {
                result.same_stake_count += 1;
                result.same_stake_lovelace = result
                    .same_stake_lovelace
                    .checked_add(amount)
                    .ok_or("Same-stake total overflow")?;
            }

            OutputOwnershipLabel::Unverified => {
                result.unverified_count += 1;
                result.unverified_lovelace = result
                    .unverified_lovelace
                    .checked_add(amount)
                    .ok_or("Unverified total overflow")?;
            }

            OutputOwnershipLabel::UnsupportedAddressType => {
                result.unsupported_count += 1;
                result.unsupported_lovelace = result
                    .unsupported_lovelace
                    .checked_add(amount)
                    .ok_or("Unsupported total overflow")?;
            }
        }
    }

    Ok(result)
}
