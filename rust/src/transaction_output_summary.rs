use crate::transaction_output_ownership::{OutputOwnershipReport, OutputOwnershipStatus};

// STEP 15-H-13
// 所有権分類結果の集計。
// 署名可否の判定は行わない。

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputReviewSummary {
    pub total_outputs: usize,
    pub owned_count: usize,
    pub same_stake_only_count: usize,
    pub unverified_count: usize,
    pub unsupported_count: usize,
    pub owned_lovelace: u64,
    pub unconfirmed_lovelace: u64,
}

pub fn summarize_output_ownership(
    reports: &[OutputOwnershipReport],
) -> Result<OutputReviewSummary, &'static str> {
    if reports.is_empty() {
        return Err("Empty output reports");
    }

    let mut summary = OutputReviewSummary {
        total_outputs: reports.len(),
        owned_count: 0,
        same_stake_only_count: 0,
        unverified_count: 0,
        unsupported_count: 0,
        owned_lovelace: 0,
        unconfirmed_lovelace: 0,
    };

    for (index, report) in reports.iter().enumerate() {
        if report.output_index != index {
            return Err("Invalid output index");
        }

        match &report.ownership {
            OutputOwnershipStatus::Owned { .. } => {
                summary.owned_count += 1;

                summary.owned_lovelace = summary
                    .owned_lovelace
                    .checked_add(report.lovelace)
                    .ok_or("Owned amount overflow")?;
            }

            OutputOwnershipStatus::SameStakeOnly => {
                summary.same_stake_only_count += 1;

                summary.unconfirmed_lovelace = summary
                    .unconfirmed_lovelace
                    .checked_add(report.lovelace)
                    .ok_or("Unconfirmed amount overflow")?;
            }

            OutputOwnershipStatus::Unverified => {
                summary.unverified_count += 1;

                summary.unconfirmed_lovelace = summary
                    .unconfirmed_lovelace
                    .checked_add(report.lovelace)
                    .ok_or("Unconfirmed amount overflow")?;
            }

            OutputOwnershipStatus::UnsupportedAddressType { .. } => {
                summary.unsupported_count += 1;

                summary.unconfirmed_lovelace = summary
                    .unconfirmed_lovelace
                    .checked_add(report.lovelace)
                    .ok_or("Unconfirmed amount overflow")?;
            }
        }
    }

    Ok(summary)
}
