use crate::input_review_presentation::AmountEvidence;
use crate::input_review_presentation::CredentialEvidence;
use crate::output_ownership_presentation::OutputOwnershipLabel;
use crate::transaction_review_presentation::{
    ReportedBalanceConsistency, TransactionReviewPresentation,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewWarning {
    // Input金額はウォレットの未認証申告値
    InputAmountUnverified,

    // 申告InputとOutput＋Feeの計算が不一致
    ReportedBalanceMismatch,

    // 所有権を確認できないOutputが存在する
    OutputOwnershipUnverified { count: usize },

    // このレビュー結果は署名許可ではない
    SigningNotEvaluated,

    // 指定されたAccount XPubとの照合が
    // 完全一致しなかったInputがある
    InputCredentialNotMatched { count: usize },
}

pub fn collect_review_warnings(review: &TransactionReviewPresentation) -> Vec<ReviewWarning> {
    let mut warnings = Vec::new();

    if review
        .inputs
        .iter()
        .any(|input| input.amount_evidence == AmountEvidence::WalletReportedUnverified)
    {
        warnings.push(ReviewWarning::InputAmountUnverified);
    }

    if review.reported_balance == ReportedBalanceConsistency::Mismatch {
        warnings.push(ReviewWarning::ReportedBalanceMismatch);
    }
    // STEP 15-I-22-X
    // InputのPayment・Stake Credential照合結果を確認。
    // FullMatch以外は所有権確認済みとして扱わない。
    let unmatched_inputs = review
        .inputs
        .iter()
        .filter(|input| input.credential_evidence != CredentialEvidence::MatchesProvidedAccountXpub)
        .count();

    if unmatched_inputs > 0 {
        warnings.push(ReviewWarning::InputCredentialNotMatched {
            count: unmatched_inputs,
        });
    }

    let unverified_count = review
        .outputs
        .iter()
        .filter(|output| {
            !matches!(
                output.ownership,
                OutputOwnershipLabel::OwnChangeCandidate { .. }
            )
        })
        .count();

    if unverified_count > 0 {
        warnings.push(ReviewWarning::OutputOwnershipUnverified {
            count: unverified_count,
        });
    }

    warnings.push(ReviewWarning::SigningNotEvaluated);

    warnings
}
