use crate::transaction_input_review::TransactionInputReviewResult;
use crate::utxo_keypath_match::KeypathAddressMatch;

// 金額の出所。残高の一致はオンチェーン検証ではない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmountEvidence {
    WalletReportedUnverified,
}

// 公開鍵とアドレスの照合結果。
// XPub自体の信頼性はこの判定の対象外。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialEvidence {
    MatchesProvidedAccountXpub,
    PaymentMatchStakeMismatch,
    PaymentMismatch,
    AccountMismatch,
}

// 署名判断は別の安全性検証工程で行う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningDecision {
    NotEvaluated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputReviewPresentation {
    pub input_index: usize,
    pub tx_id: [u8; 32],
    pub output_index: u32,
    pub reported_lovelace: u64,
    pub amount_evidence: AmountEvidence,
    pub credential_evidence: CredentialEvidence,
    pub signing_decision: SigningDecision,
}

pub fn prepare_input_review(review: &TransactionInputReviewResult) -> Vec<InputReviewPresentation> {
    review
        .inputs
        .iter()
        .map(|input| {
            let credential_evidence = match input.keypath_match {
                KeypathAddressMatch::FullMatch => CredentialEvidence::MatchesProvidedAccountXpub,
                KeypathAddressMatch::PaymentMatchStakeMismatch => {
                    CredentialEvidence::PaymentMatchStakeMismatch
                }
                KeypathAddressMatch::PaymentMismatch => CredentialEvidence::PaymentMismatch,
                KeypathAddressMatch::AccountMismatch => CredentialEvidence::AccountMismatch,
            };

            InputReviewPresentation {
                input_index: input.input_index,
                tx_id: input.reference.tx_id,
                output_index: input.reference.output_index,
                reported_lovelace: input.reported_lovelace,
                amount_evidence: AmountEvidence::WalletReportedUnverified,
                credential_evidence,
                signing_decision: SigningDecision::NotEvaluated,
            }
        })
        .collect()
}
