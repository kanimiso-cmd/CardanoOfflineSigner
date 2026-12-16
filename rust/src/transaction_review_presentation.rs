use crate::transaction_body_key_review::validate_supported_body_keys;
use cardano_serialization_lib::{Bip32PublicKey, FixedTransaction};

use crate::input_review_presentation::{InputReviewPresentation, prepare_input_review};
use crate::output_ownership_presentation::{ClassifiedOutputReview, classify_output_review};
use crate::output_review_presentation::prepare_output_review;
use crate::output_review_summary::{OutputReviewSummary, summarize_output_review};
use crate::transaction_input_review::review_transaction_inputs;

// STEP 15-I-22-A
// 取引全体のレビュー情報をまとめる。
// ウォレット申告金額の真正性や署名可否は保証しない。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedBalanceConsistency {
    Matches,
    Mismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionSigningStatus {
    NotEvaluated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionReviewPresentation {
    pub inputs: Vec<InputReviewPresentation>,
    pub outputs: Vec<ClassifiedOutputReview>,
    pub output_summary: OutputReviewSummary,

    // ウォレットが申告したInput合計
    pub reported_input_lovelace: u64,

    // Transaction Bodyから取得した金額
    pub output_lovelace: u64,
    pub fee_lovelace: u64,

    // 申告値とTransaction記載値の算術的一致
    pub reported_balance: ReportedBalanceConsistency,

    pub signing_status: TransactionSigningStatus,
}

pub fn prepare_transaction_review(
    tx_bytes: &[u8],
    utxo_cbor: &[u8],
    account_xpub: &Bip32PublicKey,
    account_index: u32,
) -> Result<TransactionReviewPresentation, &'static str> {
    // STEP 15-I-22-C
    // 未対応Transaction Bodyフィールドを最初に検出
    validate_supported_body_keys(tx_bytes)?;
    let tx =
        FixedTransaction::from_bytes(tx_bytes.to_vec()).map_err(|_| "Invalid Transaction CBOR")?;

    // 1. Inputと申告UTXOを対応付ける
    let input_review = review_transaction_inputs(tx_bytes, utxo_cbor, account_xpub, account_index)?;

    let reported_input_lovelace = input_review.reported_total_lovelace;

    let inputs = prepare_input_review(&input_review);

    // 2. すべてのOutputを取得して所有権候補を分類
    let output_rows = prepare_output_review(tx_bytes)?;

    let outputs = classify_output_review(&output_rows, account_xpub)?;

    let output_summary = summarize_output_review(&outputs)?;

    // 3. 手数料をTransaction Bodyから取得
    let fee_lovelace = tx
        .body()
        .fee()
        .to_str()
        .parse::<u64>()
        .map_err(|_| "Invalid transaction fee")?;
    // STEP 15-I-22-R
    // 現在対応する通常ADA送金ではFee=0を拒否する。
    if fee_lovelace == 0 {
        return Err("Zero transaction fee unsupported");
    }
    let output_lovelace = output_summary.total_lovelace;

    // 4. 算術的な整合性だけを判定
    let required = output_lovelace
        .checked_add(fee_lovelace)
        .ok_or("Output plus fee overflow")?;

    let reported_balance = if reported_input_lovelace == required {
        ReportedBalanceConsistency::Matches
    } else {
        ReportedBalanceConsistency::Mismatch
    };

    Ok(TransactionReviewPresentation {
        inputs,
        outputs,
        output_summary,
        reported_input_lovelace,
        output_lovelace,
        fee_lovelace,
        reported_balance,
        signing_status: TransactionSigningStatus::NotEvaluated,
    })
}
