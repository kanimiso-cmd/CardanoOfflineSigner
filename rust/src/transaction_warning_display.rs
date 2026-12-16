use crate::transaction_review_warnings::ReviewWarning;

// 警告の表示上の重要度。
// 署名可否を決定するセキュリティレベルではない。
pub use crate::transaction_warning_severity::WarningSeverity;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarningDisplay {
    pub title: &'static str,
    pub message: String,
    pub severity: WarningSeverity,
}

// 既存の警告情報を、日本語表示用データに変換する。
pub fn warning_to_display(warning: &ReviewWarning) -> WarningDisplay {
    match warning {
        ReviewWarning::InputAmountUnverified => WarningDisplay {
            title: "Input金額が未認証です",
            message:
                "Input金額はウォレットの申告値です。チェーン上の金額との一致は確認されていません。"
                    .to_string(),
            severity: WarningSeverity::Warning,
        },

        ReviewWarning::ReportedBalanceMismatch => WarningDisplay {
            title: "取引金額が一致しません",
            message: "ウォレット申告Input金額と、Output合計＋手数料が一致しません。".to_string(),
            severity: WarningSeverity::Critical,
        },

        ReviewWarning::InputCredentialNotMatched { count } => WarningDisplay {
            title: "Inputの所有権が確認できません",
            message: format!(
                "{count}件のInputについて、指定されたAccount XPubとの完全一致を確認できませんでした。"
            ),
            severity: WarningSeverity::Critical,
        },

        ReviewWarning::OutputOwnershipUnverified { count } => WarningDisplay {
            title: "Outputの所有権が未確認です",
            message: format!(
                "{count}件のOutputについて、自分のお釣り候補であることを確認できませんでした。各送金先を確認してください。"
            ),
            severity: WarningSeverity::Warning,
        },

        ReviewWarning::SigningNotEvaluated => WarningDisplay {
            title: "署名の安全性は未評価です",
            message: "このレビュー結果は署名の許可を意味しません。".to_string(),
            severity: WarningSeverity::Information,
        },
    }
}

pub fn prepare_warning_displays(warnings: &[ReviewWarning]) -> Vec<WarningDisplay> {
    warnings.iter().map(warning_to_display).collect()
}
