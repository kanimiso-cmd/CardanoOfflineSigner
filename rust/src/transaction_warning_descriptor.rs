use crate::transaction_review_warnings::ReviewWarning;
use crate::transaction_warning_severity::WarningSeverity;

// 言語に依存しない警告ID。
// 日本語・英語などの表示文はSwift側で管理する。
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningCode {
    InputAmountUnverified = 1001,
    ReportedBalanceMismatch = 1002,
    InputCredentialNotMatched = 1003,
    OutputOwnershipUnverified = 1004,
    SigningNotEvaluated = 1005,
}

impl WarningCode {
    pub fn as_u32(self) -> u32 {
        self as u32
    }
}

// Swiftに渡すことを想定した警告データ。
// 現時点ではRust内部の型として使用する。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarningDescriptor {
    pub code: WarningCode,
    pub severity: WarningSeverity,
    pub count: Option<usize>,
}

// 既存の警告を言語非依存のデータへ変換する。
pub fn warning_to_descriptor(warning: &ReviewWarning) -> WarningDescriptor {
    match warning {
        ReviewWarning::InputAmountUnverified => WarningDescriptor {
            code: WarningCode::InputAmountUnverified,
            severity: WarningSeverity::Warning,
            count: None,
        },

        ReviewWarning::ReportedBalanceMismatch => WarningDescriptor {
            code: WarningCode::ReportedBalanceMismatch,
            severity: WarningSeverity::Critical,
            count: None,
        },

        ReviewWarning::InputCredentialNotMatched { count } => WarningDescriptor {
            code: WarningCode::InputCredentialNotMatched,
            severity: WarningSeverity::Critical,
            count: Some(*count),
        },

        ReviewWarning::OutputOwnershipUnverified { count } => WarningDescriptor {
            code: WarningCode::OutputOwnershipUnverified,
            severity: WarningSeverity::Warning,
            count: Some(*count),
        },

        ReviewWarning::SigningNotEvaluated => WarningDescriptor {
            code: WarningCode::SigningNotEvaluated,
            severity: WarningSeverity::Information,
            count: None,
        },
    }
}

// 複数警告をまとめて変換する。
pub fn prepare_warning_descriptors(warnings: &[ReviewWarning]) -> Vec<WarningDescriptor> {
    warnings.iter().map(warning_to_descriptor).collect()
}
