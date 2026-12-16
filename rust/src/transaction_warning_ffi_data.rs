use crate::transaction_warning_descriptor::{WarningCode, WarningDescriptor};
use crate::transaction_warning_severity::WarningSeverity;
// STEP 15-I-23-C
// 将来Swiftへ渡す固定サイズのC互換データ。
//
// code:
//   1001〜1005 = 警告ID
//
// severity:
//   1 = Critical
//   2 = Warning
//   3 = Information
//
// has_count:
//   0 = countは使用しない
//   1 = countは有効

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarningFfiData {
    pub code: u32,
    pub severity: u32,
    pub count: u32,
    pub has_count: u32,
}

// Rust内部の警告データをC互換形式へ変換する。
pub fn descriptor_to_ffi(descriptor: &WarningDescriptor) -> Result<WarningFfiData, &'static str> {
    let expected_severity = match descriptor.code {
        crate::transaction_warning_descriptor::WarningCode::InputAmountUnverified => {
            WarningSeverity::Warning
        }
        crate::transaction_warning_descriptor::WarningCode::ReportedBalanceMismatch => {
            WarningSeverity::Critical
        }
        crate::transaction_warning_descriptor::WarningCode::InputCredentialNotMatched => {
            WarningSeverity::Critical
        }
        crate::transaction_warning_descriptor::WarningCode::OutputOwnershipUnverified => {
            WarningSeverity::Warning
        }
        crate::transaction_warning_descriptor::WarningCode::SigningNotEvaluated => {
            WarningSeverity::Information
        }
    };

    if descriptor.severity != expected_severity {
        return Err("Warning severity mismatch");
    }

    let severity = match descriptor.severity {
        WarningSeverity::Critical => 1,
        WarningSeverity::Warning => 2,
        WarningSeverity::Information => 3,
    };

    let requires_count = matches!(
        descriptor.code,
        crate::transaction_warning_descriptor::WarningCode::InputCredentialNotMatched
            | crate::transaction_warning_descriptor::WarningCode::OutputOwnershipUnverified
    );

    let (count, has_count) = match descriptor.count {
        Some(value) if requires_count => {
            if value == 0 {
                return Err("Missing warning count");
            }

            (
                u32::try_from(value).map_err(|_| "Warning count overflow")?,
                1,
            )
        }
        None if !requires_count => (0, 0),
        Some(_) => return Err("Unexpected warning count"),
        None => return Err("Missing warning count"),
    };

    Ok(WarningFfiData {
        code: descriptor.code.as_u32(),
        severity,
        count,
        has_count,
    })
}

// 複数警告をまとめて変換する。
pub fn prepare_warning_ffi_data(
    descriptors: &[WarningDescriptor],
) -> Result<Vec<WarningFfiData>, &'static str> {
    descriptors.iter().map(descriptor_to_ffi).collect()
}

pub fn ffi_to_descriptor(data: &WarningFfiData) -> Result<WarningDescriptor, &'static str> {
    let (code, expected_severity, requires_count) = match data.code {
        1001 => (
            WarningCode::InputAmountUnverified,
            WarningSeverity::Warning,
            false,
        ),
        1002 => (
            WarningCode::ReportedBalanceMismatch,
            WarningSeverity::Critical,
            false,
        ),
        1003 => (
            WarningCode::InputCredentialNotMatched,
            WarningSeverity::Critical,
            true,
        ),
        1004 => (
            WarningCode::OutputOwnershipUnverified,
            WarningSeverity::Warning,
            true,
        ),
        1005 => (
            WarningCode::SigningNotEvaluated,
            WarningSeverity::Information,
            false,
        ),
        _ => return Err("Unknown warning code"),
    };

    let severity = match data.severity {
        1 => WarningSeverity::Critical,
        2 => WarningSeverity::Warning,
        3 => WarningSeverity::Information,
        _ => return Err("Unknown warning severity"),
    };

    if severity != expected_severity {
        return Err("Warning severity mismatch");
    }

    if data.has_count > 1 {
        return Err("Invalid warning count flag");
    }

    let count = if requires_count {
        if data.has_count != 1 || data.count == 0 {
            return Err("Missing warning count");
        }
        Some(data.count as usize)
    } else {
        if data.has_count != 0 || data.count != 0 {
            return Err("Unexpected warning count");
        }
        None
    };

    Ok(WarningDescriptor {
        code,
        severity,
        count,
    })
}
