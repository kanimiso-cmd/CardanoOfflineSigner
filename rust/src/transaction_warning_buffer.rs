use crate::transaction_warning_ffi_data::WarningFfiData;

// 警告データを呼び出し側のバッファへコピーする。
// バッファが不足する場合は、一切書き込まずにエラーを返す。
pub fn copy_warning_data(
    source: &[WarningFfiData],
    destination: &mut [WarningFfiData],
) -> Result<usize, &'static str> {
    if destination.len() < source.len() {
        return Err("Warning output buffer too small");
    }

    destination[..source.len()].copy_from_slice(source);

    Ok(source.len())
}
