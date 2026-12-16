use crate::transaction_warning_ffi_data::WarningFfiData;

// 警告FFIの仕様バージョン。
// 互換性のない変更を行う場合は更新する。
pub const WARNING_FFI_ABI_VERSION: u32 = 1;

// C / Swiftから呼び出せる公開関数。
// 警告FFIの仕様バージョンを返す。
#[unsafe(no_mangle)]
pub extern "C" fn cardano_ffi_warning_abi_version() -> u32 {
    WARNING_FFI_ABI_VERSION
}

// C / Swiftから呼び出せる公開関数。
// 警告データ構造体のサイズを返す。
#[unsafe(no_mangle)]
pub extern "C" fn cardano_ffi_warning_data_size() -> u32 {
    std::mem::size_of::<WarningFfiData>() as u32
}
use crate::transaction_warning_ffi_status::WarningFfiStatus;
use crate::transaction_warning_pipeline::prepare_transaction_warning_data;
use crate::transaction_warning_xpub::parse_account_xpub;

const MAX_REVIEW_INPUT_BYTES: usize = 1_048_576;
const MAX_WARNING_COUNT: usize = 256;

fn overlaps(a: usize, a_len: usize, b: usize, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }

    let Some(a_end) = a.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b.checked_add(b_len) else {
        return true;
    };

    a < b_end && b < a_end
}

/// Transactionをレビューし、警告配列を取得するFFI。
///
/// # Safety
///
/// 呼び出し側は、すべての非NULLポインタについて、
/// 指定した長さの有効なメモリ領域を保証すること。
/// 出力領域は書き込み可能で、他の引数の領域と
/// 重複してはならない。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_transaction_warnings(
    tx_ptr: *const u8,
    tx_len: usize,
    utxo_ptr: *const u8,
    utxo_len: usize,
    xpub_ptr: *const u8,
    xpub_len: usize,
    account_index: u32,
    out_ptr: *mut WarningFfiData,
    out_capacity: usize,
    out_count_ptr: *mut u32,
) -> i32 {
    use std::mem::{align_of, size_of};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let status = |s: WarningFfiStatus| s.as_i32();

    if tx_ptr.is_null() || utxo_ptr.is_null() || xpub_ptr.is_null() || out_count_ptr.is_null() {
        return status(WarningFfiStatus::NullPointer);
    }

    if tx_len == 0
        || tx_len > MAX_REVIEW_INPUT_BYTES
        || utxo_len == 0
        || utxo_len > MAX_REVIEW_INPUT_BYTES
        || xpub_len != 64
        || out_capacity > MAX_WARNING_COUNT
    {
        return status(WarningFfiStatus::InvalidInput);
    }

    // 空バッファは必要件数の問い合わせ用。
    // ただし容量0で非NULLの出力ポインタは認めない。
    if out_capacity == 0 {
        if !out_ptr.is_null() {
            return status(WarningFfiStatus::InvalidInput);
        }
    } else if out_ptr.is_null() {
        return status(WarningFfiStatus::NullPointer);
    }

    let out_bytes = match out_capacity.checked_mul(size_of::<WarningFfiData>()) {
        Some(value) => value,
        None => return status(WarningFfiStatus::InvalidInput),
    };

    let count_addr = out_count_ptr as usize;
    let output_addr = out_ptr as usize;

    if count_addr % align_of::<u32>() != 0
        || (out_capacity > 0 && output_addr % align_of::<WarningFfiData>() != 0)
    {
        return status(WarningFfiStatus::InvalidInput);
    }

    let inputs = [
        (tx_ptr as usize, tx_len),
        (utxo_ptr as usize, utxo_len),
        (xpub_ptr as usize, xpub_len),
    ];

    // 出力件数・警告配列を入力メモリへ書き込まない。
    for (start, len) in inputs {
        if overlaps(count_addr, size_of::<u32>(), start, len)
            || (out_capacity > 0 && overlaps(output_addr, out_bytes, start, len))
        {
            return status(WarningFfiStatus::InvalidInput);
        }
    }

    if out_capacity > 0 && overlaps(count_addr, size_of::<u32>(), output_addr, out_bytes) {
        return status(WarningFfiStatus::InvalidInput);
    }

    // 入力を所有するVecにコピーしてから解析する。
    let result = catch_unwind(AssertUnwindSafe(|| {
        let tx = unsafe { std::slice::from_raw_parts(tx_ptr, tx_len).to_vec() };
        let utxo = unsafe { std::slice::from_raw_parts(utxo_ptr, utxo_len).to_vec() };
        let xpub_bytes = unsafe { std::slice::from_raw_parts(xpub_ptr, xpub_len).to_vec() };

        let xpub = parse_account_xpub(&xpub_bytes).map_err(|_| WarningFfiStatus::InvalidInput)?;

        prepare_transaction_warning_data(&tx, &utxo, &xpub, account_index)
            .map_err(|_| WarningFfiStatus::InvalidInput)
    }));

    let warnings = match result {
        Ok(Ok(data)) => data,
        Ok(Err(error)) => return status(error),
        Err(_) => return status(WarningFfiStatus::InternalError),
    };

    if warnings.len() > MAX_WARNING_COUNT {
        return status(WarningFfiStatus::TooManyWarnings);
    }

    let required = warnings.len() as u32;

    // ここまで成功した場合のみ必要件数を書き込む。
    unsafe {
        out_count_ptr.write(required);
    }

    // 1回目：件数問い合わせ。
    if out_capacity == 0 {
        return status(WarningFfiStatus::Success);
    }

    // 不足していれば警告配列には一切書き込まない。
    if out_capacity < warnings.len() {
        return status(WarningFfiStatus::BufferTooSmall);
    }

    // 2回目：呼び出し側のバッファへコピー。
    unsafe {
        std::ptr::copy_nonoverlapping(warnings.as_ptr(), out_ptr, warnings.len());
    }

    status(WarningFfiStatus::Success)
}
