mod advanced_signing;
mod delegation;
mod signing_metadata;
pub mod transfer_signing;
pub mod address_ownership;
pub mod cip19_address;
pub mod eternl_utxo_cbor;
pub mod input_review_presentation;
pub mod input_utxo_amount_review;
pub mod input_utxo_combined_review;
pub mod input_utxo_ownership;
pub mod input_utxo_reference;
pub mod output_ownership_presentation;
pub mod output_review_presentation;
pub mod output_review_summary;
pub mod raw_multiasset_validator;
pub mod reported_utxo_amount;
pub mod transaction_body_fields;
pub mod transaction_body_key_review;
pub mod transaction_input_review;
pub mod transaction_output_ownership;
pub mod transaction_output_summary;
pub mod transaction_review_presentation;
pub mod transaction_review_warnings;
pub mod utxo_keypath_match;
pub mod transaction_warning_display;
pub mod transaction_warning_descriptor;
pub mod transaction_warning_ffi_data;
pub mod transaction_warning_severity;
pub mod transaction_warning_ffi_api;
pub mod transaction_warning_pipeline;
pub mod transaction_warning_buffer;
pub mod transaction_warning_ffi_status;
pub mod transaction_warning_xpub;

use cardano_serialization_lib::{Bip32PrivateKey, FixedTransaction};
use std::ptr;

// 新しいC FFI関数。
// 戻り値: 1 = 成功、0 = 入力エラー、-1 = Rust内部エラー
//
// SAFETY:
// root_ptr は読み取り可能な96バイトの領域を指すこと。
// out_ptr は書き込み可能な64バイトの領域を指すこと。
// 呼び出し中、両領域が有効であること。
// Swift側でこの条件を保証する。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_derive_xpub(
    root_ptr: *const u8,
    root_len: usize,
    purpose: u32,
    account_index: u32,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    // ポインタを使用する前に検証
    if root_ptr.is_null() || out_ptr.is_null() {
        return 0;
    }

    if root_len != 96 || out_len != 64 {
        return 0;
    }

    // 初期接続で必要なパスだけ許可
    let valid_path = match purpose {
        1852 => account_index <= 23,
        1854 => account_index == 0,
        _ => false,
    };

    if !valid_path {
        return 0;
    }

    // Swiftの入力領域をRustのローカル配列へコピー
    let mut root_bytes = [0u8; 96];

    // SAFETY:
    // FFI契約により入力領域は96バイト読み取り可能。
    // 長さとNULLは上で検証済み。
    unsafe {
        ptr::copy(root_ptr, root_bytes.as_mut_ptr(), 96);
    }

    let derived = std::panic::catch_unwind(|| {
        let root = Bip32PrivateKey::from_bytes(&root_bytes).ok()?;

        const HARD: u32 = 0x8000_0000;

        let account = root
            .derive(purpose + HARD)
            .derive(1815 + HARD)
            .derive(account_index + HARD);

        let xpub = account.to_public().as_bytes();

        if xpub.len() != 64 {
            return None;
        }

        let mut output = [0u8; 64];
        output.copy_from_slice(&xpub);

        Some(output)
    });

    // 試作用の簡易消去。
    // CSL内部やSwift内のコピー消去までは保証しない。
    root_bytes.fill(0);

    match derived {
        Ok(Some(output)) => {
            // SAFETY:
            // FFI契約により出力領域は64バイト書き込み可能。
            // 出力値は独立したローカル配列に保持。
            unsafe {
                ptr::copy_nonoverlapping(output.as_ptr(), out_ptr, 64);
            }
            1
        }
        Ok(None) => 0,
        Err(_) => -1,
    }
}

/// Cardanoトランザクションの署名対象ハッシュを取得する。
///
/// 戻り値:
///   1  = 成功
///   0  = 入力値が不正、またはCBORを解析できない
///  -1  = Rust内部でpanicを検出
///
/// SAFETY:
/// - tx_ptr は tx_len バイト読み取り可能であること
/// - out_ptr は32バイト書き込み可能であること
/// - 呼び出し中は両バッファが有効であること
/// - 入出力バッファは重ならないこと
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_transaction_hash(
    tx_ptr: *const u8,
    tx_len: usize,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    const MAX_TX_SIZE: usize = 65_536;

    // NULL、サイズ異常を拒否
    if tx_ptr.is_null() || out_ptr.is_null() {
        return 0;
    }

    if tx_len == 0 || tx_len > MAX_TX_SIZE {
        return 0;
    }

    if out_len != 32 {
        return 0;
    }

    // 入力と出力が重なる場合は拒否
    let input_start = tx_ptr as usize;
    let output_start = out_ptr as usize;

    let Some(input_end) = input_start.checked_add(tx_len) else {
        return 0;
    };

    let Some(output_end) = output_start.checked_add(32) else {
        return 0;
    };

    if input_start < output_end && output_start < input_end {
        return 0;
    }

    // Swiftの入力バッファをRust側へコピー
    let tx_bytes = unsafe { std::slice::from_raw_parts(tx_ptr, tx_len).to_vec() };

    let result = std::panic::catch_unwind(|| {
        // 受信したCBORを元のバイト列を保持して解析
        let tx = FixedTransaction::from_bytes(tx_bytes).ok()?;

        // 再エンコードせずハッシュを取得
        let hash = tx.transaction_hash().to_bytes();

        if hash.len() != 32 {
            return None;
        }

        let mut output = [0u8; 32];
        output.copy_from_slice(&hash);

        Some(output)
    });

    match result {
        Ok(Some(hash)) => {
            unsafe {
                std::ptr::copy_nonoverlapping(hash.as_ptr(), out_ptr, 32);
            }
            1
        }
        Ok(None) => 0,
        Err(_) => -1,
    }
}
// STEP 15-C-1
// Cardano Transaction Summary
//
// Output format (16 bytes):
//   [0..8]   fee: u64, little-endian
//   [8..12]  output_count: u32, little-endian
//   [12..16] reserved: all zero
//
// Return:
//    1 = success
//    0 = invalid input / unsupported CBOR
//   -1 = Rust panic
//
// SAFETY:
// tx_ptr must be readable for tx_len bytes.
// out_ptr must be writable for 16 bytes.
// Input and output regions must not overlap.
// Both regions must remain valid during the call.

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_transaction_summary(
    tx_ptr: *const u8,
    tx_len: usize,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    const MAX_TX_SIZE: usize = 65_536;
    const OUTPUT_SIZE: usize = 16;

    // NULL and length checks
    if tx_ptr.is_null() || out_ptr.is_null() {
        return 0;
    }

    if tx_len == 0 || tx_len > MAX_TX_SIZE {
        return 0;
    }

    if out_len != OUTPUT_SIZE {
        return 0;
    }

    // Check address ranges and buffer overlap
    let input_start = tx_ptr as usize;
    let output_start = out_ptr as usize;

    let Some(input_end) = input_start.checked_add(tx_len) else {
        return 0;
    };

    let Some(output_end) = output_start.checked_add(OUTPUT_SIZE) else {
        return 0;
    };

    if input_start < output_end && output_start < input_end {
        return 0;
    }

    // Copy input before parsing
    let tx_bytes = unsafe { std::slice::from_raw_parts(tx_ptr, tx_len).to_vec() };

    let result = std::panic::catch_unwind(|| {
        // STEP 15-F-2-26-4
        // Summaryを返す前に全OutputをRaw/CSL照合する。
        let tx = FixedTransaction::from_bytes(tx_bytes.clone()).ok()?;

        crate::raw_multiasset_validator::validate_transaction_outputs(&tx_bytes, &tx).ok()?;

        let body = tx.body();

        // STEP 15-G-6
        // Raw CBORとCSLのFeeを照合する。
        // 不一致の場合はNoneを返し、FFIは戻り値0となる。
        let fee = crate::transaction_body_fields::validate_transaction_fee(&tx_bytes, &tx).ok()?;

        // STEP 15-G-8-5
        // Raw CBORとCSLのInputsを照合する。
        // 不一致または不正なInputsの場合はNoneを返す。
        crate::transaction_body_fields::validate_transaction_inputs(&tx_bytes, &tx).ok()?;

        let output_count = u32::try_from(body.outputs().len()).ok()?;

        let mut output = [0u8; OUTPUT_SIZE];

        output[0..8].copy_from_slice(&fee.to_le_bytes());
        output[8..12].copy_from_slice(&output_count.to_le_bytes());

        // Bytes 12..16 remain zero.
        Some(output)
    });

    match result {
        Ok(Some(output)) => {
            unsafe {
                std::ptr::copy_nonoverlapping(output.as_ptr(), out_ptr, OUTPUT_SIZE);
            }
            1
        }
        Ok(None) => 0,
        Err(_) => -1,
    }
}

// STEP 15-D-1: Transaction Output Information
//
// Output format (256 bytes):
// [0..8]    lovelace: u64 LE
// [8..12]   address length: u32 LE
// [12..16]  flags: u32 LE
//            bit 0 = multiasset present
//            bit 1 = datum present
//            bit 2 = script reference present
// [16..]    raw address bytes
// Remaining bytes are zero.
//
// Return: 1 = success, 0 = invalid input,
//        -1 = internal panic.
//
// SAFETY:
// tx_ptr must reference tx_len readable bytes.
// out_ptr must reference 256 writable bytes.
// The regions must not overlap and must remain valid.

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_transaction_output(
    tx_ptr: *const u8,
    tx_len: usize,
    output_index: u32,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    const MAX_TX_SIZE: usize = 65_536;
    const RESULT_SIZE: usize = 256;
    const MAX_ADDRESS_SIZE: usize = RESULT_SIZE - 16;

    if tx_ptr.is_null()
        || out_ptr.is_null()
        || tx_len == 0
        || tx_len > MAX_TX_SIZE
        || out_len != RESULT_SIZE
    {
        return 0;
    }

    let input_start = tx_ptr as usize;
    let output_start = out_ptr as usize;

    let Some(input_end) = input_start.checked_add(tx_len) else {
        return 0;
    };

    let Some(output_end) = output_start.checked_add(RESULT_SIZE) else {
        return 0;
    };

    if input_start < output_end && output_start < input_end {
        return 0;
    }

    let tx_bytes = unsafe { std::slice::from_raw_parts(tx_ptr, tx_len).to_vec() };

    let result = std::panic::catch_unwind(|| {
        // STEP 15-F-2-26-3
        // 元のCBORとCSLによるOutput解析結果を照合する。
        let tx = FixedTransaction::from_bytes(tx_bytes.clone()).ok()?;

        crate::raw_multiasset_validator::validate_transaction_outputs(&tx_bytes, &tx).ok()?;

        let outputs = tx.body().outputs();

        let index = output_index as usize;

        if index >= outputs.len() {
            return None;
        }

        let tx_output = outputs.get(index);
        let address = tx_output.address().to_bytes();

        if address.is_empty() || address.len() > MAX_ADDRESS_SIZE {
            return None;
        }

        let value = tx_output.amount();

        let lovelace = value.coin().to_str().parse::<u64>().ok()?;

        let mut flags = 0u32;

        if value.multiasset().is_some() {
            flags |= 1;
        }

        if tx_output.has_data_hash() || tx_output.has_plutus_data() {
            flags |= 2;
        }

        if tx_output.has_script_ref() {
            flags |= 4;
        }

        let address_len = u32::try_from(address.len()).ok()?;

        let mut buffer = [0u8; RESULT_SIZE];

        buffer[0..8].copy_from_slice(&lovelace.to_le_bytes());
        buffer[8..12].copy_from_slice(&address_len.to_le_bytes());
        buffer[12..16].copy_from_slice(&flags.to_le_bytes());
        buffer[16..16 + address.len()].copy_from_slice(&address);

        Some(buffer)
    });

    match result {
        Ok(Some(buffer)) => {
            unsafe {
                std::ptr::copy_nonoverlapping(buffer.as_ptr(), out_ptr, RESULT_SIZE);
            }
            1
        }
        Ok(None) => 0,
        Err(_) => -1,
    }
}

// STEP 15-F-1-4
// Transaction Body field enumeration FFI
//
// Result: 520 bytes
// [0..4]   field count (u32 LE)
// [4..8]   reserved (zero)
// [8..]    up to 64 field keys (u64 LE)
//
// Return:
//  1 = success
//  0 = invalid input / unsupported structure
// -1 = internal panic
//
// SAFETY:
// tx_ptr must point to tx_len readable bytes.
// out_ptr must point to 520 writable bytes.
// The buffers must not overlap.

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_transaction_body_fields(
    tx_ptr: *const u8,
    tx_len: usize,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    const MAX_TX_SIZE: usize = 65_536;
    const RESULT_SIZE: usize = 520;

    if tx_ptr.is_null()
        || out_ptr.is_null()
        || tx_len == 0
        || tx_len > MAX_TX_SIZE
        || out_len != RESULT_SIZE
    {
        return 0;
    }

    let input_start = tx_ptr as usize;
    let output_start = out_ptr as usize;

    let Some(input_end) = input_start.checked_add(tx_len) else {
        return 0;
    };

    let Some(output_end) = output_start.checked_add(RESULT_SIZE) else {
        return 0;
    };

    if input_start < output_end && output_start < input_end {
        return 0;
    }

    let tx_bytes = unsafe { std::slice::from_raw_parts(tx_ptr, tx_len).to_vec() };

    let result = std::panic::catch_unwind(|| {
        let keys = crate::transaction_body_fields::inspect_body_fields(&tx_bytes).ok()?;

        if keys.is_empty() || keys.len() > 64 {
            return None;
        }

        let count = u32::try_from(keys.len()).ok()?;
        let mut buffer = [0u8; RESULT_SIZE];

        buffer[0..4].copy_from_slice(&count.to_le_bytes());

        for (index, key) in keys.iter().enumerate() {
            let start = 8 + index * 8;
            buffer[start..start + 8].copy_from_slice(&key.to_le_bytes());
        }

        Some(buffer)
    });

    match result {
        Ok(Some(buffer)) => {
            unsafe {
                std::ptr::copy_nonoverlapping(buffer.as_ptr(), out_ptr, RESULT_SIZE);
            }
            1
        }
        Ok(None) => 0,
        Err(_) => -1,
    }
}

// STEP 15-G-12-5
// Transaction Review FFI
//
// Output: exactly 800 bytes (Version 1).
//
// Return:
//  1 = success
//  0 = invalid input / validation failure
// -1 = internal panic
//
// SAFETY:
// tx_ptr must reference tx_len readable bytes.
// out_ptr must reference 800 writable bytes.
// Input and output memory regions must not overlap.

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_transaction_review(
    tx_ptr: *const u8,
    tx_len: usize,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    const MAX_TX_SIZE: usize = 65_536;
    const RESULT_SIZE: usize = crate::transaction_body_fields::TRANSACTION_REVIEW_BUFFER_SIZE;

    if tx_ptr.is_null()
        || out_ptr.is_null()
        || tx_len == 0
        || tx_len > MAX_TX_SIZE
        || out_len != RESULT_SIZE
    {
        return 0;
    }

    // ポインタのアドレス範囲を検証
    let input_start = tx_ptr as usize;
    let output_start = out_ptr as usize;

    let Some(input_end) = input_start.checked_add(tx_len) else {
        return 0;
    };

    let Some(output_end) = output_start.checked_add(RESULT_SIZE) else {
        return 0;
    };

    // 入出力バッファの重複を拒否
    if input_start < output_end && output_start < input_end {
        return 0;
    }

    // 呼び出し側は有効なメモリ領域を渡す必要がある
    let tx_bytes = unsafe { std::slice::from_raw_parts(tx_ptr, tx_len).to_vec() };

    let result = std::panic::catch_unwind(|| {
        // CSLでTransactionを解析
        let tx = cardano_serialization_lib::FixedTransaction::from_bytes(tx_bytes.clone()).ok()?;

        // Raw/CSL照合と800バイトエンコード
        let buffer =
            crate::transaction_body_fields::encode_transaction_review(&tx_bytes, &tx).ok()?;

        Some(buffer)
    });

    match result {
        Ok(Some(buffer)) => {
            // すべての検証に成功した場合だけ出力
            unsafe {
                std::ptr::copy_nonoverlapping(buffer.as_ptr(), out_ptr, RESULT_SIZE);
            }
            1
        }

        Ok(None) => 0,
        Err(_) => -1,
    }
}

//
// STEP 15-F-2-5: MultiAsset information FFI
//
// Result buffer: 80 bytes
// [0..8]   quantity (u64 LE)
// [8..12]  asset name length (u32 LE)
// [12..40] policy ID (28 bytes)
// [40..72] asset name (0..32 bytes)
// [72..80] reserved (zero)
//
// Return:
//  1 = asset found
//  2 = end of asset list
//  0 = invalid input / parse failure
// -1 = internal panic
//
// SAFETY:
// tx_ptr must point to tx_len readable bytes.
// out_ptr must point to 80 writable bytes.
// Buffers must be valid and must not overlap.

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_transaction_asset(
    tx_ptr: *const u8,
    tx_len: usize,
    output_index: u32,
    asset_index: u32,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    const MAX_TX_SIZE: usize = 65_536;
    const RESULT_SIZE: usize = 80;

    if tx_ptr.is_null()
        || out_ptr.is_null()
        || tx_len == 0
        || tx_len > MAX_TX_SIZE
        || out_len != RESULT_SIZE
    {
        return 0;
    }

    let input_start = tx_ptr as usize;
    let output_start = out_ptr as usize;

    let Some(input_end) = input_start.checked_add(tx_len) else {
        return 0;
    };

    let Some(output_end) = output_start.checked_add(RESULT_SIZE) else {
        return 0;
    };

    if input_start < output_end && output_start < input_end {
        return 0;
    }

    let tx_bytes = unsafe { std::slice::from_raw_parts(tx_ptr, tx_len).to_vec() };

    let result = std::panic::catch_unwind(|| {
        use crate::raw_multiasset_validator::{
            extract_csl_outputs, inspect_raw_outputs, output_lists_match,
        };

        // STEP 15-F-2-25-9
        // 1. 元のCBORを直接検証する。
        let raw_outputs = inspect_raw_outputs(&tx_bytes).ok()?;

        // 2. CSLで同じTransactionを解析する。
        let tx = FixedTransaction::from_bytes(tx_bytes).ok()?;

        // 3. CSLからOutput全体を抽出する。
        let csl_outputs = extract_csl_outputs(&tx).ok()?;

        // 4. 全OutputをRaw/CSLで照合する。
        // Address, Lovelace, Policy ID, Asset Name, Quantity
        if !output_lists_match(&raw_outputs, &csl_outputs) {
            return None;
        }

        // 5. 指定されたOutputを取得する。
        let output = csl_outputs.get(output_index as usize)?;

        // 6. 既存FFIと同じ順序に資産をソートする。
        let mut assets = output.assets.clone();

        assets.sort_by(|a, b| (&a.policy_id, &a.asset_name).cmp(&(&b.policy_id, &b.asset_name)));

        // 7. 指定されたAssetを取得する。
        // 資産一覧の終端では戻り値2。
        let Some(asset) = assets.get(asset_index as usize) else {
            return Some((2, [0u8; RESULT_SIZE]));
        };

        // 8. 従来と同じ80バイト形式に変換する。
        let mut buffer = [0u8; RESULT_SIZE];

        buffer[0..8].copy_from_slice(&asset.quantity.to_le_bytes());

        buffer[8..12].copy_from_slice(&(asset.asset_name.len() as u32).to_le_bytes());

        buffer[12..40].copy_from_slice(&asset.policy_id);

        buffer[40..40 + asset.asset_name.len()].copy_from_slice(&asset.asset_name);

        Some((1, buffer))
    });

    match result {
        Ok(Some((1, buffer))) => {
            unsafe {
                std::ptr::copy_nonoverlapping(buffer.as_ptr(), out_ptr, RESULT_SIZE);
            }
            1
        }

        // 終端の場合は出力バッファを変更しない。
        Ok(Some((2, _))) => 2,

        Ok(_) => 0,
        Err(_) => -1,
    }
}
