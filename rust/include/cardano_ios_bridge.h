
#ifndef CARDANO_IOS_BRIDGE_H
#define CARDANO_IOS_BRIDGE_H

#include <stdint.h>
#include <stddef.h>


/*
 * Warning FFI ABI
 *
 * Version 1
 * WarningFfiData: 16 bytes
 *
 * Warning code:
 *   1001 = Input amount unverified
 *   1002 = Reported balance mismatch
 *   1003 = Input credential not matched
 *   1004 = Output ownership unverified
 *   1005 = Signing not evaluated
 *
 * Severity:
 *   1 = Critical
 *   2 = Warning
 *   3 = Information
 */

typedef struct {
    uint32_t code;
    uint32_t severity;
    uint32_t count;
    uint32_t has_count;
} CardanoWarningFfiData;

/* Returns the warning FFI ABI version. */
uint32_t cardano_ffi_warning_abi_version(void);

/* Returns sizeof(CardanoWarningFfiData) in Rust. */
uint32_t cardano_ffi_warning_data_size(void);


/*
 * STEP 15-I-23-W-D
 *
 * Transaction review warning retrieval.
 *
 * This function is for display/review only.
 * It does NOT authorize transaction signing.
 *
 * Return values:
 *   0  = Success
 *  -1  = InvalidInput
 *  -2  = NullPointer
 *  -3  = BufferTooSmall
 *  -4  = TooManyWarnings
 *  -5  = InternalError
 *
 * Two-step usage:
 *
 * 1. Query the required number of warnings:
 *      out_ptr = NULL
 *      out_capacity = 0
 *
 * 2. Allocate enough CardanoWarningFfiData entries
 *    and call again.
 *
 * On Success, out_count_ptr receives the required count.
 * On BufferTooSmall, it also receives the required count.
 *
 * On other errors, out_count_ptr is not updated.
 *
 * Caller requirements:
 * - All non-NULL pointers must reference valid memory.
 * - Input buffers must remain valid during the call.
 * - Output buffers must be writable and non-overlapping.
 * - account_xpub must contain a 64-byte extended public key.
 *
 * The supplied Account XPub is not authenticated
 * as belonging to the signer by this function.
 */
int32_t cardano_ffi_transaction_warnings(
    const uint8_t *tx_ptr,
    size_t tx_len,
    const uint8_t *utxo_ptr,
    size_t utxo_len,
    const uint8_t *xpub_ptr,
    size_t xpub_len,
    uint32_t account_index,
    CardanoWarningFfiData *out_ptr,
    size_t out_capacity,
    uint32_t *out_count_ptr
);

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Transaction signing. Inputs are raw transaction CBOR and the CBOR array of tagged Eternl UTXOs,
 * optionally wrapped as {1: UTXO array bytes, 2: [[policy index, key hash, source or null], ...]}.
 * mode: 0 = Safe (default), 1 = Normal. Both require complete spending records.
 * 0x81 = Normal with missing spending records, only for a nonempty proper subset.
 * Review reports the known subtotal and count, plus one unknownInput row per omission.
 * Signing with 0x81 requires explicit risk acceptance for this specific review.
 * A signature authorizes the entire body. All other mode values are rejected.
 * Review returns a 12-item CBOR array: hash, network, reported total,
 * input count, expiry, start, output addresses, stake changes or null, metadata or null,
 * DRep certificate or null, advanced review rows, and DRep voter key or null.
 * Signing additionally requires a 96-byte Cardano root
 * and the 32-byte hash approved by the user. Output must not overlap inputs.
 * Returns written bytes (>0), or -1 malformed, -2 unsupported, -3 ADA balance
 * mismatch, -4 wrong signer, -5 changed hash, -6 internal/output error, -7 restricted by Safe Mode,
 * -8 invalid existing key signature, -9 unsupported redeemer purpose, -10 script/witness mismatch,
 * -11 output datum or integrity mismatch, -12 unsupported collateral, -13 unsupported withdrawal,
 * -14 missing script data or hash, -15 unsupported native script,
 * -18 nonzero script withdrawal, -19 missing or mismatched withdrawal redeemer,
 * -20 zero key withdrawal, -21 unsupported bootstrap witness, -22 duplicate signer,
 * -23 no new signature, -24 zero signature placeholder,
 * -25 transaction inputs, -26 QR UTXO format, -27 missing spending records,
 * -28 duplicate UTXO, -29 unrelated UTXO, -30 network, -31 key fingerprint,
 * -32 input address, -33 collateral balance, -34 partial collateral records,
 * -35 collateral key, -36 UTXO amount, -37 payment path, -38 amount overflow,
 * -39 conflicting reference input, -40 invalid spend pointer, -41 mint redeemer,
 * -42 missing spend redeemer, -43 excess Plutus scripts.
 * In partial reviews an unknownSpend row identifies a spend redeemer by
 * body index and transaction reference. Its script hash is unverified.
 * On -27 only, review writes required and matched counts (two uint16 LE)
 * if capacity >= 4. This is not a review or signature result.
 * Normal mode verifies supplied VKey witnesses and returns only newly generated ones.
 */
int32_t cardano_ffi_review_transfer_in_mode(
    uint8_t mode,
    const uint8_t *tx, size_t tx_len, const uint8_t *inputs, size_t inputs_len,
    uint8_t *output, size_t capacity
);
int32_t cardano_ffi_sign_transfer_in_mode(
    uint8_t mode,
    const uint8_t *tx, size_t tx_len, const uint8_t *inputs, size_t inputs_len,
    const uint8_t *root, size_t root_len, const uint8_t *approved_hash, size_t hash_len,
    uint8_t *output, size_t capacity
);

// 96バイトのマスター鍵から64バイトの
// 拡張公開鍵を導出する。
//
// root_ptr: 96バイトの読み取り可能領域
// purpose: 1852 または 1854
// account_index: 1852なら0～23、1854なら0
// out_ptr: 64バイトの書き込み可能領域
//
// 1 = 成功
// 0 = 入力エラー
// -1 = Rust内部エラー
//
// 呼び出し中、入力・出力バッファは有効であること。
// 本番用の鍵には使用しない。
int32_t cardano_ffi_derive_xpub(
    const uint8_t *root_ptr,
    size_t root_len,
    uint32_t purpose,
    uint32_t account_index,
    uint8_t *out_ptr,
    size_t out_len
);

// STEP 14-D: Transaction Hash
// CBOR形式のCardanoトランザクションから
// 32バイトの署名対象ハッシュを取得する。
//
// 1 = 成功
// 0 = 入力不正・CBOR解析失敗
// -1 = Rust内部エラー
//
// tx_ptr: CBORデータ
// tx_len: CBORデータのバイト数（1～65536）
// out_ptr: 32バイトの書き込み可能領域
// out_len: 32
//
// 入出力バッファは重ならないこと。
int32_t cardano_ffi_transaction_hash(
    const uint8_t *tx_ptr,
    size_t tx_len,
    uint8_t *out_ptr,
    size_t out_len
);

// STEP 15-C: Transaction Summary
//
// Cardano Transaction CBORから
// 手数料と出力数を取得する。
//
// 出力は16バイト固定。
// Byte 0..7   : fee (uint64, little-endian)
// Byte 8..11  : output count (uint32, little-endian)
// Byte 12..15 : reserved (zero)
//
// 戻り値:
//  1 = 成功
//  0 = 入力不正・CBOR解析失敗
// -1 = Rust内部エラー
//
// tx_ptrとout_ptrは重ならないこと。
// 署名処理や取引承認は行わない。

int32_t cardano_ffi_transaction_summary(
    const uint8_t *tx_ptr,
    size_t tx_len,
    uint8_t *out_ptr,
    size_t out_len
);

// STEP 15-D: Transaction Output Information
//
// 指定された出力番号の情報を取得する。
//
// 出力バッファは256バイト固定。
// Byte 0..7   : lovelace (uint64, little-endian)
// Byte 8..11  : address length (uint32, little-endian)
// Byte 12..15 : flags (uint32, little-endian)
//   bit 0 = multiasset present
//   bit 1 = datum present
//   bit 2 = script reference present
// Byte 16..   : raw address bytes
// Remaining   : zero
//
// Return:
//  1 = success
//  0 = invalid input / unsupported data
// -1 = Rust internal panic
//
// tx_ptr と out_ptr は重ならないこと。
// 署名処理・取引承認は行わない。

int32_t cardano_ffi_transaction_output(
    const uint8_t *tx_ptr,
    size_t tx_len,
    uint32_t output_index,
    uint8_t *out_ptr,
    size_t out_len
);

/*
 * STEP 15-F-1: Transaction Body Field Enumeration
 *
 * Reads the keys present in the Transaction Body CBOR map.
 *
 * Output buffer: exactly 520 bytes.
 *
 * Bytes 0..3:   field count (uint32_t, little-endian)
 * Bytes 4..7:   reserved, zero
 * Bytes 8..519: up to 64 field keys
 *               (uint64_t each, little-endian)
 *
 * Unused bytes remain zero.
 *
 * Returns:
 *   1 = success
 *   0 = invalid input or unsupported structure
 *  -1 = internal panic
 *
 * Input and output memory regions must not overlap.
 * tx_ptr must reference tx_len readable bytes.
 * out_ptr must reference 520 writable bytes.
 */
int32_t cardano_ffi_transaction_body_fields(
    const uint8_t *tx_ptr,
    size_t tx_len,
    uint8_t *out_ptr,
    size_t out_len
);

/*
 * STEP 15-G-12-5: Transaction Review
 *
 * Output buffer: exactly 800 bytes.
 * Format version: 1.
 * All numeric fields are little-endian.
 *
 * Bytes 0..3:   version (uint32_t, always 1)
 * Bytes 4..7:   buffer size (uint32_t, 800)
 * Bytes 8..15:  TTL (uint64_t, zero if absent)
 * Bytes 16..19: TTL present (uint32_t, 0 or 1)
 * Bytes 20..23: structure status (uint32_t)
 *                1 = supported fields passed
 *                2 = unsupported fields present
 * Bytes 24..27: signing review (uint32_t, always 0)
 *                0 = NOT EVALUATED
 * Bytes 28..31: body field count (uint32_t, 1..64)
 *
 * Bytes 32..799:
 *   Up to 64 entries, 12 bytes each:
 *   [0..7]  body field key (uint64_t)
 *   [8..11] field classification (uint32_t)
 *
 * Classification:
 *   0 = BasicField
 *   1 = RequiresValidation
 *   2 = Unsupported
 *
 * Unused bytes are zero.
 *
 * Return:
 *   1 = success
 *   0 = invalid input / validation failure
 *  -1 = internal panic
 *
 * A successful result DOES NOT authorize signing.
 *
 * Output remains unchanged on failure.
 * Input and output buffers must not overlap.
 * Both pointers must reference valid memory regions.
 */

int32_t cardano_ffi_transaction_review(
    const uint8_t *tx_ptr,
    size_t tx_len,
    uint8_t *out_ptr,
    size_t out_len
);

/*
 * STEP 15-F-2: Transaction Native Asset Information
 *
 * Retrieves one native asset from a specified transaction output.
 *
 * Output buffer: exactly 80 bytes.
 *
 * Bytes 0..7:   quantity (uint64_t, little-endian)
 * Bytes 8..11:  asset name length (uint32_t, little-endian)
 * Bytes 12..39: policy ID (28 bytes)
 * Bytes 40..71: asset name (0..32 bytes)
 * Bytes 72..79: reserved, zero
 *
 * Assets are enumerated in ascending Policy ID /
 * Asset Name byte order.
 *
 * Returns:
 *   1 = asset found
 *   2 = end of asset list
 *   0 = invalid input or parse failure
 *  -1 = internal panic
 *
 * Output buffer remains unchanged unless return value is 1.
 *
 * tx_ptr must reference tx_len readable bytes.
 * out_ptr must reference 80 writable bytes.
 * The memory regions must not overlap.
 */
int32_t cardano_ffi_transaction_asset(
    const uint8_t *tx_ptr,
    size_t tx_len,
    uint32_t output_index,
    uint32_t asset_index,
    uint8_t *out_ptr,
    size_t out_len
);
#ifdef __cplusplus
}
#endif

#endif
