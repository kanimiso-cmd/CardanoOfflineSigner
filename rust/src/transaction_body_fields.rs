use minicbor::Decoder;
use std::collections::BTreeSet;

// STEP 15-F-1
// 受信したTransaction CBORからBodyのキーを列挙する。
// 署名可否は判定しない。

pub fn inspect_body_fields(tx_bytes: &[u8]) -> Result<Vec<u64>, &'static str> {
    if tx_bytes.is_empty() || tx_bytes.len() > 65_536 {
        return Err("Invalid transaction size");
    }

    let mut decoder = Decoder::new(tx_bytes);

    // Full Transaction: [body, witness, is_valid, auxiliary?]
    let tx_count = decoder
        .array()
        .map_err(|_| "Invalid transaction array")?
        .ok_or("Indefinite transaction array unsupported")?;

    if tx_count != 3 && tx_count != 4 {
        return Err("Unsupported transaction array length");
    }

    // 最初の要素がTransaction Body
    let field_count = decoder
        .map()
        .map_err(|_| "Transaction Body is not a map")?
        .ok_or("Indefinite body map unsupported")?;

    if field_count == 0 || field_count > 64 {
        return Err("Invalid body field count");
    }

    let mut keys = BTreeSet::new();

    for _ in 0..field_count {
        // Mapキーはunsigned integerのみ許可
        let key = decoder.u64().map_err(|_| "Invalid body field key")?;

        if !keys.insert(key) {
            return Err("Duplicate body field key");
        }

        // 値を省略せず、CBOR構造として読み飛ばす
        decoder.skip().map_err(|_| "Invalid body field value")?;
    }

    // 必須フィールドの存在確認
    for required in [0u64, 1, 2] {
        if !keys.contains(&required) {
            return Err("Missing required body field");
        }
    }

    // Body以外のTransaction要素もCBORとして読み取る
    for _ in 1..tx_count {
        decoder.skip().map_err(|_| "Invalid transaction element")?;
    }

    // 末尾に余分なデータがないか確認
    if decoder.position() != tx_bytes.len() {
        return Err("Trailing transaction data");
    }

    Ok(keys.into_iter().collect())
}

// STEP 15-G-1
// Transaction Bodyフィールドの分類。
// これは構造分類であり、署名許可判定ではない。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFieldStatus {
    // 基本送金に必要。ただし値の検証は別途必要。
    BasicField,

    // 既知の項目だが、詳細検証は未実装。
    RequiresValidation,

    // 現在の標準モードで未対応。
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedBodyField {
    pub key: u64,
    pub status: BodyFieldStatus,
}

pub fn classify_body_fields(tx_bytes: &[u8]) -> Result<Vec<ClassifiedBodyField>, &'static str> {
    let keys = inspect_body_fields(tx_bytes)?;

    let fields = keys
        .into_iter()
        .map(|key| {
            let status = match key {
                // Inputs, Outputs, Fee
                0 | 1 | 2 => BodyFieldStatus::BasicField,

                // TTL (invalid_hereafter)
                3 => BodyFieldStatus::RequiresValidation,

                // その他は詳細対応まで未対応扱い
                _ => BodyFieldStatus::Unsupported,
            };

            ClassifiedBodyField { key, status }
        })
        .collect();

    Ok(fields)
}

// STEP 15-G-2
// Transaction Bodyのキー2（Fee）をRaw CBORから取得する。
// 署名可否は判定しない。

pub fn inspect_body_fee(tx_bytes: &[u8]) -> Result<u64, &'static str> {
    // 既存の構造検証を先に実行する。
    // 重複キー、必須キー欠落、余分な末尾データ等を拒否。
    inspect_body_fields(tx_bytes)?;

    let mut decoder = Decoder::new(tx_bytes);

    let tx_count = decoder
        .array()
        .map_err(|_| "Invalid transaction array")?
        .ok_or("Indefinite transaction array")?;

    if tx_count != 3 && tx_count != 4 {
        return Err("Invalid transaction length");
    }

    let field_count = decoder
        .map()
        .map_err(|_| "Invalid body map")?
        .ok_or("Indefinite body map")?;

    let mut fee: Option<u64> = None;

    for _ in 0..field_count {
        let key = decoder.u64().map_err(|_| "Invalid body field key")?;

        if key == 2 {
            fee = Some(decoder.u64().map_err(|_| "Invalid fee value")?);
        } else {
            decoder.skip().map_err(|_| "Invalid body field value")?;
        }
    }

    fee.ok_or("Missing fee")
}

// STEP 15-G-4
// Raw CBORとCSLのTransaction Feeを照合する。
// 署名可否の判定や、Feeの妥当性判定は行わない。

pub fn validate_transaction_fee(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<u64, &'static str> {
    // 1. 元のCBORからFeeを取得
    let raw_fee = inspect_body_fee(tx_bytes)?;

    // 2. CSLからFeeを取得
    let csl_fee = tx
        .body()
        .fee()
        .to_str()
        .parse::<u64>()
        .map_err(|_| "Invalid CSL fee")?;

    // 3. 両者を照合
    if raw_fee != csl_fee {
        return Err("Raw/CSL Fee mismatch");
    }

    Ok(raw_fee)
}

// STEP 15-G-8-1
// Transaction Bodyのキー0（Inputs）をRaw CBORから解析する。
// UTXOの実在性や所有権、署名可否は判定しない。

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTransactionInput {
    pub tx_id: [u8; 32],
    pub output_index: u32,
}

pub fn inspect_body_inputs(tx_bytes: &[u8]) -> Result<Vec<RawTransactionInput>, &'static str> {
    // 既存のTransaction構造検証を再利用
    inspect_body_fields(tx_bytes)?;

    let mut decoder = Decoder::new(tx_bytes);

    decoder
        .array()
        .map_err(|_| "Invalid transaction array")?
        .ok_or("Indefinite transaction array unsupported")?;

    let field_count = decoder
        .map()
        .map_err(|_| "Invalid body map")?
        .ok_or("Indefinite body map unsupported")?;

    let mut inputs = None;

    for _ in 0..field_count {
        let key = decoder.u64().map_err(|_| "Invalid body field key")?;

        if key != 0 {
            decoder.skip().map_err(|_| "Invalid body field value")?;
            continue;
        }

        // CardanoのInputsは、通常配列またはTag 258付きSet。
        // タグがある場合は258のみ許可する。
        if decoder.datatype().map_err(|_| "Invalid inputs CBOR type")? == minicbor::data::Type::Tag
        {
            let tag = decoder.tag().map_err(|_| "Invalid inputs tag")?;

            if tag.as_u64() != 258 {
                return Err("Unsupported inputs tag");
            }
        }

        let count = decoder.array().map_err(|_| "Invalid inputs array")?;
        if matches!(count, Some(0 | 257..)) {
            return Err("Invalid input count");
        }

        let mut parsed = Vec::new();
        let mut seen = BTreeSet::new();
        while count != Some(parsed.len() as u64) {
            if count.is_none()
                && decoder.datatype().map_err(|_| "Invalid inputs array")?
                    == minicbor::data::Type::Break
            {
                decoder.skip().map_err(|_| "Invalid inputs array")?;
                break;
            }
            if parsed.len() >= 256 {
                return Err("Invalid input count");
            }
            let item_count = decoder.array().map_err(|_| "Invalid input structure")?;
            if !matches!(item_count, Some(2) | None) {
                return Err("Invalid input array length");
            }

            let tx_id_bytes = decoder
                .bytes()
                .map_err(|_| "Invalid input transaction ID")?;

            let tx_id: [u8; 32] = tx_id_bytes
                .try_into()
                .map_err(|_| "Invalid transaction ID length")?;

            let index = decoder.u64().map_err(|_| "Invalid input output index")?;

            let output_index = u32::try_from(index).map_err(|_| "Input index out of range")?;

            if item_count.is_none() {
                if decoder.datatype().map_err(|_| "Incomplete input")?
                    != minicbor::data::Type::Break
                {
                    return Err("Invalid input array length");
                }
                decoder.skip().map_err(|_| "Incomplete input")?;
            }
            if !seen.insert((tx_id, output_index)) {
                return Err("Duplicate transaction input");
            }

            parsed.push(RawTransactionInput {
                tx_id,
                output_index,
            });
        }

        if parsed.is_empty() {
            return Err("Invalid input count");
        }
        inputs = Some(parsed);
    }

    inputs.ok_or("Missing transaction inputs")
}

// STEP 15-G-8-3
// CSLからTransaction Inputsを取り出し、
// Raw CBORの解析結果と照合する。

pub fn extract_csl_inputs(
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<Vec<RawTransactionInput>, &'static str> {
    let csl_inputs = tx.body().inputs();

    if csl_inputs.len() == 0 || csl_inputs.len() > 256 {
        return Err("Invalid CSL input count");
    }

    let mut result = Vec::new();
    let mut seen = BTreeSet::new();

    for i in 0..csl_inputs.len() {
        let input = csl_inputs.get(i);

        let tx_id: [u8; 32] = input
            .transaction_id()
            .to_bytes()
            .try_into()
            .map_err(|_| "Invalid CSL transaction ID length")?;

        let output_index = input.index();

        if !seen.insert((tx_id, output_index)) {
            return Err("Duplicate CSL transaction input");
        }

        result.push(RawTransactionInput {
            tx_id,
            output_index,
        });
    }

    Ok(result)
}

// Inputsは集合として比較する。
// 配列の順序が違っても内容が同じなら一致。
pub fn input_lists_match(raw: &[RawTransactionInput], csl: &[RawTransactionInput]) -> bool {
    if raw.len() != csl.len() {
        return false;
    }

    let mut raw_sorted = raw.to_vec();
    let mut csl_sorted = csl.to_vec();

    raw_sorted.sort_by_key(|input| (input.tx_id, input.output_index));

    csl_sorted.sort_by_key(|input| (input.tx_id, input.output_index));

    raw_sorted == csl_sorted
}

pub fn validate_transaction_inputs(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<Vec<RawTransactionInput>, &'static str> {
    let raw_inputs = inspect_body_inputs(tx_bytes)?;
    let csl_inputs = extract_csl_inputs(tx)?;

    if !input_lists_match(&raw_inputs, &csl_inputs) {
        return Err("Raw/CSL Inputs mismatch");
    }

    Ok(raw_inputs)
}

// STEP 15-G-9-1
// 基本送金以外のTransaction Bodyフィールドを拒否する。
// 署名許可を与える関数ではない。

pub fn validate_basic_body_fields(tx_bytes: &[u8]) -> Result<(), &'static str> {
    let fields = classify_body_fields(tx_bytes)?;

    for field in fields {
        match field.status {
            BodyFieldStatus::BasicField => {}

            BodyFieldStatus::RequiresValidation => {
                return Err("Body field requires validation");
            }

            BodyFieldStatus::Unsupported => {
                return Err("Unsupported body field");
            }
        }
    }

    Ok(())
}

// STEP 15-G-10-1
// Transaction Bodyのキー3（TTL）をRaw CBORから取得する。
// TTLが存在しない場合はNoneを返す。
// 有効期限が切れていないかどうかは判定しない。

pub fn inspect_body_ttl(tx_bytes: &[u8]) -> Result<Option<u64>, &'static str> {
    // 既存の構造検証を実施
    inspect_body_fields(tx_bytes)?;

    let mut decoder = Decoder::new(tx_bytes);

    decoder
        .array()
        .map_err(|_| "Invalid transaction array")?
        .ok_or("Indefinite transaction array unsupported")?;

    let field_count = decoder
        .map()
        .map_err(|_| "Invalid body map")?
        .ok_or("Indefinite body map unsupported")?;

    let mut ttl = None;

    for _ in 0..field_count {
        let key = decoder.u64().map_err(|_| "Invalid body field key")?;

        if key == 3 {
            ttl = Some(decoder.u64().map_err(|_| "Invalid TTL value")?);
        } else {
            decoder.skip().map_err(|_| "Invalid body field value")?;
        }
    }

    Ok(ttl)
}

// STEP 15-G-10-2
// Raw CBORとCSLのTTLを照合する。
// TTLの有効期限そのものは判定しない。

pub fn validate_transaction_ttl(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<Option<u64>, &'static str> {
    // 1. Raw CBORからTTLを取得
    let raw_ttl = inspect_body_ttl(tx_bytes)?;

    // 2. CSLからTTLを取得
    let csl_ttl = tx
        .body()
        .ttl_bignum()
        .map(|value| value.to_str().parse::<u64>().map_err(|_| "Invalid CSL TTL"))
        .transpose()?;

    // 3. 値と有無の両方を比較
    if raw_ttl != csl_ttl {
        return Err("Raw/CSL TTL mismatch");
    }

    Ok(raw_ttl)
}

// STEP 15-G-10-3
// 基本送金フィールドとTTLの構造的な検証。
// この関数は署名許可を意味しない。

pub fn validate_basic_body_fields_with_ttl(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<Option<u64>, &'static str> {
    let fields = classify_body_fields(tx_bytes)?;

    // 未対応フィールドを拒否
    for field in fields {
        match field.status {
            BodyFieldStatus::BasicField => {}

            BodyFieldStatus::RequiresValidation => {
                // 現時点で追加対応するのはTTLだけ
                if field.key != 3 {
                    return Err("Body field requires validation");
                }
            }

            BodyFieldStatus::Unsupported => {
                return Err("Unsupported body field");
            }
        }
    }

    // TTLの有無と値をRaw/CSLで照合
    validate_transaction_ttl(tx_bytes, tx)
}

// STEP 15-G-12-1
// 対応済みのTransaction要素をRaw/CSLで照合する。
// 署名許可は判定しない。

fn validate_supported_transaction_parts(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<(), &'static str> {
    // Outputs: Address・ADA・MultiAsset
    crate::raw_multiasset_validator::validate_transaction_outputs(tx_bytes, tx)?;

    // Fee
    validate_transaction_fee(tx_bytes, tx)?;

    // Inputs
    validate_transaction_inputs(tx_bytes, tx)?;

    Ok(())
}

// STEP 15-G-11-1
// 基本取引の構造とRaw/CSLの整合性をまとめて検証する。
// 署名許可を判定する関数ではない。

pub fn validate_basic_transaction_structure(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<Option<u64>, &'static str> {
    // 1. Bodyフィールドを検証し、TTLを照合
    // 未対応フィールドがあれば拒否する。
    let ttl = validate_basic_body_fields_with_ttl(tx_bytes, tx)?;

    // 2. Outputs・Fee・Inputsを共通検証
    validate_supported_transaction_parts(tx_bytes, tx)?;

    // 有効期限の判定は行っていない。
    Ok(ttl)
}

// STEP 15-G-11-3
// Transaction Bodyのフィールド分類結果を返す。
// 署名許可判定には使用しない。

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionFieldReport {
    pub ttl: Option<u64>,
    pub unsupported_keys: Vec<u64>,
    pub requires_validation_keys: Vec<u64>,
}

pub fn inspect_transaction_field_report(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<TransactionFieldReport, &'static str> {
    let fields = classify_body_fields(tx_bytes)?;

    let mut unsupported_keys = Vec::new();
    let mut requires_validation_keys = Vec::new();

    for field in fields {
        match field.status {
            BodyFieldStatus::BasicField => {}

            BodyFieldStatus::RequiresValidation => {
                requires_validation_keys.push(field.key);
            }

            BodyFieldStatus::Unsupported => {
                unsupported_keys.push(field.key);
            }
        }
    }

    // TTLのRaw/CSL照合
    let ttl = validate_transaction_ttl(tx_bytes, tx)?;

    Ok(TransactionFieldReport {
        ttl,
        unsupported_keys,
        requires_validation_keys,
    })
}

// STEP 15-G-11-5
// 表示用解析・構造検証・署名審査を明確に分離する。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructureReviewStatus {
    // 対応済みフィールドの構造照合が成功
    PassedSupportedFields,

    // 未対応フィールドがあるため厳格検証は未完了
    IncompleteUnsupportedFields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningReviewStatus {
    // 署名許可判定はまだ実装していない
    NotEvaluated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionReviewReport {
    pub fields: TransactionFieldReport,
    pub structure: StructureReviewStatus,
    pub signing: SigningReviewStatus,
}

pub fn inspect_transaction_review(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<TransactionReviewReport, &'static str> {
    // 1. Bodyフィールド情報を取得し、TTLを照合
    let fields = inspect_transaction_field_report(tx_bytes, tx)?;

    // 2. Outputs・Fee・Inputsを必ず検証
    // 未対応フィールドがあっても省略しない。
    validate_supported_transaction_parts(tx_bytes, tx)?;

    // 3. TTL以外の追加検証待ちフィールドは
    // 現時点ではレポートの正常状態として扱わない。
    if fields.requires_validation_keys.iter().any(|&key| key != 3) {
        return Err("Body field requires validation");
    }

    // 4. 未対応フィールドの有無を分類
    let structure = if fields.unsupported_keys.is_empty() {
        StructureReviewStatus::PassedSupportedFields
    } else {
        StructureReviewStatus::IncompleteUnsupportedFields
    };

    // 5. 署名審査は常に未実施
    Ok(TransactionReviewReport {
        fields,
        structure,
        signing: SigningReviewStatus::NotEvaluated,
    })
}

// STEP 15-G-12-3
// Transaction Reviewを固定800バイトへ変換する。
// FFI公開前のRust内部実装。

pub const TRANSACTION_REVIEW_BUFFER_SIZE: usize = 800;
pub const TRANSACTION_REVIEW_VERSION: u32 = 1;

pub fn encode_transaction_review(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<[u8; TRANSACTION_REVIEW_BUFFER_SIZE], &'static str> {
    // 1. 既存の検証レポートを取得
    let report = inspect_transaction_review(tx_bytes, tx)?;

    // 2. キーと分類を取得
    let fields = classify_body_fields(tx_bytes)?;

    if fields.is_empty() || fields.len() > 64 {
        return Err("Invalid review field count");
    }

    let mut buffer = [0u8; TRANSACTION_REVIEW_BUFFER_SIZE];

    // Version
    buffer[0..4].copy_from_slice(&TRANSACTION_REVIEW_VERSION.to_le_bytes());

    // Buffer Size
    buffer[4..8].copy_from_slice(&(TRANSACTION_REVIEW_BUFFER_SIZE as u32).to_le_bytes());

    // TTL: 未設定なら0。存在フラグで区別。
    if let Some(ttl) = report.fields.ttl {
        buffer[8..16].copy_from_slice(&ttl.to_le_bytes());
        buffer[16..20].copy_from_slice(&1u32.to_le_bytes());
    }

    // Structure Review Status
    let structure_code: u32 = match report.structure {
        StructureReviewStatus::PassedSupportedFields => 1,
        StructureReviewStatus::IncompleteUnsupportedFields => 2,
    };

    buffer[20..24].copy_from_slice(&structure_code.to_le_bytes());

    // Signing Review Status
    // 現時点ではNotEvaluated以外を定義しない。
    let signing_code: u32 = match report.signing {
        SigningReviewStatus::NotEvaluated => 0,
    };

    buffer[24..28].copy_from_slice(&signing_code.to_le_bytes());

    // Body field count
    let count = u32::try_from(fields.len()).map_err(|_| "Invalid field count")?;

    buffer[28..32].copy_from_slice(&count.to_le_bytes());

    // 各Bodyフィールドを12バイトで格納
    for (i, field) in fields.iter().enumerate() {
        let offset = 32 + i * 12;

        buffer[offset..offset + 8].copy_from_slice(&field.key.to_le_bytes());

        let status_code: u32 = match field.status {
            BodyFieldStatus::BasicField => 0,
            BodyFieldStatus::RequiresValidation => 1,
            BodyFieldStatus::Unsupported => 2,
        };

        buffer[offset + 8..offset + 12].copy_from_slice(&status_code.to_le_bytes());
    }

    Ok(buffer)
}
