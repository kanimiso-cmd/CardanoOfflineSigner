use minicbor::{Decoder, data::Type};
use std::collections::BTreeSet;

// STEP 15-F-2-18-2
// Transaction Output内のMultiAssetを元のCBORから検査。
// Array形式と基本的なBabbage Map形式に対応。
// 署名可否の判定は行わない。

const MAX_OUTPUTS: u64 = 100;
const MAX_ASSETS_PER_OUTPUT: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAsset {
    pub policy_id: Vec<u8>,
    pub asset_name: Vec<u8>,
    pub quantity: u64,
}
// STEP 15-F-2-25
// Transaction Output全体を検証するためのデータ構造

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOutput {
    pub address: Vec<u8>,
    pub lovelace: u64,
    pub assets: Vec<RawAsset>,
}

// Amountを解析する共通関数
fn parse_amount(decoder: &mut Decoder<'_>) -> Result<(u64, Vec<RawAsset>), &'static str> {
    let data_type = decoder.datatype().map_err(|_| "Invalid amount type")?;

    // ADAだけの場合
    if data_type != Type::Array {
        let lovelace = decoder.u64().map_err(|_| "Invalid ADA amount")?;

        return Ok((lovelace, Vec::new()));
    }

    // CNT・CNFTを含む場合
    // Amount = [lovelace, multiasset]
    let amount_len = decoder.array().map_err(|_| "Invalid amount")?;

    if amount_len != Some(2) {
        return Err("Unsupported amount structure");
    }

    let lovelace = decoder.u64().map_err(|_| "Invalid lovelace")?;

    let policy_count = decoder
        .map()
        .map_err(|_| "Invalid policy map")?
        .ok_or("Indefinite policy map")?;

    if policy_count == 0 || policy_count > 256 {
        return Err("Invalid policy count");
    }

    let mut seen_policies = BTreeSet::new();
    let mut output_assets = Vec::new();

    for _ in 0..policy_count {
        let policy = decoder.bytes().map_err(|_| "Invalid policy ID")?.to_vec();

        if policy.len() != 28 {
            return Err("Invalid policy ID length");
        }

        if !seen_policies.insert(policy.clone()) {
            return Err("Duplicate policy ID");
        }

        let asset_count = decoder
            .map()
            .map_err(|_| "Invalid asset map")?
            .ok_or("Indefinite asset map")?;

        if asset_count == 0 || asset_count > MAX_ASSETS_PER_OUTPUT as u64 {
            return Err("Invalid asset count");
        }

        let mut seen_names = BTreeSet::new();

        for _ in 0..asset_count {
            let name = decoder.bytes().map_err(|_| "Invalid asset name")?.to_vec();

            if name.len() > 32 {
                return Err("Asset name too long");
            }

            if !seen_names.insert(name.clone()) {
                return Err("Duplicate asset name");
            }

            let quantity = decoder.u64().map_err(|_| "Invalid asset quantity")?;

            if quantity == 0 {
                return Err("Zero asset quantity");
            }

            if output_assets.len() >= MAX_ASSETS_PER_OUTPUT {
                return Err("Too many assets");
            }

            output_assets.push(RawAsset {
                policy_id: policy.clone(),
                asset_name: name,
                quantity,
            });
        }
    }

    Ok((lovelace, output_assets))
}

// Outputのアドレス長を確認
fn parse_address(decoder: &mut Decoder<'_>) -> Result<Vec<u8>, &'static str> {
    let address = decoder.bytes().map_err(|_| "Invalid output address")?;

    if address.is_empty() || address.len() > 128 {
        return Err("Invalid address length");
    }

    Ok(address.to_vec())
}

fn parse_array_output(decoder: &mut Decoder<'_>) -> Result<RawOutput, &'static str> {
    let output_len = decoder
        .array()
        .map_err(|_| "Invalid output array")?
        .ok_or("Indefinite output array")?;

    if output_len != 2 && output_len != 3 {
        return Err("Unsupported output structure");
    }

    let address = parse_address(decoder)?;
    let (lovelace, assets) = parse_amount(decoder)?;

    if output_len == 3
        && decoder
            .bytes()
            .map_err(|_| "Invalid legacy datum hash")?
            .len()
            != 32
    {
        return Err("Invalid legacy datum hash");
    }

    Ok(RawOutput {
        address,
        lovelace,
        assets,
    })
}

fn parse_map_output(decoder: &mut Decoder<'_>) -> Result<RawOutput, &'static str> {
    let field_count = decoder
        .map()
        .map_err(|_| "Invalid output map")?
        .ok_or("Indefinite output map")?;

    if field_count == 0 || field_count > 4 {
        return Err("Invalid output field count");
    }

    let mut seen_keys = BTreeSet::new();
    let mut address: Option<Vec<u8>> = None;
    let mut amount: Option<(u64, Vec<RawAsset>)> = None;

    for _ in 0..field_count {
        let key = decoder.u64().map_err(|_| "Invalid output field key")?;

        if !seen_keys.insert(key) {
            return Err("Duplicate output field");
        }

        match key {
            0 => {
                address = Some(parse_address(decoder)?);
            }
            1 => {
                amount = Some(parse_amount(decoder)?);
            }
            2 => {
                let invalid = "Invalid datum";
                if decoder.array().map_err(|_| invalid)? != Some(2) {
                    return Err(invalid);
                }
                match decoder.u8().map_err(|_| invalid)? {
                    0 if decoder.bytes().map_err(|_| invalid)?.len() == 32 => {}
                    1 if decoder.tag().map_err(|_| invalid)?.as_u64() == 24 => {
                        let data = decoder.bytes().map_err(|_| invalid)?;
                        crate::advanced_signing::bounded(data).map_err(|_| invalid)?;
                    }
                    _ => return Err(invalid),
                }
            }
            3 => {
                let invalid = "Invalid script reference";
                if decoder.tag().map_err(|_| invalid)?.as_u64() != 24 {
                    return Err(invalid);
                }
                let script = decoder.bytes().map_err(|_| invalid)?;
                crate::advanced_signing::bounded(script).map_err(|_| invalid)?;
                let mut inner = Decoder::new(script);
                if inner.array().map_err(|_| invalid)? != Some(2)
                    || inner.u8().map_err(|_| invalid)? > 3
                {
                    return Err(invalid);
                }
            }
            _ => {
                return Err("Unknown output field");
            }
        }
    }

    let address = address.ok_or("Missing required output field")?;
    let (lovelace, assets) = amount.ok_or("Missing required output field")?;

    Ok(RawOutput {
        address,
        lovelace,
        assets,
    })
}

// Output形式を判定
pub(crate) fn parse_output(decoder: &mut Decoder<'_>) -> Result<RawOutput, &'static str> {
    let data_type = decoder.datatype().map_err(|_| "Invalid output type")?;

    match data_type {
        Type::Array => parse_array_output(decoder),
        Type::Map => parse_map_output(decoder),
        _ => Err("Unsupported output format"),
    }
}

pub fn inspect_raw_outputs(tx_bytes: &[u8]) -> Result<Vec<RawOutput>, &'static str> {
    if tx_bytes.is_empty() || tx_bytes.len() > 65_536 {
        return Err("Invalid transaction size");
    }

    let mut decoder = Decoder::new(tx_bytes);

    let tx_len = decoder
        .array()
        .map_err(|_| "Invalid transaction")?
        .ok_or("Indefinite transaction array")?;

    if tx_len != 3 && tx_len != 4 {
        return Err("Unsupported transaction length");
    }

    let body_len = decoder
        .map()
        .map_err(|_| "Invalid transaction body")?
        .ok_or("Indefinite body map")?;

    if body_len == 0 || body_len > 64 {
        return Err("Invalid body field count");
    }

    let mut body_keys = BTreeSet::new();
    let mut all_outputs: Option<Vec<RawOutput>> = None;

    for _ in 0..body_len {
        let key = decoder.u64().map_err(|_| "Invalid body field key")?;

        if !body_keys.insert(key) {
            return Err("Duplicate body field");
        }

        if key != 1 {
            decoder.skip().map_err(|_| "Invalid body field value")?;
            continue;
        }

        let output_count = decoder
            .array()
            .map_err(|_| "Invalid outputs array")?
            .ok_or("Indefinite outputs array")?;

        if output_count == 0 || output_count > MAX_OUTPUTS {
            return Err("Invalid output count");
        }

        let mut outputs = Vec::new();

        for _ in 0..output_count {
            outputs.push(parse_output(&mut decoder)?);
        }

        all_outputs = Some(outputs);
    }

    for required in [0u64, 1, 2] {
        if !body_keys.contains(&required) {
            return Err("Missing required body field");
        }
    }

    // Witness Set、is_valid、Auxiliary Data
    for _ in 1..tx_len {
        decoder.skip().map_err(|_| "Invalid transaction element")?;
    }

    if decoder.position() != tx_bytes.len() {
        return Err("Trailing transaction data");
    }

    all_outputs.ok_or("Outputs missing")
}

// STEP 15-F-2-23
// Raw解析結果とCSL解析結果を比較する共通関数。
// Output順序は維持し、各Output内の資産順序のみ無視する。

pub fn asset_lists_match(raw_outputs: &[Vec<RawAsset>], csl_outputs: &[Vec<RawAsset>]) -> bool {
    if raw_outputs.len() != csl_outputs.len() {
        return false;
    }

    for (raw, csl) in raw_outputs.iter().zip(csl_outputs.iter()) {
        let mut raw_assets = raw.clone();
        let mut csl_assets = csl.clone();

        let sort_assets = |assets: &mut Vec<RawAsset>| {
            assets
                .sort_by(|a, b| (&a.policy_id, &a.asset_name).cmp(&(&b.policy_id, &b.asset_name)));
        };

        sort_assets(&mut raw_assets);
        sort_assets(&mut csl_assets);

        if raw_assets != csl_assets {
            return false;
        }
    }

    true
}

// STEP 15-F-2-25-4
// 既存FFIとテストの互換性を維持する関数
pub fn inspect_raw_multiassets(tx_bytes: &[u8]) -> Result<Vec<Vec<RawAsset>>, &'static str> {
    let outputs = inspect_raw_outputs(tx_bytes)?;

    Ok(outputs.into_iter().map(|output| output.assets).collect())
}

// STEP 15-F-2-25-6
// RawOutput全体の比較。
// Output順序は維持し、各Output内のAsset順序のみ無視する。

pub fn output_lists_match(raw_outputs: &[RawOutput], csl_outputs: &[RawOutput]) -> bool {
    if raw_outputs.len() != csl_outputs.len() {
        return false;
    }

    for (raw, csl) in raw_outputs.iter().zip(csl_outputs.iter()) {
        // 送信先アドレス
        if raw.address != csl.address {
            return false;
        }

        // ADA金額
        if raw.lovelace != csl.lovelace {
            return false;
        }

        // 資産情報
        let mut raw_assets = raw.assets.clone();
        let mut csl_assets = csl.assets.clone();

        raw_assets
            .sort_by(|a, b| (&a.policy_id, &a.asset_name).cmp(&(&b.policy_id, &b.asset_name)));

        csl_assets
            .sort_by(|a, b| (&a.policy_id, &a.asset_name).cmp(&(&b.policy_id, &b.asset_name)));

        if raw_assets != csl_assets {
            return false;
        }
    }

    true
}

// STEP 15-F-2-25-8
// CSLの解析結果をRawOutputと同じ形式に変換する。

pub fn extract_csl_outputs(
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<Vec<RawOutput>, &'static str> {
    let outputs = tx.body().outputs();

    if outputs.len() == 0 || outputs.len() > MAX_OUTPUTS as usize {
        return Err("Invalid CSL output count");
    }

    let mut result = Vec::with_capacity(outputs.len());

    for index in 0..outputs.len() {
        let output = outputs.get(index);
        let address = output.address().to_bytes();

        if address.is_empty() || address.len() > 128 {
            return Err("Invalid CSL address");
        }

        let value = output.amount();

        let lovelace = value
            .coin()
            .to_str()
            .parse::<u64>()
            .map_err(|_| "Invalid CSL lovelace")?;

        let mut assets = Vec::new();

        if let Some(multiasset) = value.multiasset() {
            let policies = multiasset.keys();

            for i in 0..policies.len() {
                let policy = policies.get(i);
                let policy_id = policy.to_bytes();

                if policy_id.len() != 28 {
                    return Err("Invalid CSL policy ID");
                }

                let policy_assets = multiasset.get(&policy).ok_or("Missing CSL policy")?;

                let names = policy_assets.keys();

                for j in 0..names.len() {
                    let name = names.get(j);
                    let asset_name = name.name();

                    if asset_name.len() > 32 {
                        return Err("Invalid CSL asset name");
                    }

                    let quantity = policy_assets
                        .get(&name)
                        .ok_or("Missing CSL asset")?
                        .to_str()
                        .parse::<u64>()
                        .map_err(|_| "Invalid CSL quantity")?;

                    if quantity == 0 {
                        return Err("Zero CSL asset quantity");
                    }

                    if assets.len() >= MAX_ASSETS_PER_OUTPUT {
                        return Err("Too many CSL assets");
                    }

                    assets.push(RawAsset {
                        policy_id: policy_id.clone(),
                        asset_name,
                        quantity,
                    });
                }
            }
        }

        result.push(RawOutput {
            address,
            lovelace,
            assets,
        });
    }

    Ok(result)
}

// STEP 15-F-2-26-2
// Transaction Outputの共通検証関数
//
// Raw CBORを直接解析した結果と、
// CSLで解析した結果を全Outputで照合する。
//
// この関数自体は署名許可を判定しない。

pub fn validate_transaction_outputs(
    tx_bytes: &[u8],
    tx: &cardano_serialization_lib::FixedTransaction,
) -> Result<(), &'static str> {
    // 1. Raw CBORの構造検証
    let raw_outputs = inspect_raw_outputs(tx_bytes)?;

    // 2. CSLからOutput全体を取得
    let csl_outputs = extract_csl_outputs(tx)?;

    // 3. 全Outputを照合
    if !output_lists_match(&raw_outputs, &csl_outputs) {
        return Err("Raw/CSL Output mismatch");
    }

    Ok(())
}
