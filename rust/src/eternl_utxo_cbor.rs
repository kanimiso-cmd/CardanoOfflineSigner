use minicbor::Decoder;

use crate::reported_utxo_amount::parse_reported_lovelace;

// STEP 15-I-11-C
// EternlのUTXO CBORを解析する。
// UTXOの真正性や署名可否は検証しない。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cip1852PaymentPath {
    pub account: u32,
    pub role: u32,
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEternlUtxo {
    pub tx_id: [u8; 32],
    pub output_index: u32,
    pub lovelace: u64,
    pub address: String,
    pub has_keypath: bool,
    pub fingerprint: u32,
    pub keypath: Cip1852PaymentPath,
}

pub fn parse_eternl_utxos(cbor: &[u8]) -> Result<Vec<ParsedEternlUtxo>, &'static str> {
    decode_utxos(cbor, &mut UtxoField::Record)
}

#[derive(Clone, Copy)]
pub(crate) enum UtxoField {
    Record,
    Path,
    Amount,
    Address,
}

pub(crate) fn signing_utxos(cbor: &[u8]) -> Result<Vec<ParsedEternlUtxo>, UtxoField> {
    let mut field = UtxoField::Record;
    decode_utxos(cbor, &mut field).map_err(|_| field)
}

fn decode_utxos(cbor: &[u8], field: &mut UtxoField) -> Result<Vec<ParsedEternlUtxo>, &'static str> {
    let mut decoder = Decoder::new(cbor);

    let count = decoder
        .array()
        .map_err(|_| "Invalid UTXO array")?
        .ok_or("Indefinite array unsupported")?;

    if count == 0 || count > 256 {
        return Err("Invalid UTXO count");
    }

    let mut result = Vec::with_capacity(count as usize);

    for _ in 0..count {
        let tag = decoder.tag().map_err(|_| "Missing UTXO tag")?;

        if tag.as_u64() != 2201 {
            return Err("Unexpected UTXO tag");
        }

        let field_count = decoder
            .map()
            .map_err(|_| "Invalid UTXO map")?
            .ok_or("Indefinite map unsupported")?;

        if field_count != 5 {
            return Err("Unexpected UTXO field count");
        }

        let mut tx_id = None;
        let mut output_index = None;
        let mut lovelace = None;
        let mut address = None;
        let mut has_keypath = false;
        let mut fingerprint = None;
        let mut keypath: Option<Cip1852PaymentPath> = None;

        for _ in 0..field_count {
            let key = decoder.u32().map_err(|_| "Invalid UTXO field key")?;

            *field = match key {
                3 => UtxoField::Amount,
                4 => UtxoField::Path,
                5 => UtxoField::Address,
                _ => UtxoField::Record,
            };
            match key {
                1 => {
                    if tx_id.is_some() {
                        return Err("Duplicate TX ID");
                    }

                    let bytes = decoder.bytes().map_err(|_| "Invalid TX ID")?;

                    let hash: [u8; 32] = bytes.try_into().map_err(|_| "Invalid TX ID length")?;

                    tx_id = Some(hash);
                }

                2 => {
                    if output_index.is_some() {
                        return Err("Duplicate Output Index");
                    }

                    output_index = Some(decoder.u32().map_err(|_| "Invalid Output Index")?);
                }

                3 => {
                    if lovelace.is_some() {
                        return Err("Duplicate Amount");
                    }

                    let text = decoder.str().map_err(|_| "Invalid Amount text")?;

                    lovelace = Some(parse_reported_lovelace(text)?);
                }

                4 => {
                    if has_keypath {
                        return Err("Duplicate Keypath");
                    }

                    let path_tag = decoder.tag().map_err(|_| "Missing Keypath tag")?;

                    if path_tag.as_u64() != 304 {
                        return Err("Invalid Keypath tag");
                    }

                    // STEP 15-I-14
                    // crypto-keypath Mapの内部構造を検証
                    let path_fields = decoder
                        .map()
                        .map_err(|_| "Invalid Keypath map")?
                        .ok_or("Indefinite Keypath map unsupported")?;

                    if !matches!(path_fields, 2 | 3) {
                        return Err("Invalid Keypath field count");
                    }

                    let mut found_components = false;
                    let mut found_fingerprint = false;
                    let mut found_depth = false;

                    for _ in 0..path_fields {
                        let path_key = decoder.u32().map_err(|_| "Invalid Keypath field")?;

                        match path_key {
                            1 => {
                                if found_components {
                                    return Err("Duplicate Keypath components");
                                }

                                found_components = true;

                                // 5組の(index, hardened)
                                if decoder.array().map_err(|_| "Invalid Keypath array")? != Some(10)
                                {
                                    return Err("Invalid Keypath length");
                                }

                                let mut indices = [0u32; 5];
                                let mut hardened = [false; 5];

                                for i in 0..5 {
                                    indices[i] = decoder.u32().map_err(|_| "Invalid path index")?;

                                    hardened[i] =
                                        decoder.bool().map_err(|_| "Invalid hardened flag")?;
                                }

                                // CIP-1852の支払い用パス
                                if indices[0] != 1852
                                    || indices[1] != 1815
                                    || !hardened[0]
                                    || !hardened[1]
                                    || !hardened[2]
                                    || hardened[3]
                                    || hardened[4]
                                {
                                    return Err("Invalid CIP-1852 path");
                                }

                                // 現在対応する支払い用Role
                                if indices[3] > 1 {
                                    return Err("Unsupported payment role");
                                }
                                // CIP-1852の非強化部分として扱える範囲に限定
                                if indices[2] >= 0x8000_0000
                                    || indices[3] >= 0x8000_0000
                                    || indices[4] >= 0x8000_0000
                                {
                                    return Err("Invalid derivation index");
                                }

                                // 検証済みの導出パスを記録
                                keypath = Some(Cip1852PaymentPath {
                                    account: indices[2],
                                    role: indices[3],
                                    index: indices[4],
                                });
                            }

                            2 => {
                                if found_fingerprint {
                                    return Err("Duplicate fingerprint");
                                }

                                found_fingerprint = true;

                                fingerprint =
                                    Some(decoder.u32().map_err(|_| "Invalid fingerprint")?);
                            }

                            3 => {
                                // The path above contains exactly five derivation steps.
                                if found_depth
                                    || decoder.u8().map_err(|_| "Invalid Keypath depth")? != 5
                                {
                                    return Err("Invalid Keypath depth");
                                }
                                found_depth = true;
                            }
                            _ => return Err("Unknown Keypath field"),
                        }
                    }

                    if !found_components || !found_fingerprint {
                        return Err("Incomplete Keypath");
                    }

                    has_keypath = true;
                }

                5 => {
                    if address.is_some() {
                        return Err("Duplicate Address");
                    }

                    let text = decoder.str().map_err(|_| "Invalid Address text")?;

                    if text.is_empty() || text.len() > 256 {
                        return Err("Invalid Address length");
                    }

                    address = Some(text.to_string());
                }

                _ => return Err("Unsupported UTXO field"),
            }
            *field = UtxoField::Record;
        }

        result.push(ParsedEternlUtxo {
            tx_id: tx_id.ok_or("Missing TX ID")?,
            output_index: output_index.ok_or("Missing Output Index")?,
            lovelace: lovelace.ok_or("Missing Amount")?,
            address: address.ok_or("Missing Address")?,
            has_keypath,
            fingerprint: fingerprint.ok_or("Missing fingerprint")?,
            keypath: keypath.ok_or("Missing validated Keypath")?,
        });
    }

    if decoder.position() != cbor.len() {
        return Err("Trailing CBOR data");
    }

    Ok(result)
}
