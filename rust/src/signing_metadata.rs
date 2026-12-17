// Decode the original auxiliary CBOR before CSL so that nested values are
// bounded, no duplicate label can disappear and no script is silently ignored.
use crate::transfer_signing::TransferError::{self, Invalid, Unsupported};
use cryptoxide::blake2b::Blake2b;
use minicbor::{Decoder, data::Type};
use std::collections::BTreeSet;
use std::fmt::Write;

pub(crate) struct Metadata {
    pub hash: [u8; 32],
    pub labels: Vec<(u64, String)>,
}

fn more(d: &mut Decoder<'_>, size: Option<u64>, index: usize) -> Result<bool, TransferError> {
    if let Some(n) = size {
        return Ok((index as u64) < n);
    }
    if d.datatype()? == Type::Break {
        d.skip()?;
        return Ok(false);
    }
    Ok(true)
}

fn value(
    d: &mut Decoder<'_>,
    depth: usize,
    remaining: &mut usize,
) -> Result<String, TransferError> {
    if depth > 12 || *remaining == 0 {
        return Err(Unsupported);
    }
    *remaining -= 1;
    let ty = d.datatype()?;
    match ty {
        Type::String => {
            let text = d.str()?;
            if text.len() > 64 {
                return Err(Invalid);
            }
            // Quoting and escaping preserve boundaries and expose control characters.
            Ok(format!("{text:?}"))
        }
        Type::Bytes => {
            let bytes = d.bytes()?;
            if bytes.len() > 64 {
                return Err(Invalid);
            }
            let mut s = String::from("0x");
            for b in bytes {
                write!(s, "{b:02x}").unwrap();
            }
            Ok(s)
        }
        Type::Array | Type::ArrayIndef | Type::Map | Type::MapIndef => {
            let map = matches!(ty, Type::Map | Type::MapIndef);
            let size = if map { d.map()? } else { d.array()? };
            let mut parts = Vec::new();
            let mut keys = BTreeSet::new();
            while more(d, size, parts.len())? {
                let item = value(d, depth + 1, remaining)?;
                if map {
                    if !keys.insert(item.clone()) {
                        return Err(Invalid);
                    }
                    let v = value(d, depth + 1, remaining)?;
                    parts.push(format!("{item}: {v}"));
                } else {
                    parts.push(item);
                }
            }
            let body = parts.join(", ");
            Ok(if map {
                format!("{{{body}}}")
            } else {
                format!("[{body}]")
            })
        }
        Type::U8
        | Type::U16
        | Type::U32
        | Type::U64
        | Type::I8
        | Type::I16
        | Type::I32
        | Type::I64
        | Type::Int => Ok(d.int()?.to_string()),
        _ => Err(Unsupported),
    }
}

fn labels(d: &mut Decoder<'_>) -> Result<Vec<(u64, String)>, TransferError> {
    let size = d.map()?;
    let mut remaining = 512;
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    while more(d, size, rows.len())? {
        let label = d.u64()?;
        if !seen.insert(label) {
            return Err(Invalid);
        }
        rows.push((label, value(d, 0, &mut remaining)?));
    }
    Ok(rows)
}

fn empty_scripts(d: &mut Decoder<'_>) -> Result<(), TransferError> {
    let size = d.array()?;
    if more(d, size, 0)? {
        return Err(Unsupported);
    }
    Ok(())
}

impl Metadata {
    pub fn parse(raw: &[u8]) -> Result<Self, TransferError> {
        if raw.len() > 16_384 {
            return Err(Unsupported);
        }
        let mut d = Decoder::new(raw);
        let entries = match d.datatype()? {
            Type::Map | Type::MapIndef => labels(&mut d)?,
            Type::Array => {
                if d.array()? != Some(2) {
                    return Err(Unsupported);
                }
                let items = labels(&mut d)?;
                empty_scripts(&mut d)?;
                items
            }
            Type::Tag if d.tag()?.as_u64() == 259 => {
                let size = d.map()?;
                let mut seen = BTreeSet::new();
                let mut items = None;
                while more(&mut d, size, seen.len())? {
                    let key = d.u8()?;
                    if !seen.insert(key) {
                        return Err(Invalid);
                    }
                    match key {
                        0 => items = Some(labels(&mut d)?),
                        1..=4 => empty_scripts(&mut d)?,
                        _ => return Err(Unsupported),
                    }
                }
                items.ok_or(Unsupported)?
            }
            _ => return Err(Unsupported),
        };
        if d.position() != raw.len() || entries.is_empty() {
            return Err(Invalid);
        }
        let mut hash = [0; 32];
        Blake2b::blake2b(&mut hash, raw, &[]);
        Ok(Self {
            hash,
            labels: entries,
        })
    }
}
