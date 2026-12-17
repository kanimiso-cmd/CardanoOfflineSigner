//! Values exposed by the advanced review are taken from the transaction,
//! never from the wallet's description of its intent.
use crate::eternl_utxo_cbor::ParsedEternlUtxo;
use crate::raw_multiasset_validator::{RawOutput, parse_output};
use crate::transfer_signing::TransferError::{self, Inputs, Invalid, Unsupported};
use cardano_serialization_lib::{Address, FixedTransaction, RedeemerTagKind};
use minicbor::{Decoder, data::Type};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, TransferError>;
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(s, "{byte:02x}").unwrap();
    }
    s
}

// Bound recursive structures (including embedded datum CBOR) before CSL.
pub fn bounded(bytes: &[u8]) -> Result<()> {
    fn walk(d: &mut Decoder<'_>, depth: u8) -> Result<()> {
        if depth > 32 {
            return Err(Unsupported);
        }
        let ty = d.datatype()?;
        match ty {
            Type::Array | Type::ArrayIndef | Type::Map | Type::MapIndef => {
                let map = matches!(ty, Type::Map | Type::MapIndef);
                let n = if map { d.map()? } else { d.array()? };
                let mut i = 0;
                while n != Some(i) {
                    if n.is_none() && d.datatype()? == Type::Break {
                        d.skip()?;
                        break;
                    }
                    if i >= 4096 {
                        return Err(Unsupported);
                    }
                    walk(d, depth + 1)?;
                    if map {
                        walk(d, depth + 1)?;
                    }
                    i += 1;
                }
            }
            Type::Tag => {
                if d.tag()?.as_u64() == 24 {
                    let mut inner = Decoder::new(d.bytes()?);
                    walk(&mut inner, depth + 1)?;
                    if inner.position() != inner.input().len() {
                        return Err(Invalid);
                    }
                } else {
                    walk(d, depth + 1)?;
                }
            }
            Type::BytesIndef => {
                for part in d.bytes_iter()? {
                    part?;
                }
            }
            Type::StringIndef | Type::Break => return Err(Invalid),
            _ => d.skip()?,
        }
        Ok(())
    }
    let mut d = Decoder::new(bytes);
    walk(&mut d, 0)?;
    if d.position() != bytes.len() {
        return Err(Invalid);
    }
    Ok(())
}

#[derive(Default)]
pub struct Advanced {
    pub rows: Vec<(&'static str, String)>,
    policies: BTreeSet<Vec<u8>>,
    pub policy_keys: BTreeMap<u32, Vec<u8>>,
    source: Option<u32>,
    collateral_return: Option<RawOutput>,
    counts: BTreeMap<u8, usize>,
}

impl Advanced {
    // The Swift adapter can wrap the original 2201 array and explicit
    // CIP-1855 requests in {1: bstr, 2: [[index, hash, source?], ...]}.
    pub fn input_bytes<'a>(&mut self, raw: &'a [u8]) -> Result<&'a [u8]> {
        let mut d = Decoder::new(raw);
        if d.datatype()? != Type::Map {
            return Ok(raw);
        }
        if d.map()? != Some(2) || d.u8()? != 1 {
            return Err(Invalid);
        }
        let inputs = d.bytes()?;
        if d.u8()? != 2 {
            return Err(Invalid);
        }
        let count = d.array()?.ok_or(Invalid)?;
        if !(1..=16).contains(&count) {
            return Err(Unsupported);
        }
        for _ in 0..count {
            if d.array()? != Some(3) {
                return Err(Invalid);
            }
            let ix = d.u32()?;
            let hash = d.bytes()?;
            if ix >= 0x8000_0000
                || hash.len() != 28
                || self.policy_keys.insert(ix, hash.to_vec()).is_some()
            {
                return Err(Invalid);
            }
            if d.datatype()? == Type::Null {
                d.null()?;
            } else {
                let source = d.u32()?;
                if self
                    .source
                    .replace(source)
                    .is_some_and(|previous| previous != source)
                {
                    return Err(TransferError::WrongKey);
                }
            }
        }
        if d.position() != raw.len() {
            return Err(Invalid);
        }
        Ok(inputs)
    }

    pub fn mint(&mut self, d: &mut Decoder<'_>) -> Result<()> {
        let n = d.map()?.ok_or(Unsupported)?;
        if !(1..=64).contains(&n) {
            return Err(Unsupported);
        }
        for _ in 0..n {
            let policy = d.bytes()?;
            if policy.len() != 28 || !self.policies.insert(policy.to_vec()) {
                return Err(Invalid);
            }
            let count = d.map()?.ok_or(Unsupported)?;
            if !(1..=256).contains(&count) || self.rows.len() + count as usize > 256 {
                return Err(Unsupported);
            }
            let mut seen = BTreeSet::new();
            for _ in 0..count {
                let name = d.bytes()?;
                let quantity = d.i64()?;
                if name.len() > 32 || !seen.insert(name) || quantity == 0 {
                    return Err(Invalid);
                }
                let label = if quantity > 0 { "mint" } else { "burn" };
                self.rows.push((
                    label,
                    format!("{quantity:+}\n{}.{}", hex(policy), hex(name)),
                ));
            }
        }
        Ok(())
    }

    pub fn read_return(&mut self, d: &mut Decoder<'_>) -> Result<()> {
        self.collateral_return = Some(parse_output(d).map_err(|_| Invalid)?);
        Ok(())
    }

    // Sets may be tagged or untagged. Detect losses from CSL deduplication.
    pub fn count(&mut self, key: u8, d: &mut Decoder<'_>) -> Result<()> {
        if d.datatype()? == Type::Tag && d.tag()?.as_u64() != 258 {
            return Err(Invalid);
        }
        let map = key == 5 && matches!(d.datatype()?, Type::Map | Type::MapIndef);
        let n = if map { d.map()? } else { d.array()? };
        let mut i = 0;
        while n != Some(i) {
            if n.is_none() && d.datatype()? == Type::Break {
                d.skip()?;
                break;
            }
            if i >= 256 {
                return Err(Unsupported);
            }
            d.skip()?;
            if map {
                d.skip()?;
            }
            i += 1;
        }
        if i == 0 || self.counts.insert(key, i as usize).is_some() {
            return Err(Invalid);
        }
        Ok(())
    }

    pub fn witnesses(&mut self, d: &mut Decoder<'_>) -> Result<()> {
        for _ in 0..d.map()?.ok_or(Unsupported)? {
            let k = d.u8()?;
            if !matches!(k, 1 | 3..=7) {
                return Err(Unsupported);
            }
            self.count(k, d)?;
        }
        Ok(())
    }

    pub fn check_collateral(
        &mut self,
        tx: &FixedTransaction,
        network: u8,
        inputs: &[ParsedEternlUtxo],
        extra: &[ParsedEternlUtxo],
    ) -> Result<()> {
        let body = tx.body();
        let Some(refs) = body.collateral() else {
            return if extra.is_empty() {
                Ok(())
            } else {
                Err(Inputs)
            };
        };
        let mut missing = BTreeSet::new();
        for i in 0..refs.len() {
            let item = refs.get(i);
            missing.insert((item.transaction_id().to_bytes(), item.index()));
        }
        let mut sum = 0u64;
        for (input, additional) in inputs
            .iter()
            .map(|u| (u, false))
            .chain(extra.iter().map(|u| (u, true)))
        {
            if !missing.remove(&(input.tx_id.to_vec(), input.output_index)) {
                if additional {
                    return Err(Inputs);
                }
                continue;
            }
            let address = Address::from_bech32(&input.address).map_err(|_| Inputs)?;
            if input.fingerprint != inputs[0].fingerprint
                || address.network_id().ok() != Some(network)
                || address
                    .payment_cred()
                    .and_then(|c| c.to_keyhash())
                    .is_none()
            {
                return Err(Inputs);
            }
            sum = sum.checked_add(input.lovelace).ok_or(Inputs)?;
            if additional {
                self.rows.push((
                    "collateralOnly",
                    format!("{}#{}", hex(&input.tx_id), input.output_index),
                ));
                self.rows.push((
                    "collateralKey",
                    format!(
                        "m/1852'/1815'/{}'/{}/{}\n{}",
                        input.keypath.account,
                        input.keypath.role,
                        input.keypath.index,
                        input.address
                    ),
                ));
            }
        }
        if missing.is_empty() {
            let loss = u64::from(body.total_collateral().ok_or(Unsupported)?);
            let change = self
                .collateral_return
                .as_ref()
                .map_or(0, |ret| ret.lovelace);
            if loss.checked_add(change) != Some(sum) {
                return Err(Inputs);
            }
            self.rows.push(("collateralSum", sum.to_string()));
        } else if !extra.is_empty() {
            return Err(Inputs);
        }
        Ok(())
    }

    pub fn validate(
        &mut self,
        tx: &FixedTransaction,
        network: u8,
        inputs: &[ParsedEternlUtxo],
        has_extra_collateral: bool,
    ) -> Result<()> {
        let body = tx.body();
        let ws = tx.witness_set();
        let outputs = body.outputs();
        for i in 0..outputs.len() {
            let o = outputs.get(i);
            if let Some(h) = o.address().payment_cred().and_then(|c| c.to_scripthash()) {
                self.rows
                    .push(("scriptOutput", format!("#{i}  {}", h.to_hex())));
            }
            if let Some(h) = o.data_hash() {
                self.rows
                    .push(("datumHash", format!("#{i}  {}", h.to_hex())));
            }
            if let Some(data) = o.plutus_data() {
                self.rows
                    .push(("inlineDatum", format!("#{i}  {}", hex(&data.to_bytes()))));
            }
        }
        if let Some(keys) = body.required_signers() {
            if self.counts.get(&14) != Some(&keys.len()) {
                return Err(Invalid);
            }
            for i in 0..keys.len() {
                self.rows.push(("required", keys.get(i).to_hex()));
            }
        }
        let mut sorted = BTreeMap::new();
        for input in inputs {
            let address = Address::from_bech32(&input.address).map_err(|_| Inputs)?;
            let script = address
                .payment_cred()
                .ok_or(Inputs)?
                .to_scripthash()
                .map(|h| h.to_bytes());
            sorted.insert((input.tx_id, input.output_index), script);
        }
        let mut spend = BTreeMap::new();
        for (i, ((id, ix), script)) in sorted.iter().enumerate() {
            if let Some(h) = script {
                spend.insert(i, h.clone());
                self.rows
                    .push(("scriptInput", format!("#{i}  {}#{ix}\n{}", hex(id), hex(h))));
            }
        }
        if spend.len() == inputs.len() && !has_extra_collateral {
            return Err(Unsupported);
        }
        let mut native = BTreeSet::new();
        let mut signers = BTreeSet::new();
        if let Some(scripts) = ws.native_scripts() {
            if self.counts.get(&1) != Some(&scripts.len()) {
                return Err(Invalid);
            }
            for i in 0..scripts.len() {
                let s = scripts.get(i);
                let h = s.hash().to_bytes();
                if !self.policies.contains(&h) || !native.insert(h) {
                    return Err(Unsupported);
                }
                let required = s.get_required_signers();
                for j in 0..required.len() {
                    signers.insert(required.get(j).to_bytes());
                    self.rows.push(("nativeKey", required.get(j).to_hex()));
                }
                self.rows.push((
                    "native",
                    format!("{}\n{}", s.hash().to_hex(), hex(&s.to_bytes())),
                ));
            }
        }
        for (ix, key) in &self.policy_keys {
            if !signers.contains(key) || self.source.is_some_and(|v| v != inputs[0].fingerprint) {
                return Err(TransferError::WrongKey);
            }
            self.rows
                .push(("policyKey", format!("m/1855'/1815'/{ix}'\n{}", hex(key))));
        }
        let mut plutus = BTreeSet::new();
        if let Some(scripts) = ws.plutus_scripts() {
            let count: usize = [3, 6, 7].iter().filter_map(|k| self.counts.get(k)).sum();
            if count != scripts.len() {
                return Err(Invalid);
            }
            for i in 0..scripts.len() {
                let s = scripts.get(i);
                if !plutus.insert(s.hash().to_bytes()) {
                    return Err(Invalid);
                }
                self.rows.push((
                    "plutus",
                    format!("{:?}  {}", s.language_version().kind(), s.hash().to_hex()),
                ));
            }
        }
        if let Some(datums) = ws.plutus_data() {
            if self.counts.get(&4) != Some(&datums.len()) {
                return Err(Invalid);
            }
            for i in 0..datums.len() {
                self.rows.push(("datum", hex(&datums.get(i).to_bytes())));
            }
        }
        let mut scripts_needed = BTreeSet::new();
        let mut policies: BTreeMap<_, _> = self
            .policies
            .iter()
            .cloned()
            .enumerate()
            .filter(|(_, p)| !native.contains(p))
            .collect();
        if let Some(redeemers) = ws.redeemers() {
            if self.counts.get(&5) != Some(&redeemers.len()) {
                return Err(Invalid);
            }
            for i in 0..redeemers.len() {
                let r = redeemers.get(i);
                let ix = usize::try_from(u64::from(r.index())).map_err(|_| Invalid)?;
                let (label, hash) = match r.tag().kind() {
                    RedeemerTagKind::Spend => ("spend", spend.remove(&ix)),
                    RedeemerTagKind::Mint => ("policy", policies.remove(&ix)),
                    _ => return Err(Unsupported),
                };
                let h = hash.ok_or(Unsupported)?;
                self.rows.push((
                    label,
                    format!(
                        "#{ix}  {}\nmem={}  steps={}\n{}",
                        hex(&h),
                        r.ex_units().mem().to_str(),
                        r.ex_units().steps().to_str(),
                        hex(&r.data().to_bytes())
                    ),
                ));
                scripts_needed.insert(h);
            }
        }
        if !policies.is_empty()
            || !spend.is_empty()
            || !plutus.is_subset(&scripts_needed)
            || (body.reference_inputs().is_none() && scripts_needed != plutus)
        {
            return Err(Unsupported);
        }
        let executes = !scripts_needed.is_empty();
        if executes != body.script_data_hash().is_some()
            || executes != body.collateral().is_some()
            || executes != body.total_collateral().is_some()
            || (!executes && (body.collateral_return().is_some() || ws.plutus_data().is_some()))
        {
            return Err(Unsupported);
        }
        if let Some(hash) = body.script_data_hash() {
            self.rows.push(("integrity", hash.to_hex()));
        }
        if let Some(total) = body.total_collateral() {
            if u64::from(total) == 0 {
                return Err(Invalid);
            }
            self.rows.push(("loss", total.to_str()));
        }
        for (key, label, set) in [
            (13, "collateral", body.collateral()),
            (18, "reference", body.reference_inputs()),
        ] {
            if let Some(set) = set {
                if self.counts.get(&key) != Some(&set.len()) {
                    return Err(Invalid);
                }
                for i in 0..set.len() {
                    let item = set.get(i);
                    self.rows.push((
                        label,
                        format!("{}#{}", item.transaction_id().to_hex(), item.index()),
                    ));
                }
            }
        }
        if let Some(output) = body.collateral_return() {
            let raw = self.collateral_return.as_ref().ok_or(Invalid)?;
            let a = output.address();
            if a.network_id().ok() != Some(network)
                || a.payment_cred().and_then(|k| k.to_keyhash()).is_none()
                || output.has_data_hash()
                || output.has_plutus_data()
                || output.has_script_ref()
                || a.to_bytes() != raw.address
                || u64::from(output.amount().coin()) != raw.lovelace
            {
                return Err(Unsupported);
            }
            self.rows
                .push(("returnAddress", a.to_bech32(None).map_err(|_| Invalid)?));
            self.rows.push(("returnAmount", raw.lovelace.to_string()));
            for asset in &raw.assets {
                self.rows.push((
                    "returnToken",
                    format!(
                        "{}\n{}.{}",
                        asset.quantity,
                        hex(&asset.policy_id),
                        hex(&asset.asset_name)
                    ),
                ));
            }
        }
        Ok(())
    }
}
