//! Values exposed by the advanced review are taken from the transaction,
//! never from the wallet's description of its intent.
use crate::eternl_utxo_cbor::ParsedEternlUtxo;
use crate::raw_multiasset_validator::{RawOutput, parse_output};
use crate::transfer_signing::TransferError::{self, Invalid, Unsupported};
use cardano_serialization_lib::{Address, FixedTransaction, RedeemerTagKind};
use cryptoxide::blake2b::Blake2b;
use cryptoxide::curve25519::Ge;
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

// Reject non-canonical field encodings and small-order points in untrusted
// witnesses. Ge::from_bytes decodes the negated point for verification, so
// compare the y coordinate without the x sign bit.
fn valid_witness_point(bytes: &[u8]) -> bool {
    let Ok(encoded) = <&[u8; 32]>::try_from(bytes) else {
        return false;
    };
    let Some(point) = Ge::from_bytes(encoded) else {
        return false;
    };
    let canonical = point.to_bytes();
    canonical[..31] == encoded[..31]
        && (canonical[31] & 0x7f) == (encoded[31] & 0x7f)
        && point.double().double().double().to_bytes() != Ge::ZERO.to_bytes()
}

#[derive(Default)]
pub struct Advanced {
    pub existing_keys: BTreeSet<Vec<u8>>,
    pub rows: Vec<(&'static str, String)>,
    pub voter: Option<cardano_serialization_lib::Ed25519KeyHash>,
    vote_count: usize,
    policies: BTreeSet<Vec<u8>>,
    pub policy_keys: BTreeMap<u32, Vec<u8>>,
    source: Option<u32>,
    collateral_return: Option<RawOutput>,
    counts: BTreeMap<u8, usize>,
    datum_set: Option<Vec<u8>>,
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

    // Conway governance operations are independent of delegation certificates.
    // Count the original entries before CSL can normalize sets or maps.
    pub fn governance_field(&mut self, k: u8, d: &mut Decoder<'_>) -> Result<()> {
        match k {
            19 => {
                let voters = d.map()?.ok_or(Unsupported)?;
                if !(1..=64).contains(&voters) {
                    return Err(Invalid);
                }
                self.counts.insert(19, voters as usize);
                for _ in 0..voters {
                    d.skip()?;
                    let n = d.map()?.ok_or(Unsupported)?;
                    if !(1..=256).contains(&n) {
                        return Err(Invalid);
                    }
                    self.vote_count += n as usize;
                    if self.vote_count > 256 {
                        return Err(Unsupported);
                    }
                    for _ in 0..n {
                        d.skip()?;
                        d.skip()?;
                    }
                }
            }
            20 => self.count(k, d)?,
            21 | 22 => {
                let amount = d.u64()?;
                if k == 22 && amount == 0 {
                    return Err(Invalid);
                }
                self.rows.push((
                    if k == 21 { "treasury" } else { "donation" },
                    amount.to_string(),
                ));
            }
            _ => return Err(Unsupported),
        }
        Ok(())
    }

    pub fn check_governance(
        &mut self,
        body: &cardano_serialization_lib::TransactionBody,
        network: u8,
    ) -> Result<u64> {
        use cardano_serialization_lib::{DRep, VoteKind};
        let mut out = body.donation().map_or(0, u64::from);
        if let Some(votes) = body.voting_procedures() {
            let voters = votes.get_voters();
            if self.counts.get(&19) != Some(&voters.len()) {
                return Err(Invalid);
            }
            let mut count = 0;
            for i in 0..voters.len() {
                let voter = voters.get(i).ok_or(Invalid)?;
                if let Some(key) = voter.to_drep_credential().and_then(|c| c.to_keyhash()) {
                    if self.voter.replace(key.clone()).is_some() {
                        return Err(Unsupported);
                    }
                    self.rows.push((
                        "drepVoter",
                        DRep::new_key_hash(&key)
                            .to_bech32(true)
                            .map_err(|_| Invalid)?,
                    ));
                } else {
                    self.rows.push(("otherVoter", hex(&voter.to_bytes())));
                }
                let ids = votes.get_governance_action_ids_by_voter(&voter);
                count += ids.len();
                for j in 0..ids.len() {
                    let id = ids.get(j).ok_or(Invalid)?;
                    let procedure = votes.get(&voter, &id).ok_or(Invalid)?;
                    let kind = match procedure.vote_kind() {
                        VoteKind::No => "voteNo",
                        VoteKind::Yes => "voteYes",
                        VoteKind::Abstain => "voteAbstain",
                    };
                    self.rows.push((
                        kind,
                        format!("{}#{}", id.transaction_id().to_hex(), id.index()),
                    ));
                    if let Some(anchor) = procedure.anchor() {
                        self.anchor(&anchor)?;
                    }
                }
            }
            if count != self.vote_count {
                return Err(Invalid);
            }
        }
        if let Some(proposals) = body.voting_proposals() {
            if self.counts.get(&20) != Some(&proposals.len()) {
                return Err(Invalid);
            }
            for i in 0..proposals.len() {
                let proposal = proposals.get(i);
                let account = proposal.reward_account().to_address();
                if account.network_id().ok() != Some(network) {
                    return Err(TransferError::Network);
                }
                let amount = u64::from(proposal.deposit());
                out = out
                    .checked_add(amount)
                    .ok_or(TransferError::AmountOverflow)?;
                let action = proposal.governance_action();
                self.rows.push((
                    "proposal",
                    format!("{:?}\n{}", action.kind(), hex(&action.to_bytes())),
                ));
                self.rows.push(("proposalDeposit", amount.to_string()));
                self.rows.push((
                    "proposalReturn",
                    account.to_bech32(None).map_err(|_| Invalid)?,
                ));
                self.anchor(&proposal.anchor())?;
            }
        }
        Ok(out)
    }

    fn anchor(&mut self, a: &cardano_serialization_lib::Anchor) -> Result<()> {
        let url = a.url().url();
        if url.is_empty() || !url.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Unsupported);
        }
        self.rows.push((
            "governanceAnchor",
            format!("{}\n{}", url, a.anchor_data_hash().to_hex()),
        ));
        Ok(())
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
            if key == 0 {
                let pair = d.array()?;
                if !matches!(pair, Some(2) | None)
                    || d.bytes()?.len() != 32
                    || d.bytes()?.len() != 64
                {
                    return Err(Invalid);
                }
                if pair.is_none() {
                    if d.datatype()? != Type::Break {
                        return Err(Invalid);
                    }
                    d.skip()?;
                }
            } else {
                d.skip()?;
                if map {
                    d.skip()?;
                }
            }
            i += 1;
        }
        // An unfinished QR request may reserve an empty VKey list.
        if (i == 0 && key != 0) || self.counts.insert(key, i as usize).is_some() {
            return Err(Invalid);
        }
        Ok(())
    }

    pub fn witnesses(&mut self, d: &mut Decoder<'_>) -> Result<()> {
        for _ in 0..d.map()?.ok_or(Unsupported)? {
            let k = d.u8()?;
            if k == 2 {
                return Err(TransferError::BootstrapWitness);
            }
            if !matches!(k, 0 | 1 | 3..=7) {
                return Err(Unsupported);
            }
            let start = d.position();
            self.count(k, d)?;
            if k == 4 {
                self.datum_set = Some(d.input()[start..d.position()].to_vec());
            }
        }
        Ok(())
    }

    fn verify_existing_keys(
        &mut self,
        tx: &FixedTransaction,
        keys: Option<cardano_serialization_lib::Vkeywitnesses>,
    ) -> Result<()> {
        let keys = keys.unwrap_or_default();
        // CSL may remove duplicate witnesses. Compare with the original CBOR.
        if keys.len() != self.counts.get(&0).copied().unwrap_or(0) {
            return Err(TransferError::DuplicateWitness);
        }
        let hash = tx.transaction_hash().to_bytes();
        for i in 0..keys.len() {
            let witness = keys.get(i);
            let public = witness.vkey().public_key();
            let key = public.as_bytes();
            let signature = witness.signature();
            let raw = signature.to_bytes();
            if raw.iter().all(|b| *b == 0) {
                return Err(TransferError::PlaceholderWitness);
            }
            if !valid_witness_point(&key)
                || !valid_witness_point(&raw[..32])
                || !public.verify(&hash, &signature)
            {
                return Err(TransferError::ExistingSignature);
            }
            if !self.existing_keys.insert(key) {
                return Err(TransferError::DuplicateWitness);
            }
            self.rows.push(("existingKey", public.hash().to_hex()));
        }
        Ok(())
    }

    // In Conway a transaction can publish output datums without running
    // Plutus. Hash the exact witness bytes, including set tag and lengths.
    fn verify_output_datums(&self, tx: &FixedTransaction, raw: &[u8]) -> Result<()> {
        let body = tx.body();
        let expected = body
            .script_data_hash()
            .ok_or(TransferError::DatumMismatch)?;
        let mut preimage = Vec::with_capacity(raw.len() + 2);
        preimage.push(0xa0);
        preimage.extend_from_slice(raw);
        preimage.push(0xa0);
        let mut hash = [0; 32];
        Blake2b::blake2b(&mut hash, &preimage, &[]);
        if hash.as_slice() != expected.to_bytes() {
            return Err(TransferError::DatumMismatch);
        }

        let outputs = body.outputs();
        let mut allowed: BTreeSet<_> = (0..outputs.len())
            .filter_map(|i| outputs.get(i).data_hash().map(|h| h.to_bytes()))
            .collect();
        let datums = tx.witness_set().plutus_data().ok_or(Invalid)?;
        let mut d = Decoder::new(raw);
        if d.datatype()? == Type::Tag && d.tag()?.as_u64() != 258 {
            return Err(Invalid);
        }
        let size = d.array()?;
        for i in 0..datums.len() {
            let start = d.position();
            d.skip()?;
            let original = &raw[start..d.position()];
            // The reviewed bytes must be exactly those committed by the output.
            if original != datums.get(i).to_bytes() {
                return Err(TransferError::DatumMismatch);
            }
            Blake2b::blake2b(&mut hash, original, &[]);
            if !allowed.remove(hash.as_slice()) {
                return Err(TransferError::DatumMismatch);
            }
        }
        if size.is_none() && d.datatype()? == Type::Break {
            d.skip()?;
        }
        if d.position() != raw.len() {
            return Err(Invalid);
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
                Err(TransferError::UnrelatedInput)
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
                    return Err(TransferError::UnrelatedInput);
                }
                continue;
            }
            let address =
                Address::from_bech32(&input.address).map_err(|_| TransferError::InputAddress)?;
            if input.fingerprint != inputs[0].fingerprint {
                return Err(TransferError::InputSource);
            }
            if address.network_id().ok() != Some(network) {
                return Err(TransferError::Network);
            }
            if address
                .payment_cred()
                .and_then(|c| c.to_keyhash())
                .is_none()
            {
                return Err(TransferError::CollateralKey);
            }
            sum = sum
                .checked_add(input.lovelace)
                .ok_or(TransferError::AmountOverflow)?;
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
            let loss = u64::from(body.total_collateral().ok_or(TransferError::Collateral)?);
            let change = self
                .collateral_return
                .as_ref()
                .map_or(0, |ret| ret.lovelace);
            if loss
                .checked_add(change)
                .ok_or(TransferError::AmountOverflow)?
                != sum
            {
                return Err(TransferError::CollateralBalance);
            }
            self.rows.push(("collateralSum", sum.to_string()));
        } else if !extra.is_empty() {
            return Err(TransferError::IncompleteCollateral);
        }
        Ok(())
    }

    pub fn validate(
        &mut self,
        tx: &FixedTransaction,
        network: u8,
        inputs: &[ParsedEternlUtxo],
        spending: &BTreeSet<crate::transfer_signing::InputId>,
        has_extra_collateral: bool,
        reward_scripts: &BTreeSet<Vec<u8>>,
    ) -> Result<()> {
        let body = tx.body();
        let ws = tx.witness_set();
        self.verify_existing_keys(tx, ws.vkeys())?;
        let outputs = body.outputs();
        for i in 0..outputs.len() {
            let o = outputs.get(i);
            if let Some(h) = o.address().payment_cred().and_then(|c| c.to_scripthash()) {
                self.rows
                    .push(("scriptOutput", format!("#{i}  {}", h.to_hex())));
            }
            if let Some(script) = o.script_ref() {
                let description = if let Some(s) = script.native_script() {
                    format!("Native  {}", s.hash().to_hex())
                } else if let Some(s) = script.plutus_script() {
                    format!("{:?}  {}", s.language_version().kind(), s.hash().to_hex())
                } else {
                    return Err(Invalid);
                };
                self.rows
                    .push(("scriptReference", format!("#{i}  {description}")));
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
        let mut credentials = BTreeMap::new();
        for input in inputs {
            let address =
                Address::from_bech32(&input.address).map_err(|_| TransferError::InputAddress)?;
            let script = address
                .payment_cred()
                .ok_or(TransferError::InputAddress)?
                .to_scripthash()
                .map(|h| h.to_bytes());
            credentials.insert((input.tx_id, input.output_index), script);
        }
        let mut spend = BTreeMap::new();
        // Only the explicit partial-review path can have absent credentials.
        let mut unreported = BTreeMap::new();
        // Spend redeemers use indices in the entire sorted body input set.
        // Never renumber the known subset or infer a script from a missing row.
        for (i, (id, ix)) in spending.iter().enumerate() {
            let Some(script) = credentials.get(&(*id, *ix)) else {
                let reference = format!("{}#{ix}", hex(id));
                unreported.insert(i, reference.clone());
                self.rows.push(("unknownInput", reference));
                continue;
            };
            if let Some(h) = script {
                spend.insert(i, h.clone());
                self.rows
                    .push(("scriptInput", format!("#{i}  {}#{ix}\n{}", hex(id), hex(h))));
            }
        }
        if spend.len() == inputs.len() && (!has_extra_collateral || spending.len() != inputs.len())
        {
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
                    return Err(TransferError::NativeScript);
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
        if self.datum_set.is_some() != ws.plutus_data().is_some() {
            return Err(Invalid);
        }
        if let Some(datums) = ws.plutus_data() {
            if self.counts.get(&4) != Some(&datums.len()) {
                return Err(Invalid);
            }
            for i in 0..datums.len() {
                self.rows.push(("datum", hex(&datums.get(i).to_bytes())));
            }
        }
        // Ledger AccountAddress order on one network: script credentials
        // (ascending hash) precede key credentials, independent of CBOR order.
        let mut rewards: BTreeMap<_, _> = reward_scripts.iter().cloned().enumerate().collect();
        let mut scripts_needed = BTreeSet::new();
        let mut unknown_spends = 0usize;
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
                // Removing an index makes duplicate pointers fail, including
                // in the list form of the redeemers. A missing record is not
                // evidence of a script hash, or even that this is a script UTxO.
                let mut known_script = |hash: Vec<u8>| {
                    let target = hex(&hash);
                    scripts_needed.insert(hash);
                    target
                };
                let (label, target) = match r.tag().kind() {
                    RedeemerTagKind::Spend => {
                        if let Some(reference) = unreported.remove(&ix) {
                            unknown_spends += 1;
                            ("unknownSpend", reference)
                        } else {
                            let hash = spend.remove(&ix).ok_or(TransferError::SpendIndex)?;
                            ("spend", known_script(hash))
                        }
                    }
                    RedeemerTagKind::Mint => {
                        let hash = policies.remove(&ix).ok_or(TransferError::MintRedeemer)?;
                        ("policy", known_script(hash))
                    }
                    RedeemerTagKind::Reward => {
                        let hash = rewards.remove(&ix).ok_or(TransferError::RewardRedeemer)?;
                        ("rewardScript", known_script(hash))
                    }
                    _ => return Err(TransferError::RedeemerPurpose),
                };
                self.rows.push((
                    label,
                    format!(
                        "#{ix}  {target}\nmem={}  steps={}\n{}",
                        r.ex_units().mem().to_str(),
                        r.ex_units().steps().to_str(),
                        hex(&r.data().to_bytes())
                    ),
                ));
            }
        }
        if !rewards.is_empty() {
            return Err(TransferError::RewardRedeemer);
        }
        if !policies.is_empty() {
            return Err(TransferError::MintRedeemer);
        }
        if !spend.is_empty() {
            return Err(TransferError::MissingSpend);
        }
        // One unresolved spend can account for at most one additional
        // distinct validator. Do not pair these hashes by position.
        if plutus.difference(&scripts_needed).count() > unknown_spends {
            return Err(TransferError::ExtraPlutus);
        }
        if body.reference_inputs().is_none()
            && (!scripts_needed.is_subset(&plutus) || (unknown_spends > 0 && plutus.is_empty()))
        {
            return Err(TransferError::ScriptWitness);
        }
        let executes = !scripts_needed.is_empty() || unknown_spends > 0;
        if !executes && let Some(raw) = &self.datum_set {
            self.verify_output_datums(tx, raw)?;
        } else if executes != body.script_data_hash().is_some() {
            return Err(TransferError::MissingScriptData);
        }
        if executes != body.collateral().is_some()
            || executes != body.total_collateral().is_some()
            || (!executes && body.collateral_return().is_some())
        {
            return Err(TransferError::Collateral);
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
            if a.network_id().ok() != Some(network) {
                return Err(TransferError::Network);
            }
            if a.payment_cred().and_then(|k| k.to_keyhash()).is_none()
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
