use crate::transfer_signing::TransferError::{self, Invalid, Unsupported};
use cardano_serialization_lib::{Credential, DRep, Ed25519KeyHash, RewardAddress, ScriptHash};
use minicbor::{Decoder, Encoder, data::Type};
use std::collections::BTreeSet;

pub(crate) struct Delegation {
    pub stake: Ed25519KeyHash,
    pub deposit: Option<u64>,
    pub legacy: bool,
    pub refund: u64,
    pub withdrawal: u64,
    pool: Option<String>,
    vote: Option<DRep>,
}

impl From<minicbor::decode::Error> for TransferError {
    fn from(_: minicbor::decode::Error) -> Self {
        Invalid
    }
}

fn key(d: &mut Decoder<'_>) -> Result<Ed25519KeyHash, TransferError> {
    Ed25519KeyHash::from_bytes(d.bytes()?.to_vec()).map_err(|_| Invalid)
}

fn drep(d: &mut Decoder<'_>) -> Result<DRep, TransferError> {
    Ok(match (d.array()?, d.u8()?) {
        (Some(2), 0) => DRep::new_key_hash(&key(d)?),
        (Some(2), 1) => DRep::new_script_hash(
            &ScriptHash::from_bytes(d.bytes()?.to_vec()).map_err(|_| Invalid)?,
        ),
        (Some(1), 2) => DRep::new_always_abstain(),
        (Some(1), 3) => DRep::new_always_no_confidence(),
        _ => return Err(Unsupported),
    })
}

#[derive(Default)]
pub(crate) struct Certificates {
    pub count: usize,
    pub stake: Option<Delegation>,
    pub representative: Option<Representative>,
    reward_network: Option<u8>,
    pub reward_scripts: BTreeSet<Vec<u8>>,
}

pub(crate) struct Representative {
    pub key: Ed25519KeyHash,
    pub kind: u8,
    pub amount: u64,
    anchor: Option<(String, Vec<u8>)>,
}

impl Representative {
    pub fn encode(
        &self,
        out: &mut Encoder<Vec<u8>>,
        account: u32,
        source: u32,
    ) -> Result<(), TransferError> {
        let id = DRep::new_key_hash(&self.key)
            .to_bech32(true)
            .map_err(|_| Invalid)?;
        out.array(8)
            .unwrap()
            .u32(account)
            .unwrap()
            .u32(source)
            .unwrap()
            .bytes(&self.key.to_bytes())
            .unwrap()
            .str(&id)
            .unwrap()
            .u8(self.kind)
            .unwrap()
            .u64(self.amount)
            .unwrap();
        if let Some((url, digest)) = &self.anchor {
            out.str(url).unwrap().bytes(digest).unwrap();
        } else {
            out.null().unwrap().null().unwrap();
        }
        Ok(())
    }
}

impl Certificates {
    pub fn allowed_in_safe_mode(&self) -> bool {
        if self.representative.is_some() || !self.reward_scripts.is_empty() {
            return false;
        }
        let Some(stake) = &self.stake else {
            return self.count == 0 && self.reward_network.is_none();
        };
        // A withdrawal must not make a standalone stake registration eligible.
        stake.pool.is_some()
            || stake.vote.is_some()
            || stake.refund > 0
            || (stake.withdrawal > 0 && stake.deposit.is_none())
    }

    fn stake_key(&mut self, key: Ed25519KeyHash) -> Result<&mut Delegation, TransferError> {
        if self.stake.as_ref().is_some_and(|s| s.stake != key) {
            return Err(Unsupported);
        }
        Ok(self.stake.get_or_insert(Delegation {
            stake: key,
            deposit: None,
            legacy: false,
            pool: None,
            vote: None,
            refund: 0,
            withdrawal: 0,
        }))
    }

    pub fn withdraw(&mut self, d: &mut Decoder<'_>) -> Result<(), TransferError> {
        let size = d.map()?;
        let mut count = 0;
        while size != Some(count) {
            if size.is_none() && d.datatype()? == Type::Break {
                d.skip()?;
                break;
            }
            if count >= 256 {
                return Err(TransferError::Withdrawal);
            }
            count += 1;
            let addr = d.bytes()?;
            if addr.len() != 29 || !matches!(addr[0], 0xe0 | 0xe1 | 0xf0 | 0xf1) {
                return Err(TransferError::Withdrawal);
            }
            let network = addr[0] & 15;
            if self.reward_network.is_some_and(|n| n != network) {
                return Err(TransferError::Network);
            }
            self.reward_network = Some(network);
            let amount = d.u64()?;
            let hash = addr[1..].to_vec();
            if addr[0] & 0x10 != 0 {
                // A withdraw-zero validator never selects a stake signing key.
                if amount != 0 {
                    return Err(TransferError::ScriptRewardAmount);
                }
                if !self.reward_scripts.insert(hash) {
                    return Err(Invalid);
                }
            } else {
                if amount == 0 {
                    return Err(TransferError::EmptyKeyReward);
                }
                if self.stake.as_ref().is_some_and(|s| s.withdrawal != 0) {
                    return Err(TransferError::Withdrawal);
                }
                self.stake_key(Ed25519KeyHash::from_bytes(hash).map_err(|_| Invalid)?)?
                    .withdrawal = amount;
            }
        }
        if count == 0 {
            return Err(TransferError::Withdrawal);
        }
        Ok(())
    }

    pub fn check_withdrawals(
        &self,
        body: &cardano_serialization_lib::TransactionBody,
        network: u8,
    ) -> Result<(), TransferError> {
        if self.reward_network.is_some_and(|n| n != network) {
            return Err(TransferError::Network);
        }
        let key = self.stake.as_ref().filter(|s| s.withdrawal > 0);
        let expected = self.reward_scripts.len() + usize::from(key.is_some());
        let Some(rewards) = body.withdrawals() else {
            return if expected == 0 { Ok(()) } else { Err(Invalid) };
        };
        if rewards.len() != expected || expected == 0 {
            return Err(Invalid);
        }
        let amount = |cred: Credential| {
            rewards
                .get(&RewardAddress::new(network, &cred))
                .map(u64::from)
        };
        if let Some(stake) = key {
            if amount(Credential::from_keyhash(&stake.stake)) != Some(stake.withdrawal) {
                return Err(Invalid);
            }
        }
        for hash in &self.reward_scripts {
            let script = ScriptHash::from_bytes(hash.clone()).map_err(|_| Invalid)?;
            if amount(Credential::from_scripthash(&script)) != Some(0) {
                return Err(Invalid);
            }
        }
        Ok(())
    }

    pub fn parse(&mut self, d: &mut Decoder<'_>) -> Result<(), TransferError> {
        if d.datatype()? == Type::Tag && d.tag()?.as_u64() != 258 {
            return Err(Unsupported);
        }
        let size = d.array()?;
        while size != Some(self.count as u64) {
            if size.is_none() && d.datatype()? == Type::Break {
                d.skip()?;
                break;
            }
            if self.count >= 4 {
                return Err(Unsupported);
            }
            self.count += 1;
            let length = d.array()?;
            let kind = d.u8()?;
            let expected = match kind {
                0 | 1 => 2,
                2 | 7..=9 | 17 | 18 => 3,
                10..=12 | 16 => 4,
                13 => 5,
                _ => return Err(Unsupported),
            };
            if length != Some(expected) || d.array()? != Some(2) || d.u8()? != 0 {
                return Err(Unsupported);
            }
            let credential = key(d)?;
            if kind >= 16 {
                if self.representative.is_some() {
                    return Err(Unsupported);
                }
                let amount = if kind == 18 { 0 } else { d.u64()? };
                if kind != 18 && amount == 0 {
                    return Err(Invalid);
                }
                let anchor = if kind == 17 {
                    None
                } else if d.datatype()? == Type::Null {
                    d.null()?;
                    None
                } else {
                    if d.array()? != Some(2) {
                        return Err(Invalid);
                    }
                    let url = d.str()?;
                    let hash = d.bytes()?;
                    if url.is_empty()
                        || url.len() > 128
                        || !url.bytes().all(|b| b.is_ascii_graphic())
                        || hash.len() != 32
                    {
                        return Err(Unsupported);
                    }
                    Some((url.to_owned(), hash.to_vec()))
                };
                self.representative = Some(Representative {
                    key: credential,
                    kind,
                    amount,
                    anchor,
                });
                continue;
            }
            let stake = self.stake_key(credential)?;
            if stake.refund != 0 {
                return Err(Unsupported);
            }
            if matches!(kind, 0 | 1 | 7 | 8 | 11..=13) {
                if stake.deposit.is_some() || stake.vote.is_some() || stake.pool.is_some() {
                    return Err(Unsupported);
                }
                stake.legacy = matches!(kind, 0 | 1);
            }
            if matches!(kind, 2 | 10 | 11 | 13) {
                if stake.pool.is_some() {
                    return Err(Unsupported);
                }
                stake.pool = Some(key(d)?.to_bech32("pool").map_err(|_| Invalid)?);
            }
            if matches!(kind, 9 | 10 | 12 | 13) {
                if stake.vote.is_some() {
                    return Err(Unsupported);
                }
                stake.vote = Some(drep(d)?);
            }
            if matches!(kind, 0 | 1 | 7 | 8 | 11..=13) {
                let amount = if stake.legacy { 2_000_000 } else { d.u64()? };
                if amount == 0 {
                    return Err(Invalid);
                }
                if matches!(kind, 1 | 8) {
                    stake.refund = amount;
                } else {
                    stake.deposit = Some(amount);
                }
            }
        }
        if self.count == 0 {
            return Err(Invalid);
        }
        Ok(())
    }
}

impl Delegation {
    pub fn encode(
        &self,
        out: &mut Encoder<Vec<u8>>,
        network: u8,
        account: u32,
        fingerprint: u32,
    ) -> Result<(), TransferError> {
        use cardano_serialization_lib::DRepKind;
        let reward = RewardAddress::new(network, &Credential::from_keyhash(&self.stake))
            .to_address()
            .to_bech32(None)
            .map_err(|_| Invalid)?;
        out.array(10)
            .unwrap()
            .u32(account)
            .unwrap()
            .u32(fingerprint)
            .unwrap()
            .bytes(&self.stake.to_bytes())
            .unwrap()
            .str(&reward)
            .unwrap()
            .u64(self.deposit.unwrap_or(0))
            .unwrap()
            .bool(self.legacy)
            .unwrap();
        if let Some(pool) = &self.pool {
            out.str(pool).unwrap();
        } else {
            out.null().unwrap();
        }
        match &self.vote {
            None => {
                out.null().unwrap();
            }
            Some(vote) => match vote.kind() {
                DRepKind::AlwaysAbstain => {
                    out.u8(2).unwrap();
                }
                DRepKind::AlwaysNoConfidence => {
                    out.u8(3).unwrap();
                }
                DRepKind::KeyHash | DRepKind::ScriptHash => {
                    out.str(&vote.to_bech32(true).map_err(|_| Invalid)?)
                        .unwrap();
                }
            },
        }
        out.u64(self.withdrawal).unwrap().u64(self.refund).unwrap();
        Ok(())
    }
}
