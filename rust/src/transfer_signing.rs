use cardano_serialization_lib::{
    Address, AddressKind, Bip32PrivateKey, FixedTransaction, NetworkIdKind, TransactionWitnessSet,
    Vkeywitnesses, make_vkey_witness,
};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

use crate::advanced_signing::{Advanced, bounded};
use crate::delegation::Certificates;
use crate::eternl_utxo_cbor::{ParsedEternlUtxo, parse_eternl_utxos};
use crate::input_utxo_reference::{ReportedUtxoReference, validate_input_utxo_references};
use crate::raw_multiasset_validator::validate_transaction_outputs;
use crate::signing_metadata::Metadata;
use crate::transaction_body_fields::{inspect_body_fields, validate_transaction_inputs};

const HARDENED: u32 = 0x8000_0000;
const MAX_CBOR: usize = 65_536;

#[derive(Debug, PartialEq, Eq)]
pub enum TransferError {
    Invalid,
    Unsupported,
    Inputs,
    WrongKey,
    Changed,
}

impl TransferError {
    fn status(self) -> i32 {
        match self {
            Self::Invalid => -1,
            Self::Unsupported => -2,
            Self::Inputs => -3,
            Self::WrongKey => -4,
            Self::Changed => -5,
        }
    }
}

struct ReviewedTransfer {
    tx: FixedTransaction,
    inputs: Vec<ParsedEternlUtxo>,
    collateral: Vec<ParsedEternlUtxo>,
    addresses: Vec<String>,
    network: u8,
    total_input: u64,
    ttl: Option<u64>,
    valid_from: Option<u64>,
    certificates: Certificates,
    advanced: Advanced,
    metadata: Option<Metadata>,
}

fn check_unsigned_envelope(
    bytes: &[u8],
) -> Result<(Certificates, Advanced, Option<Metadata>), TransferError> {
    let mut cbor = Decoder::new(bytes);
    let count = cbor.array().map_err(|_| TransferError::Invalid)?;
    if !matches!(count, Some(3 | 4)) {
        return Err(TransferError::Unsupported);
    }
    let mut certificates = Certificates::default();
    let mut advanced = Advanced::default();
    for _ in 0..cbor.map()?.ok_or(TransferError::Invalid)? {
        match cbor.u8()? {
            4 => certificates.parse(&mut cbor)?,
            5 => certificates.withdraw(&mut cbor)?,
            9 => advanced.mint(&mut cbor)?,
            16 => advanced.read_return(&mut cbor)?,
            k @ (13 | 14 | 18) => advanced.count(k, &mut cbor)?,
            _ => cbor.skip()?,
        }
    }
    advanced.witnesses(&mut cbor)?;
    if count == Some(4) && !cbor.bool().map_err(|_| TransferError::Unsupported)? {
        return Err(TransferError::Unsupported);
    }
    let metadata = if cbor.datatype()? == minicbor::data::Type::Null {
        cbor.null()?;
        None
    } else {
        let start = cbor.position();
        cbor.skip()?;
        Some(Metadata::parse(&bytes[start..cbor.position()])?)
    };
    if cbor.position() != bytes.len() {
        return Err(TransferError::Invalid);
    }
    Ok((certificates, advanced, metadata))
}

fn review(tx_bytes: &[u8], inputs_bytes: &[u8]) -> Result<ReviewedTransfer, TransferError> {
    if tx_bytes.is_empty()
        || inputs_bytes.is_empty()
        || tx_bytes.len() > MAX_CBOR
        || inputs_bytes.len() > MAX_CBOR
    {
        return Err(TransferError::Invalid);
    }

    let fields = inspect_body_fields(tx_bytes).map_err(|_| TransferError::Invalid)?;
    if !fields
        .iter()
        .all(|field| matches!(field, 0..=5 | 7..=9 | 11 | 13..=18))
    {
        return Err(TransferError::Unsupported);
    }
    bounded(tx_bytes)?;
    let (certificates, mut advanced, metadata) = check_unsigned_envelope(tx_bytes)?;

    let tx = FixedTransaction::from_bytes(tx_bytes.to_vec()).map_err(|_| TransferError::Invalid)?;
    if !tx.is_valid() {
        return Err(TransferError::Unsupported);
    }

    let body = tx.body();
    if body.auxiliary_data_hash().map(|hash| hash.to_bytes())
        != metadata.as_ref().map(|m| m.hash.to_vec())
        || tx.auxiliary_data().is_some() != metadata.is_some()
        || body.certs().map_or(0, |c| c.len()) != certificates.count
    {
        return Err(TransferError::Invalid);
    }
    let outputs = body.outputs();
    if outputs.len() == 0 || outputs.len() > 100 {
        return Err(TransferError::Unsupported);
    }
    validate_transaction_outputs(tx_bytes, &tx).map_err(|_| TransferError::Invalid)?;
    let mut addresses = Vec::with_capacity(outputs.len());
    let mut out_total = u64::from(body.fee());
    let mut network = body.network_id().map(|id| match id.kind() {
        NetworkIdKind::Testnet => 0,
        NetworkIdKind::Mainnet => 1,
    });
    for index in 0..outputs.len() {
        let output = outputs.get(index);
        let address = output.address();
        if address.payment_cred().is_none() || output.script_ref().is_some() {
            return Err(TransferError::Unsupported);
        }
        let output_network = address.network_id().map_err(|_| TransferError::Invalid)?;
        if output_network > 1 || network.is_some_and(|previous| previous != output_network) {
            return Err(TransferError::Unsupported);
        }
        network = Some(output_network);
        addresses.push(
            address
                .to_bech32(None)
                .map_err(|_| TransferError::Invalid)?,
        );
        out_total = out_total
            .checked_add(output.amount().coin().into())
            .ok_or(TransferError::Inputs)?;
    }
    let network = network.ok_or(TransferError::Invalid)?;
    let references =
        validate_transaction_inputs(tx_bytes, &tx).map_err(|_| TransferError::Inputs)?;
    let inputs = parse_eternl_utxos(advanced.input_bytes(inputs_bytes)?)
        .map_err(|_| TransferError::Inputs)?;
    // A wallet may include extra 2201 records for collateral. Never
    // add them to ordinary spending or accept unrelated signing paths.
    let (inputs, collateral): (Vec<_>, Vec<_>) = inputs.into_iter().partition(|u| {
        references
            .iter()
            .any(|r| r.tx_id == u.tx_id && r.output_index == u.output_index)
    });
    let requested_references: Vec<_> = inputs
        .iter()
        .map(|input| ReportedUtxoReference {
            tx_id: input.tx_id,
            output_index: input.output_index,
        })
        .collect();
    validate_input_utxo_references(&references, &requested_references)
        .map_err(|_| TransferError::Inputs)?;

    let mut total_input = 0u64;
    let fingerprint = inputs.first().ok_or(TransferError::Inputs)?.fingerprint;
    for input in &inputs {
        let address = Address::from_bech32(&input.address).map_err(|_| TransferError::Inputs)?;
        if input.fingerprint != fingerprint
            || address.network_id().ok() != Some(network)
            || address.payment_cred().is_none()
            || !matches!(
                address.kind(),
                AddressKind::Base | AddressKind::Enterprise | AddressKind::Pointer
            )
        {
            return Err(TransferError::Inputs);
        }
        total_input = total_input
            .checked_add(input.lovelace)
            .ok_or(TransferError::Inputs)?;
    }
    advanced.check_collateral(&tx, network, &inputs, &collateral)?;
    advanced.validate(&tx, network, &inputs, !collateral.is_empty())?;
    if (certificates.stake.is_some() || certificates.representative.is_some())
        && inputs
            .iter()
            .chain(&collateral)
            .any(|input| input.keypath.account != inputs[0].keypath.account)
    {
        return Err(TransferError::Unsupported);
    }
    if certificates.reward_network.is_some_and(|n| n != network) {
        return Err(TransferError::Inputs);
    }
    let mut available = total_input;
    if let Some(change) = &certificates.stake {
        out_total = out_total
            .checked_add(change.deposit.unwrap_or(0))
            .ok_or(TransferError::Inputs)?;
        available = available
            .checked_add(change.withdrawal)
            .and_then(|v| v.checked_add(change.refund))
            .ok_or(TransferError::Inputs)?;
    }
    if let Some(rep) = &certificates.representative {
        match rep.kind {
            16 => {
                out_total = out_total
                    .checked_add(rep.amount)
                    .ok_or(TransferError::Inputs)?
            }
            17 => {
                available = available
                    .checked_add(rep.amount)
                    .ok_or(TransferError::Inputs)?
            }
            _ => {}
        }
    }
    if available != out_total {
        return Err(TransferError::Inputs);
    }
    let ttl = body.ttl_bignum().map(u64::from);
    let valid_from = body.validity_start_interval_bignum().map(u64::from);
    if matches!((valid_from, ttl), (Some(start), Some(end)) if start >= end) {
        return Err(TransferError::Unsupported);
    }
    Ok(ReviewedTransfer {
        tx,
        inputs,
        collateral,
        addresses,
        network,
        total_input,
        ttl,
        valid_from,
        certificates,
        advanced,
        metadata,
    })
}

pub fn review_transfer(tx_bytes: &[u8], inputs_bytes: &[u8]) -> Result<Vec<u8>, TransferError> {
    let reviewed = review(tx_bytes, inputs_bytes)?;
    let mut cbor = Encoder::new(Vec::new());
    cbor.array(11)
        .unwrap()
        .bytes(&reviewed.tx.transaction_hash().to_bytes())
        .unwrap()
        .u8(reviewed.network)
        .unwrap()
        .u64(reviewed.total_input)
        .unwrap()
        .u32(reviewed.inputs.len() as u32)
        .unwrap();
    for slot in [reviewed.ttl, reviewed.valid_from] {
        if let Some(slot) = slot {
            cbor.u64(slot).unwrap();
        } else {
            cbor.null().unwrap();
        }
    }
    cbor.array(reviewed.addresses.len() as u64).unwrap();
    for address in &reviewed.addresses {
        cbor.str(address).unwrap();
    }
    if let Some(change) = &reviewed.certificates.stake {
        let input = &reviewed.inputs[0];
        change.encode(
            &mut cbor,
            reviewed.network,
            input.keypath.account,
            input.fingerprint,
        )?;
    } else {
        cbor.null().unwrap();
    }
    if let Some(data) = reviewed.metadata {
        cbor.array(2)
            .unwrap()
            .bytes(&data.hash)
            .unwrap()
            .array(data.labels.len() as u64)
            .unwrap();
        for (label, value) in data.labels {
            // Keep original Unicode sequences independent of the UR decoder's NFC rule.
            cbor.array(2)
                .unwrap()
                .u64(label)
                .unwrap()
                .bytes(value.as_bytes())
                .unwrap();
        }
    } else {
        cbor.null().unwrap();
    }
    if let Some(rep) = &reviewed.certificates.representative {
        let input = &reviewed.inputs[0];
        rep.encode(&mut cbor, input.keypath.account, input.fingerprint)?;
    } else {
        cbor.null().unwrap();
    }
    cbor.array(reviewed.advanced.rows.len() as u64).unwrap();
    for (kind, value) in reviewed.advanced.rows {
        cbor.array(2)
            .unwrap()
            .str(kind)
            .unwrap()
            .str(&value)
            .unwrap();
    }
    let report = cbor.into_writer();
    if report.len() > MAX_CBOR {
        return Err(TransferError::Unsupported);
    }
    Ok(report)
}

pub fn sign_transfer(
    tx_bytes: &[u8],
    inputs_bytes: &[u8],
    root_bytes: &[u8],
    approved_hash: &[u8],
) -> Result<Vec<u8>, TransferError> {
    if root_bytes.len() != 96 || approved_hash.len() != 32 {
        return Err(TransferError::Invalid);
    }
    let reviewed = review(tx_bytes, inputs_bytes)?;
    let hash = reviewed.tx.transaction_hash();
    if hash.to_bytes() != approved_hash {
        return Err(TransferError::Changed);
    }
    let root = Bip32PrivateKey::from_bytes(root_bytes).map_err(|_| TransferError::WrongKey)?;
    let master = root.derive(1852 + HARDENED).derive(1815 + HARDENED);
    let mut material = Sha256::new();
    material.update(b"CardanoOfflineSigner:XFP:v1:");
    material.update(master.derive(HARDENED).to_public().as_bytes());
    let digest = material.finalize();
    let fingerprint = u32::from_be_bytes(digest[..4].try_into().unwrap()).max(1);
    let mut witnesses = Vkeywitnesses::new();
    let mut used = BTreeSet::new();

    for input in reviewed.inputs.iter().chain(&reviewed.collateral) {
        if input.fingerprint != fingerprint {
            return Err(TransferError::WrongKey);
        }
        // Only validated Plutus spending inputs have script credentials.
        // Their QR key path never causes a signature.
        if Address::from_bech32(&input.address)
            .ok()
            .and_then(|a| a.payment_cred())
            .and_then(|c| c.to_scripthash())
            .is_some()
        {
            continue;
        }
        let path = input.keypath;
        let key = master
            .derive(path.account + HARDENED)
            .derive(path.role)
            .derive(path.index)
            .to_raw_key();
        let public = key.to_public();
        let reported_hash = Address::from_bech32(&input.address)
            .ok()
            .and_then(|address| address.payment_cred())
            .and_then(|credential| credential.to_keyhash());
        if reported_hash.as_ref() != Some(&public.hash()) {
            return Err(TransferError::WrongKey);
        }
        if used.insert(public.as_bytes()) {
            let witness = make_vkey_witness(&hash, &key);
            if !public.verify(approved_hash, &witness.signature()) {
                return Err(TransferError::WrongKey);
            }
            witnesses.add(&witness);
        }
    }
    // Hints cannot select extra keys. Require the exact body credential.
    for (role, expected) in [
        (2, reviewed.certificates.stake.as_ref().map(|s| &s.stake)),
        (
            3,
            reviewed
                .certificates
                .representative
                .as_ref()
                .map(|r| &r.key),
        ),
    ] {
        let Some(expected) = expected else {
            continue;
        };
        let key = master
            .derive(reviewed.inputs[0].keypath.account + HARDENED)
            .derive(role)
            .derive(0)
            .to_raw_key();
        let public = key.to_public();
        if &public.hash() != expected {
            return Err(TransferError::WrongKey);
        }
        let witness = make_vkey_witness(&hash, &key);
        if !public.verify(approved_hash, &witness.signature()) {
            return Err(TransferError::WrongKey);
        }
        witnesses.add(&witness);
    }
    for (ix, expected) in &reviewed.advanced.policy_keys {
        let key = root
            .derive(1855 + HARDENED)
            .derive(1815 + HARDENED)
            .derive(ix + HARDENED)
            .to_raw_key();
        let public = key.to_public();
        if &public.hash().to_bytes() != expected {
            return Err(TransferError::WrongKey);
        }
        let witness = make_vkey_witness(&hash, &key);
        if !public.verify(approved_hash, &witness.signature()) {
            return Err(TransferError::WrongKey);
        }
        witnesses.add(&witness);
    }
    let mut witness_set = TransactionWitnessSet::new();
    witness_set.set_vkeys(&witnesses);
    Ok(witness_set.to_bytes())
}

fn valid_buffer(pointer: *const u8, length: usize) -> bool {
    !pointer.is_null()
        && length > 0
        && length <= MAX_CBOR
        && (pointer as usize).checked_add(length).is_some()
}

// SAFETY: all input buffers must be readable for their stated lengths and the
// output must be writable. Overlap with the output is rejected before dereference.
unsafe fn bridge(
    inputs: &[(*const u8, usize)],
    output: *mut u8,
    capacity: usize,
    operation: impl FnOnce(&[&[u8]]) -> Result<Vec<u8>, TransferError>,
) -> i32 {
    if !valid_buffer(output.cast_const(), capacity) {
        return -1;
    }
    let out_start = output as usize;
    if inputs.iter().any(|&(pointer, length)| {
        let start = pointer as usize;
        !valid_buffer(pointer, length)
            || (start < out_start + capacity && out_start < start + length)
    }) {
        return -1;
    }
    let slices: Vec<_> = inputs
        .iter()
        .map(|&(pointer, length)| unsafe { std::slice::from_raw_parts(pointer, length) })
        .collect();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| operation(&slices))) {
        Ok(Ok(bytes)) if bytes.len() <= capacity => {
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
            bytes.len() as i32
        }
        Ok(Err(error)) => error.status(),
        _ => -6,
    }
}

/// # Safety
/// See the C header for buffer and return value requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_review_transfer(
    tx: *const u8,
    tx_len: usize,
    inputs: *const u8,
    inputs_len: usize,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    unsafe {
        bridge(
            &[(tx, tx_len), (inputs, inputs_len)],
            output,
            capacity,
            |s| review_transfer(s[0], s[1]),
        )
    }
}

/// # Safety
/// See the C header for buffer and return value requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_sign_transfer(
    tx: *const u8,
    tx_len: usize,
    inputs: *const u8,
    inputs_len: usize,
    root: *const u8,
    root_len: usize,
    approved_hash: *const u8,
    hash_len: usize,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    unsafe {
        bridge(
            &[
                (tx, tx_len),
                (inputs, inputs_len),
                (root, root_len),
                (approved_hash, hash_len),
            ],
            output,
            capacity,
            |s| sign_transfer(s[0], s[1], s[2], s[3]),
        )
    }
}
