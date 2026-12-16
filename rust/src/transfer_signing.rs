use cardano_serialization_lib::{
    Address, AddressKind, Bip32PrivateKey, FixedTransaction, NetworkIdKind, TransactionWitnessSet,
    Vkeywitnesses, make_vkey_witness,
};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

use crate::eternl_utxo_cbor::{ParsedEternlUtxo, parse_eternl_utxos};
use crate::input_utxo_reference::{ReportedUtxoReference, validate_input_utxo_references};
use crate::raw_multiasset_validator::validate_transaction_outputs;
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
    addresses: Vec<String>,
    network: u8,
    total_input: u64,
    ttl: Option<u64>,
    valid_from: Option<u64>,
}

fn check_unsigned_envelope(bytes: &[u8]) -> Result<(), TransferError> {
    let mut cbor = Decoder::new(bytes);
    let count = cbor.array().map_err(|_| TransferError::Invalid)?;
    if !matches!(count, Some(3 | 4)) {
        return Err(TransferError::Unsupported);
    }
    cbor.skip().map_err(|_| TransferError::Invalid)?;
    if cbor.map().map_err(|_| TransferError::Invalid)? != Some(0) {
        return Err(TransferError::Unsupported);
    }
    if count == Some(4) && !cbor.bool().map_err(|_| TransferError::Unsupported)? {
        return Err(TransferError::Unsupported);
    }
    cbor.null().map_err(|_| TransferError::Unsupported)?;
    if cbor.position() != bytes.len() {
        return Err(TransferError::Invalid);
    }
    Ok(())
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
        .all(|field| matches!(field, 0 | 1 | 2 | 3 | 8 | 15))
    {
        return Err(TransferError::Unsupported);
    }
    check_unsigned_envelope(tx_bytes)?;

    let tx = FixedTransaction::from_bytes(tx_bytes.to_vec()).map_err(|_| TransferError::Invalid)?;
    if !tx.is_valid() || tx.auxiliary_data().is_some() {
        return Err(TransferError::Unsupported);
    }

    let body = tx.body();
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
        if address.payment_cred().is_none()
            || output.data_hash().is_some()
            || output.plutus_data().is_some()
            || output.script_ref().is_some()
        {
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
    let inputs = parse_eternl_utxos(inputs_bytes).map_err(|_| TransferError::Inputs)?;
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
            || address
                .payment_cred()
                .and_then(|cred| cred.to_keyhash())
                .is_none()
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
    if total_input != out_total {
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
        addresses,
        network,
        total_input,
        ttl,
        valid_from,
    })
}

pub fn review_transfer(tx_bytes: &[u8], inputs_bytes: &[u8]) -> Result<Vec<u8>, TransferError> {
    let reviewed = review(tx_bytes, inputs_bytes)?;
    let mut cbor = Encoder::new(Vec::new());
    cbor.array(7)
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
    Ok(cbor.into_writer())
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

    for input in reviewed.inputs {
        if input.fingerprint != fingerprint {
            return Err(TransferError::WrongKey);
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
