use cardano_serialization_lib::{
    Address, AddressKind, Bip32PrivateKey, FixedTransaction, NetworkIdKind, TransactionWitnessSet,
    Vkeywitnesses, make_vkey_witness,
};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

use crate::advanced_signing::{Advanced, bounded};
use crate::delegation::Certificates;
use crate::eternl_utxo_cbor::{ParsedEternlUtxo, UtxoField, signing_utxos};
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
    SafeMode,
    ExistingSignature,
    RedeemerPurpose,
    ScriptWitness,
    DatumMismatch,
    Collateral,
    Withdrawal,
    MissingScriptData,
    NativeScript,
    ScriptRewardAmount,
    RewardRedeemer,
    EmptyKeyReward,
    BootstrapWitness,
    DuplicateWitness,
    AlreadySigned,
    PlaceholderWitness,
    BodyInputs,
    UtxoRecord,
    MissingInputs { required: u16, matched: u16 },
    DuplicateInput,
    UnrelatedInput,
    Network,
    InputSource,
    InputAddress,
    CollateralBalance,
    IncompleteCollateral,
    CollateralKey,
    InputAmount,
    InputPath,
    AmountOverflow,
    ReferenceConflict,
    SpendIndex,
    MintRedeemer,
    MissingSpend,
    ExtraPlutus,
}

impl TransferError {
    fn status(self) -> i32 {
        match self {
            Self::Invalid => -1,
            Self::Unsupported => -2,
            Self::Inputs => -3,
            Self::WrongKey => -4,
            Self::Changed => -5,
            Self::SafeMode => -7,
            Self::ExistingSignature => -8,
            Self::RedeemerPurpose => -9,
            Self::ScriptWitness => -10,
            Self::DatumMismatch => -11,
            Self::Collateral => -12,
            Self::Withdrawal => -13,
            Self::MissingScriptData => -14,
            Self::NativeScript => -15,
            Self::ScriptRewardAmount => -18,
            Self::RewardRedeemer => -19,
            Self::EmptyKeyReward => -20,
            Self::BootstrapWitness => -21,
            Self::DuplicateWitness => -22,
            Self::AlreadySigned => -23,
            Self::PlaceholderWitness => -24,
            Self::BodyInputs => -25,
            Self::UtxoRecord => -26,
            Self::MissingInputs { .. } => -27,
            Self::DuplicateInput => -28,
            Self::UnrelatedInput => -29,
            Self::Network => -30,
            Self::InputSource => -31,
            Self::InputAddress => -32,
            Self::CollateralBalance => -33,
            Self::IncompleteCollateral => -34,
            Self::CollateralKey => -35,
            Self::InputAmount => -36,
            Self::InputPath => -37,
            Self::AmountOverflow => -38,
            Self::ReferenceConflict => -39,
            Self::SpendIndex => -40,
            Self::MintRedeemer => -41,
            Self::MissingSpend => -42,
            Self::ExtraPlutus => -43,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SigningMode {
    #[default]
    Safe,
    Normal,
    // Explicit opt-in for one incomplete request. Never a stored preference.
    NormalPartial,
}

impl TryFrom<u8> for SigningMode {
    type Error = TransferError;
    fn try_from(mode: u8) -> Result<Self, TransferError> {
        match mode {
            0 => Ok(Self::Safe),
            1 => Ok(Self::Normal),
            0x81 => Ok(Self::NormalPartial),
            _ => Err(TransferError::Invalid),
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

struct UnsignedEnvelope {
    certificates: Certificates,
    advanced: Advanced,
    metadata: Option<Metadata>,
    empty_witnesses: bool,
}

fn check_unsigned_envelope(bytes: &[u8]) -> Result<UnsignedEnvelope, TransferError> {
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
            0..=3 | 7 | 8 | 11 | 15 | 17 => cbor.skip()?,
            k @ 19..=22 => advanced.governance_field(k, &mut cbor)?,
            _ => return Err(TransferError::Unsupported),
        }
    }
    let empty_witnesses = cbor.probe().map()? == Some(0);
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
    Ok(UnsignedEnvelope {
        certificates,
        advanced,
        metadata,
        empty_witnesses,
    })
}

pub(crate) type InputId = ([u8; 32], u32);

fn input_ids(
    set: Option<cardano_serialization_lib::TransactionInputs>,
) -> Result<BTreeSet<InputId>, TransferError> {
    let mut ids = BTreeSet::new();
    if let Some(set) = set {
        for i in 0..set.len() {
            let item = set.get(i);
            let id = item
                .transaction_id()
                .to_bytes()
                .try_into()
                .map_err(|_| TransferError::BodyInputs)?;
            ids.insert((id, item.index()));
        }
    }
    Ok(ids)
}

fn review(
    tx_bytes: &[u8],
    inputs_bytes: &[u8],
    mode: SigningMode,
) -> Result<ReviewedTransfer, TransferError> {
    if tx_bytes.is_empty()
        || inputs_bytes.is_empty()
        || tx_bytes.len() > MAX_CBOR
        || inputs_bytes.len() > MAX_CBOR
    {
        return Err(TransferError::Invalid);
    }

    let fields = inspect_body_fields(tx_bytes).map_err(|_| TransferError::Invalid)?;
    bounded(tx_bytes)?;
    let UnsignedEnvelope {
        certificates,
        mut advanced,
        metadata,
        empty_witnesses,
    } = check_unsigned_envelope(tx_bytes)?;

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
    let mut simple_outputs = true;
    let mut addresses = Vec::with_capacity(outputs.len());
    let mut out_total = u64::from(body.fee());
    let mut network = body.network_id().map(|id| match id.kind() {
        NetworkIdKind::Testnet => 0,
        NetworkIdKind::Mainnet => 1,
    });
    for index in 0..outputs.len() {
        let output = outputs.get(index);
        let address = output.address();
        simple_outputs &= address
            .payment_cred()
            .and_then(|c| c.to_keyhash())
            .is_some()
            && !output.has_data_hash()
            && !output.has_plutus_data()
            && !output.has_script_ref();
        if address.payment_cred().is_none() {
            return Err(TransferError::Unsupported);
        }
        let output_network = address.network_id().map_err(|_| TransferError::Invalid)?;
        if output_network > 1 || network.is_some_and(|previous| previous != output_network) {
            return Err(TransferError::Network);
        }
        network = Some(output_network);
        addresses.push(
            address
                .to_bech32(None)
                .map_err(|_| TransferError::Invalid)?,
        );
        out_total = out_total
            .checked_add(output.amount().coin().into())
            .ok_or(TransferError::AmountOverflow)?;
    }
    let network = network.ok_or(TransferError::Invalid)?;
    let references =
        validate_transaction_inputs(tx_bytes, &tx).map_err(|_| TransferError::BodyInputs)?;
    let raw = advanced.input_bytes(inputs_bytes)?;
    if raw == [0x80] {
        return Err(TransferError::MissingInputs {
            required: references.len() as u16,
            matched: 0,
        });
    }
    let reported = signing_utxos(raw).map_err(|field| match field {
        UtxoField::Record => TransferError::UtxoRecord,
        UtxoField::Amount => TransferError::InputAmount,
        UtxoField::Path => TransferError::InputPath,
        UtxoField::Address => TransferError::InputAddress,
    })?;

    // Only the transaction body determines what is spent, pledged or read.
    let spending: BTreeSet<_> = references
        .iter()
        .map(|r| (r.tx_id, r.output_index))
        .collect();
    let readonly = input_ids(body.reference_inputs())?;
    let pledged = input_ids(body.collateral())?;
    if !readonly.is_disjoint(&spending) || !readonly.is_disjoint(&pledged) {
        return Err(TransferError::ReferenceConflict);
    }
    let mut seen = BTreeSet::new();
    let mut inputs = Vec::new();
    let mut collateral = Vec::new();
    for u in reported {
        let id = (u.tx_id, u.output_index);
        if !seen.insert(id) {
            return Err(TransferError::DuplicateInput);
        }
        if spending.contains(&id) {
            inputs.push(u);
        } else if pledged.contains(&id) {
            collateral.push(u);
        } else if readonly.contains(&id) {
            // A reference never contributes funds or selects a signing path.
            let address =
                Address::from_bech32(&u.address).map_err(|_| TransferError::InputAddress)?;
            if address.network_id().ok() != Some(network) {
                return Err(TransferError::Network);
            }
            if address.payment_cred().is_none() {
                return Err(TransferError::InputAddress);
            }
        } else {
            return Err(TransferError::UnrelatedInput);
        }
    }
    let partial = inputs.len() != references.len();
    if partial && (mode != SigningMode::NormalPartial || inputs.is_empty()) {
        return Err(TransferError::MissingInputs {
            required: references.len() as u16,
            matched: inputs.len() as u16,
        });
    }
    if !partial && mode == SigningMode::NormalPartial {
        return Err(TransferError::Changed);
    }
    // Check the exact reported subset. Missing references never select a key.
    let matched: Vec<_> = references
        .into_iter()
        .filter(|r| seen.contains(&(r.tx_id, r.output_index)))
        .collect();
    let requested_references: Vec<_> = inputs
        .iter()
        .map(|input| ReportedUtxoReference {
            tx_id: input.tx_id,
            output_index: input.output_index,
        })
        .collect();
    validate_input_utxo_references(&matched, &requested_references)
        .map_err(|_| TransferError::BodyInputs)?;

    let mut total_input = 0u64;
    let fingerprint = inputs.first().ok_or(TransferError::BodyInputs)?.fingerprint;
    for input in &inputs {
        let address =
            Address::from_bech32(&input.address).map_err(|_| TransferError::InputAddress)?;
        if input.fingerprint != fingerprint {
            return Err(TransferError::InputSource);
        }
        if address.network_id().ok() != Some(network) {
            return Err(TransferError::Network);
        }
        if address.payment_cred().is_none()
            || !matches!(
                address.kind(),
                AddressKind::Base | AddressKind::Enterprise | AddressKind::Pointer
            )
        {
            return Err(TransferError::InputAddress);
        }
        total_input = total_input
            .checked_add(input.lovelace)
            .ok_or(TransferError::AmountOverflow)?;
    }
    out_total = out_total
        .checked_add(advanced.check_governance(&body, network)?)
        .ok_or(TransferError::AmountOverflow)?;
    advanced.check_collateral(&tx, network, &inputs, &collateral)?;
    certificates.check_withdrawals(&body, network)?;
    advanced.validate(
        &tx,
        network,
        &inputs,
        &spending,
        !collateral.is_empty(),
        &certificates.reward_scripts,
    )?;
    if let (Some(voter), Some(rep)) = (&advanced.voter, &certificates.representative) {
        if voter != &rep.key {
            return Err(TransferError::WrongKey);
        }
    }
    if (certificates.stake.is_some()
        || certificates.representative.is_some()
        || advanced.voter.is_some())
        && inputs
            .iter()
            .chain(&collateral)
            .any(|input| input.keypath.account != inputs[0].keypath.account)
    {
        return Err(TransferError::Unsupported);
    }
    let mut available = total_input;
    if let Some(change) = &certificates.stake {
        out_total = out_total
            .checked_add(change.deposit.unwrap_or(0))
            .ok_or(TransferError::AmountOverflow)?;
        available = available
            .checked_add(change.withdrawal)
            .and_then(|v| v.checked_add(change.refund))
            .ok_or(TransferError::AmountOverflow)?;
    }
    if let Some(rep) = &certificates.representative {
        match rep.kind {
            16 => {
                out_total = out_total
                    .checked_add(rep.amount)
                    .ok_or(TransferError::AmountOverflow)?
            }
            17 => {
                available = available
                    .checked_add(rep.amount)
                    .ok_or(TransferError::AmountOverflow)?
            }
            _ => {}
        }
    }
    // A missing spend must contribute positive ADA. We cannot verify its
    // value from the difference, and never count that difference as funds.
    if (partial && available >= out_total) || (!partial && available != out_total) {
        return Err(TransferError::Inputs);
    }
    let ttl = body.ttl_bignum().map(u64::from);
    let valid_from = body.validity_start_interval_bignum().map(u64::from);
    if matches!((valid_from, ttl), (Some(start), Some(end)) if start >= end) {
        return Err(TransferError::Unsupported);
    }
    // Only suggest changing modes after the common transaction checks pass.
    // A single restricted operation blocks the entire transaction.
    if mode == SigningMode::Safe
        && !(fields.iter().all(|field| matches!(field, 0..=5 | 8 | 15))
            && certificates.allowed_in_safe_mode()
            && empty_witnesses
            && simple_outputs
            && metadata.is_none()
            && advanced.policy_keys.is_empty()
            && advanced.rows.is_empty())
    {
        return Err(TransferError::SafeMode);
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
    review_transfer_in_mode(tx_bytes, inputs_bytes, SigningMode::Safe)
}

pub fn review_transfer_in_mode(
    tx_bytes: &[u8],
    inputs_bytes: &[u8],
    mode: SigningMode,
) -> Result<Vec<u8>, TransferError> {
    let reviewed = review(tx_bytes, inputs_bytes, mode)?;
    let mut cbor = Encoder::new(Vec::new());
    cbor.array(12)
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
    if let Some(key) = reviewed.advanced.voter {
        let first = &reviewed.inputs[0];
        cbor.array(3)
            .unwrap()
            .u32(first.keypath.account)
            .unwrap()
            .u32(first.fingerprint)
            .unwrap()
            .bytes(&key.to_bytes())
            .unwrap();
    } else {
        cbor.null().unwrap();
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
    sign_transfer_in_mode(
        tx_bytes,
        inputs_bytes,
        root_bytes,
        approved_hash,
        SigningMode::Safe,
    )
}

pub fn sign_transfer_in_mode(
    tx_bytes: &[u8],
    inputs_bytes: &[u8],
    root_bytes: &[u8],
    approved_hash: &[u8],
    mode: SigningMode,
) -> Result<Vec<u8>, TransferError> {
    if root_bytes.len() != 96 || approved_hash.len() != 32 {
        return Err(TransferError::Invalid);
    }
    let reviewed = review(tx_bytes, inputs_bytes, mode)?;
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
    // Only return new witnesses. An existing signature never substitutes
    // for validating an input address, fingerprint, or requested key path.
    let mut used = reviewed.advanced.existing_keys;
    let mut add_signature =
        |key: cardano_serialization_lib::PrivateKey,
         public: cardano_serialization_lib::PublicKey| {
            if used.insert(public.as_bytes()) {
                let witness = make_vkey_witness(&hash, &key);
                if !public.verify(approved_hash, &witness.signature()) {
                    return Err(TransferError::WrongKey);
                }
                witnesses.add(&witness);
            }
            Ok(())
        };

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
        add_signature(key, public)?;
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
                .map(|r| &r.key)
                .or(reviewed.advanced.voter.as_ref()),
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
        add_signature(key, public)?;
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
        add_signature(key, public)?;
    }
    if witnesses.len() == 0 {
        return Err(TransferError::AlreadySigned);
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
pub unsafe extern "C" fn cardano_ffi_review_transfer_in_mode(
    mode: u8,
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
            |s| {
                let result = review_transfer_in_mode(s[0], s[1], mode.try_into()?);
                // Negative status always denotes failure. Only the two counts
                // are provided, never raw references, addresses or amounts.
                if let Err(TransferError::MissingInputs { required, matched }) = &result
                    && capacity >= 4
                {
                    let [a, b] = required.to_le_bytes();
                    let [c, d] = matched.to_le_bytes();
                    std::ptr::copy_nonoverlapping([a, b, c, d].as_ptr(), output, 4);
                }
                result
            },
        )
    }
}

/// # Safety
/// See the C header for buffer and return value requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cardano_ffi_sign_transfer_in_mode(
    mode: u8,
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
            |s| sign_transfer_in_mode(s[0], s[1], s[2], s[3], mode.try_into()?),
        )
    }
}
