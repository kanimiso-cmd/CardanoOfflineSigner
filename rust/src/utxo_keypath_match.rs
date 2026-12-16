use cardano_serialization_lib::{Address, Bip32PublicKey};

use crate::cip19_address::parse_base_key_address;
use crate::eternl_utxo_cbor::ParsedEternlUtxo;

// STEP 15-I-16
// 申告パスとアドレスをAccount XPubで照合。
// 署名許可・UTXOの真正性は判定しない。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeypathAddressMatch {
    FullMatch,
    PaymentMatchStakeMismatch,
    PaymentMismatch,
    AccountMismatch,
}

pub fn verify_utxo_keypath_address(
    utxo: &ParsedEternlUtxo,
    account_xpub: &Bip32PublicKey,
    account_index: u32,
) -> Result<KeypathAddressMatch, &'static str> {
    let path = utxo.keypath;

    // Account XPubと申告パスのアカウントを照合
    if path.account != account_index {
        return Ok(KeypathAddressMatch::AccountMismatch);
    }

    if path.role > 1 || path.index >= 0x8000_0000 {
        return Err("Invalid payment derivation path");
    }

    let address = Address::from_bech32(&utxo.address).map_err(|_| "Invalid Bech32 address")?;

    let bytes = address.to_bytes();

    let parsed = parse_base_key_address(&bytes)?;

    // 申告パスからPayment Keyを導出
    let payment = account_xpub
        .derive(path.role)
        .map_err(|_| "Payment role derivation failed")?
        .derive(path.index)
        .map_err(|_| "Payment index derivation failed")?;

    let payment_hash = payment.to_raw_key().hash();

    if parsed.payment_key_hash.as_slice() != payment_hash.to_bytes().as_slice() {
        return Ok(KeypathAddressMatch::PaymentMismatch);
    }

    // 標準のステーク鍵 /2/0 も確認
    let stake = account_xpub
        .derive(2)
        .map_err(|_| "Stake role derivation failed")?
        .derive(0)
        .map_err(|_| "Stake index derivation failed")?;

    let stake_hash = stake.to_raw_key().hash();

    if parsed.stake_key_hash.as_slice() != stake_hash.to_bytes().as_slice() {
        return Ok(KeypathAddressMatch::PaymentMatchStakeMismatch);
    }

    Ok(KeypathAddressMatch::FullMatch)
}
