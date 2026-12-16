// STEP 15-H-9
// Account XPubによるShelley Base Address所有権候補照合。
// 秘密鍵・署名処理は使用しない。

use cardano_serialization_lib::{BaseAddress, Bip32PublicKey, Credential};

use crate::cip19_address::parse_base_key_address;

pub const ADDRESS_LOOKAHEAD: u32 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressOwnership {
    // Account XPubから導出したアドレスと完全一致
    Owned { role: u32, index: u32 },

    // ステーク資格情報のみ一致。所有権の証明ではない
    SameStakeOnly,

    // 探索範囲内では確認できない
    Unverified,
}

pub fn classify_address_ownership(
    address: &[u8],
    account_xpub: &Bip32PublicKey,
) -> Result<AddressOwnership, &'static str> {
    // 現段階ではCIP-19 Type 0のBase Addressのみ。
    let parsed = parse_base_key_address(address)?;

    // m/1852'/1815'/account'/2/0
    let stake = account_xpub
        .derive(2)
        .map_err(|_| "Stake role derivation failed")?
        .derive(0)
        .map_err(|_| "Stake index derivation failed")?;

    let stake_hash = stake.to_raw_key().hash();

    // ステーク資格情報を一次照合
    if parsed.stake_key_hash.as_slice() != stake_hash.to_bytes().as_slice() {
        return Ok(AddressOwnership::Unverified);
    }

    // role 0: 受取用
    // role 1: お釣り用
    for role in [0u32, 1u32] {
        let role_xpub = account_xpub
            .derive(role)
            .map_err(|_| "Payment role derivation failed")?;

        for index in 0..ADDRESS_LOOKAHEAD {
            let payment = role_xpub
                .derive(index)
                .map_err(|_| "Payment index derivation failed")?;

            let payment_hash = payment.to_raw_key().hash();

            if parsed.payment_key_hash.as_slice() != payment_hash.to_bytes().as_slice() {
                continue;
            }

            // Payment・Stakeが一致した場合も
            // アドレス全体を生成して完全照合する。
            //
            // Network IDは入力アドレスから取得する。
            // ネットワークポリシー検証は別工程。
            let candidate = BaseAddress::new(
                parsed.network_id,
                &Credential::from_keyhash(&payment_hash),
                &Credential::from_keyhash(&stake_hash),
            )
            .to_address()
            .to_bytes();

            if candidate == address {
                return Ok(AddressOwnership::Owned { role, index });
            }
        }
    }

    Ok(AddressOwnership::SameStakeOnly)
}
