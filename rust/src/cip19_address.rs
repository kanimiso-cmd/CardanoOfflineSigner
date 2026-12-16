// STEP 15-H-7
// CIP-19 Shelley Base Address (Type 0)
//
// Payment Key Hash + Stake Key Hash
// 解析のみ。所有権の証明はまだ行わない。

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseKeyAddress {
    pub network_id: u8,
    pub payment_key_hash: [u8; 28],
    pub stake_key_hash: [u8; 28],
}

pub fn parse_base_key_address(address: &[u8]) -> Result<BaseKeyAddress, &'static str> {
    // Type 0 Base Addressは57バイト
    if address.len() != 57 {
        return Err("Invalid Base Address length");
    }

    let header = address[0];

    // 上位4bit = Address Type
    let address_type = header >> 4;

    // 今回はPayment Key + Stake Keyのみ対応
    if address_type != 0 {
        return Err("Unsupported CIP-19 address type");
    }

    // 下位4bit = Network ID
    // 今回は値を取得するだけで、ネットワークの
    // 一致判定は行わない。
    let network_id = header & 0x0F;

    let mut payment_key_hash = [0u8; 28];
    payment_key_hash.copy_from_slice(&address[1..29]);

    let mut stake_key_hash = [0u8; 28];
    stake_key_hash.copy_from_slice(&address[29..57]);

    Ok(BaseKeyAddress {
        network_id,
        payment_key_hash,
        stake_key_hash,
    })
}
