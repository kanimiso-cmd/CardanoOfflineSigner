use cardano_serialization_lib::Bip32PublicKey;

// CardanoのAccount XPubは64バイト。
// 32バイトの公開鍵 + 32バイトのChain Code。
pub const ACCOUNT_XPUB_SIZE: usize = 64;

// FFIから受け取った公開鍵バイト列を復元する。
// この関数はバイト列の形式を検証するだけで、
// Signer自身の鍵に由来することは保証しない。
pub fn parse_account_xpub(bytes: &[u8]) -> Result<Bip32PublicKey, &'static str> {
    if bytes.len() != ACCOUNT_XPUB_SIZE {
        return Err("Invalid account XPub length");
    }

    Bip32PublicKey::from_bytes(bytes).map_err(|_| "Invalid account XPub")
}
