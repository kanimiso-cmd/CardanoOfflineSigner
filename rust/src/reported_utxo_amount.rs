// STEP 15-I-6
// ウォレット申告UTXOのADA金額解析。
// 申告金額の真正性は証明しない。

pub fn parse_reported_lovelace(amount: &str) -> Result<u64, &'static str> {
    if amount.is_empty() || amount.len() > 20 {
        return Err("Invalid amount length");
    }

    // 先頭のゼロを禁止
    if amount.len() > 1 && amount.starts_with('0') {
        return Err("Non-canonical amount");
    }

    // ASCII数字以外は拒否
    if !amount.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid decimal amount");
    }

    let value = amount.parse::<u64>().map_err(|_| "Amount overflow")?;

    if value == 0 {
        return Err("Zero UTXO amount");
    }

    Ok(value)
}

pub fn sum_reported_lovelace(amounts: &[&str]) -> Result<u64, &'static str> {
    if amounts.is_empty() || amounts.len() > 256 {
        return Err("Invalid UTXO count");
    }

    let mut total = 0u64;

    for amount in amounts {
        let value = parse_reported_lovelace(amount)?;

        total = total.checked_add(value).ok_or("UTXO total overflow")?;
    }

    Ok(total)
}
