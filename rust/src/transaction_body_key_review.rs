use minicbor::Decoder;

// STEP 15-I-22-B
// 署名要求のTransaction Bodyに含まれるキーを検査。
// 現時点では通常ADA送金の限定的なフィールドのみ許可。

pub fn validate_supported_body_keys(tx_bytes: &[u8]) -> Result<(), &'static str> {
    let mut decoder = Decoder::new(tx_bytes);

    // Transaction = [body, witness_set, ...]
    let transaction_array_len = match decoder.array().map_err(|_| "Invalid transaction array")? {
        Some(3) => 3usize,
        Some(4) => 4usize,
        _ => return Err("Unsupported transaction array"),
    };

    let field_count = decoder
        .map()
        .map_err(|_| "Invalid transaction body map")?
        .ok_or("Indefinite transaction body map unsupported")?;

    let mut found = [false; 4];

    for _ in 0..field_count {
        let key = decoder.u64().map_err(|_| "Invalid transaction body key")?;

        // 0=Inputs, 1=Outputs, 2=Fee, 3=TTL
        if key > 3 {
            return Err("Unsupported transaction body field");
        }

        let index = key as usize;

        if found[index] {
            return Err("Duplicate transaction body field");
        }

        found[index] = true;

        // 各フィールドの中身は既存の検証処理が担当
        decoder
            .skip()
            .map_err(|_| "Invalid transaction body field value")?;
    }

    if !found[0] || !found[1] || !found[2] {
        return Err("Missing required transaction body field");
    }

    // STEP 15-I-22-D
    // Transaction Body以外の配列要素も最後まで読み切る。
    // ここではCBOR構造だけを確認し、
    // Witness Set等の意味的な検証は行わない。
    // STEP 15-I-22-F
    // Transaction配列の2番目はWitness Set。
    // CBOR Mapであることを確認する。
    let witness_field_count = decoder
        .map()
        .map_err(|_| "Invalid Witness Set map")?
        .ok_or("Indefinite Witness Set map unsupported")?;
    // STEP 15-I-22-K
    // 現在対応するのは、署名前の空Witness Setのみ。
    // 署名・スクリプト等の内容が存在する場合は拒否する。
    if witness_field_count != 0 {
        return Err("Non-empty Witness Set unsupported");
    }
    // Witness Set内部は、今回まだ意味的に検証しない。
    // Mapのキーと値を構造的に読み切る。
    for _ in 0..witness_field_count {
        decoder.skip().map_err(|_| "Invalid Witness Set key")?;

        decoder.skip().map_err(|_| "Invalid Witness Set value")?;
    }

    // Transaction配列の残りの要素を読み切る。
    // それぞれの意味的な検証は今後のSTEPで行う。
    // STEP 15-I-22-I
    // 現在は3要素形式のみ対応。
    // 4要素形式は意味的な検証を実装するまで拒否する。
    if transaction_array_len != 3 {
        return Err("Unsupported transaction format");
    }

    // Element 2: Auxiliary Data
    // 現在はnull（Auxiliary Dataなし）のみ対応。
    decoder.null().map_err(|_| "Unsupported auxiliary data")?;

    // Transaction配列の外に余分なCBORがあれば拒否
    if decoder.position() != tx_bytes.len() {
        return Err("Trailing transaction CBOR data");
    }

    Ok(())
}
