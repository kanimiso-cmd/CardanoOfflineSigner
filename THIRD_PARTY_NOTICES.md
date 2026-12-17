# 第三者の著作物とライセンス

[CardanoOfflineSigner の非商用ライセンス](./LICENSE)は、以下の第三者の著作物に対する権利を変更しません。

## 同梱する BIP-39 英単語一覧

[BIP39English.swift](./CardanoOfflineSigner/BIP39English.swift) の英単語一覧は、[BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) の[英語版](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt)です。BIP-39 の著者は Marek Palatinus、Pavol Rusnak、Aaron Voisine、Sean Bowe です。

収録した全 2,048 語は、参照実装 [Trezor python-mnemonic の英語版](https://github.com/trezor/python-mnemonic/blob/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/src/mnemonic/wordlist/english.txt) と順序まで一致します。この単語一覧を含むソースやアプリを再配布する場合は、次の[著作権表示と MIT ライセンス原文](https://github.com/trezor/python-mnemonic/blob/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/LICENSE)を添付してください。

```text
The MIT License (MIT)

Copyright (c) 2013-2016 Pavol Rusnak

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## ビルド時に取得するライブラリ

このリポジトリは外部ライブラリのソースやビルド済みのライブラリを同梱していません。以下は、ソースからアプリをビルドする際の主な依存関係です。

| ライブラリ | 使用バージョン | ライセンス |
| --- | --- | --- |
| [URKit](https://github.com/BlockchainCommons/URKit/blob/c0a447560768e2552cf85a586dea8cfc26162891/LICENSE.md) | 15.1.0 | BSD-2-Clause-Patent |
| [cardano-serialization-lib](https://crates.io/crates/cardano-serialization-lib/17.0.0) | 17.0.0 | MIT |
| [sha2](https://crates.io/crates/sha2/0.11.1) | 0.11.1 | MIT または Apache-2.0 |
| [cryptoxide](https://crates.io/crates/cryptoxide/0.4.4) | 0.4.4 | MIT または Apache-2.0 |
| [minicbor](https://crates.io/crates/minicbor/2.3.1) | 2.3.1 | BlueOak-1.0.0 |

### ビルド済みアプリやライブラリを配布する場合

上の表は、バイナリの再配布に必要な表示のすべてを網羅していません。[Package.resolved](./CardanoOfflineSigner.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved) と [Cargo.lock](./rust/Cargo.lock) をもとに、実際に組み込む間接依存先も含めて各配布元の条件を確認し、必要な著作権表示やライセンスを添付してください。

特に [BCSwiftTags 0.2.3](https://github.com/BlockchainCommons/BCSwiftTags/tree/ced8d92c7cc53375cdf9806c59251fe0161f02ec) ではライセンス表示を確認できませんでした。[SwiftSortedCollections 0.1.0](https://github.com/wolfmcnally/SwiftSortedCollections/tree/dd6c8e0eaef987e55a35c056d185144a7c71fc19) にはファイルごとに Swift プロジェクトのライセンス表示があります。配布前に、利用する範囲について再配布の許諾と条件を確認してください。
