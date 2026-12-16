# Third-party notices

This file reproduces the copyright and licence notices that accompany third-party material used in this repository. It is **not** a licence for GhosTip's own code: the project licence is undecided (owner decision pending) and there is deliberately no root `LICENSE`.

Two kinds of third-party material are covered:

1. Test data and short factual excerpts used in `fixtures/vectors/*.json` (section 1).
2. The four bundled runtime dependencies (section 2).

Every vector in `fixtures/vectors/` names its source file and pinned commit; `pinnedSources` in each fixture records the sha256 of the exact upstream file. `node tools/verify-vectors.mjs --online` re-fetches those files and re-checks the hashes and that every `kind: "spec"` string appears verbatim.

## 1. Test-vector sources

What is reproduced is limited to address strings, URI strings, amount strings, numeric constants and a few short locator quotes taken from upstream test data and specifications. No upstream source file is copied wholesale.

| Upstream | Pinned commit | Licence | Reproduced from it |
| --- | --- | --- | --- |
| bitcoin/bitcoin | `8e69dc824e5c0a3e4ef88056c21e753454676cb2` | MIT | `src/test/data/key_io_valid.json`, `key_io_invalid.json` entries; `src/test/util_tests.cpp` and `src/consensus/amount.h` constants |
| dogecoin/dogecoin | `13ab626ec4d18fdf4e6c82eac8b84e8831cbc667` | MIT | `src/test/data/base58_keys_valid.json`, `base58_keys_invalid.json`; `uritests.cpp`; `src/amount.h` constant |
| anza-xyz/solana-pay | `fb1b8eb154ec1bf42bf23598c253b795bbfe5a0b` | MIT | Solana Pay specification examples, `encodeURL`/`parseURL` test data, `SOL_DECIMALS` |
| XRPLF/xrpl-dev-portal | `932198621f602d4128b3dfff3c9c83318808bbe8` | MIT | destination-tag and drops facts (short quotes) |
| XRPLF/xrpl.js | `19293ecfc326605597ffca4fa578b521d0b57f23` | ISC | `ripple-address-codec` test addresses (classic and X-address) |
| monero-project/monero | `a3fc0a480b3f08c2dd52923ce6858b885b2ed55c` | BSD-3-Clause | `validate_address.py` and URI test strings, `COIN` constant |
| ethereum/ERCs | `5653da1b018f9e1a54eb18cb425ab7de2f34cff4` | CC0-1.0 | ERC-55 test addresses, ERC-681 examples |
| bitcoin/bips | `c383715916d7c25d3840c9689b9c03eb00cfbfe4` | BIP-173 and BIP-350: BSD-2-Clause; BIP-21: no licence statement | Bech32/Bech32m test strings; BIP-21 example URIs |
| tronprotocol/documentation-en | `785200645caca820f62fb52fda964efc677cd550` | no licence file | facts only (address algorithm, 1 TRX = 10^6 sun); no text copied |

### Bitcoin Core (MIT)

    The MIT License (MIT)

    Copyright (c) 2009-2026 The Bitcoin Core developers
    Copyright (c) 2009-2026 Bitcoin Developers

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

### Dogecoin Core (MIT)

    The MIT License (MIT)

    Copyright (c) 2009-2024 The Bitcoin Core developers
    Copyright (c) 2013-2024 The Dogecoin Core developers

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

### Solana Pay (MIT)

    MIT License

    Copyright (c) 2026 Solana Foundation

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

### XRP Ledger Dev Portal (MIT)

The upstream `LICENSE` also lists notices for other components of that site (fonts, icons, jQuery, Bootstrap). None of them is used here; only the portal's own MIT grant is reproduced.

    The MIT License (MIT)

    XRP Ledger Dev Portal Copyright (c) 2023 XRP Ledger Foundation and contributors, https://xrplf.org/

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### xrpl.js (ISC)

    ISC License

    Copyright (c) 2012-2015 Ripple Labs Inc.
    Copyright (c) 2012-2021 Contributors to xrpl.js
    Copyright (c) 2019-2023 Contributors to xrpl.js
    Copyright (c) 2023 The XRPL developers

    Permission to use, copy, modify, and distribute this software for any
    purpose with or without fee is hereby granted, provided that the above
    copyright notice and this permission notice appear in all copies.

    THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
    WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
    MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
    ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
    WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
    ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
    OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

### Monero (BSD-3-Clause)

    Copyright (c) 2014-2024, The Monero Project

    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice, this
    list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

    3. Neither the name of the copyright holder nor the names of its contributors
    may be used to endorse or promote products derived from this software without
    specific prior written permission.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
    ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
    WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
    DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
    FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
    DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
    SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
    CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
    OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
    OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

    Parts of the project are originally copyright (c) 2012-2013 The Cryptonote
    developers

    Parts of the project are originally copyright (c) 2014 The Boolberry
    developers, distributed under the MIT licence:

      Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

      The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

      THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### BIP-173 and BIP-350 (BSD-2-Clause)

Each of these BIPs states "License: BSD-2-Clause" ("This BIP is licensed under the 2-clause BSD license") but does not print a copyright line. The holders named below are the authors listed in the BIP headers (BIP-173: Pieter Wuille, Greg Maxwell; BIP-350: Pieter Wuille).

    Copyright (c) the authors named in the BIP header (see above)

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice, this
       list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright notice,
       this list of conditions and the following disclaimer in the documentation
       and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
    AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
    DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
    FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
    DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
    SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
    CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
    OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
    OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### BIP-21

BIP-21 (authors: Nils Schneider, Matt Corallo) contains no licence statement. Only its URI grammar and a few example URIs are reproduced (as test inputs). If that is not acceptable to the owner, remove or relabel the vectors whose `source.url` ends in `bip-0021.mediawiki` (find them with `grep -l bip-0021.mediawiki fixtures/vectors/*.json`).

### Ethereum ERCs (CC0-1.0)

ERC-55 and ERC-681 are dedicated to the public domain under CC0 1.0 Universal (https://creativecommons.org/publicdomain/zero/1.0/legalcode); no attribution is required, it is given here for provenance.

### TRON documentation

The tronprotocol/documentation-en repository has no licence file. The only things taken from it are facts (the address encoding: Base58Check of 0x41 followed by the 20-byte account hash, and that 1 TRX equals 10^6 sun); no text is copied.

## 2. Bundled runtime dependencies

The four runtime dependencies (exact-pinned in `package.json`; versions and SPDX identifiers are checked by `npm run check:modules` against `package-lock.json` and `dist/sbom.cdx.json`) are MIT-licensed and are bundled into the files built under `dist/`. Their full licence files ship in `node_modules/<package>/LICENSE`.

| Package | Version | Copyright line from its LICENSE file |
| --- | --- | --- |
| @noble/curves | 2.5.0 | Copyright (c) 2022 Paul Miller (https://paulmillr.com) |
| @noble/hashes | 2.5.0 | Copyright (c) 2022 Paul Miller (https://paulmillr.com) |
| @scure/base | 2.4.0 | Copyright (c) 2022 Paul Miller (https://paulmillr.com) |
| uqr | 0.1.3 | Copyright (c) Project Nayuki; Copyright (c) 2023 Anthony Fu <https://github.com/antfu> |

The MIT licence text of @noble/curves (identical wording in the three @noble/@scure packages):

    The MIT License (MIT)

    Copyright (c) 2022 Paul Miller (https://paulmillr.com)

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the “Software”), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

uqr's licence file (it also carries the Project Nayuki notice for the QR Code generator algorithm it is based on):

    MIT License

    Copyright (c) Project Nayuki
    Copyright (c) 2023 Anthony Fu <https://github.com/antfu>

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
