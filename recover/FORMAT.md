# Keysquid recovery formats (v1)

`keysquid-recover.mjs` decrypts a Keysquid export bundle with a recovery kit, offline, using only
Node's built-in crypto. This file specifies everything it reads, so you can also re-implement it.
Identifiers that start with `keywheel` are a frozen namespace (the product's earlier name); they
are part of the cryptographic formats and never change.

Notation: `||` concatenation, `u16`/`u32` big-endian, `b64u` base64url without padding,
`kid(pub) = SHA-256(pub)[0:8]`, `ws16` = workspace UUID as 16 bytes.

## Export bundle (JSON)
```json
{ "format": "keysquid-export/v1", "workspaceId": "<uuid>", "exportedAt": "<ISO>",
  "keysets": [ { "statement": { ... }, "signer": "<hex16>", "sig": "<b64u>" } ],
  "wraps":   [ { "epoch": 3, "holder": "<hex16>", "blob": "<b64u>" } ],
  "items":   [ { "table": "...", "id": "...", "column": "...", "context": "...", "label": "...", "sealed": "<b64u>" } ] }
```
It contains only public keys, signatures and ciphertext.

## Keyset chain
Each `statement` is serialised canonically (object keys sorted, no whitespace, strings as
`JSON.stringify`, only non-negative integers). Bytes signed and hashed:
`"keywheel/keyset/v1" || 0x00 || canonical(statement)`.
* Epoch 1 has `prev = ""` and is signed (Ed25519) by its own single holder.
* Epoch n > 1 has `prev = hex(SHA-256(bytes of epoch n-1))` and is signed by a holder of epoch n-1.
* `keys[]`: `{gen, pub (X25519), kid, state: current|retiring, until}`; `holders[]`:
  `{id = kid(pub), kind: agent|recovery, role, pub (X25519), spub (Ed25519), label, agent, shares}`.

## Recovery kit
`KWR1-` + 56 Crockford base32 characters (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`; case-insensitive,
hyphens and spaces ignored, O→0, I/L→1) encoding
`0x01 || S(32) || SHA-256("keywheel/recovery-kit/v1" || 0x00 || 0x01 || S)[0:2]`.

Shares (`KWS1-`, 80 characters): `0x02 || t || n || x || setId(4) || holderId(8) || y(32) || check(2)`,
`check = SHA-256("keywheel/recovery-share/v1" || 0x00 || preceding bytes)[0:2]`. Shamir over
GF(2^8) with polynomial 0x11B; combine t shares by Lagrange interpolation at x = 0.

Keys from S: `X25519 priv = HKDF-SHA256(S, salt "keywheel/v1", info "keywheel/recovery/x25519/v1", 32)`,
`Ed25519 seed = HKDF-SHA256(S, salt "keywheel/v1", info "keywheel/recovery/sign/v1", 32)`.
The recovery holder id is `kid(X25519 pub)`.

## Keyring wrap (HPKE, RFC 9180 base mode)
`blob = 0x01 || u16 0x0020 || u16 0x0001 || u16 0x0002 || holderId(8) || enc(32) || ct`
(DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, single shot).
`info = "keywheel/keyring-wrap/v1" || 0x00 || ws16 || u32 epoch || holderId`,
`aad = SHA-256(statement bytes of that epoch)`.

Plaintext keyring: `"KWKR" || 0x01 || ws16 || u32 epoch || u8 nKeys || nKeys × (u32 gen || priv(32)) || u8 nRoots || nRoots × (u32 gen || secret(32))`.
Every `priv` must match the statement's public key for its generation.

## Sealed values (vault v1)
`0x01 || kid(8) || ephPub(32) || iv(12) || tag(16) || ct`.
`key = HKDF-SHA256(X25519(priv_kid, ephPub), salt = ephPub || pub_kid, info = "keywheel/vault/v1", 32)`;
`plaintext = AES-256-GCM-Open(key, iv, ct || tag, aad = context)`. The item's `context`
(for example `kv:<id>`, `integration:<id>:credential`, `kms:<id>:<version>`) is required.

## Usage
```
node keysquid-recover.mjs --bundle export.json --kit-file kit.txt --out secrets.json
node keysquid-recover.mjs --bundle export.json --share KWS1-... --share KWS1-... --verify
```
Run it on an offline machine, treat `secrets.json` like the secrets themselves, and create a new
recovery kit afterwards.
