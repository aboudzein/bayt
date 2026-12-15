# ADR-0001: Zero-I/O Envelope Vault, Anti-Rollback Sync, and Non-Exportable Broker

- **Status:** Accepted
- **Date:** 2026-12-13
- **Context:** Workstation tools and AI coding assistants increasingly handle high-value API keys, cloud sync manifests, and multi-device pairing. Traditional `.env` plaintext stores expose secrets to every same-UID process and prompt injection, plain client-side encryption without AAD slot binding permits ciphertext-swapping across secrets, password-only KDFs remain vulnerable to offline brute-force against stolen mirrors, and raw secret injection hands full bearer keys directly to agent subprocesses.

## Decisions

### 1. Dual Length-Prefixed AAD + Separate `payload_epoch` (`envelope`)

[`SealedSecret`](../src/envelope.rs) encrypts payloads under per-secret DEKs using `XChaCha20-Poly1305` authenticated with `payload_aad(vault_id, name, version, payload_epoch)` and wraps the DEK under the vault KEK authenticated with `dek_aad(meta, payload_epoch)`.

*Instead of encrypting secrets directly under a single KEK or omitting `payload_epoch`:* per-secret DEKs plus explicit `payload_epoch` allow [`rewrap_dek`](../src/envelope.rs) to rotate vault KEK epochs in $O(1)$ without re-encrypting every secret payload, while binding both `meta.epoch` and `payload_epoch` inside `dek_aad` prevents slot-swap, vault-swap, version-swap, or epoch-downgrade attacks.

### 2. Two-Factor KDF Combining `Argon2id` + 256-bit `RecoverySecretKey` (`kdf`, `secret`)

[`derive_vault_kek`](../src/kdf.rs) stretches the user passphrase with `Argon2id` (`PRODUCTION`: 64 MiB, 3 passes) and mixes it with an independent 256-bit [`RecoverySecretKey`](../src/secret.rs) (`BAYT-XXXX-...` with a 24-bit SHA-256 checksum) through domain-separated `HKDF-SHA256`.

*Instead of passphrase-only key derivation:* stolen cloud blobs cannot be brute-forced offline via dictionary attacks on a weak passphrase without also obtaining the local 256-bit recovery key.

### 3. `X25519` Device Wrapping + Monotonic Anti-Rollback Cloud Sync (`device`, `sync`)

[`wrap_kek_for_device`](../src/device.rs) uses ephemeral-static `X25519` + transcript-bound `HKDF-SHA256` + `XChaCha20-Poly1305` bound to `(vault_id, target_device_id, epoch)`. [`verify_and_plan_sync`](../src/sync.rs) verifies every active blob's canonical SHA-256 digest and enforces monotonic [`LocalWatermarks`](../src/sync.rs).

*Instead of blindly trusting cloud manifests:* compromised mirrors cannot silently delete slots, replay older secret versions or key epochs, or rewrite ciphertext bytes without detection.

### 4. Non-Exportable `os_cap_<base32>` Credential Broker (`broker`)

Agents hold opaque [`ProxyToken`](../src/broker.rs) capabilities rather than raw secrets. [`prepare_outbound`](../src/broker.rs) checks constant-time token digest match, lease validity, method allowlists, and strict intersection of binding and lease `allowed_hosts` before injecting secrets; [`export_raw`](../src/broker.rs) defaults to `allow_export: false`; [`redact_response`](../src/broker.rs) strips echoed raw, `Base64`, `Base64URL`, and percent-encoded secret forms.

*Instead of `env` vars or plaintext CLI reads:* prompt-injected requests to arbitrary hosts (`evil.example`) fail `HostNotAllowed`, direct secret reads fail `ExportForbidden`, and upstream error echoes cannot leak credentials back into model context.

### 5. Honest OS Privilege-Separation Posture Audit (`isolation`)

[`audit_posture`](../src/isolation.rs) models `LinuxSystemdCreds`, `MacOsKeychainAcl`, `WindowsDpapiAppContainer`, and `SameUidPlaintextFiles`, explicitly flagging same-UID setups as `RiskLevel::Critical`.

*Instead of claiming cryptography alone protects same-UID processes:* making OS privilege boundaries an explicit, auditable input ensures hosts surface `SameUidPlaintextExposure` and `SiblingAgentSharesVaultUid` before running coding assistants alongside unlocked secrets.

## What this costs

- **Callers supply all I/O, timestamps, and entropy explicitly.** `opensecond-vault` uses no filesystem, sockets, clock, or ambient `getrandom`. Host adapters must generate fresh 192-bit nonces and 256-bit keys and persist `LocalWatermarks` atomically.
- **Host OS isolation must still be configured outside Rust.** `opensecond-vault` diagnoses missing OS isolation boundaries via [`audit_posture`](../src/isolation.rs) and enforces non-exportable brokering inside its API, while the host supervisor must spawn the broker under a dedicated UID, Keychain ACL, or `AppContainer`.
