# `opensecond-vault`

**Zero-I/O cryptographic secret vault & non-exportable credential broker.** `XChaCha20-Poly1305` envelope encryption with canonical length-prefixed AAD slot/epoch binding, two-factor `Argon2id` + 256-bit recovery-key KDF (`1Password` 2SKD model), `X25519` zero-knowledge multi-device wrapping, rollback-protected cloud sync manifests, non-exportable outbound HTTP brokering with host allowlisting and response redaction, and OS privilege-separation posture audits.

## Input -> what happens -> output

Local developer workstations and autonomous coding assistants face two distinct threats: untrusted cloud storage tampering with synced ciphertext slots (swapping, tampering, or rolling back versions/epochs), and prompt-injected or same-UID coding tools reading `.env` secrets or exfiltrating bearer tokens over arbitrary HTTP requests.

- **Input.** Caller-supplied entropy/nonces, passphrase + 256-bit [`RecoverySecretKey`](src/secret.rs), explicit `now: u64` timestamps, [`SealedSecret`](src/envelope.rs) blobs, [`VaultManifest`](src/sync.rs) + [`LocalWatermarks`](src/sync.rs), [`BrokerRequest`](src/broker.rs) payloads carrying opaque `os_cap_<base32>` tokens, and [`HostPosture`](src/isolation.rs) runtime descriptors.
- **What happens.** [`derive_vault_kek`](src/kdf.rs) stretches the passphrase via `Argon2id` and combines it with the 256-bit recovery key via `HKDF-SHA256`. [`seal_secret`](src/envelope.rs) encrypts payloads under per-secret DEKs and wraps DEKs under the vault KEK, binding `(vault_id, name, version, epoch)` via canonical length-prefixed AAD (`payload_aad`, `dek_aad`) so neither ciphertext swapping nor epoch downgrade verifies—while [`rewrap_dek`](src/envelope.rs) rotates key epochs in $O(1)$ without touching payloads. [`wrap_kek_for_device`](src/device.rs) protects device handoff via `X25519` + `HKDF-SHA256` + `XChaCha20-Poly1305`. [`reconcile_sync`](src/sync.rs) checks blob SHA-256 digests and rejects cloud version/epoch rollbacks or missing slots. [`prepare_outbound`](src/broker.rs) enforces constant-time token verification, lease expiry, HTTP method allowlists, and strict intersection of binding and lease `allowed_hosts`, [`export_raw`](src/broker.rs) blocks export whenever `allow_export == false`, [`redact_response`](src/broker.rs) scrubs echoed raw/`Base64`/percent-encoded secrets, and [`audit_posture`](src/isolation.rs) flags same-UID plaintext files as `RiskLevel::Critical`.
- **Output.** Redacted [`SecretBytes`](src/secret.rs), authenticated [`SealedSecret`](src/envelope.rs) / [`DeviceKeyEnvelope`](src/device.rs) records, monotonic [`SyncPlan`](src/sync.rs) updates, zeroizing [`InjectedRequest`](src/broker.rs) outbound HTTP specs, or typed errors ([`VaultError`](src/error.rs)).

## Use it

```rust
use std::collections::{BTreeMap, BTreeSet};
use opensecond_vault::{
    Argon2Params, BrokerRequest, CloudSlot, DataEncryptionKey, DeviceId, DeviceSecretKey,
    HostPosture, HttpMethod, InjectionMode, IsolationBoundary, KeyEpoch, LocalWatermarks,
    ProxyLease, ProxyToken, RecoverySecretKey, RiskLevel, SecretBinding, SecretBytes,
    SecretMeta, SecretName, VaultId, VaultManifest, Version, audit_posture, derive_vault_kek,
    export_raw, prepare_outbound, reconcile_sync, redact_response, rewrap_dek, seal_secret,
    unseal_secret, unwrap_kek_for_device, wrap_kek_for_device,
};

let vault_id = VaultId::new("vault-prod")?;
let secret_name = SecretName::new("openai-api-key")?;
let recovery = RecoverySecretKey::from_bytes([0x11; 32]);
let recovery_str = recovery.to_recovery_string();
assert_eq!(RecoverySecretKey::from_recovery_string(&recovery_str)?, recovery);

let salt = [0x22_u8; 16];
let kek1 = derive_vault_kek(b"vault-passphrase", &recovery, &salt, Argon2Params::TEST_FAST)?;
let meta1 = SecretMeta {
    vault_id: vault_id.clone(),
    name: secret_name.clone(),
    version: Version::FIRST,
    epoch: KeyEpoch::FIRST,
};
let secret = SecretBytes::from_utf8("sk-proj-example-secret-123456");
assert_eq!(secret.masked_hint().as_str(), "sk-...3456");

let sealed1 = seal_secret(
    &kek1,
    meta1.clone(),
    &secret,
    DataEncryptionKey::from_bytes([0x33; 32]),
    [0x44; 24],
    [0x55; 24],
)?;
assert_eq!(unseal_secret(&kek1, &sealed1, &meta1)?, secret);

// Rotate KEK epoch 1 -> 2 in O(1) without re-encrypting payload ciphertext.
let kek2 = derive_vault_kek(b"rotated-passphrase", &recovery, &salt, Argon2Params::TEST_FAST)?;
let sealed2 = rewrap_dek(&kek1, &kek2, KeyEpoch::new(2), &sealed1, [0x66; 24])?;
assert_eq!(unseal_secret(&kek2, &sealed2, &sealed2.meta)?, secret);

// Multi-device X25519 wrap & rollback-protected sync.
let iphone = DeviceId::new("iphone-16-pro")?;
let iphone_sk = DeviceSecretKey::from_bytes([0x77; 32]);
let env = wrap_kek_for_device(
    &kek2,
    &vault_id,
    KeyEpoch::new(2),
    &iphone,
    &iphone_sk.public_key(),
    DeviceSecretKey::from_bytes([0x88; 32]),
    [0x99; 24],
)?;
assert_eq!(unwrap_kek_for_device(&iphone_sk, &iphone, &vault_id, KeyEpoch::new(2), &env)?, kek2);

let manifest = VaultManifest {
    vault_id: vault_id.clone(),
    epoch: KeyEpoch::new(2),
    slots: BTreeMap::from([(
        secret_name.clone(),
        CloudSlot {
            version: Version::FIRST,
            epoch: KeyEpoch::new(2),
            ciphertext_digest: sealed2.canonical_digest(),
            tombstoned: false,
            updated_at: 1_800_000_000,
        },
    )]),
};
let blobs = BTreeMap::from([(secret_name.clone(), sealed2)]);
let (plan, watermarks) = reconcile_sync(&LocalWatermarks::new(vault_id), &manifest, &blobs)?;
assert!(plan.has_changes());
assert_eq!(watermarks.seen_manifest_epoch, KeyEpoch::new(2));

// Non-exportable broker proxy: host allowlisting + credential injection + response scrubbing.
let binding = SecretBinding::new(
    secret_name.clone(),
    ["api.openai.com".to_owned()],
    BTreeSet::from([HttpMethod::Post]),
    InjectionMode::BearerHeader,
)?;
assert!(export_raw(&binding, &secret).is_err());

let token = ProxyToken::from_entropy([0xAA; 32]);
let lease = ProxyLease::mint(
    &token,
    secret_name,
    "coding-assistant",
    Some("task:5597".to_owned()),
    ["api.openai.com".to_owned()],
    1_800_000_000,
    300,
)?;
let prepared = prepare_outbound(
    &binding,
    &lease,
    &BrokerRequest {
        token,
        method: HttpMethod::Post,
        target_host: "api.openai.com".to_owned(),
        target_path: "/v1/responses".to_owned(),
        headers: Vec::new(),
    },
    &secret,
    1_800_000_010,
)?;
assert_eq!(prepared.target_host, "api.openai.com");
assert_eq!(redact_response(b"echo sk-proj-example-secret-123456 ok", &[&secret]), b"echo [REDACTED] ok");

// OS privilege-separation posture audit.
let posture = audit_posture(&HostPosture {
    boundary: IsolationBoundary::LinuxSystemdCreds {
        service_user: "opensecond-vault".to_owned(),
        socket_path: "/run/opensecond-vault/broker.sock".to_owned(),
        creds_dir: "/etc/credstore.encrypted".to_owned(),
    },
    vault_uid: 991,
    sibling_agent_uids: BTreeSet::from([1000]),
    secrets_in_env: false,
    broker_enforced: true,
    core_dumps_disabled: true,
});
assert_eq!(posture.overall_risk, RiskLevel::Low);
assert!(posture.privilege_separated);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | Typed errors for IDs, cryptography, sync, brokering, and OS isolation |
| 2 | [`src/id.rs`](src/id.rs) | Validated `VaultId`, `SecretName`, `DeviceId`, monotonic `KeyEpoch`/`Version`, and constant-time `ContentDigest` |
| 3 | [`src/secret.rs`](src/secret.rs) | Zeroized `SecretBytes`, `KeyEncryptionKey`, `DataEncryptionKey`, checksummed `RecoverySecretKey`, and `MaskedHint` |
| 4 | [`src/kdf.rs`](src/kdf.rs) | `Argon2Params` (`PRODUCTION`, `OWASP_MIN`, `TEST_FAST`), `derive_vault_kek`, and `derive_subkey` |
| 5 | [`src/envelope.rs`](src/envelope.rs) | Pure `XChaCha20-Poly1305` `SealedSecret`, canonical `payload_aad`/`dek_aad`, and $O(1)$ `rewrap_dek` |
| 6 | [`src/device.rs`](src/device.rs) | `X25519` + `HKDF-SHA256` + `XChaCha20-Poly1305` multi-device `DeviceKeyEnvelope` wrapping |
| 7 | [`src/sync.rs`](src/sync.rs) | Zero-knowledge `VaultManifest`, `CloudSlot`, monotonic `LocalWatermarks`, and rollback-proof `reconcile_sync` |
| 8 | [`src/broker.rs`](src/broker.rs) | Non-exportable `os_cap_<base32>` `ProxyToken`/`ProxyLease`, `prepare_outbound`, `export_raw`, and `redact_response` |
| 9 | [`src/isolation.rs`](src/isolation.rs) | OS privilege-separation `IsolationBoundary` specs and honest `audit_posture` |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for formal definitions, proofs, literature citations, and where guarantees stop holding, [`docs/ADR-0001-envelope-vault-and-broker.md`](docs/ADR-0001-envelope-vault-and-broker.md) for architectural tradeoffs, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-vault --example walkthrough`.

## What it doesn't do

- **Zero I/O, zero ambient clock, zero hidden RNG, zero global state.** Callers pass nonces, entropy bytes, and `now: u64` explicitly and perform disk, keychain, socket, and HTTP I/O outside the crate.
- **No process sandbox enforcement inside Rust.** Cryptography protects data at rest and in untrusted cloud mirrors; defending against same-UID coding assistants requires pairing `opensecond-vault` with an OS boundary (`systemd-creds`, `macOS` Keychain ACL, or Windows `AppContainer` + `DPAPI`).
