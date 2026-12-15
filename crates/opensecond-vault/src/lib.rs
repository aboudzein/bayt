//! # `opensecond-vault`
//!
//! **Zero-I/O cryptographic secret vault & non-exportable credential broker**: `XChaCha20-Poly1305`
//! envelope encryption with canonical AAD slot/epoch binding, two-factor `Argon2id` + 256-bit
//! recovery-key KDF (`1Password` 2SKD model), `X25519` zero-knowledge multi-device wrapping,
//! rollback-protected cloud sync manifests, non-exportable outbound HTTP credential brokering
//! with host allowlisting and response redaction, and OS privilege-separation posture audits.
//!
//! Instead of trusting `.env` plaintext files, allowing unauthenticated cloud metadata swaps or
//! version rollbacks, or handing raw API keys to coding assistants, `opensecond-vault` keeps all keys
//! and payloads strictly pure and explicit:
//!
//! ```
//! use std::collections::{BTreeMap, BTreeSet};
//! use opensecond_vault::{
//!     Argon2Params, BrokerRequest, CloudSlot, DataEncryptionKey, DeviceId, DeviceSecretKey,
//!     HostPosture, HttpMethod, InjectionMode, IsolationBoundary, KeyEpoch, LocalWatermarks,
//!     ProxyLease, ProxyToken, RecoverySecretKey, RiskLevel, SecretBinding, SecretBytes,
//!     SecretMeta, SecretName, VaultId, VaultManifest, Version, audit_posture, derive_vault_kek,
//!     export_raw, prepare_outbound, reconcile_sync, redact_response, rewrap_dek, seal_secret,
//!     unseal_secret, unwrap_kek_for_device, wrap_kek_for_device,
//! };
//!
//! let vault_id = VaultId::new("vault-prod")?;
//! let secret_name = SecretName::new("openai-api-key")?;
//! let recovery_key = RecoverySecretKey::from_bytes([0x11; 32]);
//! let salt = [0x22_u8; 16];
//!
//! // 1. Two-factor KEK derivation (Argon2id + independent 256-bit recovery secret key).
//! let kek_e1 = derive_vault_kek(
//!     b"correct-horse-battery",
//!     &recovery_key,
//!     &salt,
//!     Argon2Params::TEST_FAST,
//! )?;
//!
//! // 2. Seal a secret under a per-secret DEK wrapped under kek_e1 with canonical AAD binding.
//! let meta_e1 = SecretMeta {
//!     vault_id: vault_id.clone(),
//!     name: secret_name.clone(),
//!     version: Version::FIRST,
//!     epoch: KeyEpoch::FIRST,
//! };
//! let secret = SecretBytes::from_utf8("sk-proj-example-secret-123456");
//! let sealed_e1 = seal_secret(
//!     &kek_e1,
//!     meta_e1.clone(),
//!     &secret,
//!     DataEncryptionKey::from_bytes([0x33; 32]),
//!     [0x44; 24],
//!     [0x55; 24],
//! )?;
//! assert_eq!(unseal_secret(&kek_e1, &sealed_e1, &meta_e1)?, secret);
//!
//! // 3. Fast epoch rotation without re-encrypting the payload ciphertext.
//! let kek_e2 = derive_vault_kek(b"rotated-passphrase", &recovery_key, &salt, Argon2Params::TEST_FAST)?;
//! let sealed_e2 = rewrap_dek(&kek_e1, &kek_e2, KeyEpoch::new(2), &sealed_e1, [0x66; 24])?;
//! assert_eq!(sealed_e2.ciphertext, sealed_e1.ciphertext);
//! assert_eq!(unseal_secret(&kek_e2, &sealed_e2, &sealed_e2.meta)?, secret);
//!
//! // 4. Multi-device X25519 key wrapping + rollback-protected cloud sync.
//! let iphone_id = DeviceId::new("iphone-16-pro")?;
//! let iphone_sk = DeviceSecretKey::from_bytes([0x77; 32]);
//! let env = wrap_kek_for_device(
//!     &kek_e2,
//!     &vault_id,
//!     KeyEpoch::new(2),
//!     &iphone_id,
//!     &iphone_sk.public_key(),
//!     DeviceSecretKey::from_bytes([0x88; 32]),
//!     [0x99; 24],
//! )?;
//! let unwrapped = unwrap_kek_for_device(&iphone_sk, &iphone_id, &vault_id, KeyEpoch::new(2), &env)?;
//! assert_eq!(unwrapped, kek_e2);
//!
//! let mut slots = BTreeMap::new();
//! slots.insert(
//!     secret_name.clone(),
//!     CloudSlot {
//!         version: Version::FIRST,
//!         epoch: KeyEpoch::new(2),
//!         ciphertext_digest: sealed_e2.canonical_digest(),
//!         tombstoned: false,
//!         updated_at: 1_800_000_000,
//!     },
//! );
//! let manifest = VaultManifest {
//!     vault_id: vault_id.clone(),
//!     epoch: KeyEpoch::new(2),
//!     slots,
//! };
//! let blobs = BTreeMap::from([(secret_name.clone(), sealed_e2)]);
//! let (plan, watermarks) = reconcile_sync(&LocalWatermarks::new(vault_id), &manifest, &blobs)?;
//! assert!(plan.has_changes());
//! assert_eq!(watermarks.seen_manifest_epoch, KeyEpoch::new(2));
//!
//! // 5. Non-exportable broker proxy: host allowlist + credential injection + response redaction.
//! let binding = SecretBinding::new(
//!     secret_name.clone(),
//!     ["api.openai.com".to_owned()],
//!     BTreeSet::from([HttpMethod::Post]),
//!     InjectionMode::BearerHeader,
//! )?;
//! assert!(export_raw(&binding, &secret).is_err());
//! let token = ProxyToken::from_entropy([0xAA; 32]);
//! let lease = ProxyLease::mint(
//!     &token,
//!     secret_name,
//!     "coding-agent",
//!     Some("task:5597".to_owned()),
//!     ["api.openai.com".to_owned()],
//!     1_800_000_000,
//!     300,
//! )?;
//! let req = BrokerRequest {
//!     token,
//!     method: HttpMethod::Post,
//!     target_host: "api.openai.com".to_owned(),
//!     target_path: "/v1/responses".to_owned(),
//!     headers: Vec::new(),
//! };
//! let prepared = prepare_outbound(&binding, &lease, &req, &secret, 1_800_000_010)?;
//! assert!(prepared.headers.iter().any(|(k, _)| k == "Authorization"));
//! let scrubbed = redact_response(b"echo sk-proj-example-secret-123456 ok", &[&secret]);
//! assert_eq!(scrubbed, b"echo [REDACTED] ok");
//!
//! // 6. OS privilege-separation posture audit.
//! let report = audit_posture(&HostPosture {
//!     boundary: IsolationBoundary::LinuxSystemdCreds {
//!         service_user: "opensecond-vault".to_owned(),
//!         socket_path: "/run/opensecond-vault/broker.sock".to_owned(),
//!         creds_dir: "/etc/credstore.encrypted".to_owned(),
//!     },
//!     vault_uid: 991,
//!     sibling_agent_uids: BTreeSet::from([1000]),
//!     secrets_in_env: false,
//!     broker_enforced: true,
//!     core_dumps_disabled: true,
//! });
//! assert_eq!(report.overall_risk, RiskLevel::Low);
//! assert!(report.privilege_separated);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! Read the modules in this order, from validated identifiers and secret memory hygiene up to
//! sync verification, credential brokering, and OS posture auditing:
//!
//! 1. [`error`]: typed error enums ([`VaultError`], [`IdError`], [`CryptoError`], [`SyncError`],
//!    [`BrokerError`], [`IsolationError`]).
//! 2. [`id`]: validated [`VaultId`], [`SecretName`], [`DeviceId`], monotonic [`KeyEpoch`] and
//!    [`Version`], and canonical constant-time [`ContentDigest`].
//! 3. [`secret`]: [`SecretBytes`] (`Zeroize`, constant-time eq, redacted `Debug`, no `Display` or
//!    `Serialize`), [`KeyEncryptionKey`], [`DataEncryptionKey`], [`RecoverySecretKey`] with
//!    checksummed `BAYT-XXXX-...` strings, and [`MaskedHint`].
//! 4. [`kdf`]: [`Argon2Params`] (`PRODUCTION`, `OWASP_MIN`, `TEST_FAST`), [`derive_vault_kek`],
//!    and [`derive_subkey`].
//! 5. [`envelope`]: pure zero-I/O [`SealedSecret`] envelope encryption (`seal_secret`,
//!    `unseal_secret`, `rewrap_dek`) with canonical length-prefixed AAD binding.
//! 6. [`device`]: `X25519` + `HKDF-SHA256` + `XChaCha20-Poly1305` [`DeviceKeyEnvelope`] wrapping
//!    and unwrapping.
//! 7. [`sync`]: zero-knowledge [`VaultManifest`], [`CloudSlot`], monotonic [`LocalWatermarks`],
//!    and rollback-proof [`verify_and_plan_sync`] / [`reconcile_sync`].
//! 8. [`broker`]: non-exportable `os_cap_<base32>` [`ProxyToken`] / [`ProxyLease`], SSRF-safe
//!    [`prepare_outbound`], [`export_raw`], and [`redact_response`].
//! 9. [`isolation`]: OS privilege-separation [`IsolationBoundary`] specs and [`audit_posture`].
//!
//! Then run `cargo run -p opensecond-vault --example walkthrough`, and read `docs/CONCEPTS.md` and
//! `docs/ADR-0001-envelope-vault-and-broker.md`.
//!
//! # What it doesn't do
//!
//! - **Zero I/O, zero ambient clock, zero hidden RNG, zero global state.** Callers generate
//!   nonces/entropy, persist encrypted envelopes and watermarks, read `now: u64`, and perform HTTP
//!   transport outside the crate.
//! - **No OS sandbox or `ptrace` enforcement inside Rust alone.** As [`audit_posture`] states
//!   explicitly, cryptography cannot isolate secrets from a sibling assistant running under the
//!   same OS UID without an OS privilege boundary (`systemd-creds`, `macOS` Keychain ACL, or
//!   `AppContainer` + `DPAPI`).

pub mod broker;
pub mod device;
pub mod envelope;
pub mod error;
pub mod id;
pub mod isolation;
pub mod kdf;
pub mod secret;
pub mod sync;

pub use broker::{
    BrokerRequest, HttpMethod, InjectedRequest, InjectionMode, PROXY_TOKEN_BYTES,
    PROXY_TOKEN_DIGEST_TAG, PROXY_TOKEN_PREFIX, ProxyLease, ProxyToken, REDACTED_MARKER,
    SecretBinding, canonicalize_host, export_raw, percent_encode_rfc3986, prepare_outbound,
    redact_response,
};
pub use device::{
    DEVICE_WRAP_AAD_TAG, DEVICE_WRAP_HKDF_TAG, DeviceKeyEnvelope, DevicePublicKey, DeviceSecretKey,
    WRAPPED_KEK_LEN, device_wrap_aad, unwrap_kek_for_device, wrap_kek_for_device,
};
pub use envelope::{
    DEK_AAD_TAG, NONCE_LEN, PAYLOAD_AAD_TAG, SEALED_DIGEST_TAG, SealedSecret, SecretMeta, TAG_LEN,
    WRAPPED_DEK_LEN, dek_aad, payload_aad, rewrap_dek, seal_secret, unseal_secret,
};
pub use error::{
    BrokerError, CounterKind, CryptoError, IdError, IsolationError, RollbackField, SyncError,
    VaultError,
};
pub use id::{
    CONTENT_DIGEST_TAG, ContentDigest, DeviceId, ID_MAX_LEN, KeyEpoch, SecretName, VaultId, Version,
};
pub use isolation::{
    FindingCode, HostPosture, IsolationBoundary, PostureFinding, PostureReport, RiskLevel,
    audit_posture,
};
pub use kdf::{
    Argon2Params, KEK_COMBINE_DOMAIN, MAX_SALT_LEN, MIN_SALT_LEN, SUBKEY_DOMAIN_PREFIX,
    derive_subkey, derive_vault_kek,
};
pub use secret::{
    DataEncryptionKey, KEY_LEN, KeyEncryptionKey, MaskedHint, RECOVERY_KEY_CHECKSUM_LEN,
    RECOVERY_KEY_CHECKSUM_TAG, RECOVERY_KEY_PREFIX, RecoverySecretKey, SecretBytes,
};
pub use sync::{
    CloudSlot, LocalWatermarks, MANIFEST_DIGEST_TAG, SlotWatermark, SyncAction, SyncPlan,
    VaultManifest, reconcile_sync, verify_and_plan_sync,
};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
