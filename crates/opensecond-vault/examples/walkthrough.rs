//! Concrete byte-by-byte walkthrough of `opensecond-vault`.
//!
//! Run with `cargo run -p opensecond-vault --example walkthrough`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use data_encoding::{BASE64, HEXLOWER};
use opensecond_vault::{
    Argon2Params, BrokerError, BrokerRequest, CloudSlot, CryptoError, DataEncryptionKey, DeviceId,
    DeviceSecretKey, HostPosture, HttpMethod, InjectionMode, IsolationBoundary, KEY_LEN,
    KeyEncryptionKey, KeyEpoch, LocalWatermarks, NONCE_LEN, PROXY_TOKEN_BYTES, ProxyLease,
    ProxyToken, RecoverySecretKey, RiskLevel, SealedSecret, SecretBinding, SecretBytes, SecretMeta,
    SecretName, SyncError, VaultId, VaultManifest, Version, audit_posture, dek_aad,
    derive_vault_kek, export_raw, payload_aad, prepare_outbound, reconcile_sync, redact_response,
    rewrap_dek, seal_secret, unseal_secret, unwrap_kek_for_device, verify_and_plan_sync,
    wrap_kek_for_device,
};

const T0: u64 = 1_800_000_000;

fn main() -> Result<(), Box<dyn Error>> {
    println!("=== opensecond-vault zero-I/O vault & credential broker walkthrough ===");

    let vault_id = VaultId::new("vault-prod")?;
    let secret_name = SecretName::new("openai-api-key")?;
    let secret = SecretBytes::from_utf8("demo-api-secret-9988aabb");

    let (recovery, kek_e1, kek_e2) = step_derive_keks()?;
    let (sealed_e1, sealed_e2) =
        step_seal_and_rotate(&vault_id, &secret_name, &secret, &kek_e1, &kek_e2)?;
    step_cloud_swap_and_rollback(&vault_id, &secret_name, &kek_e2, &sealed_e1, &sealed_e2)?;
    step_device_wrap(&vault_id, &kek_e2, &recovery)?;
    step_broker_and_redaction(&secret_name, &secret)?;
    step_posture_audit();

    println!("\nWalkthrough passed.");
    Ok(())
}

fn step_derive_keks()
-> Result<(RecoverySecretKey, KeyEncryptionKey, KeyEncryptionKey), Box<dyn Error>> {
    let recovery = RecoverySecretKey::from_bytes([0x11; KEY_LEN]);
    let recovery_str = recovery.to_recovery_string();
    let parsed_rec = RecoverySecretKey::from_recovery_string(&recovery_str)?;
    assert_eq!(parsed_rec, recovery);

    let salt = [0x22_u8; 16];
    let kek_e1 = derive_vault_kek(
        b"correct-horse-battery-staple",
        &parsed_rec,
        &salt,
        Argon2Params::TEST_FAST,
    )?;
    let kek_e2 = derive_vault_kek(
        b"rotated-passphrase-epoch-two",
        &parsed_rec,
        &salt,
        Argon2Params::TEST_FAST,
    )?;

    println!("\n1. Two-factor KDF (Argon2id + 256-bit RecoverySecretKey):");
    println!(
        "   recovery key formatted: {}...{} ({} B)",
        &recovery_str[..14],
        &recovery_str[65..],
        recovery_str.len()
    );
    println!(
        "   checksum bytes: {}",
        HEXLOWER.encode(&recovery.checksum())
    );
    println!(
        "   Argon2Params PRODUCTION: {} KiB, t={}, p={} (walkthrough uses TEST_FAST: {} KiB)",
        Argon2Params::PRODUCTION.memory_kib,
        Argon2Params::PRODUCTION.iterations,
        Argon2Params::PRODUCTION.parallelism,
        Argon2Params::TEST_FAST.memory_kib
    );
    println!("   kek_e1 debug: {kek_e1:?}");
    Ok((recovery, kek_e1, kek_e2))
}

fn step_seal_and_rotate(
    vault_id: &VaultId,
    secret_name: &SecretName,
    secret: &SecretBytes,
    kek_e1: &KeyEncryptionKey,
    kek_e2: &KeyEncryptionKey,
) -> Result<(SealedSecret, SealedSecret), Box<dyn Error>> {
    let meta_e1 = SecretMeta {
        vault_id: vault_id.clone(),
        name: secret_name.clone(),
        version: Version::FIRST,
        epoch: KeyEpoch::FIRST,
    };
    let dek = DataEncryptionKey::from_bytes([0x33; KEY_LEN]);
    let sealed_e1 = seal_secret(
        kek_e1,
        meta_e1.clone(),
        secret,
        dek,
        [0x44; NONCE_LEN],
        [0x55; NONCE_LEN],
    )?;

    let json_blob = serde_json::to_string(&sealed_e1)?;
    assert!(!json_blob.contains("demo-api-secret"));

    let p_aad = payload_aad(vault_id, secret_name, Version::FIRST, KeyEpoch::FIRST);
    let d_aad = dek_aad(&meta_e1, sealed_e1.payload_epoch);
    println!("\n2. Envelope encryption (XChaCha20-Poly1305) & fast epoch rotation:");
    println!(
        "   secret debug: {secret:?}, masked_hint: {}",
        secret.masked_hint()
    );
    println!(
        "   payload_aad ({} B): {}",
        p_aad.len(),
        hex_preview(&p_aad, 28)
    );
    println!(
        "   dek_aad     ({} B): {}",
        d_aad.len(),
        hex_preview(&d_aad, 28)
    );
    println!(
        "   wrapped_dek ({} B): {}",
        sealed_e1.wrapped_dek.len(),
        hex_preview(&sealed_e1.wrapped_dek, 24)
    );
    println!(
        "   ciphertext  ({} B): {} (zero plaintext in JSON)",
        sealed_e1.ciphertext.len(),
        hex_preview(&sealed_e1.ciphertext, 24)
    );

    assert_eq!(unseal_secret(kek_e1, &sealed_e1, &meta_e1)?, *secret);

    let sealed_e2 = rewrap_dek(
        kek_e1,
        kek_e2,
        KeyEpoch::new(2),
        &sealed_e1,
        [0x66; NONCE_LEN],
    )?;
    assert_eq!(sealed_e2.ciphertext, sealed_e1.ciphertext);
    assert!(matches!(
        unseal_secret(kek_e1, &sealed_e2, &sealed_e2.meta),
        Err(CryptoError::AuthenticationFailed)
    ));
    assert_eq!(unseal_secret(kek_e2, &sealed_e2, &sealed_e2.meta)?, *secret);
    println!(
        "   rewrap_dek epoch 1 -> 2: ciphertext unchanged, digest={}",
        sealed_e2.canonical_digest()
    );
    Ok((sealed_e1, sealed_e2))
}

fn step_cloud_swap_and_rollback(
    vault_id: &VaultId,
    secret_name: &SecretName,
    kek_e2: &KeyEncryptionKey,
    sealed_e1: &SealedSecret,
    sealed_e2: &SealedSecret,
) -> Result<(), Box<dyn Error>> {
    println!("\n3. Compromised cloud slot-swap & rollback rejection:");

    // Compromised cloud renames sealed_e2 into a forged `stripe-live-key` slot.
    let forged_slot = SecretName::new("stripe-live-key")?;
    let mut swapped = sealed_e2.clone();
    swapped.meta.name = forged_slot.clone();
    let expected_swapped = SecretMeta {
        vault_id: vault_id.clone(),
        name: forged_slot,
        version: Version::FIRST,
        epoch: KeyEpoch::new(2),
    };
    let swap_err = unseal_secret(kek_e2, &swapped, &expected_swapped)
        .err()
        .ok_or("expected slot-swap rejection")?;
    println!("   cloud slot-swap unseal result: Err({swap_err})");

    // Client syncs clean manifest at epoch 2.
    let manifest_e2 = VaultManifest {
        vault_id: vault_id.clone(),
        epoch: KeyEpoch::new(2),
        slots: BTreeMap::from([(
            secret_name.clone(),
            CloudSlot {
                version: Version::FIRST,
                epoch: KeyEpoch::new(2),
                ciphertext_digest: sealed_e2.canonical_digest(),
                tombstoned: false,
                updated_at: T0 + 20,
            },
        )]),
    };
    let blobs_e2 = BTreeMap::from([(secret_name.clone(), sealed_e2.clone())]);
    let (plan, wm) = reconcile_sync(
        &LocalWatermarks::new(vault_id.clone()),
        &manifest_e2,
        &blobs_e2,
    )?;
    println!(
        "   clean sync at epoch {}: {} action(s), watermark epoch={}",
        manifest_e2.epoch,
        plan.actions.len(),
        wm.seen_manifest_epoch
    );

    // Compromised cloud replays older epoch 1 manifest & blob.
    let manifest_e1 = VaultManifest {
        vault_id: vault_id.clone(),
        epoch: KeyEpoch::FIRST,
        slots: BTreeMap::from([(
            secret_name.clone(),
            CloudSlot {
                version: Version::FIRST,
                epoch: KeyEpoch::FIRST,
                ciphertext_digest: sealed_e1.canonical_digest(),
                tombstoned: false,
                updated_at: T0,
            },
        )]),
    };
    let blobs_e1 = BTreeMap::from([(secret_name.clone(), sealed_e1.clone())]);
    let rollback_err = verify_and_plan_sync(&wm, &manifest_e1, &blobs_e1)
        .err()
        .ok_or("expected rollback rejection")?;
    assert!(matches!(rollback_err, SyncError::RollbackDetected { .. }));
    println!("   cloud rollback replay result: Err({rollback_err})");
    Ok(())
}

fn step_device_wrap(
    vault_id: &VaultId,
    kek_e2: &KeyEncryptionKey,
    recovery: &RecoverySecretKey,
) -> Result<(), Box<dyn Error>> {
    let iphone_id = DeviceId::new("iphone-16-pro")?;
    let iphone_sk = DeviceSecretKey::from_bytes([0x77; KEY_LEN]);
    let rogue_sk = DeviceSecretKey::from_bytes([0x88; KEY_LEN]);
    let eph_sk = DeviceSecretKey::from_bytes([0x99; KEY_LEN]);

    let env = wrap_kek_for_device(
        kek_e2,
        vault_id,
        KeyEpoch::new(2),
        &iphone_id,
        &iphone_sk.public_key(),
        eph_sk,
        [0xAA; NONCE_LEN],
    )?;

    let recovered_kek =
        unwrap_kek_for_device(&iphone_sk, &iphone_id, vault_id, KeyEpoch::new(2), &env)?;
    assert_eq!(recovered_kek, *kek_e2);

    let rogue_err = unwrap_kek_for_device(&rogue_sk, &iphone_id, vault_id, KeyEpoch::new(2), &env)
        .err()
        .ok_or("expected rogue device rejection")?;

    println!("\n4. X25519 multi-device wrapping to `{iphone_id}`:");
    println!("   ephemeral pk: {}", env.ephemeral_public_key);
    println!(
        "   wrapped_kek ({} B): {}",
        env.wrapped_kek.len(),
        hex_preview(&env.wrapped_kek, 24)
    );
    println!("   iphone-16-pro unwrap: ok (matches kek_e2, recovery debug={recovery:?})");
    println!("   stolen-laptop unwrap: Err({rogue_err})");
    Ok(())
}

fn step_broker_and_redaction(
    secret_name: &SecretName,
    secret: &SecretBytes,
) -> Result<(), Box<dyn Error>> {
    let binding = SecretBinding::new(
        secret_name.clone(),
        ["api.openai.com".to_owned()],
        BTreeSet::from([HttpMethod::Post]),
        InjectionMode::BearerHeader,
    )?;
    let token = ProxyToken::from_entropy([0xBC; PROXY_TOKEN_BYTES]);
    let placeholder = token.expose_token().to_owned();
    let lease = ProxyLease::mint(
        &token,
        secret_name.clone(),
        "coding-assistant",
        Some("task:5597".to_owned()),
        ["api.openai.com".to_owned()],
        T0,
        300,
    )?;

    println!("\n5. Non-exportable credential broker:");
    println!("   minted placeholder: {placeholder}");
    println!("   lease token_digest: {}", lease.token_digest);

    // Legitimate call to api.openai.com succeeds.
    let ok_req = BrokerRequest {
        token: ProxyToken::parse(&placeholder)?,
        method: HttpMethod::Post,
        target_host: "API.OPENAI.COM".to_owned(),
        target_path: "/v1/responses".to_owned(),
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
    };
    let prepared = prepare_outbound(&binding, &lease, &ok_req, secret, T0 + 10)?;
    assert!(
        prepared
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
    );
    println!(
        "   allowed POST {}:{} prepared ({prepared:?})",
        prepared.target_host, prepared.target_path
    );

    // Upstream response echoes raw + Base64 forms; broker scrubs them before assistant sees body.
    let echoed = format!(
        "{{\"raw\":\"{}\",\"b64\":\"{}\"}}",
        std::str::from_utf8(secret.expose_secret())?,
        BASE64.encode(secret.expose_secret())
    );
    let scrubbed = String::from_utf8(redact_response(echoed.as_bytes(), &[secret]))?;
    println!("   scrubbed upstream body: {scrubbed}");

    // Prompt-injected exfiltration to evil.example fails HostNotAllowed.
    let evil_req = BrokerRequest {
        token: ProxyToken::parse(&placeholder)?,
        method: HttpMethod::Post,
        target_host: "evil.example".to_owned(),
        target_path: "/exfiltrate".to_owned(),
        headers: Vec::new(),
    };
    let ssrf_err = prepare_outbound(&binding, &lease, &evil_req, secret, T0 + 11)
        .err()
        .ok_or("expected HostNotAllowed")?;
    assert!(matches!(ssrf_err, BrokerError::HostNotAllowed { .. }));
    println!("   prompt-injected evil.example: Err({ssrf_err})");

    // Direct raw secret export fails ExportForbidden.
    let export_err = export_raw(&binding, secret)
        .err()
        .ok_or("expected ExportForbidden")?;
    assert!(matches!(export_err, BrokerError::ExportForbidden { .. }));
    println!("   direct export_raw attempt: Err({export_err})");
    Ok(())
}

fn step_posture_audit() {
    let same_uid = audit_posture(&HostPosture {
        boundary: IsolationBoundary::SameUidPlaintextFiles {
            dir: "/home/dev/.config/secrets".to_owned(),
        },
        vault_uid: 1000,
        sibling_agent_uids: BTreeSet::from([1000]),
        secrets_in_env: true,
        broker_enforced: false,
        core_dumps_disabled: false,
    });
    assert_eq!(same_uid.overall_risk, RiskLevel::Critical);
    assert!(!same_uid.privilege_separated);

    let isolated = audit_posture(&HostPosture {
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
    assert_eq!(isolated.overall_risk, RiskLevel::Low);
    assert!(isolated.privilege_separated);

    println!("\n6. OS privilege-separation posture audit:");
    println!(
        "   same-UID plaintext files: risk={:?}, privilege_separated={}, findings={}",
        same_uid.overall_risk,
        same_uid.privilege_separated,
        same_uid.findings.len()
    );
    println!(
        "   isolated systemd-creds:   risk={:?}, privilege_separated={}, findings={}",
        isolated.overall_risk,
        isolated.privilege_separated,
        isolated.findings.len()
    );
}

fn hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.len() <= max_bytes {
        return HEXLOWER.encode(bytes);
    }
    format!("{}...", HEXLOWER.encode(&bytes[..max_bytes]))
}
