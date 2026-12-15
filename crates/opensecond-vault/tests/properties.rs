//! Property-based (`proptest`) security laws for `opensecond-vault`:
//! 1. AEAD round-trip & 1-bit tamper rejection (ciphertext, nonce, wrapped DEK, tag)
//! 2. AAD slot-substitution impossibility (`SecretName`, `VaultId`, `Version`, `KeyEpoch`)
//! 3. Two-factor KDF non-equivalence (passphrase vs 256-bit `RecoverySecretKey`)
//! 4. Multi-device `X25519` wrap confidentiality
//! 5. Cloud rollback & blob-tamper impossibility
//! 6. Broker host-allowlist SSRF defense
//! 7. Response redaction completeness across raw, Base64, `Base64URL`, and percent-encoded forms
//! 8. Non-exportability & zero-leak `Debug` formatting
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::collections::{BTreeMap, BTreeSet};

use data_encoding::{BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD, HEXLOWER};
use opensecond_vault::{
    Argon2Params, BrokerError, BrokerRequest, CloudSlot, CryptoError, DataEncryptionKey, DeviceId,
    DeviceSecretKey, HttpMethod, InjectionMode, KEY_LEN, KeyEncryptionKey, KeyEpoch,
    LocalWatermarks, NONCE_LEN, PROXY_TOKEN_BYTES, ProxyLease, ProxyToken, REDACTED_MARKER,
    RecoverySecretKey, RollbackField, SecretBinding, SecretBytes, SecretMeta, SecretName,
    SyncError, VaultId, VaultManifest, Version, canonicalize_host, derive_vault_kek, export_raw,
    percent_encode_rfc3986, prepare_outbound, reconcile_sync, redact_response, rewrap_dek,
    seal_secret, unseal_secret, unwrap_kek_for_device, verify_and_plan_sync, wrap_kek_for_device,
};
use proptest::prelude::*;

fn arb_vault_id() -> impl Strategy<Value = VaultId> {
    "vault-[a-z0-9]{1,8}".prop_map(|s| VaultId::new(s).unwrap())
}

fn arb_secret_name() -> impl Strategy<Value = SecretName> {
    "[a-z][a-z0-9-]{0,12}[a-z0-9]".prop_map(|s| SecretName::new(s).unwrap())
}

fn arb_device_id() -> impl Strategy<Value = DeviceId> {
    "dev-[a-z0-9]{1,10}".prop_map(|s| DeviceId::new(s).unwrap())
}

fn arb_key32() -> impl Strategy<Value = [u8; KEY_LEN]> {
    prop::array::uniform32(any::<u8>())
}

fn arb_nonce24() -> impl Strategy<Value = [u8; NONCE_LEN]> {
    prop::array::uniform24(any::<u8>())
}

fn arb_host() -> impl Strategy<Value = String> {
    ("[a-z][a-z0-9]{1,8}", "[a-z][a-z0-9]{1,8}")
        .prop_map(|(sub, tld)| format!("{sub}.{tld}.example"))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

proptest! {
    // Law 1: AEAD round-trip & 1-bit tamper rejection across ciphertext, wrapped DEK, nonces,
    // and rewrap_dek.
    #[test]
    fn law_1_aead_roundtrip_and_single_bit_tamper_rejection(
        kek1_bytes in arb_key32(),
        kek2_bytes in arb_key32(),
        dek_bytes in arb_key32(),
        dek_nonce in arb_nonce24(),
        dek_nonce2 in arb_nonce24(),
        payload_nonce in arb_nonce24(),
        plaintext in prop::collection::vec(any::<u8>(), 0..96),
        vault_id in arb_vault_id(),
        name in arb_secret_name(),
        version_num in 1_u64..1000,
        epoch_num in 1_u64..500,
        tamper_target in 0_u8..4,
        bit_index in 0_usize..1024,
    ) {
        let kek1 = KeyEncryptionKey::from_bytes(kek1_bytes);
        let kek2 = KeyEncryptionKey::from_bytes(kek2_bytes);
        let meta = SecretMeta {
            vault_id,
            name,
            version: Version::new(version_num),
            epoch: KeyEpoch::new(epoch_num),
        };
        let secret = SecretBytes::new(plaintext);
        let sealed = seal_secret(
            &kek1,
            meta.clone(),
            &secret,
            DataEncryptionKey::from_bytes(dek_bytes),
            dek_nonce,
            payload_nonce,
        ).unwrap();

        let opened1 = unseal_secret(&kek1, &sealed, &meta).unwrap();
        prop_assert!(opened1 == secret);

        // Flip exactly 1 bit in one of the four cryptographic components.
        let mut tampered = sealed.clone();
        match tamper_target {
            0 => {
                let idx = (bit_index / 8) % tampered.ciphertext.len();
                tampered.ciphertext[idx] ^= 1_u8 << (bit_index % 8);
            }
            1 => {
                let idx = (bit_index / 8) % tampered.wrapped_dek.len();
                tampered.wrapped_dek[idx] ^= 1_u8 << (bit_index % 8);
            }
            2 => {
                let idx = (bit_index / 8) % NONCE_LEN;
                tampered.dek_nonce[idx] ^= 1_u8 << (bit_index % 8);
            }
            _ => {
                let idx = (bit_index / 8) % NONCE_LEN;
                tampered.payload_nonce[idx] ^= 1_u8 << (bit_index % 8);
            }
        }
        prop_assert!(unseal_secret(&kek1, &tampered, &meta).is_err());

        // Fast epoch rotation keeps ciphertext identical and authenticates under kek2.
        let rotated = rewrap_dek(
            &kek1,
            &kek2,
            KeyEpoch::new(epoch_num + 1),
            &sealed,
            dek_nonce2,
        ).unwrap();
        prop_assert_eq!(&rotated.ciphertext, &sealed.ciphertext);
        let opened2 = unseal_secret(&kek2, &rotated, &rotated.meta).unwrap();
        prop_assert!(opened2 == secret);
        if kek1_bytes != kek2_bytes {
            let err_old = unseal_secret(&kek1, &rotated, &rotated.meta);
            let old_failed = matches!(err_old, Err(CryptoError::AuthenticationFailed));
            prop_assert!(old_failed);
        }
    }

    // Law 2: AAD slot-substitution impossibility across SecretName, VaultId, Version, KeyEpoch.
    #[test]
    fn law_2_aad_slot_substitution_always_fails(
        kek_bytes in arb_key32(),
        dek_bytes in arb_key32(),
        dek_nonce in arb_nonce24(),
        payload_nonce in arb_nonce24(),
        plaintext in prop::collection::vec(any::<u8>(), 1..64),
        vault_a in arb_vault_id(),
        vault_b in arb_vault_id(),
        name_a in arb_secret_name(),
        name_b in arb_secret_name(),
        ver_a in 1_u64..100,
        ver_b in 1_u64..100,
        epoch_a in 1_u64..100,
        epoch_b in 1_u64..100,
    ) {
        prop_assume!(
            vault_a != vault_b || name_a != name_b || ver_a != ver_b || epoch_a != epoch_b
        );
        let kek = KeyEncryptionKey::from_bytes(kek_bytes);
        let meta_a = SecretMeta {
            vault_id: vault_a,
            name: name_a,
            version: Version::new(ver_a),
            epoch: KeyEpoch::new(epoch_a),
        };
        let meta_b = SecretMeta {
            vault_id: vault_b,
            name: name_b,
            version: Version::new(ver_b),
            epoch: KeyEpoch::new(epoch_b),
        };
        let sealed_a = seal_secret(
            &kek,
            meta_a,
            &SecretBytes::new(plaintext),
            DataEncryptionKey::from_bytes(dek_bytes),
            dek_nonce,
            payload_nonce,
        ).unwrap();

        // Presenting original envelope under meta_b fails MetadataMismatch.
        let mismatch = matches!(
            unseal_secret(&kek, &sealed_a, &meta_b),
            Err(CryptoError::MetadataMismatch)
        );
        prop_assert!(mismatch);

        // Forging outer meta (leaving payload_epoch intact) fails MetadataMismatch or AEAD auth.
        let mut forged = sealed_a.clone();
        forged.meta = meta_b.clone();
        let meta_or_auth = matches!(
            unseal_secret(&kek, &forged, &meta_b),
            Err(CryptoError::MetadataMismatch | CryptoError::AuthenticationFailed)
        );
        prop_assert!(meta_or_auth);

        // Even if an attacker also rewrites payload_epoch to match meta_b, AEAD authentication fails.
        forged.payload_epoch = meta_b.epoch;
        let auth_failed = matches!(
            unseal_secret(&kek, &forged, &meta_b),
            Err(CryptoError::AuthenticationFailed)
        );
        prop_assert!(auth_failed);
    }

    // Law 3: Two-factor KDF non-equivalence (mutating either passphrase or recovery key breaks unseal).
    #[test]
    fn law_3_two_factor_kdf_requires_both_factors(
        passphrase in prop::collection::vec(any::<u8>(), 1..32),
        rec_bytes in arb_key32(),
        salt in prop::array::uniform16(any::<u8>()),
        dek_bytes in arb_key32(),
        dek_nonce in arb_nonce24(),
        payload_nonce in arb_nonce24(),
        flip_pass_idx in 0_usize..64,
        flip_rec_idx in 0_usize..256,
        vault_id in arb_vault_id(),
        name in arb_secret_name(),
    ) {
        let rec = RecoverySecretKey::from_bytes(rec_bytes);
        let kek = derive_vault_kek(&passphrase, &rec, &salt, Argon2Params::TEST_FAST).unwrap();
        let meta = SecretMeta {
            vault_id,
            name,
            version: Version::FIRST,
            epoch: KeyEpoch::FIRST,
        };
        let sealed = seal_secret(
            &kek,
            meta.clone(),
            &SecretBytes::from_utf8("two-factor-secret-value"),
            DataEncryptionKey::from_bytes(dek_bytes),
            dek_nonce,
            payload_nonce,
        ).unwrap();

        // Flip 1 bit in passphrase.
        let mut wrong_pass = passphrase.clone();
        let p_byte = (flip_pass_idx / 8) % wrong_pass.len();
        wrong_pass[p_byte] ^= 1_u8 << (flip_pass_idx % 8);
        let kek_wrong_pass =
            derive_vault_kek(&wrong_pass, &rec, &salt, Argon2Params::TEST_FAST).unwrap();
        prop_assert!(kek_wrong_pass != kek);
        let pass_failed = matches!(
            unseal_secret(&kek_wrong_pass, &sealed, &meta),
            Err(CryptoError::AuthenticationFailed)
        );
        prop_assert!(pass_failed);

        // Flip 1 bit in recovery key.
        let mut wrong_rec_bytes = rec_bytes;
        let r_byte = (flip_rec_idx / 8) % KEY_LEN;
        wrong_rec_bytes[r_byte] ^= 1_u8 << (flip_rec_idx % 8);
        let wrong_rec = RecoverySecretKey::from_bytes(wrong_rec_bytes);
        let kek_wrong_rec =
            derive_vault_kek(&passphrase, &wrong_rec, &salt, Argon2Params::TEST_FAST).unwrap();
        prop_assert!(kek_wrong_rec != kek);
        let rec_failed = matches!(
            unseal_secret(&kek_wrong_rec, &sealed, &meta),
            Err(CryptoError::AuthenticationFailed)
        );
        prop_assert!(rec_failed);
    }

    // Law 4: Multi-device X25519 wrap confidentiality.
    #[test]
    fn law_4_device_wrap_confidentiality(
        kek_bytes in arb_key32(),
        target_sk_bytes in arb_key32(),
        other_sk_bytes in arb_key32(),
        eph_sk_bytes in arb_key32(),
        nonce in arb_nonce24(),
        vault_id in arb_vault_id(),
        device_id in arb_device_id(),
        epoch_num in 1_u64..100,
        bit_flip in 0_usize..384,
    ) {
        let target_sk = DeviceSecretKey::from_bytes(target_sk_bytes);
        let other_sk = DeviceSecretKey::from_bytes(other_sk_bytes);
        let target_pk = target_sk.public_key();
        let other_pk = other_sk.public_key();
        prop_assume!(target_pk != other_pk);

        let kek = KeyEncryptionKey::from_bytes(kek_bytes);
        let epoch = KeyEpoch::new(epoch_num);
        let eph_sk = DeviceSecretKey::from_bytes(eph_sk_bytes);
        let env = wrap_kek_for_device(
            &kek,
            &vault_id,
            epoch,
            &device_id,
            &target_pk,
            eph_sk,
            nonce,
        );
        prop_assume!(env.is_ok());
        let env = env.unwrap();

        let unwrapped =
            unwrap_kek_for_device(&target_sk, &device_id, &vault_id, epoch, &env).unwrap();
        prop_assert!(unwrapped == kek);

        // Another device key cannot unwrap.
        let other_failed = matches!(
            unwrap_kek_for_device(&other_sk, &device_id, &vault_id, epoch, &env),
            Err(CryptoError::AuthenticationFailed | CryptoError::WeakKeyExchange)
        );
        prop_assert!(other_failed);

        // 1-bit flip in wrapped_kek fails authentication.
        let mut tampered = env;
        let idx = (bit_flip / 8) % tampered.wrapped_kek.len();
        tampered.wrapped_kek[idx] ^= 1_u8 << (bit_flip % 8);
        let tamper_failed = matches!(
            unwrap_kek_for_device(&target_sk, &device_id, &vault_id, epoch, &tampered),
            Err(CryptoError::AuthenticationFailed)
        );
        prop_assert!(tamper_failed);
    }

    // Law 5: Cloud rollback impossibility & ciphertext digest binding.
    #[test]
    fn law_5_cloud_rollback_and_tamper_impossibility(
        kek_bytes in arb_key32(),
        dek_bytes in arb_key32(),
        dek_nonce in arb_nonce24(),
        payload_nonce in arb_nonce24(),
        vault_id in arb_vault_id(),
        name in arb_secret_name(),
        seen_version in 2_u64..50,
        seen_epoch in 2_u64..50,
        rollback_kind in 0_u8..4,
        bit_flip in 0_usize..256,
    ) {
        let kek = KeyEncryptionKey::from_bytes(kek_bytes);
        let sealed_cur = seal_secret(
            &kek,
            SecretMeta {
                vault_id: vault_id.clone(),
                name: name.clone(),
                version: Version::new(seen_version),
                epoch: KeyEpoch::new(seen_epoch),
            },
            &SecretBytes::from_utf8("current-secret"),
            DataEncryptionKey::from_bytes(dek_bytes),
            dek_nonce,
            payload_nonce,
        ).unwrap();

        let manifest_cur = VaultManifest {
            vault_id: vault_id.clone(),
            epoch: KeyEpoch::new(seen_epoch),
            slots: BTreeMap::from([(
                name.clone(),
                CloudSlot {
                    version: Version::new(seen_version),
                    epoch: KeyEpoch::new(seen_epoch),
                    ciphertext_digest: sealed_cur.canonical_digest(),
                    tombstoned: false,
                    updated_at: 1_800_000_000,
                },
            )]),
        };
        let blobs_cur = BTreeMap::from([(name.clone(), sealed_cur.clone())]);
        let (_, wm) = reconcile_sync(&LocalWatermarks::new(vault_id.clone()), &manifest_cur, &blobs_cur).unwrap();

        // Any manifest epoch, slot version, or slot epoch rollback is rejected.
        match rollback_kind {
            0 => {
                let mut m = manifest_cur.clone();
                m.epoch = KeyEpoch::new(seen_epoch - 1);
                let ok = matches!(
                    verify_and_plan_sync(&wm, &m, &blobs_cur),
                    Err(SyncError::RollbackDetected {
                        field: RollbackField::ManifestEpoch,
                        ..
                    })
                );
                prop_assert!(ok);
            }
            1 => {
                let old_blob = seal_secret(
                    &kek,
                    SecretMeta {
                        vault_id: vault_id.clone(),
                        name: name.clone(),
                        version: Version::new(seen_version - 1),
                        epoch: KeyEpoch::new(seen_epoch),
                    },
                    &SecretBytes::from_utf8("older-secret"),
                    DataEncryptionKey::from_bytes(dek_bytes),
                    dek_nonce,
                    payload_nonce,
                ).unwrap();
                let m = VaultManifest {
                    vault_id,
                    epoch: KeyEpoch::new(seen_epoch),
                    slots: BTreeMap::from([(
                        name.clone(),
                        CloudSlot {
                            version: Version::new(seen_version - 1),
                            epoch: KeyEpoch::new(seen_epoch),
                            ciphertext_digest: old_blob.canonical_digest(),
                            tombstoned: false,
                            updated_at: 1_700_000_000,
                        },
                    )]),
                };
                let b = BTreeMap::from([(name.clone(), old_blob)]);
                let ok = matches!(
                    verify_and_plan_sync(&wm, &m, &b),
                    Err(SyncError::RollbackDetected {
                        field: RollbackField::SlotVersion,
                        ..
                    })
                );
                prop_assert!(ok);
            }
            2 => {
                let old_epoch_blob = seal_secret(
                    &kek,
                    SecretMeta {
                        vault_id: vault_id.clone(),
                        name: name.clone(),
                        version: Version::new(seen_version),
                        epoch: KeyEpoch::new(seen_epoch - 1),
                    },
                    &SecretBytes::from_utf8("older-epoch-secret"),
                    DataEncryptionKey::from_bytes(dek_bytes),
                    dek_nonce,
                    payload_nonce,
                ).unwrap();
                let m = VaultManifest {
                    vault_id,
                    epoch: KeyEpoch::new(seen_epoch),
                    slots: BTreeMap::from([(
                        name.clone(),
                        CloudSlot {
                            version: Version::new(seen_version),
                            epoch: KeyEpoch::new(seen_epoch - 1),
                            ciphertext_digest: old_epoch_blob.canonical_digest(),
                            tombstoned: false,
                            updated_at: 1_700_000_000,
                        },
                    )]),
                };
                let b = BTreeMap::from([(name.clone(), old_epoch_blob)]);
                let ok = matches!(
                    verify_and_plan_sync(&wm, &m, &b),
                    Err(SyncError::RollbackDetected {
                        field: RollbackField::SlotEpoch,
                        ..
                    })
                );
                prop_assert!(ok);
            }
            _ => {
                let m = VaultManifest {
                    vault_id,
                    epoch: KeyEpoch::new(seen_epoch),
                    slots: BTreeMap::new(),
                };
                let ok = matches!(
                    verify_and_plan_sync(&wm, &m, &BTreeMap::new()),
                    Err(SyncError::RollbackDetected {
                        field: RollbackField::MissingSlot,
                        ..
                    })
                );
                prop_assert!(ok);
            }
        }

        // Flipping 1 bit in a synced blob always triggers DigestMismatch.
        let mut tampered_blobs = blobs_cur;
        let target_blob = tampered_blobs.get_mut(&name).unwrap();
        let idx = (bit_flip / 8) % target_blob.ciphertext.len();
        target_blob.ciphertext[idx] ^= 1_u8 << (bit_flip % 8);
        let digest_err = matches!(
            verify_and_plan_sync(&wm, &manifest_cur, &tampered_blobs),
            Err(SyncError::DigestMismatch { .. })
        );
        prop_assert!(digest_err);
    }

    // Law 6: Broker host-allowlist SSRF defense.
    #[test]
    fn law_6_broker_host_allowlist_blocks_arbitrary_and_smuggled_hosts(
        name in arb_secret_name(),
        allowed_host in arb_host(),
        other_host in arb_host(),
        entropy in arb_key32(),
        method in prop_oneof![Just(HttpMethod::Get), Just(HttpMethod::Post)],
        smuggle_suffix in prop_oneof![
            Just(":443"),
            Just("@evil.example"),
            Just("/redirect"),
            Just("..evil"),
            Just("."),
        ],
    ) {
        prop_assume!(allowed_host != other_host);
        let binding = SecretBinding::new(
            name.clone(),
            [allowed_host.clone()],
            BTreeSet::from([HttpMethod::Get, HttpMethod::Post]),
            InjectionMode::BearerHeader,
        ).unwrap();
        let token = ProxyToken::from_entropy(entropy);
        let lease = ProxyLease::mint(
            &token,
            name,
            "agent",
            None,
            [allowed_host.clone()],
            1_000,
            600,
        ).unwrap();
        let secret = SecretBytes::from_utf8("sk-live-secret-token");

        let req_other = BrokerRequest {
            token: ProxyToken::parse(token.expose_token()).unwrap(),
            method,
            target_host: other_host,
            target_path: "/v1/call".to_owned(),
            headers: Vec::new(),
        };
        let other_blocked = matches!(
            prepare_outbound(&binding, &lease, &req_other, &secret, 1_100),
            Err(BrokerError::HostNotAllowed { .. })
        );
        prop_assert!(other_blocked);

        let smuggled = format!("{allowed_host}{smuggle_suffix}");
        prop_assert!(canonicalize_host(&smuggled).is_err());
        let req_smuggled = BrokerRequest {
            token,
            method,
            target_host: smuggled,
            target_path: "/v1/call".to_owned(),
            headers: Vec::new(),
        };
        let smuggled_blocked = matches!(
            prepare_outbound(&binding, &lease, &req_smuggled, &secret, 1_100),
            Err(BrokerError::InvalidHost { .. } | BrokerError::HostNotAllowed { .. })
        );
        prop_assert!(smuggled_blocked);
    }

    // Law 7: Response redaction completeness across raw, Base64, Base64URL, and percent-encoding.
    #[test]
    fn law_7_response_redaction_completeness(
        raw in prop::collection::vec(any::<u8>(), 12..64),
        prefix in prop::collection::vec(any::<u8>(), 0..32),
        mid in prop::collection::vec(any::<u8>(), 0..16),
        suffix in prop::collection::vec(any::<u8>(), 0..32),
        pct_upper in any::<bool>(),
    ) {
        let secret = SecretBytes::new(raw.clone());
        let b64 = BASE64.encode(&raw).into_bytes();
        let b64_np = BASE64_NOPAD.encode(&raw).into_bytes();
        let b64url = BASE64URL.encode(&raw).into_bytes();
        let b64url_np = BASE64URL_NOPAD.encode(&raw).into_bytes();
        let pct = percent_encode_rfc3986(&raw, pct_upper).into_bytes();

        for rep in [&raw, &b64, &b64_np, &b64url, &b64url_np, &pct] {
            let synthetic = [prefix.as_slice(), REDACTED_MARKER, mid.as_slice(), REDACTED_MARKER, suffix.as_slice()].concat();
            prop_assume!(!contains_subslice(&synthetic, rep));

            let body = [prefix.as_slice(), rep.as_slice(), mid.as_slice(), raw.as_slice(), suffix.as_slice()].concat();
            let scrubbed = redact_response(&body, &[&secret]);
            prop_assert!(!contains_subslice(&scrubbed, rep));
            prop_assert!(!contains_subslice(&scrubbed, &raw));
        }
    }

    // Law 8: Non-exportability when allow_export == false and zero-leak Debug formatting.
    #[test]
    fn law_8_non_exportability_and_zero_leak_debug(
        name in arb_secret_name(),
        host in arb_host(),
        secret_bytes in prop::collection::vec(any::<u8>(), 8..64),
        utf8_suffix in "[a-zA-Z0-9]{12,24}",
        key32 in arb_key32(),
        entropy in arb_key32(),
    ) {
        let binding = SecretBinding::new(
            name.clone(),
            [host.clone()],
            BTreeSet::from([HttpMethod::Post]),
            InjectionMode::BearerHeader,
        ).unwrap();
        let secret = SecretBytes::new(secret_bytes.clone());
        let export_blocked = matches!(
            export_raw(&binding, &secret),
            Err(BrokerError::ExportForbidden { .. })
        );
        prop_assert!(export_blocked);

        let dbg_secret = format!("{secret:?}");
        prop_assert_eq!(dbg_secret, format!("<redacted:{} bytes>", secret_bytes.len()));

        let hex32 = HEXLOWER.encode(&key32);
        let kek = KeyEncryptionKey::from_bytes(key32);
        let dek = DataEncryptionKey::from_bytes(key32);
        let rec = RecoverySecretKey::from_bytes(key32);
        let dsk = DeviceSecretKey::from_bytes(key32);
        let token = ProxyToken::from_entropy(entropy);

        let dbg_kek = format!("{kek:?}");
        let dbg_dek = format!("{dek:?}");
        let dbg_rec = format!("{rec:?}");
        let dbg_dsk = format!("{dsk:?}");
        let dbg_tok = format!("{token:?}");
        prop_assert!(!dbg_kek.contains(&hex32));
        prop_assert!(!dbg_dek.contains(&hex32));
        prop_assert!(!dbg_rec.contains(&hex32));
        prop_assert!(!dbg_rec.contains(rec.to_recovery_string().as_str()));
        prop_assert!(!dbg_dsk.contains(&hex32));
        prop_assert!(!dbg_tok.contains(token.expose_token()));

        let api_secret_str = format!("sk-prop-{utf8_suffix}");
        let api_secret = SecretBytes::from_utf8(api_secret_str.clone());
        let lease = ProxyLease::mint(
            &token,
            name,
            "agent",
            None,
            [host.clone()],
            1_000,
            600,
        ).unwrap();
        let injected = prepare_outbound(
            &binding,
            &lease,
            &BrokerRequest {
                token,
                method: HttpMethod::Post,
                target_host: host,
                target_path: "/v1/responses".to_owned(),
                headers: Vec::new(),
            },
            &api_secret,
            1_100,
        ).unwrap();
        let dbg_injected = format!("{injected:?}");
        prop_assert!(!dbg_injected.contains(&api_secret_str));
        prop_assert_eq!(PROXY_TOKEN_BYTES, 32);
    }
}
