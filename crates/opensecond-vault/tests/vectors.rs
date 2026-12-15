//! Golden test vector verification locking canonical `ContentDigest` framing,
//! length-prefixed AAD construction, `HKDF-SHA256` subkey expansion, `BAYT-XXXX-...`
//! recovery-key checksums, `MaskedHint` formatting, `ProxyToken` digests, and response redaction.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use data_encoding::HEXLOWER;
use opensecond_vault::{
    CONTENT_DIGEST_TAG, ContentDigest, DEK_AAD_TAG, DEVICE_WRAP_AAD_TAG, DeviceId, KEY_LEN,
    KeyEncryptionKey, KeyEpoch, PAYLOAD_AAD_TAG, PROXY_TOKEN_BYTES, ProxyToken, RecoverySecretKey,
    SecretBytes, SecretMeta, SecretName, VaultId, Version, dek_aad, derive_subkey, payload_aad,
    redact_response,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct GoldenFile {
    content_digests: ContentDigestsSection,
    aad_framing: AadFramingSection,
    hkdf_subkeys: HkdfSubkeysSection,
    recovery_keys: Vec<RecoveryKeyVector>,
    masked_hints: Vec<MaskedHintVector>,
    broker: BrokerSection,
}

#[derive(Deserialize)]
struct ContentDigestsSection {
    raw_abc: RawAndTaggedVector,
    custom_tag: TaggedVector,
}

#[derive(Deserialize)]
struct RawAndTaggedVector {
    input_ascii: String,
    sha256_raw: String,
    tagged_default: String,
}

#[derive(Deserialize)]
struct TaggedVector {
    tag: String,
    input_ascii: String,
    digest: String,
}

#[derive(Deserialize)]
struct AadFramingSection {
    payload_aad_fresh: PayloadAadVector,
    dek_aad_fresh: DekAadVector,
    dek_aad_rewrapped: DekAadVector,
    device_wrap_aad: DeviceWrapAadVector,
}

#[derive(Deserialize)]
struct PayloadAadVector {
    vault_id: String,
    name: String,
    version: u64,
    payload_epoch: u64,
    hex: String,
}

#[derive(Deserialize)]
struct DekAadVector {
    vault_id: String,
    name: String,
    version: u64,
    epoch: u64,
    payload_epoch: u64,
    hex: String,
}

#[derive(Deserialize)]
struct DeviceWrapAadVector {
    vault_id: String,
    target_device_id: String,
    epoch: u64,
    hex: String,
}

#[derive(Deserialize)]
struct HkdfSubkeysSection {
    kek_hex: String,
    cases: Vec<SubkeyCase>,
}

#[derive(Deserialize)]
struct SubkeyCase {
    domain: String,
    context_ascii: String,
    derived_hex: String,
}

#[derive(Deserialize)]
struct RecoveryKeyVector {
    key_hex: String,
    checksum_hex: String,
    formatted: String,
}

#[derive(Deserialize)]
struct MaskedHintVector {
    secret_hex: String,
    hint: String,
}

#[derive(Deserialize)]
struct BrokerSection {
    entropy_hex: String,
    capability_placeholder: String,
    placeholder_digest: String,
    redaction: RedactionVector,
}

#[expect(
    clippy::struct_field_names,
    reason = "field names match golden.json schema"
)]
#[derive(Deserialize)]
struct RedactionVector {
    secrets_utf8: Vec<String>,
    input_utf8: String,
    expected_utf8: String,
}

fn golden() -> GoldenFile {
    serde_json::from_str(include_str!("vectors/golden.json")).unwrap()
}

#[test]
fn content_digests_match_golden_vectors() {
    let data = golden();
    assert_eq!(CONTENT_DIGEST_TAG, "bayt-vault-content-v1");
    let raw = ContentDigest::sha256_raw(data.content_digests.raw_abc.input_ascii.as_bytes());
    let tagged = ContentDigest::of_bytes(data.content_digests.raw_abc.input_ascii.as_bytes());
    assert_eq!(raw.to_hex(), data.content_digests.raw_abc.sha256_raw);
    assert_eq!(tagged.to_hex(), data.content_digests.raw_abc.tagged_default);

    let custom = ContentDigest::of_tagged(
        &data.content_digests.custom_tag.tag,
        data.content_digests.custom_tag.input_ascii.as_bytes(),
    );
    assert_eq!(custom.to_hex(), data.content_digests.custom_tag.digest);
}

#[test]
fn aad_framing_matches_golden_vectors() {
    let data = golden();
    assert_eq!(PAYLOAD_AAD_TAG, "bayt-vault-payload-aad-v1");
    assert_eq!(DEK_AAD_TAG, "bayt-vault-dek-aad-v1");
    assert_eq!(DEVICE_WRAP_AAD_TAG, "bayt-vault-device-wrap-aad-v1");

    let p = &data.aad_framing.payload_aad_fresh;
    let p_bytes = payload_aad(
        &VaultId::new(&p.vault_id).unwrap(),
        &SecretName::new(&p.name).unwrap(),
        Version::new(p.version),
        KeyEpoch::new(p.payload_epoch),
    );
    assert_eq!(HEXLOWER.encode(&p_bytes), p.hex);

    for d in [
        &data.aad_framing.dek_aad_fresh,
        &data.aad_framing.dek_aad_rewrapped,
    ] {
        let meta = SecretMeta {
            vault_id: VaultId::new(&d.vault_id).unwrap(),
            name: SecretName::new(&d.name).unwrap(),
            version: Version::new(d.version),
            epoch: KeyEpoch::new(d.epoch),
        };
        let d_bytes = dek_aad(&meta, KeyEpoch::new(d.payload_epoch));
        assert_eq!(HEXLOWER.encode(&d_bytes), d.hex);
    }

    let dw = &data.aad_framing.device_wrap_aad;
    let dw_bytes = opensecond_vault::device_wrap_aad(
        &VaultId::new(&dw.vault_id).unwrap(),
        &DeviceId::new(&dw.target_device_id).unwrap(),
        KeyEpoch::new(dw.epoch),
    );
    assert_eq!(HEXLOWER.encode(&dw_bytes), dw.hex);
}

#[test]
fn hkdf_subkeys_match_golden_vectors() {
    let data = golden();
    let kek_bytes = HEXLOWER
        .decode(data.hkdf_subkeys.kek_hex.as_bytes())
        .unwrap();
    let kek = KeyEncryptionKey::try_from_slice(&kek_bytes).unwrap();
    for case in &data.hkdf_subkeys.cases {
        let subkey = derive_subkey(&kek, &case.domain, case.context_ascii.as_bytes()).unwrap();
        assert_eq!(HEXLOWER.encode(subkey.expose_bytes()), case.derived_hex);
    }
}

#[test]
fn recovery_keys_and_masked_hints_match_golden_vectors() {
    let data = golden();
    for vec in &data.recovery_keys {
        let bytes = HEXLOWER.decode(vec.key_hex.as_bytes()).unwrap();
        assert_eq!(bytes.len(), KEY_LEN);
        let rec = RecoverySecretKey::try_from_slice(&bytes).unwrap();
        assert_eq!(HEXLOWER.encode(&rec.checksum()), vec.checksum_hex);
        assert_eq!(rec.to_recovery_string().as_str(), vec.formatted);
        assert_eq!(
            RecoverySecretKey::from_recovery_string(&vec.formatted).unwrap(),
            rec
        );
    }

    for case in &data.masked_hints {
        let raw = HEXLOWER.decode(case.secret_hex.as_bytes()).unwrap();
        let secret = SecretBytes::new(raw);
        assert_eq!(secret.masked_hint().as_str(), case.hint);
    }
}

#[test]
fn broker_tokens_and_redaction_match_golden_vectors() {
    let data = golden();
    let entropy: [u8; PROXY_TOKEN_BYTES] = HEXLOWER
        .decode(data.broker.entropy_hex.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let token = ProxyToken::from_entropy(entropy);
    assert_eq!(token.expose_token(), data.broker.capability_placeholder);
    assert_eq!(token.digest().to_hex(), data.broker.placeholder_digest);
    assert_eq!(
        ProxyToken::parse(&data.broker.capability_placeholder)
            .unwrap()
            .digest(),
        token.digest()
    );

    let secrets: Vec<SecretBytes> = data
        .broker
        .redaction
        .secrets_utf8
        .iter()
        .map(SecretBytes::from_utf8)
        .collect();
    let secret_refs: Vec<&SecretBytes> = secrets.iter().collect();
    let scrubbed = redact_response(data.broker.redaction.input_utf8.as_bytes(), &secret_refs);
    assert_eq!(
        String::from_utf8(scrubbed).unwrap(),
        data.broker.redaction.expected_utf8
    );
}
