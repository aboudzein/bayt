# Concepts

Formal model, cryptographic guarantees, literature foundations, proofs, and explicit limits of `opensecond-vault`.

## 1. Theoretical Foundations

`opensecond-vault` composes six classical security principles into a deterministic, zero-I/O Rust core:

1. **AEAD with Associated Data** (Rogaway 2002; RFC 8439). Encrypting bytes with a cipher alone does not bind *where* a ciphertext belongs. An adversary holding a cloud mirror can copy the ciphertext of secret `A` into slot `B`, or swap an old epoch's wrapped DEK onto a newer manifest slot. [`seal_secret`](../src/envelope.rs) authenticates canonical length-prefixed AAD (`payload_aad` and `dek_aad`) committing to `(vault_id, name, version, epoch, payload_epoch)` so every ciphertext and wrapped DEK is valid for exactly one slot, vault, version, and epoch.
2. **Two-Factor Key Derivation (2SKD)** (RFC 9106; `1Password` Security Design). Password hashing (`Argon2id`) slows offline brute-force against stolen vaults, yet user-chosen passphrases often fall below 64 bits of entropy. [`derive_vault_kek`](../src/kdf.rs) combines `Argon2id(passphrase, salt)` with an independent 256-bit [`RecoverySecretKey`](../src/secret.rs) through domain-separated `HKDF-SHA256` (RFC 5869). Neither the cloud mirror nor an attacker guessing only the passphrase can decrypt any slot without the local machine's 256-bit recovery key.
3. **Zero-Knowledge Multi-Device Key Wrapping** (RFC 9180 HPKE pattern). Sharing a KEK with a newly paired device without transmitting the user's passphrase or storing a static shared secret uses ephemeral-static `X25519` Diffie-Hellman ([`wrap_kek_for_device`](../src/device.rs)), transcript-bound `HKDF-SHA256`, and `XChaCha20-Poly1305` authenticated with `device_wrap_aad(vault_id, target_device_id, epoch)`.
4. **Monotonic Anti-Rollback Sync Watermarks**. Even with AEAD authentication, a compromised cloud server can serve an *older* valid `(VaultManifest, SealedSecret)` snapshot (rollback attack) or silently omit a rotated slot. [`verify_and_plan_sync`](../src/sync.rs) verifies every active blob's canonical SHA-256 digest and enforces strict monotonicity against [`LocalWatermarks`](../src/sync.rs), rejecting version/epoch regression, silent deletion, or same-`(version, epoch)` equivocation.
5. **Non-Exportable Object-Capability Credential Brokering** (Dennis & Van Horn 1966). Handing plaintext API keys to a coding assistant lets prompt injections or compromised dependencies exfiltrate them directly via `curl` or `/proc/self/environ`. Instead, assistants hold an opaque `os_cap_<base32>` [`ProxyToken`](../src/broker.rs) paired with a time-bounded [`ProxyLease`](../src/broker.rs). The broker's [`prepare_outbound`](../src/broker.rs) validates the token digest in constant time, enforces strict intersection of binding and lease `allowed_hosts`, injects the secret into authorized headers/query parameters, refuses [`export_raw`](../src/broker.rs) when `allow_export == false`, and scrubs echoed raw, `Base64`, `Base64URL`, and RFC 3986 percent-encoded secret forms via [`redact_response`](../src/broker.rs).
6. **Privilege Separation & Separation of Privilege** (Saltzer & Schroeder 1975; Provos et al. 2003). Cryptography cannot defend unlocked memory or plaintext files against a sibling process executing under the **same OS UID** (`ptrace`, `/proc/<pid>/mem`, direct `open()`). [`audit_posture`](../src/isolation.rs) pairs the crypto vault with explicit OS boundary evaluation (`LinuxSystemdCreds`, `MacOsKeychainAcl`, `WindowsDpapiAppContainer`), flagging `SameUidPlaintextFiles` and shared UIDs as `RiskLevel::Critical`.

## 2. Canonical Envelope & AAD Framing

Let $\mathrm{put}(x) = \langle |x| \rangle_8 \,\|\, x$ encode 64-bit big-endian length prefixing. Because $\mathrm{put}$ is prefix-free (injective on tuples of arbitrary byte strings), domain tags and identifiers never collide across concatenation boundaries (`("ab", "cd") != ("a", "bcd")`).

For a [`SealedSecret`](../src/envelope.rs) with `(vault_id, name, version, epoch)` and encryption epoch `payload_epoch <= epoch`:

$$\mathrm{AAD}_{\text{payload}} = \mathrm{put}(T_{\text{p}}) \,\|\, \mathrm{put}(\text{vault\_id}) \,\|\, \mathrm{put}(\text{name}) \,\|\, \langle\text{version}\rangle_8 \,\|\, \langle\text{payload\_epoch}\rangle_8$$

$$\mathrm{AAD}_{\text{dek}} = \mathrm{put}(T_{\text{d}}) \,\|\, \mathrm{put}(\text{vault\_id}) \,\|\, \mathrm{put}(\text{name}) \,\|\, \langle\text{version}\rangle_8 \,\|\, \langle\text{epoch}\rangle_8 \,\|\, \langle\text{payload\_epoch}\rangle_8$$

**Theorem 1 (Slot-Substitution Impossibility).** Under the INT-CTXT security of `XChaCha20-Poly1305` and injectivity of $\mathrm{put}$, no PPT adversary can move a valid `(ciphertext, wrapped_dek)` pair to any differing `(vault_id', name', version', epoch')` without causing `unseal_secret` to return `Err(MetadataMismatch | AuthenticationFailed)`.

*Proof.* Either the envelope's outer `meta` differs from `expected_meta` (rejected immediately by `MetadataMismatch`), or the adversary rewrote `sealed.meta` to match `expected_meta`. In the latter case, `dek_aad(expected_meta, payload_epoch)` differs from the AAD used to wrap `dek`, causing Poly1305 verification on `wrapped_dek` to fail (`AuthenticationFailed`). Copying only `ciphertext` under a freshly wrapped `dek` fails because `payload_aad` binds `(vault_id, name, version, payload_epoch)` and `dek_aad` binds `payload_epoch`. $\blacksquare$

**Theorem 2 ($O(1)$ Epoch Rotation Preserves Soundness).** Executing `rewrap_dek(old_kek, new_kek, new_epoch, sealed, new_nonce)` with `new_epoch > sealed.meta.epoch` updates `meta.epoch` and re-authenticates `wrapped_dek` under `new_kek` while keeping `payload_epoch` and `ciphertext` constant, without exposing `ciphertext` under `old_kek` or breaking `AAD_payload` binding.

*Proof.* `rewrap_dek` verifies `wrapped_dek` under `old_kek` and `dek_aad(old_meta, payload_epoch)`, enforces `new_epoch > old_meta.epoch`, and seals the unwrapped `dek` under `new_kek` and `dek_aad(new_meta, payload_epoch)`. Because `payload_epoch` remains bound inside both `dek_aad` and `payload_aad`, the unseal path uses the exact original `payload_aad` while binding the rotated blob exclusively to `new_epoch`. $\blacksquare$

## 3. Cloud Sync Rollback Protection

**Theorem 3 (Monotonic Watermark Safety).** Given locally committed `LocalWatermarks` at `(seen_manifest_epoch, {slot -> (seen_version, seen_epoch, seen_digest)})`, `verify_and_plan_sync` rejects every manifest with `epoch < seen_manifest_epoch`, any slot with `version < seen_version` or `epoch < seen_epoch`, any deleted previously seen slot, and any `(version, epoch)` equivocation or tampered blob digest.

*Proof.* `verify_and_plan_sync` checks manifest vault identity and manifest epoch monotonicity first, iterates `local_watermarks.slots` to reject any missing slot (`RollbackField::MissingSlot`), checks every remote slot against its watermark (`SlotVersion`, `SlotEpoch`, `EquivocationDetected`), and hashes every active [`SealedSecret`](../src/envelope.rs) via `canonical_digest()`, rejecting any mismatch (`DigestMismatch`) before returning `SyncPlan`. $\blacksquare$

## 4. Non-Exportable Broker Guarantees

- **Host Allowlist Intersection:** `prepare_outbound` canonicalizes `req.target_host` with strict DNS label validation (forbidding ports, userinfo `@`, paths `/`, wildcards `*`, and empty labels) and requires membership in **both** `binding.allowed_hosts` and `lease.allowed_hosts`.
- **Non-Exportability:** `export_raw` fails closed (`BrokerError::ExportForbidden`) whenever `binding.allow_export == false`.
- **Response Scrubbing:** `redact_response` collects raw, `Base64`, `Base64URL`, and RFC 3986 percent-encoded secret variants, sorts longest-first, and scans linearly without leaking matched needle memory.

## 5. Where It Stops Holding

- **Same-UID Compromised Processes:** If a coding assistant runs under the same OS UID as the unlocked vault daemon or plaintext `.env` files, the kernel permits the assistant to read those files, read `/proc/<pid>/environ`, or attach via `ptrace` regardless of client-side AEAD cryptography. Enforcing `IsolationBoundary::LinuxSystemdCreds`, `MacOsKeychainAcl`, or `WindowsDpapiAppContainer` in the host OS is mandatory (`audit_posture`).
- **Nonce Uniqueness & Entropy Quality:** `opensecond-vault` is strictly zero-I/O and requires callers to provide 192-bit nonces and 256-bit keys from a CSPRNG (`getrandom`). Reusing the same `(key, 24-byte nonce)` pair breaks ChaCha20 confidentiality and Poly1305 authenticity.
- **Persistent Watermarks:** Anti-rollback guarantees require the host to store `LocalWatermarks` durably in atomic local storage; resetting `LocalWatermarks` to `KeyEpoch::ZERO` restores vulnerability to a stale cloud mirror replay.
- **Side-Channel Transformations Beyond Standard Encodings:** `redact_response` scrubs raw, `Base64` (`BASE64`, `BASE64_NOPAD`, `BASE64URL`, `BASE64URL_NOPAD`), and RFC 3986 percent-encoded secret representations. If an upstream API deliberately transforms a secret with an arbitrary encoding (for instance reversing characters, hex-encoding, or splitting bytes with JSON spaces), a host broker cannot generically recognize every custom obfuscation without breaking legitimate non-secret output.
- **Independent Security Audit:** Like the rest of the `bayt` workspace, `opensecond-vault` has not undergone an independent third-party cryptographic audit.

## References

- Saltzer, J. H., & Schroeder, M. D. (1975). *The Protection of Information in Computer Systems*. Proceedings of the IEEE, 63(9), 1278–1308.
- Provos, N., Friedl, M., & Honeyman, P. (2003). *Preventing Privilege Escalation* (OpenSSH Privilege Separation). USENIX Security Symposium.
- Rogaway, P. (2002). *Authenticated-Encryption with Associated-Data*. ACM CCS '02.
- Dennis, J. B., & Van Horn, E. C. (1966). *Programming Semantics for Multiprogrammed Computations* (Object-Capability Model). Communications of the ACM, 9(3), 143–155.
- Nir, Y., & Langley, A. (2018). *RFC 8439: ChaCha20 and Poly1305 for IETF Protocols*. IETF.
- Krawczyk, H., & Eronen, P. (2010). *RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*. IETF.
- Biryukov, A., Dinu, D., & Khovratovich, D. (2021). *RFC 9106: Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*. IETF.
- Barnes, R., Bhargavan, K., Lipp, B., & Wood, C. (2022). *RFC 9180: Hybrid Public Key Encryption (HPKE)*. IETF.
- 1Password. *1Password Security Design* (Two-Secret Key Derivation / 2SKD model).
