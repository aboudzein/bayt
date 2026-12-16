# `opensecond-provisioner`

**Zero-I/O self-host provisioning.** Hardened cloud-init for a new OpenSecond server, the one-line install command for a machine you already have, DigitalOcean and Hetzner adapters over an HTTP transport you supply, and a rollback-first orchestrator that never leaves a failed build running on your bill.

## Input → what happens → output

You want your own OpenSecond server in a cloud account you own, say a 2 vCPU droplet in San Francisco or a Hetzner server in Ashburn, Virginia, and you want it locked down and running without logging in by hand.

- **Input.** A [`ProvisionSpec`](src/spec.rs): provider, region, size, hostname, SSH public keys, an optional join code for an existing primary server, an encrypted data volume switch, a backups switch, and an optional release version. Plus your provider API token, an [`HttpTransport`](src/http.rs), a [`HealthProbe`](src/orchestrator.rs), and a [`Clock`](src/orchestrator.rs).
- **What happens.** Every field is checked against a narrow allow-list. [`render_cloud_init`](src/cloud_init.rs) writes a deterministic document that turns off SSH passwords, opens only TCP 22, 80, and 443, turns on unattended security upgrades, optionally puts `/var/lib/opensecond` on a LUKS2 volume, puts Caddy in front for TLS when the hostname is a full domain name, and installs `opensecond-server` from a checksum-verified release as a systemd service. [`ProvisionOrchestrator`](src/orchestrator.rs) then walks `Validating → CreatingServer → WaitingForIp → Bootstrapping → WaitingForHealth → Ready`, streaming a JSON-ready [`ProvisionProgress`](src/orchestrator.rs) event at every step and poll.
- **Output.** A [`ProvisionedServer`](src/orchestrator.rs) with its id and address, or a [`ProvisionFailure`](src/orchestrator.rs) naming the failed stage, the cause, and a [`RollbackOutcome`](src/orchestrator.rs). If anything after creation fails or times out, the server has been destroyed, or the failure names the server that is still billing.

## Use it

```rust
use opensecond_provisioner::fake::{FakeClock, FakeProvider, ScriptedProbe, block_on};
use opensecond_provisioner::{
    GenericLinuxSpec, ProbeStatus, ProviderKind, ProvisionOrchestrator, ProvisionSpec,
    ProvisionStage, RollbackOutcome, render_cloud_init, render_generic_linux_command,
};

let spec = ProvisionSpec {
    provider: ProviderKind::DigitalOcean,
    region: "sfo3".to_owned(),
    size: "s-2vcpu-4gb".to_owned(),
    hostname: "opensecond.example.com".to_owned(),
    ssh_public_keys: vec![
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKksNuZqJe6Z/4Yvqo6HmHvmx80Tw+5mHEAKRbDx47Ey ops@example.com".to_owned(),
    ],
    join_primary_code: None,
    enable_encrypted_data_volume: true,
    enable_backups: true,
    opensecond_version: Some("0.1.0-alpha.19".to_owned()),
};

// The same spec always renders the same bytes.
let user_data = render_cloud_init(&spec)?;
assert!(user_data.contains("ssh_pwauth: false"));
assert_eq!(user_data, render_cloud_init(&spec)?);

// A machine you already have gets one command instead.
let command = render_generic_linux_command(&GenericLinuxSpec::default())?;
assert!(command.ends_with("| sudo sh"));

// The server boots and reports healthy: nothing is destroyed.
let healthy = ProvisionOrchestrator::new(
    FakeProvider::new(ProviderKind::DigitalOcean),
    ScriptedProbe::new([Ok(ProbeStatus::Unreachable), Ok(ProbeStatus::Healthy)]),
    FakeClock::new(),
);
let server = block_on(healthy.provision(&spec, |progress| {
    let json = serde_json::to_string(progress).expect("progress serializes");
    assert!(json.starts_with("{\"sequence\":"));
}))?;
assert!(healthy.provider().destroy_calls().is_empty());

// The server never turns healthy: the run times out and destroys what it created.
let stuck = ProvisionOrchestrator::new(
    FakeProvider::new(ProviderKind::DigitalOcean),
    ScriptedProbe::new([Ok(ProbeStatus::Starting)]),
    FakeClock::new(),
);
let failure = block_on(stuck.provision(&spec, |_| {})).expect_err("health times out");
assert_eq!(failure.stage, ProvisionStage::WaitingForHealth);
assert_eq!(failure.rollback, RollbackOutcome::Destroyed { server_id: server.server_id });
# Ok::<(), Box<dyn std::error::Error>>(())
```

In production, wrap your HTTP client in an `HttpTransport` and hand it to `DigitalOceanProvider::new(transport, ApiToken::new(token)?)` or `HetznerProvider::new(...)`. `with_base_url` points either one at a mock server or a proxy.

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | `ValidationError`, `ProviderError` (with `is_transient`), `ProvisionError`, `TransportError`, `ProbeError` |
| 2 | [`src/offer.rs`](src/offer.rs) | `ProviderKind`, `RegionOffer`, `SizeOffer` (prices in cents, per-region prices), `OfferCatalog::check` |
| 3 | [`src/spec.rs`](src/spec.rs) | `ProvisionSpec`, `ServerId`, and the allow-lists for hostnames, SSH keys, join codes, and versions |
| 4 | [`src/cloud_init.rs`](src/cloud_init.rs) | `render_cloud_init`, `render_generic_linux_command`, and the embedded `install-server.sh`, `setup-data-volume.sh`, and `bootstrap.sh` |
| 5 | [`src/http.rs`](src/http.rs) | `HttpTransport`, `HttpRequest` (redacting `Debug`), `ApiToken`, `BaseUrl` |
| 6 | [`src/providers/`](src/providers/mod.rs) | The `CloudProvider` trait, `DigitalOceanProvider` (`/v2`), and `HetznerProvider` (`/v1`) |
| 7 | [`src/orchestrator.rs`](src/orchestrator.rs) | `ProvisionStage`, `ProvisionProgress`, `HealthProbe`, `Clock`, `OrchestratorConfig`, and `ProvisionOrchestrator` |
| 8 | [`src/fake.rs`](src/fake.rs) | `MockTransport`, `FakeProvider`, `ScriptedProbe`, `FakeClock`, and `block_on` |

Then [`examples/walkthrough.rs`](examples/walkthrough.rs) renders both outputs, reads a catalog through the mock transport, and prints every progress event of a healthy run, a rollback, and a rollback whose destroy call keeps failing.

## The rollback invariant

Once `create_server` returns an id, every way out of a run other than `Ready` passes through `RollingBack` and calls `destroy_server` with that id: an address that never comes, a server that stops, a backups call that fails, a bootstrap the probe reports failed or that times out, and a health check that never passes. Destroy errors that may clear (transport failures, HTTP 429 and 5xx) are retried with doubling pauses. If destroying still fails, the failure is `RollbackOutcome::DestroyFailed` with the server id, and its message says the server is still billing.

Two cases are reported rather than repaired:

- **`auto_delete_on_failure: false`** keeps a failed server for debugging, reported as `RollbackOutcome::KeptByRequest`.
- **A create call whose connection drops after sending** may have created a server whose id never arrived. That ends as `RollbackOutcome::CreateOutcomeUnknown` with the server name. Every server carries the `opensecond-provisioner` tag (DigitalOcean) or `managed-by=opensecond-provisioner` label (Hetzner), so it is easy to find.

A caller that drops the `provision` future mid-run cancels it without rollback. Progress events carry the server id from creation on, so a caller that cancels should destroy that server itself.

## Hardening, and its limits

- **SSH:** keys only, root by key only, root password locked. Keys travel in cloud-init, not through the provider's key registry. DigitalOcean emails a root password when a droplet has no registered key; it stops working once cloud-init locks the root password and turns off password login.
- **Firewall:** UFW denies all inbound traffic except TCP 22, 80, and 443. With a single-label hostname there is no TLS front end, so reach the server through `ssh -L 18990:127.0.0.1:18990`.
- **Releases:** the installer fetches over HTTPS only and checks the download against the release's `SHA256SUMS`. `SHA256SUMS` comes from the same origin, so this catches corruption and mirror mistakes, not a compromised release.
- **Join codes:** a join code sits in the provider's user data, which any process on the server can read from the metadata service, and in a root-only settings file that is deleted after the bootstrap. Use single-use, short-lived codes. The installer checks that the release supports `--join-primary` before using it and stops with a clear message if it does not.
- **Encrypted data volume:** a LUKS2 container file opened at boot with a random key kept on the root disk (mode 0400). It protects a copy of the volume file taken on its own, not a copy of the whole disk.

## What it doesn't do

- **No ambient I/O.** No sockets, clock reads, files, processes, or async runtime. The caller plugs in an `HttpTransport`, a `HealthProbe`, and a `Clock`; `fake` provides deterministic ones.
- **No DNS, certificates, or accounts.** Point your domain at the reported address yourself, and Caddy gets the certificate. The crate drives your own provider account with your own token and has no billing or hosted-service code.
- **No SSH.** It never logs in to the server. Health comes from the probe you supply (typically `GET https://<hostname>/health`).
