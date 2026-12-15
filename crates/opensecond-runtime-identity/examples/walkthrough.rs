//! One machine's identity, from its key to its successor's, with every byte printed.
//!
//! Run it with `cargo run -p opensecond-runtime-identity --example walkthrough`. Each step asserts what it
//! prints. The keys are RFC 8032's public test keys and the nonce is fixed, so your output is the
//! one the explainer site shows.

use std::error::Error;

use opensecond_runtime_identity::{
    CodeHash, DeviceKeyStatement, Host, KeyHandoverStatement, MachineId, Namespace, Nonce,
    PairingLink, ProbeStatement, ProtocolDomain, PublicKey, Reached, Role, Scheme,
    SealedStaticStatement, SecretKey, Signature, Statement, StaticWindowError, UnixMillis, scoped,
    sealed_confirm, sealed_pair_channel, sealed_prologue,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// RFC 8032, section 7.1, test 1: the server at home.
const HOME_SEED: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
/// RFC 8032, section 7.1, test 2: the phone.
const PHONE_SEED: &str = "TM0Imyj_ltqdtsNG7BFOD1uKMZ81q6Yk2oz27U-4pvs";
/// RFC 8032, section 7.1, test 3: the server's next key.
const NEXT_SEED: &str = "xaqN9D-fg3vtt0QvMdy3sWbThTUHbwlLhc46LgtEWPc";
/// The question the phone asks: 32 bytes, which a real phone takes from `Nonce::generate`.
const NONCE: &str = "xJG59rHpXle0Mb7Z5uubOaVrbmzBiP2VsDBIK_ipTdw";

/// Another protocol that happens to use the same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Other {}

impl ProtocolDomain for Other {
    const NAMESPACE: Namespace = Namespace::from_static("other");
    const PAIRING_BASE: &'static str = "https://other.example/pair";
}

#[expect(clippy::too_many_lines, reason = "one story, told in order")]
fn main() -> Result<(), Box<dyn Error>> {
    println!("1. A key pair");
    let fresh = SecretKey::generate()?;
    assert_ne!(fresh, key(HOME_SEED)?);
    let home = key(HOME_SEED)?;
    println!("   public key   {}", hex(&home.public_key().to_bytes()));
    println!("   as text      {}", home.public_key());
    println!("   Debug        {home:?}");

    println!("\n2. A name derived from the key");
    let id = home.machine_id();
    let label = id.to_string();
    let is_dns_label = label.len() <= 63
        && label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
    assert!(is_dns_label);
    println!("   machine id   {label}");
    println!(
        "   {} characters of a-z2-7, so one DNS label (63 at most)",
        label.len()
    );
    assert!(id.check(&fresh.public_key()).is_err());
    println!("   another key doesn't prove it: refused");

    println!("\n3. A signed answer, through a relay nobody trusts");
    let probe = probe(id, NONCE.parse()?)?;
    let signature = home.sign(&probe);
    print_statement(&probe.to_bytes());
    println!("   signature    {signature}");
    let received: PublicKey = home.public_key().to_string().parse()?;
    id.check(&received)?;
    received.verify(&probe, &signature)?;
    println!("   the key proves the id, and the signature verifies: accepted");
    let next_question = self::probe(id, Nonce::generate()?)?;
    assert!(received.verify(&next_question, &signature).is_err());
    println!("   the same answer to the phone's next question: refused");

    println!("\n4. The same key in another protocol");
    let there = scoped::SecretKey::<Other>::from_bytes(&home.to_bytes());
    assert_eq!(
        there.public_key().to_bytes(),
        home.public_key().to_bytes(),
        "one key"
    );
    println!("   runtime id      {id}");
    println!("   other id     {}", there.machine_id());
    let other_probe = scoped::ProbeStatement::<Other>::new(
        *probe.nonce(),
        id.to_string().parse()?, // even naming the very same id
        probe.kind().clone(),
        *probe.reached(),
        probe.host().clone(),
    );
    println!("   {:?} against {:?}", prefix(&probe), prefix(&other_probe));
    assert!(there.public_key().verify(&other_probe, &signature).is_err());
    let other_signature: Signature = there.sign(&other_probe);
    assert!(received.verify(&probe, &other_signature).is_err());
    println!("   runtime's signature in other: refused");
    println!("   other's signature in runtime: refused");

    println!("\n5. Pairing: a link, and what CPace and Noise are bound to");
    let link = PairingLink::new(id, "ABCD-EFGH", vec!["https://192.0.2.10:8443".to_owned()])?;
    println!("   link         {}", link.to_url());
    let own_page = link.format_with_base("https://home.example.com/pair")?;
    assert_eq!(
        PairingLink::parse_with_base(&own_page, "https://home.example.com/pair")?,
        link
    );
    println!("   own page     {}...", &own_page[..38]);
    println!("   Debug        {link:?}");
    println!("   CPace channel identifier");
    print_statement(&sealed_pair_channel(&id));
    let relay = Host::normalize("relay.example", Scheme::Https)?;
    println!("   Noise prologue");
    print_statement(&sealed_prologue(&id, &relay));
    let impostor = fresh.machine_id();
    assert_ne!(sealed_pair_channel(&id), sealed_pair_channel(&impostor));
    let handshake_hash = [0x5a; 32];
    assert_ne!(
        sealed_confirm(Role::Device, 0, &handshake_hash),
        sealed_confirm(Role::Machine, 0, &handshake_hash),
        "one side's confirmation can't be reflected back to it"
    );
    println!("   another machine, or the other side: different bytes");

    println!("\n6. The phone proves its own key");
    let phone = key(PHONE_SEED)?;
    let proof = DeviceKeyStatement::new(id, CodeHash::of_typed("abcd efgh"));
    let proof_signature = phone.sign(&proof);
    phone.public_key().verify(&proof, &proof_signature)?;
    println!("   phone key    {}", phone.public_key());
    println!("   signed for this machine and this code: accepted");
    let other_code = DeviceKeyStatement::new(id, CodeHash::of_typed("ABCD-EFGJ"));
    assert!(
        phone
            .public_key()
            .verify(&other_code, &proof_signature)
            .is_err()
    );
    println!("   the same proof with another code: refused");

    println!("\n7. A key with an end date");
    let now = UnixMillis::new(1_796_860_800_000)?; // the caller's clock: the crate has none
    let expires = UnixMillis::new(now.get() + 48 * HOUR)?;
    let session_key = SealedStaticStatement::new(Role::Machine, [0x11; 32], expires);
    assert_eq!(session_key.check_window(now), Ok(()));
    let late = UnixMillis::new(expires.get() + 24 * HOUR)?;
    assert_eq!(
        session_key.check_window(late),
        Err(StaticWindowError::Expired)
    );
    println!("   made now, for 48 hours: accepted");
    println!("   24 hours after it expires: refused");

    println!("\n8. The old key names the new one");
    let next = key(NEXT_SEED)?;
    let handover =
        KeyHandoverStatement::new(Role::Machine, home.public_key(), next.public_key(), now);
    let handover_signature = home.sign(&handover);
    home.public_key().verify(&handover, &handover_signature)?;
    println!("   old id       {id}");
    println!("   new id       {}", next.machine_id());
    assert!(
        next.public_key()
            .verify(&handover, &handover_signature)
            .is_err()
    );
    println!("   signed by the old key: accepted; by the new one: refused");

    println!("\n9. Wiping the secret");
    let mut seed = home.to_bytes();
    assert_ne!(*seed, [0; 32]);
    seed.zeroize();
    assert_eq!(*seed, [0; 32]);
    wiped_on_drop(home);
    println!("   the exported seed reads 00 00 00 ..., and the key wiped its own on drop");
    Ok(())
}

const HOUR: u64 = 60 * 60 * 1000;

/// The statement the phone expects: its nonce, the id it knows, and the route it took.
fn probe(id: MachineId, nonce: Nonce) -> Result<ProbeStatement, Box<dyn Error>> {
    let host = Host::normalize("Relay.Example:443", Scheme::Https)?;
    Ok(ProbeStatement::new(
        nonce,
        id,
        "relay".parse()?,
        Reached::Relayed,
        host,
    ))
}

/// Takes only a key that wipes itself when dropped: the compiler checks it.
fn wiped_on_drop(key: impl ZeroizeOnDrop) {
    drop(key);
}

/// A key from its seed's text. Any 32 bytes are a seed, and a nonce's text has the same form.
fn key(seed: &str) -> Result<SecretKey, Box<dyn Error>> {
    Ok(SecretKey::from_bytes(seed.parse::<Nonce>()?.as_bytes()))
}

fn prefix<S: Statement>(_: &S) -> &'static str {
    S::PREFIX
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::new(), |text, byte| text + &format!("{byte:02x}"))
}

/// Prints a canonical encoding a field to a line: its length's four bytes, then its own.
fn print_statement(bytes: &[u8]) {
    let end = bytes.iter().position(|&byte| byte == 0).unwrap_or(0);
    let (prefix, mut rest) = (&bytes[..end], &bytes[end + 1..]);
    println!("     {:?} 00", String::from_utf8_lossy(prefix));
    while let Some((length, after)) = rest.split_first_chunk::<4>() {
        let (field, after) = after.split_at(u32::from_be_bytes(*length) as usize);
        let text = std::str::from_utf8(field).ok();
        let shown = text.filter(|text| text.chars().all(|c| !c.is_control()));
        println!(
            "     {} {}",
            hex(length),
            shown.map_or_else(|| hex(field), |text| format!("{text:?}"))
        );
        rest = after;
    }
    println!("     {} bytes", bytes.len());
}
