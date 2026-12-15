//! Black-box tests of the crate's promise: one encoding per statement, and no signature that
//! means anything outside its own statement, kind and namespace.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use opensecond_runtime_identity::scoped::{
    DeviceKeyStatement, KeyHandoverStatement, LinkStatement, MachineId, PairingLink,
    ProbeStatement, PublicKey, RelayAuthStatement, RelayTicketStatement, SealedStaticStatement,
    SecretKey, UnlinkStatement, sealed_confirm, sealed_pair_channel, sealed_prologue,
};
use opensecond_runtime_identity::statement::Prefixes;
use opensecond_runtime_identity::{
    AccountId, Bayt, CodeHash, Host, MachineName, Namespace, Nonce, ProtocolDomain, Reached,
    RelayDomain, Role, Scheme, Signature, SignatureError, Statement, TicketId, UnixMillis,
};
use proptest::prelude::*;
use serde_json::Value;

/// A product's own domain, as a consumer of the crate writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Example {}

impl ProtocolDomain for Example {
    const NAMESPACE: Namespace = Namespace::from_static("example");
    const PAIRING_BASE: &'static str = "https://example.com/pair";
}

/// What the statements below are made of.
#[derive(Debug, Clone)]
struct Inputs {
    machine_seed: [u8; 32],
    device_seed: [u8; 32],
    successor_seed: [u8; 32],
    nonce: Nonce,
    ticket: TicketId,
    static_key: [u8; 32],
    code: CodeHash,
    time: UnixMillis,
}

/// A statement's name, prefix and bytes, and its signer's key and signature.
struct Signed {
    name: &'static str,
    prefix: &'static str,
    bytes: Vec<u8>,
    key: [u8; 32],
    signature: Signature,
}

/// Every kind of statement in the domain `D`, signed, and checked by `verify`.
fn sign_all<D: ProtocolDomain>(inputs: &Inputs) -> Vec<Signed> {
    let mut all = Vec::new();
    for_each_statement::<D>(inputs, &mut |name, prefix, bytes, key, signature, _| {
        all.push(Signed {
            name,
            prefix,
            bytes,
            key,
            signature,
        });
    });
    all
}

/// Whether a signature verifies for the statement at hand.
type Verify<'a> = &'a dyn Fn(&[u8; 32], &Signature) -> Result<(), SignatureError>;
type Visit<'a> =
    &'a mut dyn FnMut(&'static str, &'static str, Vec<u8>, [u8; 32], Signature, Verify<'_>);

fn visit<D: ProtocolDomain, S: Statement>(
    name: &'static str,
    signer: &SecretKey<D>,
    statement: &S,
    to: Visit<'_>,
) {
    let verify = |key: &[u8; 32], signature: &Signature| {
        PublicKey::<D>::from_bytes(key)
            .unwrap()
            .verify(statement, signature)
    };
    to(
        name,
        S::PREFIX,
        statement.to_bytes(),
        signer.public_key().to_bytes(),
        signer.sign(statement),
        &verify,
    );
}

fn for_each_statement<D: ProtocolDomain>(inputs: &Inputs, to: Visit<'_>) {
    let machine = SecretKey::<D>::from_bytes(&inputs.machine_seed);
    let device = SecretKey::<D>::from_bytes(&inputs.device_seed);
    let successor = SecretKey::<D>::from_bytes(&inputs.successor_seed);
    let id = machine.machine_id();
    let relay: RelayDomain = "relay.example".parse().unwrap();
    let name: MachineName = "Café server".parse().unwrap();
    let account: AccountId = "user_42".parse().unwrap();
    let Inputs {
        nonce,
        time,
        ticket,
        code,
        static_key,
        ..
    } = *inputs;

    let relay_host = Host::normalize("Relay.Example:443", Scheme::Https).unwrap();
    let lan_host = Host::normalize("192.0.2.10:8443", Scheme::Https).unwrap();
    let lan = Reached::Direct("192.0.2.10:8443".parse().unwrap());
    let relayed = ProbeStatement::new(
        nonce,
        id,
        "relay".parse().unwrap(),
        Reached::Relayed,
        relay_host,
    );
    let direct = ProbeStatement::new(nonce, id, "lan".parse().unwrap(), lan, lan_host);
    visit("probeRelayed", &machine, &relayed, to);
    visit("probeDirect", &machine, &direct, to);

    let auth = RelayAuthStatement::<D>::new(relay.clone(), nonce, name.clone(), time);
    visit("relayAuth", &machine, &auth, to);
    let link = LinkStatement::<D>::new(account, relay.clone(), name, time);
    visit("link", &machine, &link, to);
    let unlink = UnlinkStatement::new(id, relay.clone(), time);
    visit("unlink", &machine, &unlink, to);
    let ticket = RelayTicketStatement::new(id, relay, ticket, time);
    visit("relayTicket", &machine, &ticket, to);
    let proof = DeviceKeyStatement::new(id, code);
    visit("deviceKey", &device, &proof, to);
    let handover = KeyHandoverStatement::new(
        Role::Machine,
        machine.public_key(),
        successor.public_key(),
        time,
    );
    visit("keyHandover", &machine, &handover, to);
    let sealed = SealedStaticStatement::<D>::new(Role::Machine, static_key, time);
    visit("sealedStatic", &machine, &sealed, to);
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn unhex(text: &Value) -> [u8; 32] {
    let text = text.as_str().unwrap();
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn golden() -> (Value, Inputs) {
    let golden: Value = serde_json::from_str(include_str!("vectors/golden.json")).unwrap();
    let given = &golden["inputs"];
    let inputs = Inputs {
        machine_seed: unhex(&given["machineSeed"]),
        device_seed: unhex(&given["deviceSeed"]),
        successor_seed: unhex(&given["successorSeed"]),
        nonce: given["nonce"].as_str().unwrap().parse().unwrap(),
        ticket: given["ticket"].as_str().unwrap().parse().unwrap(),
        static_key: unhex(&given["staticKey"]),
        code: CodeHash::of_typed("abcd efgh"),
        time: UnixMillis::new(given["time"].as_u64().unwrap()).unwrap(),
    };
    (golden, inputs)
}

/// Checks the domain `D` against the vectors of its namespace.
fn check_golden<D: ProtocolDomain>() {
    let (golden, inputs) = golden();
    let vectors = golden["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vectors| vectors["namespace"] == D::NAMESPACE.as_str())
        .unwrap();

    let machine = SecretKey::<D>::from_bytes(&inputs.machine_seed);
    let id = machine.machine_id();
    assert_eq!(id.to_string(), vectors["machineId"]);

    let signed = sign_all::<D>(&inputs);
    assert_eq!(signed.len(), vectors["signed"].as_object().unwrap().len());
    for statement in signed {
        let expected = &vectors["signed"][statement.name];
        assert_eq!(statement.prefix, expected["prefix"], "{}", statement.name);
        assert_eq!(
            hex(&statement.bytes),
            expected["bytes"],
            "{}",
            statement.name
        );
        assert_eq!(
            statement.signature.to_string(),
            expected["signature"],
            "{}",
            statement.name
        );
    }

    let host = Host::normalize("relay.example", Scheme::Https).unwrap();
    let handshake_hash = unhex(&golden["inputs"]["handshakeHash"]);
    let unsigned = &vectors["unsigned"];
    assert_eq!(
        hex(&sealed_prologue(&id, &host)),
        unsigned["sealedPrologue"]
    );
    assert_eq!(hex(&sealed_pair_channel(&id)), unsigned["sealedPair"]);
    assert_eq!(
        hex(&sealed_confirm::<D>(Role::Device, 1, &handshake_hash)),
        unsigned["sealedConfirm"]
    );

    let routes = vec!["https://192.0.2.10:8443".to_owned()];
    let link = PairingLink::new(id, "ABCD-EFGH", routes).unwrap();
    assert_eq!(link.to_url(), vectors["pairingLink"]);
    assert_eq!(PairingLink::<D>::parse(&link.to_url()), Ok(link));
}

#[test]
fn the_default_namespace_matches_the_golden_vectors() {
    check_golden::<Bayt>();
}

#[test]
fn a_custom_namespace_matches_the_golden_vectors() {
    check_golden::<Example>();
}

#[test]
fn the_namespace_is_all_that_differs_between_two_domains() {
    for (ours, theirs) in Prefixes::<Bayt>::ALL.iter().zip(Prefixes::<Example>::ALL) {
        assert_eq!(ours.strip_prefix("bayt "), theirs.strip_prefix("example "));
    }
}

#[test]
fn an_id_from_another_namespace_reads_but_proves_nothing() {
    let key = SecretKey::<Bayt>::from_bytes(&[7; 32]);
    let same_key = PublicKey::<Example>::from_bytes(&key.public_key().to_bytes()).unwrap();
    let id: MachineId<Example> = key.machine_id().to_string().parse().unwrap();
    assert!(id.check(&same_key).is_err());
    assert_eq!(same_key.machine_id().check(&same_key), Ok(()));
}

fn inputs() -> impl Strategy<Value = Inputs> {
    let seeds = any::<([u8; 32], [u8; 32], [u8; 32])>();
    let rest = any::<([u8; 32], [u8; 16], [u8; 32], [u8; 32])>();
    (seeds, rest, 0..=UnixMillis::MAX.get()).prop_map(|(seeds, rest, time)| Inputs {
        machine_seed: seeds.0,
        device_seed: seeds.1,
        successor_seed: seeds.2,
        nonce: Nonce::from_bytes(rest.0),
        ticket: TicketId::from_bytes(rest.1),
        static_key: rest.2,
        code: CodeHash::from_bytes(rest.3),
        time: UnixMillis::new(time).unwrap(),
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Takes every signature of two domains, made with the same keys over the same values, to
    /// every statement of both: 18 × 18 pairs, of which only the 18 matching ones verify.
    #[test]
    fn a_signature_verifies_for_its_own_statement_only(inputs in inputs()) {
        let mut signed: Vec<(Namespace, Signed)> = Vec::new();
        signed.extend(sign_all::<Bayt>(&inputs).into_iter().map(|s| (Bayt::NAMESPACE, s)));
        signed.extend(sign_all::<Example>(&inputs).into_iter().map(|s| (Example::NAMESPACE, s)));

        let mut verified = 0;
        let mut try_all = |namespace: Namespace, name: &str, verify: Verify<'_>| {
            for (from, other) in &signed {
                let accepted = verify(&other.key, &other.signature).is_ok();
                assert_eq!(accepted, (*from, other.name) == (namespace, name));
                verified += usize::from(accepted);
            }
        };
        for_each_statement::<Bayt>(&inputs, &mut |name, _, _, _, _, verify| {
            try_all(Bayt::NAMESPACE, name, verify);
        });
        for_each_statement::<Example>(&inputs, &mut |name, _, _, _, _, verify| {
            try_all(Example::NAMESPACE, name, verify);
        });
        prop_assert_eq!(verified, 18);
    }

    /// Changing any one bit of a signature breaks it.
    #[test]
    fn a_signature_has_no_second_spelling(inputs in inputs(), bit in 0_usize..512) {
        for_each_statement::<Example>(&inputs, &mut |name, _, _, key, signature, verify| {
            let mut bytes = signature.to_bytes();
            bytes[bit / 8] ^= 1 << (bit % 8);
            assert!(verify(&key, &Signature::from_bytes(&bytes)).is_err(), "{name}");
        });
    }
}
