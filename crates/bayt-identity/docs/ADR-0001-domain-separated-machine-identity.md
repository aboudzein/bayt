# ADR-0001: Domain-separated machine identity

- **Status:** Accepted
- **Date:** 2026-12-10
- **Context:** A device has to recognise one particular machine over routes it doesn't control: a home network, a VPN, a public relay. There is no certificate authority for someone's home server, its address changes, and the relay may be hostile. The same identity key signs several kinds of message, and more than one product wants to use the same code.

## Decisions

### 1. Ed25519, verified strictly

Ed25519 keys are 32 bytes and signatures 64, signing takes no randomness, and good implementations exist in every language a client is written in. The last point hides a trap: RFC 8032 leaves verifiers some freedom, and libraries differ on malformed keys and signatures. So the rule is fixed here. The scalar `s` is below the group order; `A` and `R` are canonical encodings of points that aren't of small order; `A` is in the prime-order subgroup; and the equation is checked without the cofactor. The twelve disputed cases of "Taming the many EdDSAs" are part of the tests, and all twelve are refused.

*Instead of ECDSA P-256:* it has better hardware support, but one repeated or biased nonce gives the key away. *Instead of a post-quantum scheme:* ML-DSA signatures are some 40 times larger, and a later version can bring it (decision 6).

### 2. The name is a hash of the key: 160 bits, 32 characters

`MachineId = base32(SHA-256(statement("<namespace> machine id v1", [key]))[0..20])`, in lowercase. Whoever shows the key proves the name, with no registry between them.

- **One DNS label.** A relay can serve `<id>.<relay domain>`. A label holds 63 octets; 160 bits are 32 characters of base32, with nothing left over to pad. DNS ignores case, so base64 is out. Hexadecimal of a whole SHA-256 is 64 characters, one too many.
- **160 bits.** The attack that matters is a key of the attacker's own that has the victim's id, a second preimage: about 2^160 hashes, far above the roughly 2^126 it takes to break the victim's key itself. Two keys of the attacker's own that share an id take about 2^80, and gain them nothing: they hold both.

*Instead of the whole hash:* 52 characters would fit in a label, but the extra 20 would be read aloud, shown in QR codes and logged for no attack they stop.

### 3. One injective encoding for everything signed

`prefix || 0x00 || len(f1) || f1 || len(f2) || f2 || ...`, with 4-byte big-endian lengths. [CONCEPTS.md](CONCEPTS.md) proves that two different statements never have the same bytes.

*Instead of JSON:* it needs a canonicalisation standard that each implementation gets right. *Instead of CBOR or Protocol Buffers:* both allow several encodings of one value unless a profile forbids it. This encoding is ten lines in any language; the golden vectors come from a separate one in C#.

Each field also has one spelling, and its type enforces it: a host is lowercase with its default port dropped, an IPv6 address is in RFC 5952 form, and a machine name carries no invisible direction marks.

### 4. The domain is a type, not a string

Two constants tell one product's identities from another's: the namespace that starts every prefix, and the address its pairing links point at. Both are constants of a `ProtocolDomain` type, and the keys, ids and statements take it as a parameter. A consumer writes one `impl` and an alias for each type.

*Instead of a namespace argument on each call:* one forgotten argument would sign in the default namespace, and nothing would fail until two implementations met. With a type there is nothing to forget, and passing one domain's id where another's is expected doesn't compile. It also keeps the namespace out of reach of configuration and of messages from the network.

The default domain's pairing address is under `.example`, which nobody can register, because the page at that address can read one-time codes.

### 5. A closed set of statements and no I/O

`Statement` is a sealed trait: the key signs the eight kinds defined here and nothing else. There is no `sign(bytes)`, so no caller can be talked into signing an attacker's bytes. The crate opens no file or socket and reads no clock, which makes every answer a function of its inputs, and every test a table.

### 6. Versions live in the prefix

Every label ends in `v1`. A changed field, hash or signature scheme is a new label and a new type next to the old one, and no old signature is valid under it. A post-quantum move would take this way: `v2` statements signed by a hybrid key, introduced by a handover that the Ed25519 key signs while it can still be trusted.

## What this costs

- **An id can't outlive its key.** Rotating the key changes the name. `KeyHandoverStatement` links old to new, but whoever stole the old key can sign one too, so the caller has to decide when to believe it.
- **Adding a kind of statement means changing this crate.** That is the point of decision 5, and it is slower than a `sign(bytes)` would be.
- **Generic types in signatures and error messages.** Consumers see `scoped::MachineId<Example>` in compiler output, even where their code says `MachineId`.
- **Ids are for machines.** Thirty-two characters are fine in a QR code or a link. People should see the machine's name instead, which proves nothing.
