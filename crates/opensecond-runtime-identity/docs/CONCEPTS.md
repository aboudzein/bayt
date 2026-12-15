# Concepts

What `opensecond-runtime-identity` promises, why the promises hold, and where they stop. The [explainer](https://opensecond.github.io/runtime/identity/) covers the same ground with pictures and worked numbers.

## 1. The setting and the attacker

A **machine** (a server at home) and a **device** (a phone) talk over a network that the attacker controls: they can read, drop, replay, reorder and change every message, and run the relay. They can run machines and devices of their own, and have honest ones sign any statement the protocol allows.

They can't read the memory of the two honest ends, break the primitives below, or be present when the two are paired: the device learns the machine's true id by scanning a code on its screen.

| Promise | Rests on |
| --- | --- |
| Only the holder of the key can answer for an id | Ed25519 unforgeability; second-preimage resistance of truncated SHA-256 |
| A signature is valid for one statement | The encoding is injective (section 3) |
| A signature is valid in one protocol | Namespaces are distinct, and the encoding is injective |
| An old answer doesn't pass for a new one | Nonces don't repeat; expiry times are checked against a sound clock |

## 2. Primitives

**Ed25519** (RFC 8032) works on the twisted Edwards curve

$$-x^2 + y^2 = 1 + d\,x^2y^2 \pmod{2^{255} - 19}, \qquad d = -\tfrac{121665}{121666}.$$

It has $8L$ points with $L = 2^{252} + 27742317777372353535851937790883648493$ prime; the base point $B$ generates the subgroup of order $L$. A 32-byte seed is hashed with SHA-512 into a secret scalar $a$ and a secret 32-byte string $h$, and the public key is $A = aB$. To sign $M$:

$$r = H(h \,\|\, M), \quad R = rB, \quad k = H(R \,\|\, A \,\|\, M), \quad s = r + ka \bmod L.$$

The signature is $(R, s)$. It verifies when $sB = R + kA$, which holds because $sB = rB + kaB$.

*The nonce is derived, not drawn.* $r$ depends on the secret $h$ and the message, so two messages get unrelated nonces with no random source at signing time. A nonce that repeats across two messages is fatal in any scheme of this family: in ECDSA, $s_1 - s_2 = k^{-1}(h_1 - h_2)$ gives $k$, and then $d = r^{-1}(s_1k - h_1)$ is the private key.

*Verification is strict.* This crate accepts a key only if it is the canonical encoding of a point in the subgroup of order $L$ and not of small order, and a signature only if $s < L$, $R$ isn't of small order, and the equation holds without multiplying by the cofactor 8. So implementations that follow the rule agree on every input, a signature can't be altered into a second valid one, and no key exists for which one signature fits many messages.

**SHA-256** gives the id's 256-bit digest, of which the first 160 bits are kept.

**Constant time.** Two secret keys are compared with `subtle`, in a time that doesn't depend on where they differ. Public values (keys, ids, signatures, nonces) are compared the ordinary way.

## 3. The encoding is injective

**Definition.** A prefix is $P = N \,\|\, \texttt{0x20} \,\|\, \ell$, where the namespace $N$ is 1 to 32 characters of `a-z0-9-` and the label $\ell$ is one of twelve fixed ASCII strings. For fields $f_1, \dots, f_n$, each shorter than $2^{32}$ bytes,

$$E(N, \ell, f_1, \dots, f_n) = P \,\|\, \texttt{0x00} \,\|\, \langle|f_1|\rangle_4 \,\|\, f_1 \,\|\, \cdots \,\|\, \langle|f_n|\rangle_4 \,\|\, f_n$$

where $\langle m \rangle_4$ is $m$ as 4 big-endian bytes.

**Theorem.** $E$ is injective: equal bytes mean equal namespace, label, number of fields, and fields.

**Proof.** We recover the input from the bytes.

1. $P$ is ASCII and contains no `0x00`, so the first `0x00` is the one after $P$. That gives $P$.
2. $N$ contains no space, so the first space in $P$ is the one after $N$. That gives $N$ and $\ell$.
3. After the `0x00`, read 4 bytes as $m$, then $m$ bytes as a field, and repeat until the bytes run out. By induction each read starts where the encoder started a field, so the fields come back one by one, and the end of the bytes gives their number.

Each step is determined by the bytes alone, so two inputs with the same bytes are the same input. ∎

A property test in `statement.rs` runs this decoder against the encoder.

**Why it matters.** Without lengths, $\texttt{"ab"} \,\|\, \texttt{"c"} = \texttt{"a"} \,\|\, \texttt{"bc"}$: one signature, two meanings. With them the two are `00000002 6162 00000001 63` and `00000001 61 00000002 6263`.

**Corollary (no replay across statements or protocols).** Suppose a signature made for statement $X$ verifies for a statement $Y \neq X$ under the same honest key. By the theorem $E(X) \neq E(Y)$, so it is a valid signature on bytes the key never signed: a forgery against Ed25519. This covers two values of one field, two kinds of statement, and two namespaces. It needs every user of the key to follow the same framing: see section 7.

Normal forms close the gap that remains. Injectivity is about bytes; `Example.com:443` and `example.com` are different bytes for one host. The types in step 7 of the reading tour give each value one spelling and refuse the others.

## 4. The machine id

$$\mathrm{id}(A) = \mathrm{base32}\bigl(\mathrm{SHA256}(E(N, \texttt{machine id v1}, A))[0..160)\bigr)$$

**Impersonation** takes a different key with the same id, a second preimage: about $2^{160}$ hashes for one target, or $2^{160}/T$ for any one of $T$ targets. With a trillion machines ($T \approx 2^{40}$) that is still $2^{120}$. Recovering one machine's private key from its public key takes about $2^{126}$ curve operations.

**Accidents.** With $q$ machines, the chance that any two share an id is at most

$$\frac{q(q-1)}{2} \cdot 2^{-160} \approx \frac{q^2}{2^{161}}.$$

For a billion machines that is about $3.4 \times 10^{-31}$. It reaches one half near $1.18 \cdot 2^{80}$ machines.

**A deliberate collision** (two keys of one's own with one id) therefore costs about $2^{80}$ hashes. It is out of reach for most but not beyond imagining, and is the weakest number here. It gives the attacker two keys for an id that was always theirs. A system that treats an id as proof that there is only *one* key behind it should store the key as well.

**DNS.** A label is at most 63 octets (RFC 1035, section 2.3.4) and names are compared without case. The id is 160 / 5 = 32 characters of `a-z2-7`: it fits, survives case folding, and can't start with `xn--`. A relay domain is limited to 220 characters so that `<id>.<domain>` stays within the 253 of a whole name.

## 5. Freshness

Two mechanisms, for two situations:

- **A nonce** when the verifier can ask: a probe, a relay's greeting. The verifier picks 32 random bytes and accepts only a signature over them. After $q$ nonces the chance of any repeat is at most $q^2/2^{257}$.
- **A time** when it can't: a link request, a ticket, a session key's statement. The signer writes a `UnixMillis`, and the verifier compares it with its own clock. Until it expires, such a statement can be replayed, so it should be harmless to receive twice.

`SealedStaticStatement::check_window` accepts a session key's statement while

$$\mathrm{now} - 24\,\mathrm{h} < \mathrm{expires} \le \mathrm{now} + 72\,\mathrm{h}.$$

A statement lasts 48 hours. So a verifier whose clock is a day slow, or almost three days fast, still accepts a new one; and if the clocks are right, a stolen session key stops working at most 72 hours after its statement was made.

## 6. Binding a session to a machine

The probe proves who is there. Encryption is another protocol's work (Noise for sessions, CPace for pairing by a short code), and this crate supplies the bytes that tie that work to the right machine:

- **`sealed_prologue`** (machine id, route kind, host) is the Noise prologue. Both sides hash it into the handshake, so if they disagree on any of the three, the handshake fails.
- **`sealed_pair_channel`** (machine id) is CPace's channel identifier. It goes into the choice of the generator, so a code typed for one machine derives another key with any other.
- **`sealed_confirm`** (role, slot, handshake hash) is what each side authenticates with the key they agreed on. The role differs, so a side's confirmation can't be sent back to it as the other's. The handshake hash ties the pairing to the encrypted session it ran in.

Compare confirmation tags in constant time; they are computed outside this crate.

## 7. Where the guarantees stop

- **A compromised machine.** Whoever reads the process's memory or the key file *is* the machine. Wiping (`zeroize`) shortens the time a secret lies in memory; it can't reach copies the compiler left on the stack or in registers, pages the system swapped out, or a core dump. `PairingLink::to_url` returns an ordinary `String` with the code in it.
- **A live relay.** The relay can forward a probe and its answer faithfully, then read or change whatever the two send unencrypted. A verified probe is about identity, not secrecy.
- **The first meeting.** If the attacker replaces the code on the screen, the device pins the attacker's id, and everything after that verifies.
- **Clocks.** Expiry is only as good as the verifier's clock. Set it back, and expired statements pass again. Nonces don't depend on one.
- **State you don't keep.** The crate can't know that a nonce was already used, a ticket retired or a key revoked.
- **The same key elsewhere.** The corollary in section 3 covers statements made by this encoding. If another program signs arbitrary bytes with the same key, an attacker can ask it for the bytes of a statement. Give each program its own key.
- **Low-entropy codes.** `CodeHash` is a plain SHA-256 of a short code. Whoever gets the hash can try every code, so treat it as the code itself, and let codes expire.
- **Quantum computers.** Shor's algorithm finds $a$ from $A$ on a large enough machine, which ends Ed25519. Grover's reduces a search for a second preimage from $2^{160}$ to about $2^{80}$ sequential steps. Signatures checked today aren't hurt by a computer built later, but keys still trusted on that day are. The way out is in the prefixes: `v2` labels, a longer id and a hybrid key, introduced by a handover signed before that day.
- **Bugs.** Nobody has audited this crate independently.

## Further reading

- RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*
- Bernstein, Duif, Lange, Schwabe, Yang, *High-speed high-security signatures* (2011)
- Chalkias, Garillot, Nikolaenko, *Taming the many EdDSAs* (2020)
- Brendel, Cremers, Jackson, Zhao, *The Provable Security of Ed25519: Theory and Practice* (2021)
- RFC 1035, *Domain Names: Implementation and Specification*, section 2.3.4; RFC 4648, *Base Encodings*
- *The Noise Protocol Framework*, section 6 (prologue)
- draft-irtf-cfrg-cpace, *CPace, a balanced composable PAKE*
