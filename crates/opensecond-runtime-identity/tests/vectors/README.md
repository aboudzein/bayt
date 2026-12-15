# Test vectors

- `golden.json`: every signed and unsigned encoding of the crate, in the namespaces `bayt` and
  `example`. `gen/golden.cs` writes it: a second implementation, in C#, that shares no code with the
  Rust crate (.NET's SHA-256, Bouncy Castle's Ed25519, its own framing and base32). Don't edit the
  file by hand. To write it again, with the .NET 10 SDK:

  ```sh
  dotnet run crates/bayt-identity/tests/vectors/gen/golden.cs -- crates/bayt-identity/tests/vectors/golden.json
  ```

  The keys are RFC 8032's own test keys (section 7.1, tests 1 to 3). They are public: never use
  them for anything else.

- `speccheck.json`: the twelve signatures of "Taming the many EdDSAs" (Chalkias, Garillot and
  Nikolaenko, 2020) on which Ed25519 implementations disagree, from
  [ed25519-speccheck](https://github.com/novifinancial/ed25519-speccheck) (Apache-2.0), with the
  answer this crate's rule gives each.
