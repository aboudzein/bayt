#!/usr/bin/env dotnet
#:package BouncyCastle.Cryptography@2.7.0
#:property PublishAot=false
// Writes golden.json: every encoding of bayt-identity, made by a second implementation.
// It shares no code with the Rust crate. SHA-256 is .NET's, Ed25519 is Bouncy Castle's, and the
// framing and base32 are written out below from docs/CONCEPTS.md.
// Usage: dotnet run crates/bayt-identity/tests/vectors/gen/golden.cs -- crates/bayt-identity/tests/vectors/golden.json

using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

if (args.Length != 1)
    throw new ArgumentException("Give the path of the file to write.");

// The seeds of RFC 8032, section 7.1, tests 1 to 3: public, so anyone can check these vectors.
var machine = KeyFromSeed("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
var device = KeyFromSeed("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
var successor = KeyFromSeed("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");

const long Time = 1_796_860_800_000;
const string RelayDomain = "relay.example";
const string LanAddress = "192.0.2.10:8443";
const string MachineName = "Café server";
const string Account = "user_42";
const string PairingCode = "ABCD-EFGH";
const string NormalisedPairingCode = "ABCDEFGH";

var nonce = SHA256.HashData(Text("bayt-identity golden nonce"));
var ticket = SHA256.HashData(Text("bayt-identity golden ticket"))[..16];
var staticKey = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
var handshakeHash = SHA256.HashData(Text("bayt-identity golden handshake"));
var codeHash = SHA256.HashData(Text(NormalisedPairingCode));

var document = new JsonObject
{
    ["description"] = "Written by gen/golden.cs, a second implementation. Don't edit: change the generator and run it again.",
    ["inputs"] = new JsonObject
    {
        ["machineSeed"] = Hex(machine.GetEncoded()),
        ["deviceSeed"] = Hex(device.GetEncoded()),
        ["successorSeed"] = Hex(successor.GetEncoded()),
        ["nonce"] = Base64Url.EncodeToString(nonce),
        ["ticket"] = Base64Url.EncodeToString(ticket),
        ["staticKey"] = Hex(staticKey),
        ["handshakeHash"] = Hex(handshakeHash),
        ["time"] = Time,
    },
    ["namespaces"] = new JsonArray(
        VectorsFor("bayt", pairingBase: "https://bayt.example/pair"),
        VectorsFor("example", pairingBase: "https://example.com/pair")),
};

var options = new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
File.WriteAllText(args[0], document.ToJsonString(options) + "\n");

JsonObject VectorsFor(string protocolNamespace, string pairingBase)
{
    var idInput = Frame($"{protocolNamespace} machine id v1", PublicBytes(machine));
    var machineId = LowercaseBase32(SHA256.HashData(idInput)[..20]);
    var id = Text(machineId);
    var time = BigEndian(Time);

    return new JsonObject
    {
        ["namespace"] = protocolNamespace,
        ["machineIdInput"] = Hex(idInput),
        ["machineIdDigest"] = Hex(SHA256.HashData(idInput)),
        ["machineId"] = machineId,
        ["signed"] = new JsonObject
        {
            ["probeRelayed"] = Signed(machine, "probe v1", nonce, id, Text("relay"), Text("relayed"), [], Text(RelayDomain)),
            ["probeDirect"] = Signed(machine, "probe v1", nonce, id, Text("lan"), Text("direct"), Text(LanAddress), Text(LanAddress)),
            ["relayAuth"] = Signed(machine, "relay auth v1", Text(RelayDomain), nonce, Text(MachineName), time),
            ["link"] = Signed(machine, "link v1", Text(Account), Text(RelayDomain), Text(MachineName), time),
            ["unlink"] = Signed(machine, "unlink v1", id, Text(RelayDomain), time),
            ["relayTicket"] = Signed(machine, "relay ticket v1", id, Text(RelayDomain), ticket, time),
            ["deviceKey"] = Signed(device, "device key v1", id, codeHash),
            ["keyHandover"] = Signed(machine, "key handover v1", Text("machine"), PublicBytes(machine), PublicBytes(successor), time),
            ["sealedStatic"] = Signed(machine, "sealed static v1", Text("machine"), staticKey, time),
        },
        ["unsigned"] = new JsonObject
        {
            ["sealedPrologue"] = Hex(Frame($"{protocolNamespace} sealed prologue v1", id, Text("relay"), Text(RelayDomain))),
            ["sealedPair"] = Hex(Frame($"{protocolNamespace} sealed pair v1", id)),
            ["sealedConfirm"] = Hex(Frame($"{protocolNamespace} sealed confirm v1", Text("device"), [1], handshakeHash)),
        },
        ["pairingLink"] = $"{pairingBase}#id={machineId}&code={PairingCode}&route=https%3A%2F%2F192.0.2.10%3A8443",
    };

    JsonObject Signed(Ed25519PrivateKeyParameters signer, string label, params byte[][] fields)
    {
        var statement = Frame($"{protocolNamespace} {label}", fields);
        return new JsonObject
        {
            ["prefix"] = $"{protocolNamespace} {label}",
            ["bytes"] = Hex(statement),
            ["signature"] = Base64Url.EncodeToString(Sign(signer, statement)),
        };
    }
}

// The canonical framing: the prefix, a zero byte, then each field after its 4-byte length.
static byte[] Frame(string prefix, params byte[][] fields)
{
    var framed = new List<byte>(Text(prefix)) { 0 };
    foreach (var field in fields)
    {
        var length = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, (uint)field.Length);
        framed.AddRange(length);
        framed.AddRange(field);
    }
    return [.. framed];
}

// RFC 4648 base32 in lowercase, for inputs of a whole number of 5-byte groups (so no padding).
static string LowercaseBase32(byte[] bytes)
{
    const string Alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    var bits = string.Concat(bytes.Select(value => Convert.ToString(value, toBase: 2).PadLeft(8, '0')));
    return string.Concat(bits.Chunk(5).Select(group => Alphabet[Convert.ToInt32(new string(group), fromBase: 2)]));
}

static byte[] Sign(Ed25519PrivateKeyParameters key, byte[] message)
{
    var signer = new Ed25519Signer();
    signer.Init(forSigning: true, key);
    signer.BlockUpdate(message, 0, message.Length);
    return signer.GenerateSignature();
}

static byte[] BigEndian(long value)
{
    var bytes = new byte[8];
    BinaryPrimitives.WriteInt64BigEndian(bytes, value);
    return bytes;
}

static Ed25519PrivateKeyParameters KeyFromSeed(string seed) => new(Convert.FromHexString(seed));
static byte[] PublicBytes(Ed25519PrivateKeyParameters key) => key.GeneratePublicKey().GetEncoded();
static byte[] Text(string text) => Encoding.UTF8.GetBytes(text);
static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);
