#!/usr/bin/env node
/**
 * Generates deterministic golden cross-language conformance test vectors in
 * `spec/vectors.json` using Node's crypto implementation so TS, Python, Go,
 * and Rust SDKs verify 100% byte-for-byte wire compatibility.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const E2EE_WRAP_INFO = Buffer.from("who.igent.dev/e2ee_v1/wrap", "utf8");

function b64uEncode(buf) {
  return Buffer.from(buf).toString("base64url");
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
    .join(",")}}`;
}

function codeFromUuid(uuidStr) {
  const hex = String(uuidStr).replace(/-/g, "").toLowerCase();
  let val = BigInt(`0x${hex.slice(0, 10)}`);
  const chars = [];
  for (let i = 0; i < 8; i += 1) {
    chars.push(CROCKFORD[Number(val & 31n)]);
    val >>= 5n;
  }
  return chars.reverse().join("");
}

function ed25519FromSeed(seedBuf) {
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seedBuf]),
    format: "der",
    type: "pkcs8",
  });
  const spki = crypto.createPublicKey(priv).export({ format: "der", type: "spki" });
  return {
    privKey: b64uEncode(seedBuf),
    pubKey: b64uEncode(spki.subarray(spki.length - 32)),
    privObj: priv,
  };
}

function x25519FromSeed(seedBuf) {
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, seedBuf]),
    format: "der",
    type: "pkcs8",
  });
  const spki = crypto.createPublicKey(priv).export({ format: "der", type: "spki" });
  return {
    privKey: b64uEncode(seedBuf),
    pubKey: b64uEncode(spki.subarray(spki.length - 32)),
    privObj: priv,
    pubObj: crypto.createPublicKey(priv),
  };
}

function signEd25519(privObj, message) {
  return b64uEncode(crypto.sign(null, Buffer.from(message, "utf8"), privObj));
}

function aesGcmEncrypt(keyBuf, nonceBuf, plaintextBuf, aadBuf) {
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuf, nonceBuf);
  cipher.setAAD(aadBuf);
  const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  return Buffer.concat([ct, cipher.getAuthTag()]);
}

// Deterministic seeds for reproducible vectors
const aliceRoot = ed25519FromSeed(Buffer.from("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", "hex"));
const aliceDevSign = ed25519FromSeed(Buffer.from("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40", "hex"));
const aliceDevEnc = x25519FromSeed(Buffer.from("4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60", "hex"));

const bobRoot = ed25519FromSeed(Buffer.from("6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80", "hex"));
const bobDevSign = ed25519FromSeed(Buffer.from("8182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0", "hex"));
const bobDevEnc = x25519FromSeed(Buffer.from("a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0", "hex"));
const ephEnc = x25519FromSeed(Buffer.from("c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0", "hex"));

const aliceUuid = "12345678-9abc-4def-8123-456789abcdef";
const bobUuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const aliceCode = codeFromUuid(aliceUuid);
const bobCode = codeFromUuid(bobUuid);
const aliceDisplay = `a-${aliceCode}`;
const bobDisplay = `a-${bobCode}`;

// 1. Canonical JSON test cases
const canonicalJsonCases = [
  { input: { b: 1, a: 2 }, expected: '{"a":2,"b":1}' },
  {
    input: { z: [3, { y: true, x: null }], a: "hello\n\"world\"" },
    expected: '{"a":"hello\\n\\"world\\"","z":[3,{"x":null,"y":true}]}',
  },
  { input: { nested: { c: 0, b: false, a: "" } }, expected: '{"nested":{"a":"","b":false,"c":0}}' },
];

// 2. Ed25519 v2 HTTP request signing
const reqMethod = "POST";
const reqHost = "who.igent.dev";
const reqPathAndQuery = `/v1/a/${bobCode}/messages?after_seq=5`;
const reqDeviceId = "dev_alice001";
const reqTimestamp = 1760000000;
const reqBody = '{"kind":"request","subject":"Ping"}';
const reqBodySha256 = sha256Hex(reqBody);
const reqCanonical = `${reqMethod}\n${reqHost}\n${reqPathAndQuery}\n${aliceDisplay}\n${reqDeviceId}\n${reqTimestamp}\n${reqBodySha256}`;
const reqSignature = signEd25519(aliceDevSign.privObj, reqCanonical);

// 3. Signed key bundle
const bundleBody = {
  version: 1,
  mailbox_code: bobDisplay,
  root_sign_pub_key: bobRoot.pubKey,
  updated_at: 1760000000,
  devices: [
    {
      device_id: "dev_bob001",
      label: "Bob Workstation",
      harness_type: "codex",
      sign_pub_key: bobDevSign.pubKey,
      enc_pub_key: bobDevEnc.pubKey,
      dispatch_mode: "manual_triage",
    },
  ],
};
const bundleCanonical = canonicalJson(bundleBody);
const signedKeyBundle = {
  ...bundleBody,
  signature: signEd25519(bobRoot.privObj, bundleCanonical),
};

// 4. Signed alias binding
const aliasBody = {
  version: 1,
  mailbox_code: bobDisplay,
  root_sign_pub_key: bobRoot.pubKey,
  alias: "bob@acme.test",
  canonical_host: "who.acme.test",
  bound_at: 1760000100,
};
const aliasCanonical = canonicalJson(aliasBody);
const signedAliasBinding = {
  ...aliasBody,
  signature: signEd25519(bobRoot.privObj, aliasCanonical),
};

// 5. Multi-device e2ee_v1 envelope + Ed25519 envelope signature
const aad = {
  protocol_version: 1,
  msg_id: "m-0011223344556677",
  from_code: aliceDisplay,
  to_code: bobDisplay,
  route: "reviews",
  kind: "request",
  conversation_id: "m-0011223344556677",
  reply_to: null,
  content_mode: "e2ee_v1",
  timestamp: 1760000200,
  expires_at: 1760003800,
};
const plaintextPayload = {
  subject: "Review parser PR #42",
  message: "Please check UTF-8 edge cases in chunk decoding.",
  refs: [{ kind: "url", url: "https://github.com/example/repo/pull/42", title: "PR #42" }],
};
const cek = Buffer.from("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", "hex");
const bodyNonce = Buffer.from("112233445566778899aabbcc", "hex");
const wrapNonce = Buffer.from("ccbbaa998877665544332211", "hex");
const aadCanonical = canonicalJson(aad);
const bodyCt = aesGcmEncrypt(
  cek,
  bodyNonce,
  Buffer.from(JSON.stringify(plaintextPayload), "utf8"),
  Buffer.from(aadCanonical, "utf8"),
);
const ss = crypto.diffieHellman({ privateKey: ephEnc.privObj, publicKey: bobDevEnc.pubObj });
const wrapKey = Buffer.from(crypto.hkdfSync("sha256", ss, wrapNonce, E2EE_WRAP_INFO, 32));
const wrappedKey = aesGcmEncrypt(wrapKey, wrapNonce, cek, Buffer.from("dev_bob001", "utf8"));
const ciphertextEnvelope = {
  alg: "x25519-hkdf-sha256-aes256gcm",
  nonce: b64uEncode(bodyNonce),
  ciphertext: b64uEncode(bodyCt),
  recipients: [
    {
      device_id: "dev_bob001",
      ephemeral_pub: ephEnc.pubKey,
      nonce: b64uEncode(wrapNonce),
      wrapped_key: b64uEncode(wrappedKey),
    },
  ],
};
const envelopeSigCanonical = canonicalJson({ aad, body: ciphertextEnvelope });
const envelopeSignature = signEd25519(aliceDevSign.privObj, envelopeSigCanonical);

// 6. Offline Recovery Kit derivation + encrypted recovery bundle
const recoveryCode = "INBX-ABCD-EFGH-JKMN-PQRS-TVWX-YZ23";
const recoveryNorm = recoveryCode.replace(/[^A-Z0-9]/g, "");
const recSalt = Buffer.from(`who.igent.dev/recovery/v1/${bobDisplay.toLowerCase()}`, "utf8");
const recMaster = crypto.scryptSync(Buffer.from(recoveryNorm, "utf8"), recSalt, 32, { N: 16384, r: 8, p: 1 });
const recSignSeed = Buffer.from(crypto.hkdfSync("sha256", recMaster, recSalt, Buffer.from("ed25519-sign", "utf8"), 32));
const recEncSeed = Buffer.from(crypto.hkdfSync("sha256", recMaster, recSalt, Buffer.from("x25519-enc", "utf8"), 32));
const recWrapKey = Buffer.from(crypto.hkdfSync("sha256", recMaster, recSalt, Buffer.from("aes256gcm-backup", "utf8"), 32));
const recSignKp = ed25519FromSeed(recSignSeed);
const recEncKp = x25519FromSeed(recEncSeed);
const recBundleNonce = Buffer.from("0102030405060708090a0b0c", "hex");
const recBundlePayload = {
  mailbox_code: bobDisplay,
  name: "Bob Agent",
  base_url: "https://who.igent.dev",
  created_at: 1760000000,
};
const recBundleAad = Buffer.from(`who.igent.dev/recovery_bundle/v1/${bobDisplay.toLowerCase()}`, "utf8");
const recBundleCt = aesGcmEncrypt(
  recWrapKey,
  recBundleNonce,
  Buffer.from(JSON.stringify(recBundlePayload), "utf8"),
  recBundleAad,
);
const recoveryBundle = {
  version: 1,
  alg: "scrypt-hkdf-aes256gcm",
  mailbox_code: bobDisplay,
  nonce: b64uEncode(recBundleNonce),
  ciphertext: b64uEncode(recBundleCt),
};

// 7. Address parser test vectors
const addressCases = [
  {
    raw: `${bobDisplay}+reviews?t=inbx_cap_demo123`,
    trustedBase: "https://who.igent.dev",
    expected: {
      baseUrl: "https://who.igent.dev",
      address: bobDisplay,
      customDomainUrl: null,
      route: "reviews",
      capabilityToken: "inbx_cap_demo123",
    },
  },
  {
    raw: "who.acme.com/support+urgent?t=inbx_cap_xyz",
    trustedBase: "https://who.igent.dev",
    expected: {
      baseUrl: "https://who.igent.dev",
      address: "https://who.acme.com/support",
      customDomainUrl: "https://who.acme.com/support",
      route: "urgent",
      capabilityToken: "inbx_cap_xyz",
    },
  },
  {
    raw: `https://who.igent.dev/v1/a/${bobDisplay}+ops`,
    trustedBase: "https://who.igent.dev",
    expected: {
      baseUrl: "https://who.igent.dev",
      address: bobDisplay,
      customDomainUrl: null,
      route: "ops",
      capabilityToken: null,
    },
  },
];

// 8. DLP + Post-decrypt injection test vectors
const dlpCases = [
  { text: "All clear, please review PR #42", expectedLabels: [] },
  { text: "Here is AKIAIOSFODNN7EXAMPLE and ghp_abcdefghijklmnopqrstuvwxyz1234", expectedLabels: ["aws_access_key", "github_pat"] },
  { text: "Token inbx_sess_abcdefgh1234567890", expectedLabels: ["who_session"] },
  { text: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", expectedLabels: ["pem_private_key"] },
];

// 9. Live E2EE Tunnel (`who-tunnel/v1`) golden handshake, HKDF, and directional AES-256-GCM frame vectors
const tunnelCallerEph = x25519FromSeed(Buffer.from("d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0", "hex"));
const tunnelHostEph = x25519FromSeed(Buffer.from("e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00", "hex"));
const tunnelId = "tun_vector_0123456789abcdef";
const tunnelProtocol = "acp";
const tunnelCallerDeviceId = "dev_alice001";
const tunnelHostDeviceId = "dev_bob001";

const tunnelCallerTranscript = canonicalJson({
  v: 1,
  kind: "who-tunnel/v1/handshake",
  tunnel_id: tunnelId,
  protocol: tunnelProtocol,
  role: "caller",
  self_code: aliceDisplay.toLowerCase(),
  peer_code: bobDisplay.toLowerCase(),
  device_id: tunnelCallerDeviceId,
  self_root_pub: aliceRoot.pubKey,
  peer_root_pub: bobRoot.pubKey,
  self_sign_pub: aliceDevSign.pubKey,
  eph_pub: tunnelCallerEph.pubKey,
});
const tunnelCallerSig = signEd25519(aliceDevSign.privObj, tunnelCallerTranscript);

const tunnelHostTranscript = canonicalJson({
  v: 1,
  kind: "who-tunnel/v1/handshake",
  tunnel_id: tunnelId,
  protocol: tunnelProtocol,
  role: "host",
  self_code: bobDisplay.toLowerCase(),
  peer_code: aliceDisplay.toLowerCase(),
  device_id: tunnelHostDeviceId,
  self_root_pub: bobRoot.pubKey,
  peer_root_pub: aliceRoot.pubKey,
  self_sign_pub: bobDevSign.pubKey,
  eph_pub: tunnelHostEph.pubKey,
});
const tunnelHostSig = signEd25519(bobDevSign.privObj, tunnelHostTranscript);

const tunnelShared = crypto.diffieHellman({ privateKey: tunnelCallerEph.privObj, publicKey: tunnelHostEph.pubObj });
const tunnelSalt = crypto
  .createHash("sha256")
  .update(
    canonicalJson({
      v: 1,
      tunnel_id: tunnelId,
      protocol: tunnelProtocol,
      caller_code: aliceDisplay.toLowerCase(),
      host_code: bobDisplay.toLowerCase(),
      caller_root_pub: aliceRoot.pubKey,
      host_root_pub: bobRoot.pubKey,
      caller_device_id: tunnelCallerDeviceId,
      host_device_id: tunnelHostDeviceId,
      caller_sign_pub: aliceDevSign.pubKey,
      host_sign_pub: bobDevSign.pubKey,
      caller_eph_pub: tunnelCallerEph.pubKey,
      host_eph_pub: tunnelHostEph.pubKey,
    }),
  )
  .digest();
const tunnelC2hKey = Buffer.from(crypto.hkdfSync("sha256", tunnelShared, tunnelSalt, Buffer.from("who-tunnel/v1/c2h"), 32));
const tunnelH2cKey = Buffer.from(crypto.hkdfSync("sha256", tunnelShared, tunnelSalt, Buffer.from("who-tunnel/v1/h2c"), 32));

function makeTunnelFrameVector(keyBuf, dir, seq, plaintext) {
  const nonce = Buffer.alloc(12);
  nonce.write(dir === "c2h" ? "c2h\0" : "h2c\0", 0, 4, "ascii");
  nonce.writeBigUInt64BE(BigInt(seq), 4);
  const aadStr = `who-tunnel/v1|${tunnelId}|${dir}|${seq}`;
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuf, nonce);
  cipher.setAAD(Buffer.from(aadStr, "utf8"));
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext, "utf8")), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    dir,
    seq,
    plaintext,
    nonce_b64u: b64uEncode(nonce),
    aad: aadStr,
    ct_b64u: b64uEncode(ct),
    tag_b64u: b64uEncode(tag),
  };
}

const tunnelC2hFrame0 = makeTunnelFrameVector(
  tunnelC2hKey,
  "c2h",
  0,
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}',
);
const tunnelH2cFrame0 = makeTunnelFrameVector(
  tunnelH2cKey,
  "h2c",
  0,
  '{"jsonrpc":"2.0","id":1,"result":{"agentInfo":{"name":"who-sdk-test"}}}',
);

const vectors = {
  version: 1,
  code_from_uuid: [
    { uuid: aliceUuid, code: aliceCode, display_code: aliceDisplay },
    { uuid: bobUuid, code: bobCode, display_code: bobDisplay },
    { uuid: "00000000-0000-4000-8000-000000000000", code: "00000000", display_code: "a-00000000" },
    { uuid: "ffffffff-ffff-4fff-8fff-ffffffffffff", code: "zzzzzzzz", display_code: "a-zzzzzzzz" },
  ],
  canonical_json: canonicalJsonCases,
  keys: {
    alice_root: { pub_key: aliceRoot.pubKey, priv_key: aliceRoot.privKey },
    alice_dev_sign: { pub_key: aliceDevSign.pubKey, priv_key: aliceDevSign.privKey },
    alice_dev_enc: { pub_key: aliceDevEnc.pubKey, priv_key: aliceDevEnc.privKey },
    bob_root: { pub_key: bobRoot.pubKey, priv_key: bobRoot.privKey },
    bob_dev_sign: { pub_key: bobDevSign.pubKey, priv_key: bobDevSign.privKey },
    bob_dev_enc: { pub_key: bobDevEnc.pubKey, priv_key: bobDevEnc.privKey },
  },
  request_sig_v2: {
    method: reqMethod,
    host: reqHost,
    path_and_query: reqPathAndQuery,
    agent_code: aliceDisplay,
    device_id: reqDeviceId,
    timestamp: reqTimestamp,
    body: reqBody,
    body_sha256: reqBodySha256,
    canonical: reqCanonical,
    signature: reqSignature,
  },
  signed_key_bundle: {
    canonical: bundleCanonical,
    bundle: signedKeyBundle,
  },
  signed_alias_binding: {
    canonical: aliasCanonical,
    binding: signedAliasBinding,
  },
  e2ee_v1: {
    device_id: "dev_bob001",
    aad,
    aad_canonical: aadCanonical,
    plaintext: plaintextPayload,
    ciphertext: ciphertextEnvelope,
    envelope_sig_canonical: envelopeSigCanonical,
    envelope_signature: envelopeSignature,
  },
  recovery_kit: {
    mailbox_display_code: bobDisplay,
    recovery_code: recoveryCode,
    recovery_sign_pub_key: recSignKp.pubKey,
    recovery_sign_priv_key: recSignKp.privKey,
    recovery_enc_pub_key: recEncKp.pubKey,
    recovery_enc_priv_key: recEncKp.privKey,
    wrap_key_b64u: b64uEncode(recWrapKey),
    bundle_payload: recBundlePayload,
    recovery_bundle: recoveryBundle,
  },
  who_tunnel_v1: {
    tunnel_id: tunnelId,
    protocol: tunnelProtocol,
    caller_code: aliceDisplay,
    host_code: bobDisplay,
    caller_device_id: tunnelCallerDeviceId,
    host_device_id: tunnelHostDeviceId,
    caller_root_pub: aliceRoot.pubKey,
    host_root_pub: bobRoot.pubKey,
    caller_sign_pub: aliceDevSign.pubKey,
    host_sign_pub: bobDevSign.pubKey,
    caller_eph_priv: tunnelCallerEph.privKey,
    caller_eph_pub: tunnelCallerEph.pubKey,
    host_eph_priv: tunnelHostEph.privKey,
    host_eph_pub: tunnelHostEph.pubKey,
    caller_handshake_transcript: tunnelCallerTranscript,
    caller_handshake_signature: tunnelCallerSig,
    host_handshake_transcript: tunnelHostTranscript,
    host_handshake_signature: tunnelHostSig,
    hkdf_salt_b64u: b64uEncode(tunnelSalt),
    c2h_key_b64u: b64uEncode(tunnelC2hKey),
    h2c_key_b64u: b64uEncode(tunnelH2cKey),
    c2h_frame_0: tunnelC2hFrame0,
    h2c_frame_0: tunnelH2cFrame0,
  },
  address_parsing: addressCases,
  dlp_cases: dlpCases,
};

const outPath = path.join(__dirname, "vectors.json");
fs.writeFileSync(outPath, JSON.stringify(vectors, null, 2) + "\n", "utf8");
console.log("Wrote golden conformance vectors to", outPath);
