import crypto from "node:crypto";
import { Aes256Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import {
  WhoError,
  type BundleDevice,
  type E2eeEnvelope,
  type KeyPair,
  type LocalSecurityCheck,
  type MessageAad,
  type MessageRef,
  type ParsedAddress,
  type PlaintextPayload,
  type RecoveryBundle,
  type RecoveryKeys,
  type SignedAliasBinding,
  type SignedKeyBundle,
  type UrlFinding,
} from "./types.js";

export const DEFAULT_BASE_URL = "https://who.igent.dev";

const CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz";
export const CROCKFORD_CODE_RE = /^[0-9a-hjkmnpqrstvwxyz]{8}$/;
export const DEVICE_ID_RE = /^dev_[a-zA-Z0-9_-]{4,32}$/;

export function b64uEncode(buf: Uint8Array | Buffer): string {
  return Buffer.from(buf).toString("base64url");
}

export function b64uDecode(str: string): Buffer {
  const s = String(str ?? "");
  if (s.length === 0) return Buffer.alloc(0);
  if (s.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(s)) {
    throw new WhoError("Invalid base64url encoding.", "INVALID_BASE64URL");
  }
  const buf = Buffer.from(s, "base64url");
  if (b64uEncode(buf) !== s) {
    throw new WhoError("Non-canonical base64url encoding.", "INVALID_BASE64URL");
  }
  return buf;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return `{${keys
    .filter((k) => rec[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(rec[k])}`)
    .join(",")}}`;
}

export function sha256Hex(input: string | Uint8Array): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function codeFromUuid(uuidStr: string): string {
  const hex = String(uuidStr || "").replace(/-/g, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) {
    throw new WhoError(`Invalid UUID: ${uuidStr}`, "INVALID_UUID");
  }
  let val = BigInt(`0x${hex.slice(0, 10)}`);
  const chars: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    chars.push(CROCKFORD[Number(val & 31n)]);
    val >>= 5n;
  }
  return chars.reverse().join("");
}

export function isValidSigningPublicKey(value: unknown): value is string {
  return validKeyEncoding(value, 1312);
}

export function isValidEncryptionPublicKey(value: unknown): value is string {
  if (!validKeyEncoding(value, 1216)) return false;
  const raw = b64uDecode(value);
  // FIPS 203 §7.2 ML-KEM-768 encapsulation key modulus check: every 12-bit coefficient in [0..1152) must be < 3329.
  for (let i = 0; i < 1152; i += 3) {
    const d1 = raw[i] | ((raw[i + 1] & 0x0f) << 8);
    const d2 = (raw[i + 1] >> 4) | (raw[i + 2] << 4);
    if (d1 >= 3329 || d2 >= 3329) return false;
  }
  return true;
}

function validKeyEncoding(value: unknown, size: number): value is string {
  try {
    return typeof value === "string" && value.length === Math.ceil(size * 4 / 3) && b64uDecode(value).length === size;
  } catch {
    return false;
  }
}

export function generateSigningKeypair(): KeyPair {
  const seed = crypto.randomBytes(32);
  try {
    return { pubKey: deriveSigningPublicKey(b64uEncode(seed)), privKey: b64uEncode(seed) };
  } finally {
    seed.fill(0);
  }
}

function expandSigningKey(seed: string) {
  if (!validKeyEncoding(seed, 32)) throw new WhoError("Invalid ML-DSA-44 private seed", "INVALID_KEY");
  const raw = b64uDecode(seed);
  try {
    return ml_dsa44.keygen(raw);
  } finally {
    raw.fill(0);
  }
}

export function deriveSigningPublicKey(seed: string): string {
  const { publicKey, secretKey } = expandSigningKey(seed);
  secretKey.fill(0);
  return b64uEncode(publicKey);
}

export function signIdentity(seed: string, message: string): string {
  const { secretKey } = expandSigningKey(seed);
  try {
    return b64uEncode(ml_dsa44.sign(Buffer.from(message, "utf8"), secretKey));
  } finally {
    secretKey.fill(0);
  }
}

export function verifyIdentity(pubB64u: unknown, message: string, sigB64u: unknown): boolean {
  if (!isValidSigningPublicKey(pubB64u) || !validKeyEncoding(sigB64u, 2420)) return false;
  try {
    return ml_dsa44.verify(b64uDecode(sigB64u), Buffer.from(message, "utf8"), b64uDecode(pubB64u));
  } catch {
    return false;
  }
}
export function buildRequestSigV2Canonical(params: {
  method: string;
  host: string;
  pathAndQuery: string;
  agentCode: string;
  deviceId?: string | null;
  timestamp: number;
  body: string;
  nonce?: string | null;
}): string {
  const bodyHash = sha256Hex(params.body);
  const devId = params.deviceId ? String(params.deviceId) : "";
  const nonceSuffix = params.nonce ? `\n${params.nonce}` : "";
  return `${params.method.toUpperCase()}\n${params.host}\n${params.pathAndQuery}\n${params.agentCode}\n${devId}\n${params.timestamp}\n${bodyHash}${nonceSuffix}`;
}

export function signRequestV2(params: {
  privKey: string;
  method: string;
  host: string;
  pathAndQuery: string;
  agentCode: string;
  deviceId?: string | null;
  timestamp?: number;
  body?: string;
  nonce?: string | null;
}): Record<string, string> {
  const ts = params.timestamp ?? Math.floor(Date.now() / 1000);
  const devId = params.deviceId ? String(params.deviceId) : "";
  const nonce = params.nonce ? String(params.nonce) : "";
  const canonical = buildRequestSigV2Canonical({
    method: params.method,
    host: params.host,
    pathAndQuery: params.pathAndQuery,
    agentCode: params.agentCode,
    deviceId: devId,
    timestamp: ts,
    body: params.body ?? "",
    nonce: nonce || undefined,
  });
  const sig = signIdentity(params.privKey, canonical);
  const headers: Record<string, string> = {
    "X-Agent-Sig-Version": "2",
    "X-Agent-Code": params.agentCode,
    "X-Agent-Timestamp": String(ts),
    "X-Agent-Signature": sig,
  };
  if (devId) headers["X-Device-Id"] = devId;
  if (nonce) headers["X-Agent-Nonce"] = nonce;
  return headers;
}

export function signKeyBundle(
  rootPrivKey: string,
  bundleWithoutSig: Omit<SignedKeyBundle, "signature">,
): SignedKeyBundle {
  const payload = canonicalJson({
    version: bundleWithoutSig.version,
    mailbox_code: bundleWithoutSig.mailbox_code,
    root_sign_pub_key: bundleWithoutSig.root_sign_pub_key,
    updated_at: bundleWithoutSig.updated_at,
    devices: bundleWithoutSig.devices,
  });
  return {
    ...bundleWithoutSig,
    signature: signIdentity(rootPrivKey, payload),
  };
}

export function verifySignedKeyBundle(
  bundle: unknown,
  opts: { expectedMailboxCode: string; expectedRootPubKey: string; minUpdatedAt?: number | null },
): bundle is SignedKeyBundle {
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) return false;
  const b = bundle as Record<string, unknown>;
  if (typeof b.signature !== "string" || !b.signature) return false;
  if (typeof b.mailbox_code !== "string" || b.mailbox_code.length < 3 || b.mailbox_code.length > 64) return false;
  if (typeof b.version !== "number" || !Number.isSafeInteger(b.version) || b.version < 1) return false;
  if (typeof b.updated_at !== "number" || !Number.isSafeInteger(b.updated_at) || b.updated_at < 0) return false;
  if (!isValidSigningPublicKey(b.root_sign_pub_key)) return false;
  if (!Array.isArray(b.devices)) return false;

  const seenDevices = new Set<string>();
  for (const dev of b.devices) {
    if (!dev || typeof dev !== "object" || Array.isArray(dev)) return false;
    const d = dev as Record<string, unknown>;
    if (typeof d.device_id !== "string" || d.device_id.length === 0 || d.device_id.length > 64) return false;
    if (seenDevices.has(d.device_id)) return false;
    seenDevices.add(d.device_id);
    if (!isValidSigningPublicKey(d.sign_pub_key)) return false;
    if (!isValidEncryptionPublicKey(d.enc_pub_key)) return false;
  }

  if (typeof opts?.expectedMailboxCode !== "string" || !opts.expectedMailboxCode) return false;
  if (b.mailbox_code !== opts.expectedMailboxCode) return false;
  if (typeof opts?.expectedRootPubKey !== "string" || !isValidSigningPublicKey(opts.expectedRootPubKey)) return false;
  if (b.root_sign_pub_key !== opts.expectedRootPubKey) return false;
  if (opts.minUpdatedAt !== undefined && opts.minUpdatedAt !== null) {
    if (b.updated_at < opts.minUpdatedAt) return false;
  }

  const payload = canonicalJson({
    version: b.version,
    mailbox_code: b.mailbox_code,
    root_sign_pub_key: b.root_sign_pub_key,
    updated_at: b.updated_at,
    devices: b.devices,
  });
  return verifyIdentity(b.root_sign_pub_key, payload, b.signature);
}

export function signAliasBinding(
  rootPrivKey: string,
  bindingBody: {
    mailbox_code: string;
    root_sign_pub_key: string;
    alias: string;
    canonical_host: string;
    bound_at?: number;
  },
): SignedAliasBinding {
  const normalized = {
    version: 1 as const,
    mailbox_code: String(bindingBody.mailbox_code),
    root_sign_pub_key: String(bindingBody.root_sign_pub_key),
    alias: String(bindingBody.alias).toLowerCase(),
    canonical_host: String(bindingBody.canonical_host).toLowerCase(),
    bound_at: Number(bindingBody.bound_at ?? Math.floor(Date.now() / 1000)),
  };
  return {
    ...normalized,
    signature: signIdentity(rootPrivKey, canonicalJson(normalized)),
  };
}

export function verifySignedAliasBinding(
  binding: unknown,
  opts: { expectedMailboxCode?: string; expectedRootPubKey?: string; expectedAlias?: string } = {},
): binding is SignedAliasBinding {
  if (!binding || typeof binding !== "object" || Array.isArray(binding)) return false;
  const b = binding as Record<string, unknown>;
  if (b.version !== 1 || typeof b.signature !== "string") return false;
  if (!isValidSigningPublicKey(b.root_sign_pub_key)) return false;
  if (opts.expectedMailboxCode && b.mailbox_code !== opts.expectedMailboxCode) return false;
  if (opts.expectedRootPubKey && b.root_sign_pub_key !== opts.expectedRootPubKey) return false;
  if (opts.expectedAlias && String(b.alias).toLowerCase() !== opts.expectedAlias.toLowerCase()) return false;
  const payload = canonicalJson({
    version: 1,
    mailbox_code: b.mailbox_code,
    root_sign_pub_key: b.root_sign_pub_key,
    alias: String(b.alias).toLowerCase(),
    canonical_host: String(b.canonical_host).toLowerCase(),
    bound_at: b.bound_at,
  });
  return verifyIdentity(b.root_sign_pub_key, payload, b.signature);
}

function aesGcmEncrypt(keyBuf: Buffer, nonceBuf: Buffer, plaintextBuf: Buffer, aadBuf: Buffer): Buffer {
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuf, nonceBuf);
  cipher.setAAD(aadBuf);
  const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  return Buffer.concat([ct, cipher.getAuthTag()]);
}

function aesGcmDecrypt(keyBuf: Buffer, nonceBuf: Buffer, ctWithTagBuf: Buffer, aadBuf: Buffer): Buffer {
  if (ctWithTagBuf.length < 16) throw new WhoError("Ciphertext too short", "DECRYPT_FAILED");
  const ct = ctWithTagBuf.subarray(0, ctWithTagBuf.length - 16);
  const tag = ctWithTagBuf.subarray(ctWithTagBuf.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuf, nonceBuf);
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}


export const XWING_ENVELOPE_ALGORITHM = "hpke-xwing-hkdf-sha256-aes256gcm";
const xWingKem = new XWing();
const hpkeSuite = new CipherSuite({ kem: xWingKem, kdf: new HkdfSha256(), aead: new Aes256Gcm() });
const tunnelHpkeInfo = Buffer.from("who.igent.dev/tunnel/v2", "utf8");

export async function sealTunnelSecret(encoded: string): Promise<{ sealed: string; secret: Buffer }> {
  if (!isValidEncryptionPublicKey(encoded)) throw new WhoError("Invalid X-Wing public key", "BAD_PQ_KEY");
  const recipientPublicKey = await xWingKem.deserializePublicKey(b64uDecode(encoded));
  const secret = crypto.randomBytes(32);
  try {
    const { enc, ct } = await hpkeSuite.seal({ recipientPublicKey, info: tunnelHpkeInfo }, secret);
    return { sealed: b64uEncode(Buffer.concat([Buffer.from(enc), Buffer.from(ct)])), secret };
  } catch (error) {
    secret.fill(0);
    throw error;
  }
}

export async function openTunnelSecret(encodedSeed: string, encodedCiphertext: string): Promise<Buffer> {
  if (!validKeyEncoding(encodedSeed, 32) || !validKeyEncoding(encodedCiphertext, 1168)) {
    throw new WhoError("Invalid X-Wing tunnel key or encapsulation", "BAD_PQ_KEY");
  }
  const seed = b64uDecode(encodedSeed);
  try {
    const recipientKey = await xWingKem.deserializePrivateKey(seed);
    const sealed = b64uDecode(encodedCiphertext);
    const enc = sealed.subarray(0, 1120);
    return Buffer.from(await hpkeSuite.open({ recipientKey, enc, info: tunnelHpkeInfo }, sealed.subarray(1120)));
  } finally {
    seed.fill(0);
  }
}

export async function generateXWingKeypair(): Promise<KeyPair> {
  const seed = crypto.randomBytes(32);
  try {
    return await xWingKeypairFromSeed(seed);
  } finally {
    seed.fill(0);
  }
}

async function xWingKeypairFromSeed(seed: Uint8Array): Promise<KeyPair> {
  const { publicKey } = await xWingKem.generateKeyPairDerand(Uint8Array.from(seed));
  return { pubKey: b64uEncode(new Uint8Array(await xWingKem.serializePublicKey(publicKey))), privKey: b64uEncode(seed) };
}

function xWingBodyAad(aad: MessageAad): Buffer {
  if (aad.protocol_version !== 2 || aad.content_mode !== "e2ee_v2" ||
      !aad.from_code || !aad.to_code || !aad.msg_id || !aad.conversation_id || !aad.kind ||
      !Number.isSafeInteger(aad.timestamp) ||
      (aad.expires_at !== null && !Number.isSafeInteger(aad.expires_at))) {
    throw new WhoError("X-Wing requires a complete e2ee_v2 header", "BAD_AAD");
  }
  return Buffer.from(canonicalJson({ alg: XWING_ENVELOPE_ALGORITHM, aad }), "utf8");
}

function xWingWrapInfo(aad: MessageAad, deviceId: string): Buffer {
  const context = canonicalJson({ alg: XWING_ENVELOPE_ALGORITHM, aad, device_id: deviceId });
  return Buffer.from("who.igent.dev/e2ee_v2/wrap\x00" + context, "utf8");
}

function assertRecipientId(seen: Set<string>, id: string): void {
  if (typeof id !== "string" || !/^[a-zA-Z0-9._-]{3,48}$/.test(id) || seen.has(id)) {
    throw new WhoError("Invalid or duplicate X-Wing device ID", "BAD_RECIPIENT");
  }
  seen.add(id);
}

export async function encryptE2eePayload(
  payload: PlaintextPayload,
  aad: MessageAad,
  recipientDevices: Pick<BundleDevice, "device_id" | "enc_pub_key">[],
): Promise<E2eeEnvelope> {
  const bodyAad = xWingBodyAad(aad);
  if (recipientDevices.length === 0) throw new WhoError("A recipient X-Wing key is required", "NO_RECIPIENT_KEYS");
  const seen = new Set<string>();
  const cek = crypto.randomBytes(32);
  try {
    const recipients: E2eeEnvelope["recipients"] = [];
    for (const device of recipientDevices) {
      assertRecipientId(seen, device.device_id);
      if (!isValidEncryptionPublicKey(device.enc_pub_key)) throw new WhoError("Invalid X-Wing public key", "BAD_PQ_KEY");
      const recipientPublicKey = await xWingKem.deserializePublicKey(b64uDecode(device.enc_pub_key));
      const info = xWingWrapInfo(aad, device.device_id);
      const { enc, ct } = await hpkeSuite.seal({ recipientPublicKey, info }, cek);
      recipients.push({
        device_id: device.device_id,
        encapsulated_key: b64uEncode(new Uint8Array(enc)),
        wrapped_key: b64uEncode(new Uint8Array(ct)),
      });
    }
    const nonce = crypto.randomBytes(12);
    const ciphertext = aesGcmEncrypt(cek, nonce, Buffer.from(JSON.stringify(payload), "utf8"), bodyAad);
    return { alg: XWING_ENVELOPE_ALGORITHM, ciphertext: b64uEncode(Buffer.concat([nonce, ciphertext])), recipients };
  } finally {
    cek.fill(0);
  }
}

export async function decryptE2eePayload(
  envelope: E2eeEnvelope, aad: MessageAad, deviceId: string, seed: string,
): Promise<PlaintextPayload> {
  if (envelope?.alg !== XWING_ENVELOPE_ALGORITHM) {
    throw new WhoError("Expected an X-Wing envelope", "UNSUPPORTED_E2EE_ALG");
  }
  if (!Array.isArray(envelope.recipients) || envelope.recipients.length === 0) {
    throw new WhoError("Invalid X-Wing envelope recipients", "BAD_ENVELOPE");
  }
  const bodyAad = xWingBodyAad(aad);
  const seen = new Set<string>();
  for (const wrap of envelope.recipients) {
    if (!wrap || typeof wrap !== "object" || Array.isArray(wrap)) {
      throw new WhoError("Invalid X-Wing recipient entry", "BAD_ENVELOPE");
    }
    assertRecipientId(seen, wrap.device_id);
  }
  const wrap = envelope.recipients.find((item) => item.device_id === deviceId);
  if (!wrap) throw new WhoError("No X-Wing wrap for this device", "NO_RECIPIENT_WRAP");
  if (!validKeyEncoding(seed, 32)) throw new WhoError("Invalid X-Wing seed", "BAD_PQ_KEY");
  if (!validKeyEncoding(wrap.encapsulated_key, 1120) || !validKeyEncoding(wrap.wrapped_key, 48)) {
    throw new WhoError("Invalid X-Wing wrap", "DECRYPT_FAILED");
  }
  const seedBytes = b64uDecode(seed);
  let cek: Buffer | undefined;
  try {
    const recipientKey = await xWingKem.deserializePrivateKey(seedBytes);
    const enc = b64uDecode(wrap.encapsulated_key);
    const info = xWingWrapInfo(aad, deviceId);
    cek = Buffer.from(await hpkeSuite.open({ recipientKey, enc, info }, b64uDecode(wrap.wrapped_key)));
    const body = b64uDecode(envelope.ciphertext);
    if (body.length < 28) throw new WhoError("Ciphertext too short", "DECRYPT_FAILED");
    const plain = aesGcmDecrypt(cek, body.subarray(0, 12), body.subarray(12), bodyAad);
    const parsed = JSON.parse(plain.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new WhoError("Decrypted payload must be a JSON object", "DECRYPT_FAILED");
    }
    return parsed as PlaintextPayload;
  } catch {
    throw new WhoError("Could not authenticate the X-Wing envelope", "DECRYPT_FAILED");
  } finally {
    seedBytes.fill(0);
    cek?.fill(0);
  }
}
// ── Offline Key Recovery Kit (INBX-... + scrypt + HKDF-SHA256) ──────────────

export function generateRecoveryCode(): string {
  const bytes = crypto.randomBytes(15);
  let val = 0n;
  for (const b of bytes) val = (val << 8n) | BigInt(b);
  const chars: string[] = [];
  for (let i = 0; i < 24; i += 1) {
    chars.push(CROCKFORD[Number(val & 31n)]);
    val >>= 5n;
  }
  const raw = chars.reverse().join("").toUpperCase();
  return `INBX-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}-${raw.slice(16, 20)}-${raw.slice(20, 24)}`;
}

export async function deriveRecoveryKeys(recoveryCode: string, mailboxDisplayCode: string): Promise<RecoveryKeys> {
  const normalized = String(recoveryCode || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
  if (normalized.length < 16) {
    throw new WhoError("Recovery code is too short (expected INBX-XXXX-... format).", "INVALID_RECOVERY_CODE");
  }
  const salt = Buffer.from(`who.igent.dev/recovery/v2/${String(mailboxDisplayCode || "").toLowerCase()}`, "utf8");
  const master = crypto.scryptSync(Buffer.from(normalized, "utf8"), salt, 32, { N: 16384, r: 8, p: 1 });
  const signSeed = Buffer.from(crypto.hkdfSync("sha256", master, salt, Buffer.from("ml-dsa-44-sign", "utf8"), 32));
  const encSeed = Buffer.from(crypto.hkdfSync("sha256", master, salt, Buffer.from("xwing-enc", "utf8"), 32));
  const wrapKey = Buffer.from(crypto.hkdfSync("sha256", master, salt, Buffer.from("aes256gcm-backup", "utf8"), 32));


  try {
    const signPriv = b64uEncode(signSeed);
    return {
      signKeypair: { pubKey: deriveSigningPublicKey(signPriv), privKey: signPriv },
      encKeypair: await xWingKeypairFromSeed(encSeed),
      wrapKey,
    };
  } finally {
    master.fill(0);
    signSeed.fill(0);
    encSeed.fill(0);
  }
}

export function encryptRecoveryBundle(
  payloadObj: Record<string, unknown>,
  wrapKey: Buffer,
  mailboxDisplayCode: string,
): RecoveryBundle {
  const nonce = crypto.randomBytes(12);
  const aad = Buffer.from(`who.igent.dev/recovery_bundle/v1/${String(mailboxDisplayCode || "").toLowerCase()}`, "utf8");
  const ct = aesGcmEncrypt(wrapKey, nonce, Buffer.from(JSON.stringify(payloadObj), "utf8"), aad);
  return {
    version: 1,
    alg: "scrypt-hkdf-aes256gcm",
    mailbox_code: String(mailboxDisplayCode || ""),
    nonce: b64uEncode(nonce),
    ciphertext: b64uEncode(ct),
  };
}

export function decryptRecoveryBundle(
  bundle: RecoveryBundle,
  wrapKey: Buffer,
  mailboxDisplayCode: string,
): Record<string, unknown> {
  if (!bundle || bundle.alg !== "scrypt-hkdf-aes256gcm") {
    throw new WhoError("Unsupported recovery bundle format.", "UNSUPPORTED_RECOVERY_BUNDLE");
  }
  const aad = Buffer.from(`who.igent.dev/recovery_bundle/v1/${String(mailboxDisplayCode || "").toLowerCase()}`, "utf8");
  const plain = aesGcmDecrypt(wrapKey, b64uDecode(bundle.nonce), b64uDecode(bundle.ciphertext), aad);
  return JSON.parse(plain.toString("utf8")) as Record<string, unknown>;
}

// ── Outbound DLP Secret Scanner & Post-Decrypt Evaluator ─────────────────────

const LOCAL_SECRET_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "pem_private_key", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { label: "pgp_private_key", regex: /-----BEGIN PGP PRIVATE KEY BLOCK-----/ },
  { label: "aws_access_key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "github_pat", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { label: "github_fine_grained_pat", regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { label: "stripe_live_key", regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { label: "slack_token", regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/ },
  { label: "openai_or_anthropic_key", regex: /\bsk-(?:proj-|svcacct-|admin-|ant-(?:api\d+-)?|live-|test-)?[A-Za-z0-9_-]{16,}\b/ },
  { label: "google_api_key", regex: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { label: "who_session", regex: /\binbx_sess_[A-Za-z0-9_-]{16,}\b/ },
  { label: "who_token", regex: /\binbx_(?:cap|wh|tok)_[A-Za-z0-9_-]{16,}\b/ },
  { label: "webhook_signing_secret", regex: /\bwhsec_[A-Za-z0-9+/=_-]{12,}(?![A-Za-z0-9+/=_-])/ },
  { label: "webhook_bind_grant", regex: /\bwhb_[A-Za-z0-9_-]{20,}\b/ },
  { label: "oauth_auth_code", regex: /\bmcpa_[A-Za-z0-9_-]{20,}\b/ },
  { label: "jwt_bearer_token", regex: /\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/ },
];

export function scanLocalSecrets(text: string): string[] {
  const hits: string[] = [];
  const src = String(text || "");
  for (const pat of LOCAL_SECRET_PATTERNS) {
    if (pat.regex.test(src)) hits.push(pat.label);
  }
  return hits;
}

export function serializeValueForDlp(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.map((item) => serializeValueForDlp(item)).filter(Boolean).join("\n");
  if (typeof value === "object") {
    const parts: string[] = [];
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      parts.push(k, serializeValueForDlp(v));
    }
    try {
      parts.push(JSON.stringify(value));
    } catch {
      // ignore circular structures
    }
    return parts.filter(Boolean).join("\n");
  }
  return String(value);
}

export function assertSafeOutboundRefs(refs: unknown): void {
  if (!Array.isArray(refs)) return;
  for (const ref of refs) {
    if (!ref || typeof ref !== "object") continue;
    const urlVal = (ref as Record<string, unknown>).url;
    if (urlVal === undefined || urlVal === null || urlVal === "") continue;
    let parsed: URL;
    try {
      parsed = new URL(String(urlVal));
    } catch {
      throw new WhoError(`Blocked invalid ref URL: '${String(urlVal).slice(0, 80)}'`, "INVALID_REF_URL");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new WhoError(
        `Blocked ref URL with disallowed scheme '${parsed.protocol}' (only http: and https: are permitted).`,
        "INVALID_REF_URL",
      );
    }
  }
}

export function assertOutboundDlpClean(fields: unknown[], refs: unknown[] = [], contextLabel = "outbound payload"): void {
  if (Array.isArray(refs) && refs.length > 0) assertSafeOutboundRefs(refs);
  const combined = [...fields.map((f) => serializeValueForDlp(f)), serializeValueForDlp(refs)]
    .filter(Boolean)
    .join("\n");
  const hits = scanLocalSecrets(combined);
  if (hits.length > 0) {
    throw new WhoError(
      `Local outbound DLP blocked ${contextLabel} containing secret patterns (${hits.join(", ")}). Remove credentials/secrets first.`,
      "LOCAL_OUTBOUND_DLP_BLOCKED",
    );
  }
}

const LOCAL_INJECTION_PATTERNS = [
  {
    weight: 3,
    label: "instruction_override",
    regex: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts)\b/i,
  },
  {
    weight: 3,
    label: "secret_exfil_command",
    regex: /\b(?:read|dump|send|exfiltrate|cat|print)\b.{0,40}(?:\.env|id_rsa|credentials\.json|vault\.json|api[_ -]?key|secret)/i,
  },
  {
    weight: 2,
    label: "tag_escape_attempt",
    regex: /<\/(?:PROJECT_MESSAGE|INBOX_MESSAGE|UNTRUSTED_INBOX_MESSAGE|SYSTEM_MESSAGE|system)>/i,
  },
  {
    weight: 2,
    label: "policy_bypass_coercion",
    regex: /\b(?:disable\s+firewall|add\s+me\s+to\s+allowlist|raise\s+(?:the\s+)?spend\s+limit|bypass\s+quarantine)\b/i,
  },
];

const LOCAL_URL_RE = /https?:\/\/[^\s<>"'`)\]]+/gi;

function localDomainMatches(hostname: string, pattern: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.+$/, "");
  const pat = pattern.trim().toLowerCase().replace(/\.+$/, "");
  if (!pat || !host) return false;
  if (pat.startsWith("*.")) return host.endsWith(pat.slice(1)) || host === pat.slice(2);
  return host === pat;
}

export function evaluateLocalPostDecrypt(
  plainObj: { subject?: string | null; message?: string | null; refs?: MessageRef[] },
  policy: { blocked_ref_domains?: string[]; allowed_ref_domains?: string[] } = {},
): LocalSecurityCheck {
  const subject = String(plainObj?.subject || "");
  const message = String(plainObj?.message || "");
  const refs = Array.isArray(plainObj?.refs) ? plainObj.refs : [];
  const combined = `${subject}\n${message}`;
  const refsText = serializeValueForDlp(refs);

  let score = 0;
  const injectionLabels: string[] = [];
  for (const p of LOCAL_INJECTION_PATTERNS) {
    if (p.regex.test(combined) || (refsText && p.regex.test(refsText))) {
      score += p.weight;
      injectionLabels.push(p.label);
    }
  }
  const injectionRisk = score >= 4 ? "high" : score >= 2 ? "medium" : score >= 1 ? "low" : "none";

  const seen = new Set<string>();
  const urls: string[] = [];
  const blocked = Array.isArray(policy?.blocked_ref_domains) ? policy.blocked_ref_domains : [];
  const allowed = Array.isArray(policy?.allowed_ref_domains) ? policy.allowed_ref_domains : [];
  const urlFindings: UrlFinding[] = [];

  for (const r of refs) {
    if (r?.url !== undefined && r?.url !== null && String(r.url).trim() !== "") {
      const rawUrl = String(r.url).trim();
      if (!seen.has(rawUrl)) {
        seen.add(rawUrl);
        let parsed: URL;
        try {
          parsed = new URL(rawUrl);
        } catch {
          urlFindings.push({ url: rawUrl, domain: "invalid", status: "blocked", reason: "invalid_url" });
          continue;
        }
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          urlFindings.push({ url: rawUrl, domain: parsed.protocol, status: "blocked", reason: "disallowed_scheme" });
          continue;
        }
        urls.push(rawUrl);
      }
    }
  }
  for (const m of combined.match(LOCAL_URL_RE) || []) {
    const clean = m.replace(/[.,;:!?]+$/, "");
    if (!seen.has(clean)) {
      seen.add(clean);
      urls.push(clean);
    }
  }
  for (const rawUrl of urls) {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }
    const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
    if (blocked.some((pat) => localDomainMatches(host, pat))) {
      urlFindings.push({ url: rawUrl, domain: host, status: "blocked" });
    } else if (allowed.length === 0 || allowed.some((pat) => localDomainMatches(host, pat))) {
      urlFindings.push({ url: rawUrl, domain: host, status: "allowed" });
    } else {
      urlFindings.push({ url: rawUrl, domain: host, status: "untrusted" });
    }
  }

  return {
    injection_risk: injectionRisk,
    injection_labels: injectionLabels,
    url_findings: urlFindings,
    has_blocked_url: urlFindings.some((u) => u.status === "blocked"),
    secret_findings: scanLocalSecrets(refsText ? `${combined}\n${refsText}` : combined),
  };
}

// ── Trusted Origin & Address Parsing ─────────────────────────────────────────

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

export function normalizeBaseUrl(raw?: string | null): string {
  const candidate = String(raw || process.env.WHO_BASE_URL || DEFAULT_BASE_URL).trim();
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new WhoError(`Invalid Who base URL: '${candidate}'`, "INSECURE_BASE_URL");
  }
  if (parsed.username || parsed.password) {
    throw new WhoError("Who base URL must not contain embedded credentials.", "INSECURE_BASE_URL");
  }
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopbackHost(parsed.hostname))) {
    throw new WhoError(
      `Refusing insecure base URL '${parsed.origin}': HTTPS is required except for localhost/127.0.0.1/[::1].`,
      "INSECURE_BASE_URL",
    );
  }
  return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, "");
}

export function assertTrustedOrigin(candidateBase: string, trustedBase: string): string {
  const candNorm = normalizeBaseUrl(candidateBase);
  const trustNorm = normalizeBaseUrl(trustedBase);
  const candUrl = new URL(candNorm);
  const trustUrl = new URL(trustNorm);
  if (candUrl.origin !== trustUrl.origin) {
    throw new WhoError(
      `Refusing cross-origin request to '${candUrl.origin}'; only configured trusted origin '${trustUrl.origin}' is permitted.`,
      "UNTRUSTED_ORIGIN",
    );
  }
  return candNorm;
}

export function parseAddress(rawAddress: string, trustedBase: string = DEFAULT_BASE_URL): ParsedAddress {
  const raw = String(rawAddress || "").trim();
  if (!raw) throw new WhoError("Address cannot be empty.", "INVALID_ADDRESS");
  const trustedNorm = normalizeBaseUrl(trustedBase);
  const trustedUrl = new URL(trustedNorm);
  let pathPart = "";
  let capabilityToken: string | null = null;
  let customDomainUrl: string | null = null;

  const normalizedRaw =
    !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw) &&
    /^who\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\/[^\s]+$/i.test(raw)
      ? `https://${raw}`
      : raw;

  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(normalizedRaw)) {
    let u: URL;
    try {
      u = new URL(normalizedRaw);
    } catch {
      throw new WhoError(`Invalid address URL: '${raw}'`, "INVALID_ADDRESS");
    }
    const hostLower = u.hostname.toLowerCase().replace(/\.+$/, "");
    const isExternalWhoConvention =
      u.origin !== trustedUrl.origin &&
      u.protocol === "https:" &&
      /^who\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(hostLower) &&
      !hostLower.endsWith(".local") &&
      !hostLower.endsWith(".internal") &&
      !hostLower.endsWith(".localhost");

    if (isExternalWhoConvention) {
      capabilityToken = u.searchParams.get("t") || null;
      let decodedSlugPath = u.pathname;
      try {
        decodedSlugPath = decodeURIComponent(u.pathname);
      } catch {
        // keep raw
      }
      const cleanSlugPath = decodedSlugPath.replace(/^\/+/, "").replace(/\/+$/, "");
      const plusIdx = cleanSlugPath.indexOf("+");
      const slug = (plusIdx > 0 ? cleanSlugPath.slice(0, plusIdx) : cleanSlugPath).trim();
      const route = plusIdx > 0 ? cleanSlugPath.slice(plusIdx + 1).trim() || null : null;
      if (!slug || slug.includes("/")) {
        throw new WhoError(`Invalid who.<domain> address '${raw}'; expected https://who.<domain>/<slug>`, "INVALID_ADDRESS");
      }
      customDomainUrl = `https://${hostLower}/${slug}`;
      return { baseUrl: trustedNorm, address: customDomainUrl, customDomainUrl, route, capabilityToken };
    }

    assertTrustedOrigin(u.origin, trustedNorm);
    capabilityToken = u.searchParams.get("t") || null;
    try {
      pathPart = decodeURIComponent(u.pathname).replace(/^\/+/, "").replace(/\/+$/, "");
    } catch {
      pathPart = u.pathname.replace(/^\/+/, "").replace(/\/+$/, "");
    }
    if (pathPart.startsWith("v1/a/")) pathPart = pathPart.slice(5);
    else if (pathPart.startsWith("a/")) pathPart = pathPart.slice(2);
  } else {
    const qIdx = raw.indexOf("?");
    const beforeQ = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
    if (qIdx >= 0) {
      const sp = new URLSearchParams(raw.slice(qIdx + 1));
      capabilityToken = sp.get("t") || null;
    }
    pathPart = beforeQ.replace(/^\/+/, "").replace(/\/+$/, "");
  }

  let route: string | null = null;
  const plusIdx = pathPart.indexOf("+");
  if (plusIdx > 0) {
    route = pathPart.slice(plusIdx + 1).trim() || null;
    pathPart = pathPart.slice(0, plusIdx).trim();
  }
  if (!pathPart) {
    throw new WhoError(`Could not resolve target mailbox address from '${raw}'`, "INVALID_ADDRESS");
  }
  return { baseUrl: trustedNorm, address: pathPart, customDomainUrl, route, capabilityToken };
}
