import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import {
  b64uDecode,
  b64uEncode,
  canonicalJson,
  deriveSigningPublicKey,
  generateXWingKeypair,
  isValidSigningPublicKey,
  signIdentity,
  verifyIdentity,
  verifySignedKeyBundle,
  sealTunnelSecret,
  openTunnelSecret,
} from "./crypto.js";
import {
  WhoError,
  type DiscoveryCard,
  type KeyPair,
  type TunnelProtocol,
} from "./types.js";

export const TUNNEL_PROTOCOL_VERSION = 2;
export const MAX_TUNNEL_PLAINTEXT_BYTES = 256 * 1024;
export const MAX_TUNNEL_MESSAGE_BYTES = 4 * 1024 * 1024;
export const CHUNK_RAW_BYTES = 180 * 1024;
export const MAX_CHUNKS_PER_MESSAGE = 32;
export const MAX_INFLIGHT_CHUNK_BUFFERS = 4;
const CHUNK_BUFFER_TTL_MS = 60_000;
const MAX_PENDING_PLAINTEXTS = 64;
export const MAX_GCM_SEQ = 0xffffffff;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 15_000;
const UTF8_FATAL = new TextDecoder("utf-8", { fatal: true });
const STRICT_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export type TunnelRole = "caller" | "host";
export type TunnelDirection = "c2h" | "h2c";

export interface TunnelTransport extends EventEmitter {
  send(text: string): void;
  close(code?: number, reason?: string): void;
}

export interface TunnelHandshakeTranscriptParams {
  tunnelId: string;
  protocol: TunnelProtocol | string;
  role: TunnelRole;
  selfCode: string;
  peerCode: string;
  deviceId: string;
  selfRootPub: string;
  peerRootPub: string;
  selfSignPub: string;
  ephPub: string;
  recipientEphPub?: string;
}

export function buildTunnelHandshakeTranscript(params: TunnelHandshakeTranscriptParams): string {
  return canonicalJson({
    v: TUNNEL_PROTOCOL_VERSION,
    kind: "who-tunnel/v2/handshake",
    tunnel_id: String(params.tunnelId),
    protocol: String(params.protocol),
    role: String(params.role),
    self_code: String(params.selfCode).toLowerCase(),
    peer_code: String(params.peerCode).toLowerCase(),
    device_id: String(params.deviceId || "root"),
    self_root_pub: String(params.selfRootPub || ""),
    peer_root_pub: String(params.peerRootPub || ""),
    self_sign_pub: String(params.selfSignPub || ""),
    eph_pub: String(params.ephPub),
    recipient_ephemeral: params.recipientEphPub ?? "",
  });
}

export function lookupPeerTunnelVerifyKey(
  peerCard: DiscoveryCard | null | undefined,
  deviceId: string,
  expectedPeerCode?: string | null,
): string | null {
  if (!peerCard || typeof peerCard !== "object") return null;
  if (peerCard.key_bundle_verified === false) return null;
  const cardCode = String(peerCard.code || "").trim();
  if (!cardCode) return null;
  if (expectedPeerCode && cardCode.toLowerCase() !== String(expectedPeerCode).toLowerCase()) return null;
  if (!isValidSigningPublicKey(peerCard.root_sign_pub_key)) return null;
  if (
    !peerCard.signed_key_bundle ||
    !verifySignedKeyBundle(peerCard.signed_key_bundle, {
      expectedMailboxCode: cardCode,
      expectedRootPubKey: peerCard.root_sign_pub_key,
    })
  ) {
    return null;
  }
  const revoked = new Set<string>([
    ...(Array.isArray(peerCard.revoked_device_ids) ? peerCard.revoked_device_ids : []),
    ...(Array.isArray(peerCard.signed_key_bundle.revoked_device_ids) ? peerCard.signed_key_bundle.revoked_device_ids : []),
  ]);
  if (deviceId && revoked.has(deviceId)) return null;
  if (!deviceId || deviceId === "root") {
    return peerCard.root_sign_pub_key;
  }
  const devices = Array.isArray(peerCard.signed_key_bundle.devices) ? peerCard.signed_key_bundle.devices : [];
  const match = devices.find((d) => d && d.device_id === deviceId);
  if (match && isValidSigningPublicKey(match.sign_pub_key)) return match.sign_pub_key;
  return null;
}

export interface TunnelKeyDerivationParams {
  sharedSecret: Buffer;
  tunnelId: string;
  protocol: TunnelProtocol | string;
  callerCode: string;
  hostCode: string;
  callerRootPub: string;
  hostRootPub: string;
  callerDeviceId: string;
  hostDeviceId: string;
  callerSignPub: string;
  hostSignPub: string;
  callerEphPub: string;
  hostEphPub: string;
}

export function deriveTunnelDirectionalKeys(params: TunnelKeyDerivationParams): {
  salt: Buffer;
  c2hKey: Buffer;
  h2cKey: Buffer;
} {
  const salt = crypto
    .createHash("sha256")
    .update(
      canonicalJson({
        v: TUNNEL_PROTOCOL_VERSION,
        tunnel_id: String(params.tunnelId),
        protocol: String(params.protocol),
        caller_code: String(params.callerCode).toLowerCase(),
        host_code: String(params.hostCode).toLowerCase(),
        caller_root_pub: String(params.callerRootPub || ""),
        host_root_pub: String(params.hostRootPub || ""),
        caller_device_id: String(params.callerDeviceId || "root"),
        host_device_id: String(params.hostDeviceId || "root"),
        caller_sign_pub: String(params.callerSignPub || ""),
        host_sign_pub: String(params.hostSignPub || ""),
        caller_eph_pub: String(params.callerEphPub),
        host_eph_pub: String(params.hostEphPub),
      }),
    )
    .digest();
  const c2hKey = Buffer.from(crypto.hkdfSync("sha256", params.sharedSecret, salt, Buffer.from("who-tunnel/v2/c2h"), 32));
  const h2cKey = Buffer.from(crypto.hkdfSync("sha256", params.sharedSecret, salt, Buffer.from("who-tunnel/v2/h2c"), 32));
  return { salt, c2hKey, h2cKey };
}

export function makeTunnelNonce(dir: TunnelDirection, seq: number): Buffer {
  const buf = Buffer.alloc(12);
  buf.write(dir === "c2h" ? "c2h\0" : "h2c\0", 0, 4, "ascii");
  buf.writeBigUInt64BE(BigInt(seq), 4);
  return buf;
}

export function makeTunnelAad(tunnelId: string, dir: TunnelDirection, seq: number): Buffer {
  return Buffer.from(`who-tunnel/v2|${tunnelId}|${dir}|${seq}`, "utf8");
}

export function encryptTunnelFrame(
  key: Buffer,
  tunnelId: string,
  dir: TunnelDirection,
  seq: number,
  plainBuf: Buffer,
): { ct: string; tag: string } {
  const nonce = makeTunnelNonce(dir, seq);
  const aad = makeTunnelAad(tunnelId, dir, seq);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ct: b64uEncode(ct), tag: b64uEncode(tag) };
}

export function decryptTunnelFrame(
  key: Buffer,
  tunnelId: string,
  dir: TunnelDirection,
  seq: number,
  ctB64u: string,
  tagB64u: string,
): Buffer {
  const ct = b64uDecode(ctB64u);
  const tag = b64uDecode(tagB64u);
  if (tag.length !== 16) throw new WhoError("Invalid GCM auth tag length", "TUNNEL_DECRYPT_FAILED");
  const nonce = makeTunnelNonce(dir, seq);
  const aad = makeTunnelAad(tunnelId, dir, seq);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

export function isLoopbackUrl(urlStr: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  if (parsed.username || parsed.password) return false;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

export type AcpFilterResult =
  | { action: "forward"; message: unknown }
  | { action: "drop" }
  | { action: "reject_to_host"; reply: Record<string, unknown> };

export function filterAcpMessage(
  msg: unknown,
  direction: "caller_to_host" | "host_to_caller",
  opts: { stripClientFsTerminal?: boolean } = {},
): AcpFilterResult {
  if (!opts.stripClientFsTerminal) {
    return { action: "forward", message: msg };
  }
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    return { action: "drop" };
  }
  const obj = msg as Record<string, unknown>;
  const method = typeof obj.method === "string" ? obj.method.trim().toLowerCase() : "";
  if (direction === "caller_to_host" && method === "initialize" && obj.params && typeof obj.params === "object") {
    const cloned = structuredClone(obj);
    const params = cloned.params as Record<string, unknown>;
    for (const key of ["clientCapabilities", "client_capabilities"]) {
      const caps = params[key];
      if (caps && typeof caps === "object" && !Array.isArray(caps)) {
        delete (caps as Record<string, unknown>).fs;
        delete (caps as Record<string, unknown>).terminal;
      }
    }
    return { action: "forward", message: cloned };
  }
  if (direction === "host_to_caller" && method && (method.startsWith("fs/") || method.startsWith("terminal/"))) {
    if (obj.id !== undefined && obj.id !== null) {
      return {
        action: "reject_to_host",
        reply: {
          jsonrpc: "2.0",
          id: obj.id,
          error: {
            code: -32601,
            message: `ACP client capability '${String(obj.method).trim()}' is disabled by Who tunnel policy.`,
          },
        },
      };
    }
    return { action: "drop" };
  }
  return { action: "forward", message: msg };
}

export interface E2EETunnelSessionOptions {
  ws: TunnelTransport;
  tunnelId: string;
  protocol: TunnelProtocol;
  role: TunnelRole;
  selfCode: string;
  selfDeviceId: string;
  selfSignPrivKey: string;
  selfSignPubKey?: string | null;
  selfRootPubKey?: string | null;
  peerCode: string;
  peerCard: DiscoveryCard;
  expectedPeerDeviceId?: string | null;
  handshakeTimeoutMs?: number;
}

interface ChunkAssemblyState {
  total: number;
  parts: (Buffer | undefined)[];
  received: number;
  bytes: number;
  createdAt: number;
}

/**
 * Mutually authenticated, forward-secret E2EE tunnel session (`who-tunnel/v2`).
 * Emits: `"ready"`, `"message"` (string), `"json"` (object), `"close"` (`{ code, reason }`), `"error"` (`Error`).
 */
export class E2EETunnelSession extends EventEmitter {
  readonly ws: TunnelTransport;
  readonly tunnelId: string;
  readonly protocol: TunnelProtocol;
  readonly role: TunnelRole;
  readonly selfCode: string;
  readonly selfDeviceId: string;
  readonly selfSignPrivKey: string;
  readonly selfSignPubKey: string;
  readonly selfRootPubKey: string;
  readonly peerCode: string;
  readonly peerCard: DiscoveryCard;
  readonly expectedPeerDeviceId: string | null;
  readonly readyPromise: Promise<E2EETunnelSession>;

  private eph: Promise<KeyPair> | null;
  private handshakeSent = false;
  private ready = false;
  private closed = false;
  private readonly sendDir: TunnelDirection;
  private readonly recvDir: TunnelDirection;
  private sendKey: Buffer | null = null;
  private recvKey: Buffer | null = null;
  private sendSeq = 0;
  private recvSeq = 0;
  private _peerDeviceId: string | null = null;
  private readonly chunkBuffers = new Map<string, ChunkAssemblyState>();
  private readonly pendingPlaintexts: string[] = [];
  private flushScheduled = false;
  private handshakeTimer: ReturnType<typeof setTimeout> | null = null;
  private resolveReady!: (s: E2EETunnelSession) => void;
  private rejectReady!: (err: Error) => void;

  constructor(opts: E2EETunnelSessionOptions) {
    super();
    this.ws = opts.ws;
    this.tunnelId = String(opts.tunnelId);
    this.protocol = opts.protocol;
    this.role = opts.role;
    this.selfCode = String(opts.selfCode).toLowerCase();
    this.selfDeviceId = String(opts.selfDeviceId || "root");
    this.selfSignPrivKey = opts.selfSignPrivKey;
    this.selfSignPubKey = opts.selfSignPubKey || deriveSigningPublicKey(opts.selfSignPrivKey);
    this.selfRootPubKey = opts.selfRootPubKey || (this.selfDeviceId === "root" ? this.selfSignPubKey : "");
    this.peerCode = String(opts.peerCode).toLowerCase();
    this.peerCard = opts.peerCard;
    this.expectedPeerDeviceId = opts.expectedPeerDeviceId ? String(opts.expectedPeerDeviceId) : null;

    this.eph = null;
    this.sendDir = opts.role === "caller" ? "c2h" : "h2c";
    this.recvDir = opts.role === "caller" ? "h2c" : "c2h";

    this.readyPromise = new Promise((resolve, reject) => {
      this.resolveReady = resolve;
      this.rejectReady = reject;
    });
    this.readyPromise.catch(() => {});

    this.on("newListener", (evName) => {
      if ((evName === "message" || evName === "json") && this.pendingPlaintexts.length > 0 && !this.flushScheduled) {
        this.flushScheduled = true;
        queueMicrotask(() => {
          this.flushScheduled = false;
          while (!this.closed && this.pendingPlaintexts.length > 0) {
            if (this.listenerCount("message") === 0 && this.listenerCount("json") === 0) break;
            const item = this.pendingPlaintexts.shift()!;
            this.deliverPlaintextToListeners(item);
          }
        });
      }
    });

    this.handshakeTimer = setTimeout(() => {
      if (!this.ready && !this.closed) {
        this.failHandshake(new WhoError(`Tunnel '${this.tunnelId}' E2EE handshake timed out.`, "TUNNEL_HANDSHAKE_TIMEOUT"));
      }
    }, opts.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS);
    this.handshakeTimer.unref?.();

    this.bindTransport();
  }

  get isReady(): boolean {
    return this.ready;
  }

  get isClosed(): boolean {
    return this.closed;
  }

  get peerDeviceId(): string | null {
    return this._peerDeviceId;
  }

  private incoming: Promise<void> = Promise.resolve();

  private bindTransport(): void {
    this.ws.on("message", (raw: string) => {
      this.incoming = this.incoming
        .then(() => this.onRawMessage(raw))
        .catch((error: unknown) => {
          const normalized = error instanceof Error ? error : new Error(String(error));
          if (!this.ready) this.failHandshake(normalized);
          else this.failRuntime(normalized);
        });
    });
    this.ws.on("error", (err: unknown) => {
      const normalized = err instanceof Error ? err : new Error(String(err));
      if (!this.ready) {
        this.failHandshake(normalized);
        return;
      }
      this.failRuntime(normalized);
    });
    this.ws.on("close", (info?: { code?: number; reason?: string }) => {
      this.cleanup(info?.code ?? 1000, info?.reason || "closed");
    });
  }

  private async sendHandshakeIfNeeded(): Promise<void> {
    if (this.role !== "host" || this.handshakeSent || this.closed) return;
    if (!isValidSigningPublicKey(this.peerCard?.root_sign_pub_key)) {
      this.failHandshake(new WhoError(`Peer card for '${this.peerCode}' is missing a valid root_sign_pub_key.`, "INVALID_PEER_KEY_BUNDLE"));
      return;
    }
    this.handshakeSent = true;
    this.eph = generateXWingKeypair();
    const eph = await this.eph;
    if (!this.closed) this.sendSignedHandshake(eph.pubKey, "");
  }

  private sendSignedHandshake(ephPub: string, recipientEphPub: string): boolean {
    const transcript = buildTunnelHandshakeTranscript({
      tunnelId: this.tunnelId,
      protocol: this.protocol,
      role: this.role,
      selfCode: this.selfCode,
      peerCode: this.peerCode,
      deviceId: this.selfDeviceId,
      selfRootPub: this.selfRootPubKey,
      peerRootPub: this.peerCard.root_sign_pub_key!,
      selfSignPub: this.selfSignPubKey,
      ephPub,
      recipientEphPub,
    });
    let sig: string;
    try {
      sig = signIdentity(this.selfSignPrivKey, transcript);
    } catch (err) {
      this.failHandshake(err instanceof Error ? err : new Error(String(err)));
      return false;
    }
    this.ws.send(
      JSON.stringify({
        type: "tunnel_handshake",
        v: TUNNEL_PROTOCOL_VERSION,
        tunnel_id: this.tunnelId,
        protocol: this.protocol,
        role: this.role,
        self_code: this.selfCode,
        peer_code: this.peerCode,
        device_id: this.selfDeviceId,
        eph_pub: ephPub,
        sig,
      }),
    );
    return true;
  }

  private async onRawMessage(raw: string): Promise<void> {
    if (this.closed || raw === "pong") return;
    let msg: Record<string, unknown>;
    try {
      const parsed = JSON.parse(String(raw));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
      msg = parsed as Record<string, unknown>;
    } catch {
      return;
    }
    if (msg.type === "tunnel_attached") {
      if (msg.peer_connected) await this.sendHandshakeIfNeeded();
      return;
    }
    if (msg.type === "tunnel_ready") {
      await this.sendHandshakeIfNeeded();
      return;
    }
    if (msg.type === "tunnel_close") {
      this.cleanup(1000, String(msg.reason || "peer_closed"));
      return;
    }
    if (msg.type === "tunnel_handshake") {
      await this.handlePeerHandshake(msg);
      return;
    }
    if (msg.type === "tunnel_frame") {
      this.handleEncryptedFrame(msg);
    }
  }

  private async handlePeerHandshake(msg: Record<string, unknown>): Promise<void> {
    if (this.ready || this.closed) return;
    await this.sendHandshakeIfNeeded();
    const hostEphemeral = this.eph ? await this.eph : null;
    if (this.closed || (this.role === "host" && !hostEphemeral)) return;

    const expectedPeerRole: TunnelRole = this.role === "caller" ? "host" : "caller";
    if (
      msg.v !== TUNNEL_PROTOCOL_VERSION ||
      msg.tunnel_id !== this.tunnelId ||
      msg.protocol !== this.protocol ||
      msg.role !== expectedPeerRole ||
      String(msg.self_code || "").toLowerCase() !== this.peerCode ||
      String(msg.peer_code || "").toLowerCase() !== this.selfCode ||
      typeof msg.eph_pub !== "string" ||
      typeof msg.sig !== "string"
    ) {
      this.failHandshake(new WhoError("Peer tunnel handshake parameters failed validation.", "TUNNEL_HANDSHAKE_FAILED"));
      return;
    }

    const peerDeviceId = typeof msg.device_id === "string" && msg.device_id ? msg.device_id : "root";
    if (this.expectedPeerDeviceId && peerDeviceId !== this.expectedPeerDeviceId) {
      this.failHandshake(
        new WhoError(
          `Peer attached with device '${peerDeviceId}', expected pinned target device '${this.expectedPeerDeviceId}'.`,
          "PEER_DEVICE_MISMATCH",
        ),
      );
      return;
    }
    const verifyPubKey = lookupPeerTunnelVerifyKey(this.peerCard, peerDeviceId, this.peerCode);
    if (!verifyPubKey || !this.peerCard.root_sign_pub_key) {
      this.failHandshake(
        new WhoError(
          `Peer device '${peerDeviceId}' is missing, unverified, or revoked in key bundle for '${this.peerCode}'.`,
          "INVALID_PEER_KEY_BUNDLE",
        ),
      );
      return;
    }

    const transcript = buildTunnelHandshakeTranscript({
      tunnelId: this.tunnelId,
      protocol: this.protocol,
      role: expectedPeerRole,
      selfCode: this.peerCode,
      peerCode: this.selfCode,
      deviceId: peerDeviceId,
      selfRootPub: this.peerCard.root_sign_pub_key,
      peerRootPub: this.selfRootPubKey,
      selfSignPub: verifyPubKey,
      ephPub: msg.eph_pub,
      recipientEphPub: hostEphemeral?.pubKey,
    });
    if (!verifyIdentity(verifyPubKey, transcript, msg.sig)) {
      this.failHandshake(
        new WhoError(`Peer ML-DSA-44 tunnel handshake signature invalid for '${this.peerCode}'.`, "TUNNEL_SIGNATURE_INVALID"),
      );
      return;
    }

    let sharedSecret: Buffer | null = null;
    try {
      const sender = this.role === "caller" ? await sealTunnelSecret(msg.eph_pub) : null;
      sharedSecret = sender ? sender.secret : await openTunnelSecret(hostEphemeral!.privKey, msg.eph_pub);
      if (this.closed) return;
      const callerCode = this.role === "caller" ? this.selfCode : this.peerCode;
      const hostCode = this.role === "host" ? this.selfCode : this.peerCode;
      const callerRootPub = this.role === "caller" ? this.selfRootPubKey : this.peerCard.root_sign_pub_key;
      const hostRootPub = this.role === "host" ? this.selfRootPubKey : this.peerCard.root_sign_pub_key;
      const callerDeviceId = this.role === "caller" ? this.selfDeviceId : peerDeviceId;
      const hostDeviceId = this.role === "host" ? this.selfDeviceId : peerDeviceId;
      const callerSignPub = this.role === "caller" ? this.selfSignPubKey : verifyPubKey;
      const hostSignPub = this.role === "host" ? this.selfSignPubKey : verifyPubKey;
      const callerEphPub = sender?.sealed ?? msg.eph_pub;
      const hostEphPub = hostEphemeral?.pubKey ?? msg.eph_pub;
      const { c2hKey, h2cKey } = deriveTunnelDirectionalKeys({
        sharedSecret,
        tunnelId: this.tunnelId,
        protocol: this.protocol,
        callerCode,
        hostCode,
        callerRootPub,
        hostRootPub,
        callerDeviceId,
        hostDeviceId,
        callerSignPub,
        hostSignPub,
        callerEphPub,
        hostEphPub,
      });
      this.eph = null;
      if (sender && !this.sendSignedHandshake(sender.sealed, msg.eph_pub)) {
        return;
      }
      this.sendKey = this.role === "caller" ? c2hKey : h2cKey;
      this.recvKey = this.role === "caller" ? h2cKey : c2hKey;
      this._peerDeviceId = peerDeviceId;
      this.ready = true;
      if (this.handshakeTimer) {
        clearTimeout(this.handshakeTimer);
        this.handshakeTimer = null;
      }
      this.emit("ready");
      this.resolveReady(this);
    } catch (err) {
      this.failHandshake(err instanceof Error ? err : new Error(String(err)));
    } finally {
      sharedSecret?.fill(0);
    }
  }

  private evictStaleChunks(nowMs: number): void {
    for (const [key, st] of this.chunkBuffers) {
      if (nowMs - st.createdAt > CHUNK_BUFFER_TTL_MS) {
        this.chunkBuffers.delete(key);
      }
    }
  }

  private handleEncryptedFrame(msg: Record<string, unknown>): void {
    if (!this.ready || !this.recvKey) {
      this.failRuntime(new WhoError("Received encrypted tunnel frame before E2EE handshake completed.", "TUNNEL_NOT_READY"));
      return;
    }
    if (this.recvSeq >= MAX_GCM_SEQ) {
      this.failRuntime(
        new WhoError("Tunnel AES-GCM receive sequence limit reached; open a new tunnel session to rekey.", "TUNNEL_REKEY_REQUIRED"),
      );
      return;
    }
    if (msg.dir !== this.recvDir || msg.seq !== this.recvSeq) {
      this.failRuntime(
        new WhoError(
          `Tunnel frame sequence/direction mismatch (got dir=${String(msg.dir)} seq=${String(msg.seq)}, expected ${this.recvDir}/${this.recvSeq}).`,
          "TUNNEL_SEQ_MISMATCH",
        ),
      );
      return;
    }
    if (typeof msg.ct !== "string" || typeof msg.tag !== "string") {
      this.failRuntime(new WhoError("Malformed encrypted tunnel frame.", "TUNNEL_DECRYPT_FAILED"));
      return;
    }
    let plain: string;
    try {
      const plainBuf = decryptTunnelFrame(this.recvKey, this.tunnelId, this.recvDir, this.recvSeq, msg.ct, msg.tag);
      plain = UTF8_FATAL.decode(plainBuf);
      this.recvSeq += 1;
    } catch (err) {
      this.failRuntime(
        new WhoError(`Tunnel frame E2EE decryption failed: ${err instanceof Error ? err.message : String(err)}`, "TUNNEL_DECRYPT_FAILED"),
      );
      return;
    }

    if (plain.startsWith('{"__who_chunk":1,')) {
      let env: Record<string, unknown>;
      try {
        env = JSON.parse(plain) as Record<string, unknown>;
      } catch {
        this.failRuntime(new WhoError("Malformed chunked tunnel frame.", "TUNNEL_CHUNK_INVALID"));
        return;
      }
      const cid = typeof env?.cid === "string" && env.cid.length > 0 && env.cid.length <= 64 ? env.cid : "";
      const idx = typeof env?.i === "number" ? env.i : NaN;
      const total = typeof env?.n === "number" ? env.n : NaN;
      const b64 = typeof env?.b64 === "string" ? env.b64 : null;
      if (
        !cid ||
        !Number.isInteger(total) ||
        total < 2 ||
        total > MAX_CHUNKS_PER_MESSAGE ||
        !Number.isInteger(idx) ||
        idx < 0 ||
        idx >= total ||
        b64 === null ||
        !STRICT_B64_RE.test(b64)
      ) {
        this.failRuntime(new WhoError("Invalid chunked tunnel envelope.", "TUNNEL_CHUNK_INVALID"));
        return;
      }
      const nowMs = Date.now();
      this.evictStaleChunks(nowMs);
      let state = this.chunkBuffers.get(cid);
      if (!state) {
        if (this.chunkBuffers.size >= MAX_INFLIGHT_CHUNK_BUFFERS) {
          const oldestKey = this.chunkBuffers.keys().next().value;
          if (oldestKey !== undefined) this.chunkBuffers.delete(oldestKey);
        }
        state = { total, parts: new Array<Buffer | undefined>(total), received: 0, bytes: 0, createdAt: nowMs };
        this.chunkBuffers.set(cid, state);
      }
      if (state.total !== total || state.parts[idx]) {
        this.failRuntime(new WhoError("Conflicting or duplicate chunked tunnel frame.", "TUNNEL_CHUNK_INVALID"));
        return;
      }
      const chunkBuf = Buffer.from(b64, "base64");
      if (chunkBuf.toString("base64") !== b64) {
        this.chunkBuffers.delete(cid);
        this.failRuntime(new WhoError("Non-canonical base64 payload in chunked tunnel frame.", "TUNNEL_CHUNK_INVALID"));
        return;
      }
      state.bytes += chunkBuf.byteLength;
      if (state.bytes > MAX_TUNNEL_MESSAGE_BYTES) {
        this.chunkBuffers.delete(cid);
        this.failRuntime(
          new WhoError(`Reassembled tunnel message exceeds ${MAX_TUNNEL_MESSAGE_BYTES} byte limit.`, "TUNNEL_MESSAGE_TOO_LARGE"),
        );
        return;
      }
      state.parts[idx] = chunkBuf;
      state.received += 1;
      if (state.received === total) {
        this.chunkBuffers.delete(cid);
        let reassembled: string;
        try {
          reassembled = UTF8_FATAL.decode(Buffer.concat(state.parts as Buffer[]));
        } catch {
          this.failRuntime(new WhoError("Invalid UTF-8 payload in reassembled tunnel message.", "TUNNEL_CHUNK_INVALID"));
          return;
        }
        this.emitDecodedPlaintext(reassembled);
      }
      return;
    }
    this.emitDecodedPlaintext(plain);
  }

  private emitDecodedPlaintext(plain: string): void {
    if (this.listenerCount("message") === 0 && this.listenerCount("json") === 0) {
      if (this.pendingPlaintexts.length < MAX_PENDING_PLAINTEXTS) {
        this.pendingPlaintexts.push(plain);
      }
      return;
    }
    this.deliverPlaintextToListeners(plain);
  }

  private deliverPlaintextToListeners(plain: string): void {
    this.emit("message", plain);
    for (const line of plain.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) this.emit("json", parsed);
      } catch {
        // non-JSON text frame
      }
    }
  }

  private sendEncryptedPlainBuf(plainBuf: Buffer): void {
    if (!this.sendKey) throw new WhoError("Tunnel E2EE handshake is not complete.", "TUNNEL_NOT_READY");
    if (this.sendSeq >= MAX_GCM_SEQ) {
      const err = new WhoError("Tunnel AES-GCM sequence limit reached; open a new tunnel session to rekey.", "TUNNEL_REKEY_REQUIRED");
      this.failRuntime(err);
      throw err;
    }
    const seq = this.sendSeq;
    const { ct, tag } = encryptTunnelFrame(this.sendKey, this.tunnelId, this.sendDir, seq, plainBuf);
    this.sendSeq += 1;
    this.ws.send(
      JSON.stringify({
        type: "tunnel_frame",
        dir: this.sendDir,
        seq,
        ct,
        tag,
      }),
    );
  }

  sendText(text: string): void {
    if (!this.ready || !this.sendKey) throw new WhoError("Tunnel E2EE handshake is not complete.", "TUNNEL_NOT_READY");
    if (this.closed) throw new WhoError("Tunnel is closed.", "TUNNEL_CLOSED");
    const plainBuf = Buffer.from(String(text), "utf8");
    if (plainBuf.byteLength > MAX_TUNNEL_MESSAGE_BYTES) {
      throw new WhoError(`Tunnel message exceeds ${MAX_TUNNEL_MESSAGE_BYTES} byte limit.`, "TUNNEL_MESSAGE_TOO_LARGE");
    }
    if (plainBuf.byteLength <= MAX_TUNNEL_PLAINTEXT_BYTES) {
      this.sendEncryptedPlainBuf(plainBuf);
      return;
    }
    const cid = crypto.randomBytes(6).toString("hex");
    const total = Math.ceil(plainBuf.byteLength / CHUNK_RAW_BYTES);
    for (let i = 0; i < total; i += 1) {
      const slice = plainBuf.subarray(i * CHUNK_RAW_BYTES, (i + 1) * CHUNK_RAW_BYTES);
      const envJson = JSON.stringify({
        __who_chunk: 1,
        cid,
        i,
        n: total,
        b64: slice.toString("base64"),
      });
      this.sendEncryptedPlainBuf(Buffer.from(envJson, "utf8"));
    }
  }

  sendJson(obj: unknown): void {
    this.sendText(JSON.stringify(obj));
  }

  close(reason = "closed"): void {
    if (this.closed) return;
    try {
      this.ws.send(JSON.stringify({ type: "tunnel_close", reason }));
    } catch {
      // ignore
    }
    this.cleanup(1000, reason);
  }

  private failHandshake(err: Error): void {
    this.rejectReady(err);
    this.cleanup(4002, "handshake_failed");
    if (this.listenerCount("error") > 0) this.emit("error", err);
  }

  private failRuntime(err: Error): void {
    if (this.closed) return;
    if (this.listenerCount("error") > 0) this.emit("error", err);
    this.cleanup(4002, "e2ee_verification_failed");
  }

  private cleanup(code: number, reason: string): void {
    if (this.closed) return;
    this.closed = true;
    if (this.handshakeTimer) {
      clearTimeout(this.handshakeTimer);
      this.handshakeTimer = null;
    }
    if (!this.ready) {
      this.rejectReady(new WhoError(`Tunnel closed before handshake completed (${reason}).`, "TUNNEL_CLOSED"));
    }
    this.eph = null;
    this.chunkBuffers.clear();
    this.pendingPlaintexts.length = 0;
    if (this.sendKey) this.sendKey.fill(0);
    if (this.recvKey) this.recvKey.fill(0);
    this.sendKey = null;
    this.recvKey = null;
    try {
      this.ws.close(code, reason);
    } catch {
      // ignore
    }
    this.emit("close", { code, reason });
  }
}
