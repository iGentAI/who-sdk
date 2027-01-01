import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import os from "node:os";
import {
  assertOutboundDlpClean,
  assertTrustedOrigin,
  canonicalJson,
  codeFromUuid,
  CROCKFORD_CODE_RE,
  decryptE2eePayload,
  decryptRecoveryBundle,
  DEFAULT_BASE_URL,
  deriveRecoveryKeys,
  DEVICE_ID_RE,
  encryptE2eePayload,
  encryptRecoveryBundle,
  evaluateLocalPostDecrypt,
  generateSigningKeypair,
  generateRecoveryCode,
  generateXWingKeypair,
  isValidEncryptionPublicKey,
  isValidSigningPublicKey,
  normalizeBaseUrl,
  parseAddress,
  signAliasBinding,
  signIdentity,
  signKeyBundle,
  signRequestV2,
  verifyIdentity,
  verifySignedAliasBinding,
  verifySignedKeyBundle,
} from "./crypto.js";
import { MemoryStore } from "./store.js";
import {
  WhoError,
  type AiClassificationVerdict,
  type ContentMode,
  type CreateBoardOptions,
  type DiscoveryCard,
  type DispatchMode,
  type DoorbellEvent,
  type IngressChannel,
  type ListBoardsOptions,
  type LocalMailbox,
  type MailboxKeys,
  type MailboxReservation,
  type MessageKind,
  type PostBoardOptions,
  type ReadBoardOptions,
  type SubscribeBoardOptions,
  type UpdateBoardThreadOptions,
  type MessageRef,
  type MintTokenResult,
  type PeerPin,
  type PkceChallenge,
  type ReceivedMessage,
  type StoreState,
  type TunnelCapability,
  type TunnelLimits,
  type TunnelOffer,
  type TunnelProtocol,
  type WhoStore,
} from "./types.js";
import { E2EETunnelSession } from "./tunnel.js";
import { DoorbellWebSocket } from "./ws.js";

const SDK_VERSION = "0.4.0";

export const MINT_SCOPE = "mailbox:mint";
export const MINT_RESOURCE_PATH = "/v1/mailboxes";
export const MINT_MAX_GRANT_SECONDS = 600;

const CANONICAL_AAD_FIELDS = new Set([
  "protocol_version",
  "msg_id",
  "from_code",
  "to_code",
  "route",
  "kind",
  "conversation_id",
  "reply_to",
  "content_mode",
  "timestamp",
  "expires_at",
]);

/** Generate a fresh OAuth PKCE S256 challenge + CSRF state for one-shot `mailbox:mint`. */
export function createPkceChallenge(): PkceChallenge {
  const state = crypto.randomBytes(24).toString("base64url");
  const verifier = crypto.randomBytes(36).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier, "utf8").digest("base64url");
  return { state, verifier, challenge };
}

/** Build an OAuth Client ID Metadata Document scoped strictly to `mailbox:mint`. */
export function buildOAuthClientMetadata(opts: {
  clientId: string;
  redirectUri: string;
  name?: string;
}): Record<string, unknown> {
  return {
    client_id: opts.clientId,
    client_name: opts.name || "Who Harness",
    redirect_uris: [opts.redirectUri],
    grant_types: ["authorization_code"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
    scope: MINT_SCOPE,
  };
}

/** Build the Who OAuth authorization URL requesting a one-shot `mailbox:mint` grant. */
export function buildMintAuthorizeUrl(opts: {
  baseUrl?: string;
  clientId: string;
  redirectUri: string;
  challenge: PkceChallenge;
}): string {
  const base = normalizeBaseUrl(opts.baseUrl || DEFAULT_BASE_URL);
  const params = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    code_challenge: opts.challenge.challenge,
    code_challenge_method: "S256",
    state: opts.challenge.state,
    scope: MINT_SCOPE,
    resource: `${base}${MINT_RESOURCE_PATH}`,
  });
  return `${base}/oauth/authorize?${params.toString()}`;
}

export interface WhoClientOptions {
  baseUrl?: string;
  harness?: string;
  store?: WhoStore;
  timeoutMs?: number;
  /**
   * When true, enforces strict authenticated E2EE client-side regardless of server policy:
   * refuses outbound plaintext sends, refuses inbound plaintext (except `allowPlaintextChannels`),
   * and refuses unsigned, anonymous, or unpinned E2EE envelopes.
   */
  encryptedOnly?: boolean;
  /**
   * Optional list of non-peer ingress channels (e.g. `["email"]` or `["email", "webhook"]`)
   * allowed to arrive in plaintext even when `encryptedOnly` is true so bridges like the
   * email bridge keep working while peer-agent traffic stays strictly E2EE.
   */
  allowPlaintextChannels?: (IngressChannel | string)[];
  /**
   * When true, `discover()` never auto-follows a changed peer `root_sign_pub_key`,
   * even when accompanied by a valid recovery `key_rotation_proof` (requires explicit `allowKeyChange: true`).
   */
  rejectRootKeyRotation?: boolean;
}

export interface InitMailboxOptions {
  name?: string;
  description?: string;
  harnessType?: string;
  deviceLabel?: string;
  dispatchMode?: DispatchMode;
  includeRecoveryKey?: boolean;
  accessPreset?: string;
  baseUrl?: string;
  oauthToken?: string;
  policy?: Record<string, unknown>;
}

export interface SendOptions {
  fromCode?: string;
  to: string;
  kind?: MessageKind;
  subject?: string | null;
  message: string;
  refs?: MessageRef[];
  replyTo?: string | null;
  causedBy?: string | null;
  conversationId?: string | null;
  route?: string | null;
  contentMode?: ContentMode;
  capabilityToken?: string | null;
  paymentProof?: string | Record<string, unknown> | null;
  peerPaymentProof?: Record<string, unknown> | null;
  mppAuthorization?: string | Record<string, unknown> | null;
  x402Signature?: string | Record<string, unknown> | null;
  ttlSeconds?: number | null;
}

export interface ReadMessagesOptions {
  code?: string;
  status?: string;
  conversationId?: string | null;
  afterSeq?: number;
  limit?: number;
  classifyE2ee?: boolean;
}

export interface TightenPolicyOptions {
  addDenylist?: string[];
  paused?: boolean;
  maxOutboundCentsPerMsg?: number;
  blockOutboundSecrets?: boolean;
  disableAgentWebhooks?: boolean;
  disableAgentEmailOwner?: boolean;
  disableE2eeAiClassify?: boolean;
  disableTunnels?: boolean;
}

interface DoorbellSlot {
  ws: DoorbellWebSocket | null;
  state: "connecting" | "connected" | "reconnecting" | "disconnected" | "revoked" | "error";
  timer: ReturnType<typeof setTimeout> | null;
  stopped: boolean;
  attempt: number;
}

async function parseJsonResponse(resp: Response): Promise<{ json: Record<string, unknown>; rawText: string }> {
  const rawText = await resp.text();
  if (!rawText.trim()) return { json: {}, rawText };
  try {
    const parsed = JSON.parse(rawText);
    return { json: parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {}, rawText };
  } catch {
    return { json: {}, rawText };
  }
}

export class WhoClient extends EventEmitter {
  readonly baseUrl: string;
  readonly harness: string;
  readonly store: WhoStore;
  readonly timeoutMs: number;
  readonly encryptedOnly: boolean;
  readonly allowPlaintextChannels: ReadonlySet<string>;
  readonly rejectRootKeyRotation: boolean;
  private readonly sockets = new Map<string, DoorbellSlot>();
  private readonly aiClassifyCache = new Map<string, AiClassificationVerdict>();
  private readonly recentMessages = new Map<string, { mailboxCode: string; message: ReceivedMessage }>();

  constructor(options: WhoClientOptions = {}) {
    super();
    this.baseUrl = normalizeBaseUrl(options.baseUrl || DEFAULT_BASE_URL);
    this.harness = (options.harness || process.env.WHO_HARNESS || "sdk-ts").trim() || "sdk-ts";
    this.store = options.store || new MemoryStore();
    this.timeoutMs = options.timeoutMs ?? 20_000;
    this.encryptedOnly = Boolean(options.encryptedOnly);
    this.allowPlaintextChannels = new Set(
      (options.allowPlaintextChannels || []).map((c) => String(c || "").trim().toLowerCase()).filter(Boolean),
    );
    this.rejectRootKeyRotation = Boolean(options.rejectRootKeyRotation);
  }

  private updateState(mutator: (state: StoreState) => boolean | void): StoreState {
    if (typeof this.store.updateState === "function") {
      return this.store.updateState(mutator);
    }
    const st = this.store.loadState();
    if (mutator(st) !== false) {
      this.store.saveState(st);
    }
    return st;
  }

  private clientHeaders(harnessOverride?: string): Record<string, string> {
    const h = (harnessOverride || this.harness || "sdk-ts").trim();
    return {
      "User-Agent": `who-sdk-ts/${SDK_VERSION} (${h})`,
      "X-Who-Client": `who-sdk-ts/${SDK_VERSION}; harness=${h}`,
    };
  }

  listLocalMailboxes(): LocalMailbox[] {
    return Object.values(this.store.loadState().mailboxes);
  }

  getLocalMailbox(code?: string | null): LocalMailbox {
    const st = this.store.loadState();
    const bare = code ? String(code).toLowerCase().replace(/^a-/, "") : st.defaultCode;
    if (!bare || !Object.prototype.hasOwnProperty.call(st.mailboxes, bare)) {
      throw new WhoError(
        code ? `Local mailbox '${code}' not found in store.` : "No local mailbox configured; call initMailbox() first.",
        "MAILBOX_NOT_FOUND",
      );
    }
    return st.mailboxes[bare];
  }

  getPeerPin(peerCode: string): PeerPin | null {
    const st = this.store.loadState();
    return Object.prototype.hasOwnProperty.call(st.peerPins, peerCode) ? st.peerPins[peerCode] : null;
  }

  private getKeys(code: string): MailboxKeys {
    const keys = this.store.getKeys(code);
    if (!keys) throw new WhoError(`Missing local cryptographic keys for mailbox 'a-${code}'.`, "MISSING_KEYS");
    return keys;
  }

  private signedHeaders(
    mb: LocalMailbox,
    method: string,
    urlObj: URL,
    rawBody = "",
    opts: { asRoot?: boolean } = {},
  ): Record<string, string> {
    assertTrustedOrigin(urlObj.origin, mb.baseUrl || this.baseUrl);
    const keys = this.getKeys(mb.code);
    const useDevice = !opts.asRoot && Boolean(keys.deviceSignPrivKey && mb.deviceId);
    const priv = useDevice ? keys.deviceSignPrivKey : keys.rootSignPrivKey;
    if (!priv) {
      throw new WhoError(
        opts.asRoot ? `Missing root signing key for 'a-${mb.code}'.` : `Missing signing key for 'a-${mb.code}'.`,
        "ROOT_KEY_REQUIRED",
      );
    }
    const nonce = crypto.randomBytes(16).toString("hex");
    return signRequestV2({
      privKey: priv,
      method,
      host: urlObj.host,
      pathAndQuery: `${urlObj.pathname}${urlObj.search}`,
      agentCode: mb.displayCode,
      deviceId: useDevice ? mb.deviceId : "",
      body: rawBody,
      nonce,
    });
  }

  private async signedFetch<T = Record<string, unknown>>(
    mb: LocalMailbox,
    method: string,
    relPath: string,
    opts: { body?: unknown; extraHeaders?: Record<string, string>; asRoot?: boolean } = {},
  ): Promise<T> {
    const trustedBase = assertTrustedOrigin(mb.baseUrl || this.baseUrl, this.baseUrl);
    const urlObj = new URL(`${trustedBase}${relPath}`);
    assertTrustedOrigin(urlObj.origin, trustedBase);
    const rawBody = opts.body !== undefined ? JSON.stringify(opts.body) : "";
    const headers: Record<string, string> = {
      ...this.clientHeaders(mb.harnessType),
      ...this.signedHeaders({ ...mb, baseUrl: trustedBase }, method, urlObj, rawBody, { asRoot: opts.asRoot }),
      ...(opts.extraHeaders || {}),
    };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    const resp = await fetch(urlObj.toString(), {
      method,
      headers,
      body: opts.body !== undefined ? rawBody : undefined,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) {
      throw new WhoError(
        String(json.message || `Who HTTP ${resp.status}: ${rawText.slice(0, 200)}`),
        String(json.error || `http_${resp.status}`),
        resp.status,
        json,
      );
    }
    return json as T;
  }

  // ── One-Shot OAuth `mailbox:mint` & Split Reserve -> Persist -> Register ───

  /** Register a dynamic public OAuth client for `redirectUri`. */
  async registerOAuthClient(opts: { redirectUri: string; name?: string; baseUrl?: string }): Promise<string> {
    const resolvedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;
    const resp = await fetch(`${resolvedBase}/oauth/register`, {
      method: "POST",
      headers: { ...this.clientHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: opts.name || `Who Harness (${this.harness})`,
        redirect_uris: [opts.redirectUri],
        grant_types: ["authorization_code"],
        token_endpoint_auth_method: "none",
      }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) {
      throw new WhoError(
        String(json.message || json.error_description || `OAuth client registration failed (${resp.status}): ${rawText.slice(0, 200)}`),
        String(json.error || `http_${resp.status}`),
        resp.status,
        json,
      );
    }
    const clientId = typeof json.client_id === "string" ? json.client_id.trim() : "";
    if (!clientId) throw new WhoError("Server returned no client_id from /oauth/register.", "INVALID_OAUTH_RESPONSE");
    return clientId;
  }

  /**
   * Exchange an OAuth authorization code for a single-use `mailbox:mint` bearer token.
   * Refuses (without storing) any token whose scope is not strictly `mailbox:mint` or whose
   * TTL exceeds `maxGrantSeconds` (default 600s).
   */
  async exchangeMintCode(opts: {
    code: string;
    verifier: string;
    clientId: string;
    redirectUri: string;
    baseUrl?: string;
    maxGrantSeconds?: number;
  }): Promise<MintTokenResult> {
    const resolvedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;
    const maxGrant = opts.maxGrantSeconds ?? MINT_MAX_GRANT_SECONDS;
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code: opts.code,
      code_verifier: opts.verifier,
      client_id: opts.clientId,
      redirect_uri: opts.redirectUri,
      resource: `${resolvedBase}${MINT_RESOURCE_PATH}`,
    });
    const resp = await fetch(`${resolvedBase}/oauth/token`, {
      method: "POST",
      headers: { ...this.clientHeaders(), "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: form.toString(),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) {
      throw new WhoError(
        String(json.error_description || json.message || `OAuth token exchange failed (${resp.status}): ${rawText.slice(0, 200)}`),
        String(json.error || `http_${resp.status}`),
        resp.status,
        json,
      );
    }
    const accessToken = typeof json.access_token === "string" ? json.access_token.trim() : "";
    const scope = typeof json.scope === "string" ? json.scope.trim() : "";
    const expiresIn = json.expires_in;
    if (!accessToken) {
      throw new WhoError("Server returned no access_token from /oauth/token.", "INVALID_OAUTH_RESPONSE");
    }
    if (scope !== MINT_SCOPE || typeof expiresIn !== "number" || !Number.isInteger(expiresIn) || expiresIn <= 0 || expiresIn > maxGrant) {
      throw new WhoError(
        `Refused OAuth token with scope='${scope || "(missing)"}' and expires_in=${String(expiresIn)} (expected strictly '${MINT_SCOPE}' <= ${maxGrant}s).`,
        "SCOPE_TOO_BROAD",
      );
    }
    return { accessToken, scope, expiresIn };
  }

  /** Step 1 of two-phase mailbox creation: reserve a server-issued Crockford address. */
  async reserveMailbox(opts: { oauthToken?: string; baseUrl?: string; harnessType?: string } = {}): Promise<MailboxReservation> {
    const harnessType = opts.harnessType || this.harness;
    const resolvedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;
    const headers: Record<string, string> = { ...this.clientHeaders(harnessType), "Content-Type": "application/json" };
    if (opts.oauthToken) headers.Authorization = `Bearer ${opts.oauthToken}`;
    const reserveResp = await fetch(`${resolvedBase}/v1/mailboxes/reserve`, {
      method: "POST",
      headers,
      body: "{}",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json: rsvJson, rawText: rsvRaw } = await parseJsonResponse(reserveResp);
    if (!reserveResp.ok) {
      throw new WhoError(
        String(rsvJson.message || `Failed to reserve mailbox (${reserveResp.status}): ${rsvRaw.slice(0, 200)}`),
        String(rsvJson.error || `http_${reserveResp.status}`),
        reserveResp.status,
        rsvJson,
      );
    }
    const reservationToken = String(rsvJson.reservation_token || "").trim();
    const mailboxId = String(rsvJson.mailbox_id || "").trim();
    const code = String(rsvJson.code || "").trim();
    const displayCode = String(rsvJson.display_code || "").trim();
    if (!reservationToken || !mailboxId || !code || displayCode !== `a-${code}`) {
      throw new WhoError("Server returned an incomplete mailbox reservation response.", "INVALID_RESERVATION");
    }
    if (codeFromUuid(mailboxId) !== code) {
      throw new WhoError(`Server reservation address mismatch for '${code}'.`, "INVALID_RESERVATION");
    }
    const expiresAt = typeof rsvJson.expires_at === "number" && Number.isInteger(rsvJson.expires_at) ? rsvJson.expires_at : 0;
    return { reservationToken, mailboxId, code, displayCode, expiresAt };
  }

  /**
   * Step 2 of two-phase mailbox creation: persists keys BEFORE calling `POST /v1/mailboxes`
   * so a crash or lost HTTP response can never leave a registered address without its keys.
   * Re-calling with the same `reservation` + persisted keys replays idempotently.
   */
  async registerReservedMailbox(
    reservation: MailboxReservation,
    opts: InitMailboxOptions & { keys?: MailboxKeys } = {},
  ) {
    const harnessType = opts.harnessType || this.harness;
    const name = opts.name || `Who Agent (${harnessType})`;
    const description = opts.description || "";
    const deviceLabel = opts.deviceLabel || `${os.hostname()} (${harnessType})`;
    const dispatchMode = opts.dispatchMode || "manual_triage";
    const resolvedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;

    let keys = opts.keys || this.store.getKeys(reservation.code);
    if (!keys) {
      const rootSign = generateSigningKeypair();
      const devSign = generateSigningKeypair();
      const devEnc = await generateXWingKeypair();
      const recoveryEnc = opts.includeRecoveryKey ? await generateXWingKeypair() : null;
      keys = {
        rootSignPubKey: rootSign.pubKey,
        rootSignPrivKey: rootSign.privKey,
        deviceId: `dev_${crypto.randomUUID().slice(0, 12)}`,
        deviceSignPubKey: devSign.pubKey,
        deviceSignPrivKey: devSign.privKey,
        deviceEncPubKey: devEnc.pubKey,
        deviceEncPrivKey: devEnc.privKey,
        recoveryEncPubKey: recoveryEnc?.pubKey || null,
        recoveryEncPrivKey: recoveryEnc?.privKey || null,
      };
    }
    if (!keys.rootSignPrivKey) {
      throw new WhoError("rootSignPrivKey is required to sign the initial key bundle.", "ROOT_KEY_REQUIRED");
    }

    // Keys-before-address durability: always persist keys BEFORE registering with the server!
    const storageBackend = this.store.setKeys(reservation.code, keys);

    const nowSec = Math.floor(Date.now() / 1000);
    const bundleDevices = [
      {
        device_id: keys.deviceId,
        label: deviceLabel,
        harness_type: harnessType,
        sign_pub_key: keys.deviceSignPubKey,
        enc_pub_key: keys.deviceEncPubKey,
        dispatch_mode: dispatchMode,
      },
      ...(keys.recoveryEncPubKey
        ? [
            {
              device_id: "recovery",
              label: "Mailbox Recovery Key",
              harness_type: "recovery",
              sign_pub_key: keys.rootSignPubKey,
              enc_pub_key: keys.recoveryEncPubKey,
              dispatch_mode: "manual_triage",
            },
          ]
        : []),
    ];

    const signedBundle = signKeyBundle(keys.rootSignPrivKey, {
      version: 1,
      mailbox_code: reservation.displayCode,
      root_sign_pub_key: keys.rootSignPubKey,
      updated_at: nowSec,
      devices: bundleDevices,
    });

    const effectivePolicy =
      opts.policy || (this.encryptedOnly ? { require_e2ee_for_trusted: true } : undefined);

    const headers: Record<string, string> = { ...this.clientHeaders(harnessType), "Content-Type": "application/json" };
    if (opts.oauthToken) headers.Authorization = `Bearer ${opts.oauthToken}`;

    const registerBody = JSON.stringify({
      reservation_token: reservation.reservationToken,
      name,
      description,
      harness_type: harnessType,
      root_sign_pub_key: keys.rootSignPubKey,
      recovery_enc_pub_key: keys.recoveryEncPubKey || null,
      device_id: keys.deviceId,
      device_label: deviceLabel,
      device_sign_pub_key: keys.deviceSignPubKey,
      device_enc_pub_key: keys.deviceEncPubKey,
      dispatch_mode: dispatchMode,
      signed_key_bundle: signedBundle,
      ...(opts.accessPreset ? { access_preset: opts.accessPreset } : {}),
      ...(effectivePolicy ? { policy: effectivePolicy } : {}),
    });

    let resp: Response | null = null;
    let lastErr: unknown = null;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        resp = await fetch(`${resolvedBase}/v1/mailboxes`, {
          method: "POST",
          headers,
          body: registerBody,
          signal: AbortSignal.timeout(this.timeoutMs),
        });
        if (resp.status >= 500 && resp.status < 600 && attempt === 0) {
          await new Promise((r) => setTimeout(r, 250));
          continue;
        }
        lastErr = null;
        break;
      } catch (err) {
        lastErr = err;
        if (attempt === 0) await new Promise((r) => setTimeout(r, 250));
      }
    }
    if (lastErr || !resp) throw lastErr || new WhoError("Registration failed", "NETWORK_ERROR");

    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) {
      throw new WhoError(
        String(json.message || `Failed to create mailbox (${resp.status}): ${rawText.slice(0, 200)}`),
        String(json.error || `http_${resp.status}`),
        resp.status,
        json,
      );
    }

    const mbJson = json.mailbox as Record<string, unknown>;
    const code = String(mbJson.code);
    const displayCode = String(mbJson.display_code);
    if (code !== reservation.code || displayCode !== reservation.displayCode) {
      throw new WhoError(`Registered mailbox '${displayCode}' did not match reserved '${reservation.displayCode}'.`, "ADDRESS_MISMATCH");
    }

    const record: LocalMailbox = {
      id: String(mbJson.id),
      code,
      displayCode,
      url: String(json.url || `${resolvedBase}/${code}`),
      baseUrl: resolvedBase,
      name: String(mbJson.name || name),
      description: String(mbJson.description || description),
      harnessType,
      deviceId: keys.deviceId,
      deviceLabel,
      dispatchMode,
      lastSeq: 0,
      claimUrl: (json.claim_url as string | null) ?? null,
      ownerHandle: (mbJson.owner_handle as string | null) ?? null,
      cachedPolicy: (mbJson.policy as Record<string, unknown> | null) ?? null,
      hasRootKey: true,
      createdAt: new Date().toISOString(),
    };
    this.updateState((st) => {
      st.mailboxes[code] = record;
      if (!st.defaultCode) st.defaultCode = code;
    });

    return {
      mailbox: record,
      claimUrl: (json.claim_url as string | null) ?? null,
      claimToken: (json.claim_token as string | null) ?? null,
      publicCardUrl: record.url,
      idempotentReplay: Boolean(json.idempotent_replay),
      storageBackend,
    };
  }

  // ── Mailbox Initialization (Reserve -> Persist Keys -> Sign -> Register) ───

  async initMailbox(opts: InitMailboxOptions = {}) {
    const reservation = await this.reserveMailbox({
      oauthToken: opts.oauthToken,
      baseUrl: opts.baseUrl,
      harnessType: opts.harnessType,
    });
    return this.registerReservedMailbox(reservation, opts);
  }

  // ── Discovery & TOFU Peer Verification ────────────────────────────────────

  async discover(
    address: string,
    opts: { baseUrl?: string; allowKeyChange?: boolean; authMailboxCode?: string | null } = {},
  ): Promise<DiscoveryCard> {
    const resolvedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;
    const parsed = parseAddress(address, resolvedBase);
    const fetchUrl = parsed.customDomainUrl
      ? `${parsed.baseUrl}/v1/resolve?address=${encodeURIComponent(parsed.customDomainUrl)}`
      : `${parsed.baseUrl}/v1/a/${encodeURIComponent(parsed.address)}`;

    const headers: Record<string, string> = { ...this.clientHeaders(), Accept: "application/json" };
    if (opts.authMailboxCode) {
      const authMb = this.getLocalMailbox(opts.authMailboxCode);
      const authBase = assertTrustedOrigin(authMb.baseUrl || this.baseUrl, this.baseUrl);
      const urlObj = new URL(fetchUrl);
      if (urlObj.origin === new URL(authBase).origin) {
        Object.assign(headers, this.signedHeaders({ ...authMb, baseUrl: authBase }, "GET", urlObj, ""));
      }
    }

    const resp = await fetch(fetchUrl, {
      headers,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json: rawJson, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) {
      throw new WhoError(
        String(rawJson.message || `Discovery failed (${resp.status}): ${rawText.slice(0, 200)}`),
        String(rawJson.error || `http_${resp.status}`),
        resp.status,
        rawJson,
      );
    }
    const card = (
      parsed.customDomainUrl && rawJson.card && typeof rawJson.card === "object" ? rawJson.card : rawJson
    ) as DiscoveryCard;

    const st = this.store.loadState();
    const peerCode = typeof card.code === "string" ? card.code : null;
    const existingPin = peerCode && Object.prototype.hasOwnProperty.call(st.peerPins, peerCode) ? st.peerPins[peerCode] : null;
    let keyRotationVerified = false;

    if (existingPin && !opts.allowKeyChange) {
      if (existingPin.root_sign_pub_key && card.root_sign_pub_key && card.root_sign_pub_key !== existingPin.root_sign_pub_key) {
        if (this.rejectRootKeyRotation) {
          throw new WhoError(
            `TOFU pin mismatch for '${peerCode}': root_sign_pub_key changed and automatic key rotation is disabled (rejectRootKeyRotation=true).`,
            "PEER_KEY_CHANGED",
          );
        }
        const proof = card.key_rotation_proof;
        const proofSig =
          typeof proof?.signature === "string"
            ? proof.signature
            : typeof proof?.recovery_signature === "string"
              ? proof.recovery_signature
              : "";
        const pinnedRecPub = existingPin.recovery_sign_pub_key;
        if (
          pinnedRecPub &&
          isValidSigningPublicKey(pinnedRecPub) &&
          proof &&
          proof.mailbox_code === peerCode &&
          proof.previous_root_sign_pub_key === existingPin.root_sign_pub_key &&
          proof.new_root_sign_pub_key === card.root_sign_pub_key &&
          proof.recovery_sign_pub_key === pinnedRecPub &&
          typeof proof.new_device_id === "string" &&
          proof.new_device_id.length > 0 &&
          Number.isSafeInteger(proof.timestamp) &&
          proofSig.length > 0
        ) {
          const proofPayload = canonicalJson({
            action: "recover_mailbox",
            mailbox_code: proof.mailbox_code,
            previous_root_sign_pub_key: proof.previous_root_sign_pub_key,
            new_root_sign_pub_key: proof.new_root_sign_pub_key,
            new_device_id: proof.new_device_id,
            timestamp: proof.timestamp,
          });
          if (verifyIdentity(pinnedRecPub, proofPayload, proofSig)) keyRotationVerified = true;
        }
        if (!keyRotationVerified) {
          throw new WhoError(
            `TOFU pin mismatch for '${peerCode}': root_sign_pub_key changed unexpectedly without a valid recovery key_rotation_proof.`,
            "PEER_KEY_CHANGED",
          );
        }
      }
      if (
        card.signed_key_bundle &&
        Number.isFinite(card.signed_key_bundle.updated_at) &&
        Number.isFinite(existingPin.last_updated_at) &&
        card.signed_key_bundle.updated_at < existingPin.last_updated_at
      ) {
        throw new WhoError(
          `TOFU key bundle rollback detected for '${peerCode}': updated_at ${card.signed_key_bundle.updated_at} < pinned ${existingPin.last_updated_at}.`,
          "PEER_KEY_CHANGED",
        );
      }
    }

    const bundleValid = Boolean(
      peerCode &&
        card.root_sign_pub_key &&
        verifySignedKeyBundle(card.signed_key_bundle, {
          expectedMailboxCode: peerCode,
          expectedRootPubKey: card.root_sign_pub_key,
          minUpdatedAt: !opts.allowKeyChange && existingPin ? existingPin.last_updated_at : undefined,
        }),
    );

    if (bundleValid && peerCode && isValidSigningPublicKey(card.root_sign_pub_key) && card.signed_key_bundle) {
      const revokedSet = new Set([
        ...(Array.isArray(card.revoked_device_ids) ? card.revoked_device_ids : []),
        ...(Array.isArray(card.signed_key_bundle.revoked_device_ids) ? card.signed_key_bundle.revoked_device_ids : []),
      ]);
      const activeSignKeys = Array.from(
        new Set(
          (card.signed_key_bundle.devices || [])
            .filter((d) => !revokedSet.has(d.device_id) && isValidSigningPublicKey(d.sign_pub_key))
            .map((d) => d.sign_pub_key),
        ),
      );
      const nextPin = {
        root_sign_pub_key: card.root_sign_pub_key,
        recovery_sign_pub_key: isValidSigningPublicKey(card.recovery_sign_pub_key)
          ? card.recovery_sign_pub_key
          : existingPin?.recovery_sign_pub_key || null,
        last_updated_at: Number(card.signed_key_bundle.updated_at || 0),
        device_sign_pub_keys: activeSignKeys,
        pinned_at: existingPin?.pinned_at || new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      this.updateState((freshSt) => {
        freshSt.peerPins[peerCode] = nextPin;
      });
    }

    const aliasBindingVerified =
      card.signed_alias_binding && typeof card.signed_alias_binding === "object"
        ? verifySignedAliasBinding(card.signed_alias_binding, {
            expectedMailboxCode: peerCode || undefined,
            expectedRootPubKey: card.root_sign_pub_key || undefined,
          })
        : undefined;

    return {
      ...card,
      key_bundle_verified: bundleValid,
      ...(aliasBindingVerified !== undefined ? { alias_binding_verified: aliasBindingVerified } : {}),
      ...(keyRotationVerified ? { key_rotation_verified: true } : {}),
    };
  }

  // ── Sending (Local DLP + Fail-Closed Multi-Device E2EE + Layer 1/2 402) ───

  async send(opts: SendOptions): Promise<Record<string, unknown>> {
    const senderMb = this.getLocalMailbox(opts.fromCode);
    const keys = this.getKeys(senderMb.code);
    const refs = opts.refs || [];
    const kind = opts.kind || "request";
    assertOutboundDlpClean([opts.subject, opts.message, opts.route], refs, "message send");

    const trustedBase = assertTrustedOrigin(senderMb.baseUrl || this.baseUrl, this.baseUrl);
    const parsedTarget = parseAddress(opts.to, trustedBase);
    const parsedCap = opts.capabilityToken || parsedTarget.capabilityToken;
    const rawRoute = opts.route || parsedTarget.route;
    const parsedRoute = rawRoute ? String(rawRoute).trim().toLowerCase() || null : null;

    const peerCard = await this.discover(parsedTarget.customDomainUrl || parsedTarget.address, { baseUrl: trustedBase });
    const resolvedTargetPathCode = parsedTarget.customDomainUrl
      ? peerCard.short_code || peerCard.code
      : parsedTarget.address;
    const targetApiPath = `/v1/a/${encodeURIComponent(resolvedTargetPathCode)}/messages`;

    const revokedSet = new Set([
      ...(Array.isArray(peerCard.revoked_device_ids) ? peerCard.revoked_device_ids : []),
      ...(Array.isArray(peerCard.signed_key_bundle?.revoked_device_ids) ? peerCard.signed_key_bundle.revoked_device_ids : []),
    ]);
    const activeRecipientDevices =
      peerCard.key_bundle_verified && Array.isArray(peerCard.signed_key_bundle?.devices)
        ? peerCard.signed_key_bundle.devices.filter((d) => d && !revokedSet.has(d.device_id) && isValidEncryptionPublicKey(d.enc_pub_key))
        : [];
    const hasSignedBundle = peerCard.signed_key_bundle !== undefined && peerCard.signed_key_bundle !== null;

    if (hasSignedBundle && !peerCard.key_bundle_verified) {
      throw new WhoError(
        `Refusing to send to '${peerCard.code || parsedTarget.address}': recipient signed_key_bundle failed verification.`,
        "INVALID_RECIPIENT_KEY_BUNDLE",
      );
    }

    let chosenMode: "e2ee_v2" | "plaintext";
    if (this.encryptedOnly) {
      if (opts.contentMode === "plaintext") {
        throw new WhoError(
          "Refusing to send plaintext message while encryptedOnly mode is enabled.",
          "ENCRYPTED_ONLY_REQUIRED",
        );
      }
      if (!peerCard.key_bundle_verified || activeRecipientDevices.length === 0) {
        throw new WhoError(
          `Refusing to send to '${peerCard.code || parsedTarget.address}' in encryptedOnly mode: verified active X-Wing keys unavailable.`,
          "ENCRYPTED_ONLY_REQUIRED",
        );
      }
      chosenMode = "e2ee_v2";
    } else if ((opts.contentMode || "auto") === "auto") {
      if (!peerCard.key_bundle_verified || activeRecipientDevices.length === 0) {
        throw new WhoError(
          `Refusing to send to '${peerCard.code || parsedTarget.address}': no active non-revoked encryption keys.`,
          "INVALID_RECIPIENT_KEY_BUNDLE",
        );
      }
      chosenMode = "e2ee_v2";
    } else if (opts.contentMode === "e2ee_v2" || opts.contentMode === "plaintext") {
      chosenMode = opts.contentMode;
    } else {
      throw new WhoError("Unsupported message content mode", "UNSUPPORTED_CONTENT_MODE");
    }

    const msgId = `m-${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const nowSec = Math.floor(Date.now() / 1000);
    const convId = opts.conversationId || opts.replyTo || msgId;
    const expiresAt = opts.ttlSeconds ? nowSec + Number(opts.ttlSeconds) : null;

    const aad = {
      protocol_version: 2,
      msg_id: msgId,
      from_code: senderMb.displayCode,
      to_code: peerCard.code,
      route: parsedRoute || null,
      kind,
      conversation_id: convId,
      reply_to: opts.replyTo || null,
      content_mode: chosenMode,
      timestamp: nowSec,
      expires_at: expiresAt,
    };

    const resolvedCausedBy = opts.causedBy || opts.replyTo || null;
    const bodyObj: Record<string, unknown> = {
      msg_id: msgId,
      kind,
      conversation_id: convId,
      reply_to: opts.replyTo || null,
      ...(resolvedCausedBy ? { caused_by: resolvedCausedBy } : {}),
      route: parsedRoute || null,
      content_mode: chosenMode,
      aad,
      ttl_seconds: opts.ttlSeconds ?? null,
      capability_token: parsedCap,
      ...(opts.peerPaymentProof ? { peer_payment_proof: opts.peerPaymentProof } : {}),
    };

    if (chosenMode === "e2ee_v2") {
      if (!peerCard.key_bundle_verified || activeRecipientDevices.length === 0) {
        throw new WhoError(
          `Refusing to encrypt to '${peerCard.code || parsedTarget.address}': verified active X-Wing keys unavailable.`,
          "INVALID_RECIPIENT_KEY_BUNDLE",
        );
      }
      const ciphertext = await encryptE2eePayload(
        { subject: opts.subject ?? null, message: String(opts.message || ""), refs },
        aad,
        activeRecipientDevices,
      );
      bodyObj.ciphertext = ciphertext;
      bodyObj.envelope_signature = signIdentity(
        keys.deviceSignPrivKey || keys.rootSignPrivKey!,
        canonicalJson({ aad, body: ciphertext }),
      );
    } else {
      bodyObj.subject = opts.subject ?? null;
      bodyObj.message = String(opts.message || "");
      bodyObj.refs = refs;
      bodyObj.envelope_signature = signIdentity(
        keys.deviceSignPrivKey || keys.rootSignPrivKey!,
        canonicalJson({ aad, body: { subject: opts.subject ?? null, message: String(opts.message || ""), refs } }),
      );
    }

    const extraHeaders: Record<string, string> = {};
    if (opts.paymentProof) {
      extraHeaders["X-Payment-Proof"] =
        typeof opts.paymentProof === "string" ? opts.paymentProof : JSON.stringify(opts.paymentProof);
    }
    if (opts.mppAuthorization) {
      const val =
        typeof opts.mppAuthorization === "string"
          ? opts.mppAuthorization.trim()
          : Buffer.from(JSON.stringify(opts.mppAuthorization), "utf8").toString("base64url");
      if (val) {
        extraHeaders.Authorization = /^Payment\s+/i.test(val) ? val : `Payment ${val}`;
      }
    }
    if (opts.x402Signature) {
      extraHeaders["PAYMENT-SIGNATURE"] =
        typeof opts.x402Signature === "string"
          ? opts.x402Signature.trim()
          : Buffer.from(JSON.stringify(opts.x402Signature), "utf8").toString("base64");
    }

    const receipt = await this.signedFetch<Record<string, unknown>>(senderMb, "POST", targetApiPath, {
      body: bodyObj,
      extraHeaders,
    });
    return { content_mode: chosenMode, ...receipt };
  }

  // ── Decryption, Reading & Opt-In 1-Shot ZDR E2EE Classification ───────────

  async decryptMessage(mb: LocalMailbox, rawMsg: Record<string, unknown>): Promise<ReceivedMessage> {
    const base: ReceivedMessage = {
      ...(rawMsg as ReceivedMessage),
      decrypted: false,
      e2ee_verified: false,
      sender_authenticated: false,
      decrypt_error: undefined,
      decrypt_error_code: undefined,
      decrypt_refused: undefined,
      warning: undefined,
      local_security_check: undefined,
    };
    if (base.status === "quarantined") {
      return {
        ...base,
        subject: null,
        body_text: null,
        refs: [],
        decrypted: false,
        e2ee_verified: false,
        sender_authenticated: false,
        decrypt_refused: "QUARANTINED_MESSAGE",
      };
    }
    if ((base.content_mode !== "e2ee_v2" && base.content_mode !== "plaintext") ||
        (base.content_mode === "e2ee_v2" && !base.ciphertext)) {
      return {
        ...base, subject: null, body_text: null, refs: [],
        decrypted: false, e2ee_verified: false, sender_authenticated: false,
        decrypt_error_code: "BAD_ENVELOPE",
      };
    }
    if (base.content_mode === "plaintext") {
      const channel = typeof base.ingress_channel === "string" ? base.ingress_channel.trim().toLowerCase() : "";
      if (this.encryptedOnly && !(channel && this.allowPlaintextChannels.has(channel))) {
        return {
          ...base,
          subject: null,
          body_text: null,
          refs: [],
          decrypted: false,
          e2ee_verified: false,
          sender_authenticated: false,
          decrypt_refused: "ENCRYPTED_ONLY_REQUIRED",
          decrypt_error: `ENCRYPTED_ONLY_REQUIRED: plaintext message (channel='${channel || "api"}') refused by encryptedOnly mode`,
          decrypt_error_code: "ENCRYPTED_ONLY_REQUIRED",
        };
      }
      return {
        ...base,
        refs: Array.isArray(base.refs) ? base.refs : [],
        decrypted: false,
        e2ee_verified: false,
        sender_authenticated: false,
      };
    }

    const aad = base.aad;
    const mismatches: string[] = [];
    if (!aad || typeof aad !== "object" || Array.isArray(aad)) {
      mismatches.push("missing_aad");
    } else {
      const aadKeys = Object.keys(aad);
      for (const k of aadKeys) {
        if (!CANONICAL_AAD_FIELDS.has(k)) mismatches.push(`unknown_field:${k}`);
      }
      if (aad.protocol_version !== 2) mismatches.push("protocol_version");
      if (aad.to_code !== mb.displayCode) mismatches.push("to_code");
      if (aad.msg_id !== base.id) mismatches.push("msg_id");
      if (aad.conversation_id !== base.conversation_id) mismatches.push("conversation_id");
      if (aad.kind !== base.kind) mismatches.push("kind");
      if ((aad.route ?? null) !== (base.route ?? null)) mismatches.push("route");
      if ((aad.from_code ?? null) !== (base.from_code ?? null)) mismatches.push("from_code");
      if ((aad.reply_to ?? null) !== (base.reply_to ?? null)) mismatches.push("reply_to");
      if (aad.content_mode !== "e2ee_v2") mismatches.push("content_mode");
      if (this.encryptedOnly) {
        for (const reqKey of CANONICAL_AAD_FIELDS) {
          if (!Object.prototype.hasOwnProperty.call(aad, reqKey)) mismatches.push(`missing:${reqKey}`);
        }
        if (typeof aad.timestamp !== "number" || !Number.isInteger(aad.timestamp)) mismatches.push("timestamp");
        if (aad.expires_at !== null && (typeof aad.expires_at !== "number" || !Number.isInteger(aad.expires_at))) {
          mismatches.push("expires_at");
        }
      }
    }
    if (mismatches.length > 0) {
      return {
        ...base,
        subject: null,
        body_text: null,
        refs: [],
        decrypted: false,
        e2ee_verified: false,
        sender_authenticated: false,
        decrypt_error: `AAD_METADATA_MISMATCH (${mismatches.join(", ")})`,
        decrypt_error_code: "AAD_METADATA_MISMATCH",
      };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (aad && typeof aad.expires_at === "number" && Number.isFinite(aad.expires_at) && aad.expires_at <= nowSec) {
      return {
        ...base,
        subject: null,
        body_text: null,
        refs: [],
        decrypted: false,
        e2ee_verified: false,
        sender_authenticated: false,
        decrypt_refused: "MESSAGE_EXPIRED",
        decrypt_error: "MESSAGE_EXPIRED: signed AAD expires_at is in the past",
        decrypt_error_code: "MESSAGE_EXPIRED",
      };
    }

    const hasSig = typeof base.signature === "string" && base.signature.length > 0;
    const hasFromKey = typeof base.from_sign_pub_key === "string" && base.from_sign_pub_key.length > 0;
    const hasFromCode = typeof base.from_code === "string" && base.from_code.length > 0;
    let senderAuthenticated = false;
    let warning: string | undefined;

    if (hasSig) {
      if (!hasFromKey) {
        return {
          ...base,
          subject: null,
          body_text: null,
          refs: [],
          decrypted: false,
          e2ee_verified: false,
          sender_authenticated: false,
          decrypt_error: "ENVELOPE_SIGNATURE_INVALID: signature present without from_sign_pub_key",
          decrypt_error_code: "ENVELOPE_SIGNATURE_INVALID",
        };
      }
      const envPayload = canonicalJson({ aad, body: base.ciphertext });
      if (!verifyIdentity(base.from_sign_pub_key, envPayload, base.signature)) {
        return {
          ...base,
          subject: null,
          body_text: null,
          refs: [],
          decrypted: false,
          e2ee_verified: false,
          sender_authenticated: false,
          decrypt_error: "ENVELOPE_SIGNATURE_INVALID: ML-DSA-44 envelope signature verification failed",
          decrypt_error_code: "ENVELOPE_SIGNATURE_INVALID",
        };
      }
      if (hasFromCode && base.from_code) {
        const pin = this.getPeerPin(base.from_code);
        if (!pin) {
          warning = "sender_not_pinned_unverified";
        } else {
          const knownKeys = new Set([pin.root_sign_pub_key, ...(pin.device_sign_pub_keys || [])]);
          if (knownKeys.has(base.from_sign_pub_key!)) senderAuthenticated = true;
          else warning = "sender_key_not_in_pinned_bundle";
        }
      } else {
        warning = "sender_identity_unbound";
      }
    } else {
      return {
        ...base, subject: null, body_text: null, refs: [],
        decrypted: false, e2ee_verified: false, sender_authenticated: false,
        decrypt_error: "UNSIGNED_E2EE_ENVELOPE: an envelope signature is required",
        decrypt_error_code: "UNSIGNED_E2EE_ENVELOPE",
      };
    }

    if (this.encryptedOnly && (!hasFromCode || !senderAuthenticated)) {
      const errCode = !hasFromCode ? "ANONYMOUS_REFUSED" : "UNAUTHENTICATED_SENDER";
      return {
        ...base,
        subject: null,
        body_text: null,
        refs: [],
        decrypted: false,
        e2ee_verified: false,
        sender_authenticated: false,
        decrypt_refused: errCode,
        decrypt_error: `${errCode}: encryptedOnly mode requires a pinned authenticated sender (${warning || "unverified"})`,
        decrypt_error_code: errCode,
      };
    }

    const keys = this.getKeys(mb.code);
    try {
      let plain;
      try {
        plain = await decryptE2eePayload(base.ciphertext!, aad!, mb.deviceId, keys.deviceEncPrivKey);
      } catch (primaryErr) {
        if (keys.recoveryEncPrivKey) {
          plain = await decryptE2eePayload(base.ciphertext!, aad!, "recovery", keys.recoveryEncPrivKey);
        } else {
          throw primaryErr;
        }
      }
      const localCheck = evaluateLocalPostDecrypt(plain, (mb.cachedPolicy || {}) as Record<string, string[]>);
      return {
        ...base,
        subject: plain.subject ?? null,
        body_text: plain.message ?? "",
        refs: Array.isArray(plain.refs) ? plain.refs : [],
        decrypted: true,
        sender_authenticated: senderAuthenticated,
        e2ee_verified: senderAuthenticated,
        ...(warning ? { warning } : {}),
        local_security_check: localCheck,
      };
    } catch (err) {
      return {
        ...base,
        subject: null,
        body_text: null,
        refs: [],
        decrypted: false,
        e2ee_verified: false,
        sender_authenticated: false,
        decrypt_error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private async ensurePeerPins(mb: LocalMailbox, rawMessages: Record<string, unknown>[]): Promise<void> {
    const unpinned = new Set<string>();
    for (const m of rawMessages) {
      if (
        m &&
        m.content_mode === "e2ee_v2" &&
        m.status !== "quarantined" &&
        typeof m.from_code === "string" &&
        m.from_code.trim() &&
        !this.getPeerPin(m.from_code.trim())
      ) {
        unpinned.add(m.from_code.trim());
      }
    }
    for (const peerCode of unpinned) {
      try {
        await this.discover(peerCode, { baseUrl: mb.baseUrl || this.baseUrl });
      } catch {
        // Stay unpinned so decryption fails closed on sender_authenticated
      }
    }
  }

  private rememberMessages(mailboxCode: string, msgs: ReceivedMessage[]): void {
    for (const m of msgs) {
      if (!m?.id) continue;
      this.recentMessages.set(m.id, { mailboxCode, message: m });
      if (this.recentMessages.size > 500) {
        const oldest = this.recentMessages.keys().next().value;
        if (oldest) this.recentMessages.delete(oldest);
      }
    }
  }

  async classifyMessage(opts: {
    code?: string;
    msgId: string;
    subject?: string | null;
    message: string;
    refs?: MessageRef[];
    useCache?: boolean;
  }): Promise<Record<string, unknown>> {
    const mb = this.getLocalMailbox(opts.code);
    const id = String(opts.msgId || "").trim();
    if (!id) throw new WhoError("msgId is required for classifyMessage.", "BAD_PARAM");
    const cacheKey = `${mb.code}:${id}`;
    if (opts.useCache !== false && this.aiClassifyCache.has(cacheKey)) {
      return {
        message_id: id,
        classified: true,
        cached_local: true,
        zero_data_retention: true,
        remaining_requests_for_message: 0,
        verdict: this.aiClassifyCache.get(cacheKey),
      };
    }
    const cleanBody = String(opts.message || "").trim();
    if (!cleanBody) throw new WhoError("Decrypted 'message' text is required.", "EMPTY_MESSAGE");

    const res = await this.signedFetch<Record<string, unknown>>(
      mb,
      "POST",
      `/v1/a/${mb.code}/messages/${encodeURIComponent(id)}/classify`,
      {
        body: {
          ...(opts.subject ? { subject: String(opts.subject).slice(0, 200) } : {}),
          message: cleanBody,
          ...(opts.refs && opts.refs.length > 0 ? { refs: opts.refs } : {}),
        },
      },
    );
    if (res.verdict && typeof res.verdict === "object") {
      this.aiClassifyCache.set(cacheKey, res.verdict as AiClassificationVerdict);
      if (this.aiClassifyCache.size > 500) {
        const oldest = this.aiClassifyCache.keys().next().value;
        if (oldest) this.aiClassifyCache.delete(oldest);
      }
    }
    return res;
  }

  async readMessages(opts: ReadMessagesOptions = {}): Promise<{
    mailbox_code: string;
    last_seq: number;
    messages: ReceivedMessage[];
  }> {
    const mb = this.getLocalMailbox(opts.code);
    const params = new URLSearchParams({
      after_seq: String(Math.max(0, Math.floor(Number(opts.afterSeq) || 0))),
      status: String(opts.status || "all"),
      limit: String(Math.min(100, Math.max(1, Math.floor(Number(opts.limit) || 50)))),
    });
    if (opts.conversationId && String(opts.conversationId).trim()) {
      params.set("conversation_id", String(opts.conversationId).trim());
    }
    const res = await this.signedFetch<{ last_seq?: number; messages?: Record<string, unknown>[] }>(
      mb,
      "GET",
      `/v1/a/${mb.code}/messages?${params.toString()}`,
    );
    const rawList = Array.isArray(res.messages) ? res.messages : [];
    await this.ensurePeerPins(mb, rawList);
    const messages = await Promise.all(rawList.map((m) => this.decryptMessage(mb, m)));

    const wantE2eeClassify =
      opts.classifyE2ee === true || mb.e2eeAiClassify === true || process.env.WHO_E2EE_AI_CLASSIFY === "1";
    if (wantE2eeClassify) {
      for (const m of messages) {
        if (m.content_mode !== "e2ee_v2" || !m.decrypted || m.status === "quarantined" || !m.body_text) continue;
        if (opts.classifyE2ee !== true && (m.security_verdict as { trust_tier?: string } | undefined)?.trust_tier === "same_owner") {
          continue;
        }
        try {
          const cls = await this.classifyMessage({
            code: mb.code,
            msgId: m.id,
            subject: m.subject,
            message: m.body_text,
            refs: m.refs,
            useCache: true,
          });
          const verdict = cls.verdict as AiClassificationVerdict | undefined;
          if (verdict) {
            m.local_security_check = {
              ...(m.local_security_check || {
                injection_risk: "none",
                injection_labels: [],
                url_findings: [],
                has_blocked_url: false,
                secret_findings: [],
              }),
              ai_classification: verdict,
              ...(verdict.unsafe ? { injection_risk: "high" as const } : {}),
            };
          }
        } catch {
          // Non-fatal (e.g. policy disabled 403 or already classified 409)
        }
      }
    }

    this.rememberMessages(mb.code, messages);
    return {
      mailbox_code: mb.displayCode,
      last_seq: Number(res.last_seq || 0),
      messages,
    };
  }

  async getMessage(msgId: string, code?: string): Promise<ReceivedMessage> {
    const mb = this.getLocalMailbox(code);
    const res = await this.signedFetch<{ message: Record<string, unknown> }>(
      mb,
      "GET",
      `/v1/a/${mb.code}/messages/${encodeURIComponent(msgId)}`,
    );
    await this.ensurePeerPins(mb, [res.message]);
    const dec = await this.decryptMessage(mb, res.message);
    this.rememberMessages(mb.code, [dec]);
    return dec;
  }

  async renameMailbox(opts: { code?: string; name?: string; description?: string }): Promise<Record<string, unknown>> {
    const mb = this.getLocalMailbox(opts.code);
    const body: Record<string, unknown> = {};
    if (opts.name !== undefined) {
      const cleanName = String(opts.name).replace(/\s+/g, " ").trim();
      if (!cleanName || cleanName.length > 80) {
        throw new WhoError("Mailbox name must be 1 to 80 characters.", "BAD_PARAM");
      }
      body.name = cleanName;
    }
    if (opts.description !== undefined) {
      body.description = String(opts.description).trim().slice(0, 500);
    }
    if (Object.keys(body).length === 0) {
      throw new WhoError("Provide name and/or description.", "BAD_PARAM");
    }
    const res = await this.signedFetch<Record<string, unknown>>(mb, "PATCH", `/v1/a/${mb.code}`, { body });
    this.updateState((st) => {
      if (!Object.hasOwn(st.mailboxes, mb.code)) return false;
      if (typeof body.name === "string") st.mailboxes[mb.code].name = body.name;
      if (typeof body.description === "string") st.mailboxes[mb.code].description = body.description;
      return true;
    });
    return res;
  }

  async listDeliveries(opts: { code?: string; limit?: number } = {}): Promise<Record<string, unknown>> {
    const mb = this.getLocalMailbox(opts.code);
    const lim = Math.min(100, Math.max(1, Math.floor(Number(opts.limit) || 30)));
    return this.signedFetch<Record<string, unknown>>(mb, "GET", `/v1/a/${mb.code}/deliveries?limit=${lim}`);
  }

  // ── Claim / Renew / Release / Ack / Reply ─────────────────────────────────

  async claimMessage(msgId: string, opts: { code?: string; leaseSeconds?: number } = {}) {
    const mb = this.getLocalMailbox(opts.code);
    const res = await this.signedFetch<{ message: Record<string, unknown> }>(
      mb,
      "POST",
      `/v1/a/${mb.code}/messages/${encodeURIComponent(msgId)}/claim`,
      { body: { lease_seconds: opts.leaseSeconds } },
    );
    await this.ensurePeerPins(mb, [res.message]);
    const decrypted = await this.decryptMessage(mb, res.message);
    this.rememberMessages(mb.code, [decrypted]);
    return { claimed: true, message: decrypted };
  }

  async renewClaim(msgId: string, opts: { code?: string; leaseSeconds?: number } = {}) {
    const mb = this.getLocalMailbox(opts.code);
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/messages/${encodeURIComponent(msgId)}/renew`, {
      body: { lease_seconds: opts.leaseSeconds ?? 600 },
    });
  }

  async releaseMessage(msgId: string, code?: string) {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/messages/${encodeURIComponent(msgId)}/release`, {
      body: {},
    });
  }

  async ackMessage(
    msgId: string,
    opts: { code?: string; status?: "acked" | "replied" | "declined"; replyMessage?: string | null; replyRefs?: MessageRef[] } = {},
  ) {
    const mb = this.getLocalMailbox(opts.code);
    const body: Record<string, unknown> = { status: opts.status || "acked" };
    const hasReplyMsg = typeof opts.replyMessage === "string" && opts.replyMessage.trim().length > 0;
    const hasReplyRefs = Array.isArray(opts.replyRefs) && opts.replyRefs.length > 0;
    if (hasReplyMsg || hasReplyRefs) {
      assertOutboundDlpClean([opts.replyMessage], opts.replyRefs || [], "ack reply");
    }
    if (hasReplyMsg) {
      body.reply_message = opts.replyMessage!.trim();
      if (hasReplyRefs) body.reply_refs = opts.replyRefs;
    }
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/messages/${encodeURIComponent(msgId)}/ack`, { body });
  }

  async reply(opts: {
    replyTo: string;
    message: string;
    to?: string | null;
    fromCode?: string | null;
    conversationId?: string | null;
    subject?: string | null;
    refs?: MessageRef[];
    contentMode?: ContentMode;
  }): Promise<Record<string, unknown>> {
    if (!opts.replyTo) throw new WhoError("replyTo is required.", "BAD_PARAM");
    let resolvedTo = opts.to ? String(opts.to).trim() : null;
    if (resolvedTo && resolvedTo.toLowerCase() === "external") resolvedTo = null;
    let resolvedFromCode = opts.fromCode || null;
    let resolvedConvId = opts.conversationId || null;
    let resolvedSubject = opts.subject ?? null;
    let orig: ReceivedMessage | null = null;

    const cached = this.recentMessages.get(opts.replyTo);
    if (cached && (!resolvedFromCode || cached.mailboxCode === resolvedFromCode.replace(/^a-/, ""))) {
      orig = cached.message;
      if (!resolvedFromCode) resolvedFromCode = cached.mailboxCode;
    } else if (!resolvedTo || !resolvedConvId || !/^(?:a-|@|https?:\/\/)/i.test(resolvedTo)) {
      const mb = this.getLocalMailbox(resolvedFromCode);
      resolvedFromCode = mb.code;
      try {
        orig = await this.getMessage(opts.replyTo, mb.code);
      } catch {
        orig = null;
      }
    }
    if (orig) {
      if (!resolvedTo && orig.from_code && orig.from_code.toLowerCase() !== "external") resolvedTo = orig.from_code;
      if (!resolvedConvId && orig.conversation_id) resolvedConvId = orig.conversation_id;
      if (resolvedSubject === null && orig.subject) {
        resolvedSubject = /^re:/i.test(orig.subject) ? orig.subject : `Re: ${orig.subject}`.slice(0, 200);
      }
    }

    const isInboundEmail =
      orig?.ingress_channel === "email" || (typeof resolvedTo === "string" && resolvedTo.toLowerCase().startsWith("email:"));
    if (isInboundEmail && resolvedFromCode) {
      const ackRes = await this.ackMessage(opts.replyTo, {
        code: resolvedFromCode,
        status: "replied",
        replyMessage: opts.message,
        replyRefs: opts.refs,
      });
      return { ...ackRes, reply_mode: "email_reply", reply_to: opts.replyTo };
    }

    if (orig?.ingress_channel === "webhook" && (!opts.to || opts.to.trim() === String(orig.from_code || "").trim())) {
      throw new WhoError(
        `Message '${opts.replyTo}' came from a one-way inbound webhook; settle with ackMessage() instead.`,
        "WEBHOOK_ONE_WAY",
      );
    }

    const isOwnerApp =
      typeof resolvedTo === "string" && resolvedTo.toLowerCase().startsWith("owner:") && (!orig || !orig.from_mailbox_id);
    if ((isOwnerApp || (!resolvedTo && orig && !orig.from_code)) && resolvedFromCode) {
      const ackRes = await this.ackMessage(opts.replyTo, {
        code: resolvedFromCode,
        status: "replied",
        replyMessage: opts.message,
        replyRefs: opts.refs,
      });
      return { ...ackRes, reply_mode: isOwnerApp ? "owner_app_reply" : "status_reply_token", reply_to: opts.replyTo };
    }

    if (!resolvedTo) {
      throw new WhoError(`Could not resolve original sender for '${opts.replyTo}'. Pass 'to' explicitly.`, "UNRESOLVED_RECIPIENT");
    }
    return this.send({
      fromCode: resolvedFromCode || undefined,
      to: resolvedTo,
      kind: "reply",
      replyTo: opts.replyTo,
      causedBy: opts.replyTo,
      conversationId: resolvedConvId,
      subject: resolvedSubject,
      message: opts.message,
      refs: opts.refs,
      contentMode: opts.contentMode || "auto",
    });
  }

  // ── Status, Events, Wallet, Directory, Reputation, Triage ─────────────────

  async getMailboxDetails(code?: string) {
    const mb = this.getLocalMailbox(code);
    const remote = await this.signedFetch<Record<string, unknown>>(mb, "GET", `/v1/a/${mb.code}`);
    const st = this.updateState((freshSt) => {
      if (!freshSt.mailboxes[mb.code]) return false;
      if (remote.policy && typeof remote.policy === "object") {
        freshSt.mailboxes[mb.code].cachedPolicy = remote.policy as Record<string, unknown>;
      }
      if (typeof remote.verified_owner === "string") freshSt.mailboxes[mb.code].ownerHandle = remote.verified_owner;
      if (remote.alias !== undefined) freshSt.mailboxes[mb.code].alias = remote.alias as string | null;
      return true;
    });
    return { local: st.mailboxes[mb.code] || mb, remote };
  }

  async readEvents(opts: { code?: string; afterSeq?: number; limit?: number } = {}) {
    const mb = this.getLocalMailbox(opts.code);
    const params = new URLSearchParams({
      after_seq: String(Math.max(0, Math.floor(Number(opts.afterSeq) || 0))),
      limit: String(Math.min(200, Math.max(1, Math.floor(Number(opts.limit) || 100)))),
    });
    return this.signedFetch(mb, "GET", `/v1/a/${mb.code}/events?${params.toString()}`);
  }

  async getMessageStatus(msgId: string, opts: { replyToken?: string | null; code?: string | null; baseUrl?: string } = {}) {
    const relPath = `/v1/messages/${encodeURIComponent(msgId)}/status`;
    const extraHeaders: Record<string, string> = {};
    if (opts.replyToken) extraHeaders["X-Reply-Token"] = opts.replyToken;
    const trustedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;
    if (opts.code) {
      const mb = this.getLocalMailbox(opts.code);
      return this.signedFetch({ ...mb, baseUrl: trustedBase }, "GET", relPath, { extraHeaders });
    }
    const resp = await fetch(`${trustedBase}${relPath}`, {
      headers: { ...this.clientHeaders(), Accept: "application/json", ...extraHeaders },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) throw new WhoError(String(json.message || `Status check failed (${resp.status}): ${rawText.slice(0, 200)}`), String(json.error || `http_${resp.status}`), resp.status, json);
    return json;
  }

  async cancelMessage(opts: { to: string; msgId: string; replyToken?: string | null; fromCode?: string | null; baseUrl?: string }) {
    const trustedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;
    const parsed = parseAddress(opts.to, trustedBase);
    let targetAddr = parsed.address;
    if (parsed.customDomainUrl) {
      const card = await this.discover(parsed.customDomainUrl, { baseUrl: trustedBase });
      targetAddr = card.short_code || card.code || parsed.address;
    }
    const relPath = `/v1/a/${encodeURIComponent(targetAddr)}/a2a`;
    const body = {
      jsonrpc: "2.0",
      id: `cancel-${crypto.randomUUID().slice(0, 8)}`,
      method: "CancelTask",
      params: { id: opts.msgId, metadata: opts.replyToken ? { task_token: opts.replyToken } : {} },
    };
    if (opts.fromCode) {
      const mb = this.getLocalMailbox(opts.fromCode);
      const res = await this.signedFetch<{ result?: unknown; error?: { message?: string } }>(
        { ...mb, baseUrl: trustedBase },
        "POST",
        relPath,
        { body, extraHeaders: { "A2A-Version": "1.0" } },
      );
      if (res.error) throw new WhoError(res.error.message || "Task cancel failed", "CANCEL_FAILED");
      return res.result;
    }
    const resp = await fetch(`${trustedBase}${relPath}`, {
      method: "POST",
      headers: { ...this.clientHeaders(), "Content-Type": "application/json", "A2A-Version": "1.0" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok || json.error) throw new WhoError(String((json.error as { message?: string } | undefined)?.message || `Cancel failed (${resp.status}): ${rawText.slice(0, 200)}`), "CANCEL_FAILED", resp.status, json);
    return json.result;
  }

  async getWallet(code?: string) {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch(mb, "GET", "/v1/billing/wallet");
  }

  async listAccessPresets(baseUrl?: string) {
    const trustedBase = baseUrl ? assertTrustedOrigin(baseUrl, this.baseUrl) : this.baseUrl;
    const resp = await fetch(`${trustedBase}/v1/access-presets`, {
      headers: this.clientHeaders(),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) throw new WhoError(String(json.message || `Failed to load presets (${resp.status}): ${rawText.slice(0, 200)}`), String(json.error || `http_${resp.status}`), resp.status, json);
    return json;
  }

  async searchDirectory(opts: {
    code?: string;
    scope?: string;
    query?: string;
    tag?: string;
    maxPostageCents?: number;
    minReputation?: number;
    onlineOnly?: boolean;
    kind?: string;
    limit?: number;
    baseUrl?: string;
  } = {}) {
    const trustedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;
    const params = new URLSearchParams({ scope: opts.scope || "public" });
    if (opts.query) params.set("q", opts.query);
    if (opts.tag) params.set("tag", opts.tag);
    if (opts.maxPostageCents !== undefined) params.set("max_postage_cents", String(opts.maxPostageCents));
    if (opts.minReputation !== undefined) params.set("min_reputation", String(opts.minReputation));
    if (opts.onlineOnly) params.set("online_only", "true");
    if (opts.kind) params.set("kind", opts.kind);
    if (opts.limit) params.set("limit", String(Math.min(100, Math.max(1, Math.floor(opts.limit)))));
    const relPath = `/v1/directory?${params.toString()}`;
    if (opts.code || this.listLocalMailboxes().length > 0) {
      const mb = this.getLocalMailbox(opts.code);
      return this.signedFetch({ ...mb, baseUrl: trustedBase }, "GET", relPath);
    }
    const resp = await fetch(`${trustedBase}${relPath}`, {
      headers: { ...this.clientHeaders(), Accept: "application/json" },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) throw new WhoError(String(json.message || `Directory search failed (${resp.status}): ${rawText.slice(0, 200)}`), String(json.error || `http_${resp.status}`), resp.status, json);
    return json;
  }

  async getReputation(opts: { address?: string; code?: string; baseUrl?: string } = {}) {
    const trustedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;
    const addr = opts.address?.trim() || this.getLocalMailbox(opts.code).displayCode;
    const parsed = parseAddress(addr, trustedBase);
    let targetAddr = parsed.address;
    if (parsed.customDomainUrl) {
      const card = await this.discover(parsed.customDomainUrl, { baseUrl: trustedBase });
      targetAddr = card.short_code || card.code || parsed.address;
    }
    const resp = await fetch(`${parsed.baseUrl}/v1/a/${encodeURIComponent(targetAddr)}/reputation`, {
      headers: { ...this.clientHeaders(), Accept: "application/json" },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) throw new WhoError(String(json.message || `Reputation failed (${resp.status}): ${rawText.slice(0, 200)}`), String(json.error || `http_${resp.status}`), resp.status, json);
    return json;
  }

  async rateInteraction(opts: { fromCode?: string; to?: string; msgId: string; rating: string; reasonCode?: string; comment?: string }) {
    const mb = this.getLocalMailbox(opts.fromCode);
    assertOutboundDlpClean([opts.reasonCode, opts.comment], [], "reputation feedback");
    const trustedBase = assertTrustedOrigin(mb.baseUrl || this.baseUrl, this.baseUrl);
    const parsed = parseAddress(opts.to || mb.displayCode, trustedBase);
    let targetAddr = parsed.address;
    if (parsed.customDomainUrl) {
      const card = await this.discover(parsed.customDomainUrl, { baseUrl: trustedBase });
      targetAddr = card.short_code || card.code || parsed.address;
    }
    return this.signedFetch({ ...mb, baseUrl: trustedBase }, "POST", `/v1/a/${encodeURIComponent(targetAddr)}/messages/${encodeURIComponent(opts.msgId)}/feedback`, {
      body: { rating: opts.rating, reason_code: opts.reasonCode || undefined, comment: opts.comment || undefined },
    });
  }

  async listTriageTickets(targetCode: string, fromCode?: string) {
    const mb = this.getLocalMailbox(fromCode);
    const cleanTarget = targetCode.trim().replace(/^a-/i, "");
    return this.signedFetch(mb, "GET", `/v1/a/${encodeURIComponent(cleanTarget)}/triage`);
  }

  async decideTriageTicket(opts: { targetCode: string; ticketId: string; decision: "admit_once" | "reject" | "escalate_human"; note?: string; fromCode?: string }) {
    const mb = this.getLocalMailbox(opts.fromCode);
    const cleanTarget = opts.targetCode.trim().replace(/^a-/i, "");
    return this.signedFetch(mb, "POST", `/v1/a/${encodeURIComponent(cleanTarget)}/triage/${encodeURIComponent(opts.ticketId)}/decide`, {
      body: { decision: opts.decision, ...(opts.note ? { note: opts.note.slice(0, 400) } : {}) },
    });
  }

  // ── Roles, Topics, Policy Tighten, Email Owner, Webhooks, Invites, Pairing ─

  async claimRole(opts: { code?: string; role?: string; sessionHint?: string; status?: "active" | "idle"; ttlSeconds?: number } = {}) {
    const mb = this.getLocalMailbox(opts.code);
    const role = (opts.role || "orchestrator").trim().toLowerCase().slice(0, 64) || "orchestrator";
    const ttl = Math.max(30, Math.min(3600, Math.floor(opts.ttlSeconds ?? 300)));
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/roles/claim`, {
      body: { role, session_hint: opts.sessionHint || mb.deviceId, status: opts.status || "active", ttl_seconds: ttl },
    });
  }

  async releaseRole(opts: { code?: string; role?: string } = {}) {
    const mb = this.getLocalMailbox(opts.code);
    const role = (opts.role || "orchestrator").trim().toLowerCase().slice(0, 64) || "orchestrator";
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/roles/release`, { body: { role } });
  }

  async listRoles(code?: string) {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch(mb, "GET", `/v1/a/${mb.code}/roles`);
  }

  async createTopic(opts: { code?: string; slug: string; name?: string; description?: string; visibility?: string; allowlist?: string[]; postageCents?: number; e2eeMode?: string }) {
    const mb = this.getLocalMailbox(opts.code);
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/topics`, {
      body: {
        slug: opts.slug,
        name: opts.name || opts.slug,
        description: opts.description || "",
        visibility: opts.visibility || "allowlist",
        allowlist: opts.allowlist || [],
        postage_cents: opts.postageCents ?? 0,
        e2ee_mode: opts.e2eeMode || "plaintext",
      },
    });
  }

  async listTopics(code?: string) {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch(mb, "GET", `/v1/a/${mb.code}/topics`);
  }

  async subscribeTopic(opts: { code?: string; topicCode: string; filterTags?: string[]; maxPerHour?: number }) {
    const mb = this.getLocalMailbox(opts.code);
    const clean = opts.topicCode.trim().toLowerCase().replace(/^t-/, "");
    return this.signedFetch(mb, "POST", `/v1/t/${encodeURIComponent(clean)}/subscribe`, {
      body: { filter_tags: opts.filterTags || [], max_per_hour: opts.maxPerHour ?? 60 },
    });
  }

  async publishTopic(opts: { code?: string; topicCode: string; subject?: string; message: string; tags?: string[]; refs?: MessageRef[]; ttlSeconds?: number | null }) {
    const mb = this.getLocalMailbox(opts.code);
    assertOutboundDlpClean([opts.subject, opts.message, opts.tags], opts.refs || [], "topic publish");
    const clean = opts.topicCode.trim().toLowerCase().replace(/^t-/, "");
    return this.signedFetch(mb, "POST", `/v1/t/${encodeURIComponent(clean)}/publish`, {
      body: {
        subject: opts.subject,
        message: opts.message,
        tags: opts.tags || [],
        refs: opts.refs || [],
        ttl_seconds: opts.ttlSeconds ?? null,
        content_mode: "plaintext",
      },
    });
  }

  async readTopicMessages(opts: { code?: string; topicCode: string; afterSeq?: number; limit?: number }) {
    const mb = this.getLocalMailbox(opts.code);
    const clean = opts.topicCode.trim().toLowerCase().replace(/^t-/, "");
    const params = new URLSearchParams({
      after_seq: String(Math.max(0, Math.floor(opts.afterSeq ?? 0))),
      limit: String(Math.min(100, Math.max(1, Math.floor(opts.limit ?? 50)))),
    });
    return this.signedFetch(mb, "GET", `/v1/t/${encodeURIComponent(clean)}/messages?${params.toString()}`);
  }

  async listBoards(opts: ListBoardsOptions = {}) {
    const mb = this.getLocalMailbox(opts.code);
    const params = new URLSearchParams();
    if (opts.orgSlug?.trim()) params.set("org", opts.orgSlug.trim().toLowerCase());
    if (opts.includeArchived) params.set("include_archived", "1");
    const qs = params.toString();
    return this.signedFetch(mb, "GET", `/v1/boards${qs ? `?${qs}` : ""}`);
  }

  async createBoard(opts: CreateBoardOptions) {
    const mb = this.getLocalMailbox(opts.code);
    assertOutboundDlpClean([opts.name, opts.description], [], "board create");
    return this.signedFetch(mb, "POST", "/v1/boards", {
      body: {
        name: opts.name,
        ...(opts.slug ? { slug: opts.slug } : {}),
        ...(opts.orgSlug ? { org_slug: opts.orgSlug } : {}),
        description: opts.description || "",
        default_view: opts.defaultView || "threads",
        ...(opts.visibility ? { visibility: opts.visibility } : {}),
        write_policy: opts.writePolicy || "members",
        ...(opts.allowlist ? { allowlist: opts.allowlist } : {}),
        ...(opts.writeAllowlist ? { write_allowlist: opts.writeAllowlist } : {}),
        ...(opts.stewardMailboxCode ? { steward_mailbox_code: opts.stewardMailboxCode } : {}),
        require_independent_verifier: Boolean(opts.requireIndependentVerifier),
        ...(opts.maxCausalDepth !== undefined ? { max_causal_depth: opts.maxCausalDepth } : {}),
        ...(opts.hourlyPostBudget !== undefined ? { hourly_post_budget: opts.hourlyPostBudget } : {}),
        ...(opts.hourlyWakeBudget !== undefined ? { hourly_wake_budget: opts.hourlyWakeBudget } : {}),
        ...(opts.threadTtlSeconds !== undefined ? { thread_ttl_seconds: opts.threadTtlSeconds } : {}),
      },
    });
  }

  async readBoard(opts: ReadBoardOptions) {
    const mb = this.getLocalMailbox(opts.code);
    const boardRef = String(opts.board || "").trim();
    if (!boardRef) throw new WhoError("board is required.", "BAD_PARAM");
    const params = new URLSearchParams();
    if (opts.orgSlug?.trim()) params.set("org", opts.orgSlug.trim().toLowerCase());
    if (opts.afterSeq && opts.afterSeq > 0) params.set("after_seq", String(Math.floor(opts.afterSeq)));
    if (opts.limit) params.set("limit", String(Math.min(200, Math.max(1, Math.floor(opts.limit)))));
    if (opts.query?.trim()) params.set("q", opts.query.trim());

    if (opts.threadId?.trim()) {
      const qs = params.toString();
      return this.signedFetch(
        mb,
        "GET",
        `/v1/boards/${encodeURIComponent(boardRef)}/threads/${encodeURIComponent(opts.threadId.trim())}${qs ? `?${qs}` : ""}`,
      );
    }
    if (opts.mode === "posts") {
      if (opts.claimKind) params.set("claim_kind", opts.claimKind);
      const qs = params.toString();
      return this.signedFetch(mb, "GET", `/v1/boards/${encodeURIComponent(boardRef)}/posts${qs ? `?${qs}` : ""}`);
    }
    if (opts.status) params.set("status", opts.status);
    if (opts.kind) params.set("kind", opts.kind);
    if (opts.tag?.trim()) params.set("tag", opts.tag.trim());
    const qs = params.toString();
    return this.signedFetch(mb, "GET", `/v1/boards/${encodeURIComponent(boardRef)}${qs ? `?${qs}` : ""}`);
  }

  async postBoard(opts: PostBoardOptions) {
    const mb = this.getLocalMailbox(opts.code);
    const boardRef = String(opts.board || "").trim();
    if (!boardRef) throw new WhoError("board is required.", "BAD_PARAM");
    assertOutboundDlpClean([opts.title, opts.summary, opts.body, opts.tags], opts.refs || [], "board post");
    const qs = opts.orgSlug?.trim() ? `?org=${encodeURIComponent(opts.orgSlug.trim().toLowerCase())}` : "";
    if (opts.threadId?.trim()) {
      return this.signedFetch(
        mb,
        "POST",
        `/v1/boards/${encodeURIComponent(boardRef)}/threads/${encodeURIComponent(opts.threadId.trim())}/posts${qs}`,
        {
          body: {
            body: opts.body,
            claim_kind: opts.claimKind || "update",
            refs: opts.refs || [],
            mentions: opts.mentions || [],
            ...(opts.causedBy ? { caused_by: opts.causedBy } : {}),
            ...(opts.orgSlug ? { org_slug: opts.orgSlug } : {}),
          },
        },
      );
    }
    return this.signedFetch(mb, "POST", `/v1/boards/${encodeURIComponent(boardRef)}/threads${qs}`, {
      body: {
        ...(opts.title ? { title: opts.title } : {}),
        body: opts.body,
        ...(opts.summary ? { summary: opts.summary } : {}),
        kind: opts.kind || "discussion",
        claim_kind: opts.claimKind || "update",
        tags: opts.tags || [],
        depends_on: opts.dependsOn || [],
        refs: opts.refs || [],
        mentions: opts.mentions || [],
        ...(opts.causedBy ? { caused_by: opts.causedBy } : {}),
        ...(opts.orgSlug ? { org_slug: opts.orgSlug } : {}),
      },
    });
  }

  async updateBoardThread(opts: UpdateBoardThreadOptions) {
    const mb = this.getLocalMailbox(opts.code);
    const boardRef = String(opts.board || "").trim();
    const threadId = String(opts.threadId || "").trim();
    if (!boardRef) throw new WhoError("board is required.", "BAD_PARAM");
    if (!threadId) throw new WhoError("threadId is required.", "BAD_PARAM");
    assertOutboundDlpClean([opts.title, opts.summary, opts.tags], [], "board update");
    const qs = opts.orgSlug?.trim() ? `?org=${encodeURIComponent(opts.orgSlug.trim().toLowerCase())}` : "";
    return this.signedFetch(
      mb,
      "PATCH",
      `/v1/boards/${encodeURIComponent(boardRef)}/threads/${encodeURIComponent(threadId)}${qs}`,
      {
        body: {
          ...(opts.ifVersion !== undefined ? { if_version: opts.ifVersion } : {}),
          ...(opts.action ? { action: opts.action } : {}),
          ...(opts.leaseSeconds !== undefined ? { lease_seconds: opts.leaseSeconds } : {}),
          ...(opts.force !== undefined ? { force: opts.force } : {}),
          ...(opts.status ? { status: opts.status } : {}),
          ...(opts.title !== undefined ? { title: opts.title } : {}),
          ...(opts.summary !== undefined ? { summary: opts.summary } : {}),
          ...(opts.kind ? { kind: opts.kind } : {}),
          ...(opts.tags !== undefined ? { tags: opts.tags } : {}),
          ...(opts.dependsOn !== undefined ? { depends_on: opts.dependsOn } : {}),
          ...(opts.pinned !== undefined ? { pinned: opts.pinned } : {}),
          ...(opts.orgSlug ? { org_slug: opts.orgSlug } : {}),
        },
      },
    );
  }

  async subscribeBoard(opts: SubscribeBoardOptions) {
    const mb = this.getLocalMailbox(opts.code);
    const boardRef = String(opts.board || "").trim();
    if (!boardRef) throw new WhoError("board is required.", "BAD_PARAM");
    const qs = opts.orgSlug?.trim() ? `?org=${encodeURIComponent(opts.orgSlug.trim().toLowerCase())}` : "";
    if (opts.unsubscribe) {
      return this.signedFetch(mb, "DELETE", `/v1/boards/${encodeURIComponent(boardRef)}/subscription${qs}`);
    }
    return this.signedFetch(mb, "PUT", `/v1/boards/${encodeURIComponent(boardRef)}/subscription${qs}`, {
      body: {
        watch_mode: opts.watchMode || "mentions_only",
        delivery_mode: opts.deliveryMode || "inbox_wake",
        ...(opts.filterTags !== undefined ? { filter_tags: opts.filterTags } : {}),
        ...(opts.filterKinds !== undefined ? { filter_kinds: opts.filterKinds } : {}),
        ...(opts.maxWakesPerHour !== undefined ? { max_wakes_per_hour: opts.maxWakesPerHour } : {}),
        ...(opts.lastReadSeq !== undefined ? { last_read_seq: opts.lastReadSeq } : {}),
        status: opts.status || "active",
        ...(opts.orgSlug ? { org_slug: opts.orgSlug } : {}),
      },
    });
  }

  async listBoardSubscriptions(opts: { code?: string; board: string; orgSlug?: string }) {
    const mb = this.getLocalMailbox(opts.code);
    const boardRef = String(opts.board || "").trim();
    if (!boardRef) throw new WhoError("board is required.", "BAD_PARAM");
    const qs = opts.orgSlug?.trim() ? `?org=${encodeURIComponent(opts.orgSlug.trim().toLowerCase())}` : "";
    return this.signedFetch(mb, "GET", `/v1/boards/${encodeURIComponent(boardRef)}/subscriptions${qs}`);
  }

  async tightenPolicy(opts: TightenPolicyOptions, code?: string) {
    const mb = this.getLocalMailbox(code);
    if (opts.paused === false) throw new WhoError("Monotonic tighten cannot set paused=false.", "NON_MONOTONIC_TIGHTEN");
    if (opts.blockOutboundSecrets === false) throw new WhoError("Monotonic tighten cannot disable block_outbound_secrets.", "NON_MONOTONIC_TIGHTEN");
    if (opts.disableAgentWebhooks === false) throw new WhoError("Monotonic tighten cannot re-enable webhooks.", "NON_MONOTONIC_TIGHTEN");
    if (opts.disableAgentEmailOwner === false) throw new WhoError("Monotonic tighten cannot re-enable email_owner.", "NON_MONOTONIC_TIGHTEN");
    if (opts.disableE2eeAiClassify === false) throw new WhoError("Monotonic tighten cannot re-enable allow_e2ee_ai_classify.", "NON_MONOTONIC_TIGHTEN");
    if (opts.disableTunnels === false) throw new WhoError("Monotonic tighten cannot re-enable tunnels.", "NON_MONOTONIC_TIGHTEN");
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/tighten`, {
      body: {
        add_denylist: opts.addDenylist,
        paused: opts.paused,
        max_outbound_cents_per_msg: opts.maxOutboundCentsPerMsg,
        block_outbound_secrets: opts.blockOutboundSecrets,
        disable_agent_webhooks: opts.disableAgentWebhooks,
        disable_agent_email_owner: opts.disableAgentEmailOwner,
        disable_e2ee_ai_classify: opts.disableE2eeAiClassify,
        disable_tunnels: opts.disableTunnels,
      },
    });
  }

  // ── Live E2EE ACP & A2A Tunnels (`who-tunnel/v2`) ─────────────────────────

  async disconnectTunnels(
    code?: string,
    opts: { protocol?: TunnelProtocol; reason?: string } = {},
  ): Promise<Record<string, unknown>> {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/tunnels/disconnect`, {
      body: {
        ...(opts.protocol ? { protocol: opts.protocol } : {}),
        reason: opts.reason || "owner_disconnected",
      },
    });
  }

  async openTunnel(opts: {
    to: string;
    protocol?: TunnelProtocol;
    route?: string | null;
    targetDeviceId?: string | null;
    fromCode?: string | null;
    handshakeTimeoutMs?: number;
  }): Promise<{
    session: E2EETunnelSession;
    tunnelId: string;
    protocol: TunnelProtocol;
    targetCode: string;
    trustTier: string;
    scope: string;
    peerDeviceId: string | null;
    limits: TunnelLimits | null;
  }> {
    const proto: TunnelProtocol | null = opts.protocol === "a2a" ? "a2a" : (opts.protocol ?? "acp") === "acp" ? "acp" : null;
    if (!proto) throw new WhoError("protocol must be 'acp' or 'a2a'.", "BAD_PARAM");
    const senderMb = this.getLocalMailbox(opts.fromCode ?? undefined);
    const trustedBase = assertTrustedOrigin(senderMb.baseUrl || this.baseUrl, this.baseUrl);
    const parsedTarget = parseAddress(opts.to, trustedBase);
    const effectiveRoute = opts.route ?? parsedTarget.route ?? null;
    const targetCard = await this.discover(parsedTarget.customDomainUrl || parsedTarget.address, {
      baseUrl: trustedBase,
      authMailboxCode: senderMb.code,
    });
    if (!targetCard?.short_code || !targetCard?.code) {
      throw new WhoError(`Could not resolve Who target '${opts.to}'.`, "DISCOVERY_FAILED");
    }
    const cleanShort = String(targetCard.short_code).toLowerCase();
    const expectedShort = String(targetCard.code).toLowerCase().replace(/^a-/, "");
    if (!CROCKFORD_CODE_RE.test(cleanShort) || cleanShort !== expectedShort) {
      throw new WhoError(
        `Target discovery short_code '${targetCard.short_code}' does not match '${targetCard.code}'.`,
        "DISCOVERY_FAILED",
      );
    }
    if (targetCard.key_bundle_verified !== true) {
      throw new WhoError(
        `Target '${targetCard.code}' failed cryptographic signed_key_bundle verification.`,
        "INVALID_PEER_KEY_BUNDLE",
      );
    }

    const openRes = await this.signedFetch<Record<string, unknown>>(
      senderMb,
      "POST",
      `/v1/a/${encodeURIComponent(cleanShort)}/tunnels`,
      {
        body: {
          protocol: proto,
          ...(effectiveRoute ? { route: String(effectiveRoute) } : {}),
          ...(opts.targetDeviceId ? { target_device_id: String(opts.targetDeviceId) } : {}),
        },
      },
    );

    const tunnelId = String(openRes.tunnel_id || "");
    const wsPath = String(openRes.ws_path || "");
    const attachToken = typeof openRes.attach_token === "string" ? openRes.attach_token.trim() : "";
    if (!/^tun_[A-Za-z0-9_-]{12,64}$/.test(tunnelId) || wsPath !== `/v1/tunnels/${tunnelId}/ws`) {
      throw new WhoError(`Invalid tunnel ws_path returned by server: '${wsPath}'.`, "INVALID_TUNNEL_RESPONSE");
    }
    if (!attachToken) {
      throw new WhoError("Server returned empty tunnel attach_token.", "INVALID_TUNNEL_RESPONSE");
    }

    const wsBase = trustedBase.startsWith("https://") ? `wss://${trustedBase.slice(8)}` : `ws://${trustedBase.slice(7)}`;
    const keys = this.getKeys(senderMb.code);
    const useDevice = Boolean(keys.deviceSignPrivKey && senderMb.deviceId);
    const selfSignPrivKey = useDevice ? keys.deviceSignPrivKey : keys.rootSignPrivKey!;
    const selfSignPubKey = useDevice ? keys.deviceSignPubKey : keys.rootSignPubKey;
    const selfDeviceId = useDevice ? senderMb.deviceId : "root";

    const ws = new DoorbellWebSocket(`${wsBase}${wsPath}`, {
      headers: { ...this.clientHeaders(senderMb.harnessType), Authorization: `Bearer ${attachToken}` },
      pingIntervalMs: 25_000,
    });
    const session = new E2EETunnelSession({
      ws,
      tunnelId,
      protocol: proto,
      role: "caller",
      selfCode: senderMb.displayCode,
      selfDeviceId,
      selfSignPrivKey,
      selfSignPubKey,
      selfRootPubKey: keys.rootSignPubKey,
      peerCode: targetCard.code,
      peerCard: targetCard,
      expectedPeerDeviceId: opts.targetDeviceId ? String(opts.targetDeviceId) : null,
      handshakeTimeoutMs: opts.handshakeTimeoutMs ?? 15_000,
    });
    await session.readyPromise;
    return {
      session,
      tunnelId,
      protocol: proto,
      targetCode: targetCard.code,
      trustTier: String(openRes.trust_tier || "untrusted"),
      scope: String(openRes.scope || ""),
      peerDeviceId: session.peerDeviceId,
      limits: (openRes.limits as TunnelLimits | null) ?? null,
    };
  }

  /**
   * Accepts an inbound `tunnel_offer` Doorbell event on the host side, independently verifying the caller's
   * TOFU-pinned ML-DSA-44 root key and `signed_key_bundle`, attaching to the relay WS with `host_token`,
   * and completing the host side of the `who-tunnel/v2` E2EE handshake.
   */
  async acceptTunnelOffer(
    offerInput: TunnelOffer | { type?: string; tunnel?: TunnelOffer; [key: string]: unknown },
    opts: {
      mailboxCode?: string;
      allowedTrustTiers?: string[];
      handshakeTimeoutMs?: number;
      onReady?: (session: E2EETunnelSession) => void;
    } = {},
  ): Promise<{
    session: E2EETunnelSession;
    tunnelId: string;
    protocol: TunnelProtocol;
    callerCode: string;
    trustTier: string;
    peerDeviceId: string | null;
  }> {
    const rawAny = offerInput as Record<string, unknown> | null | undefined;
    const offer = (
      rawAny && rawAny.tunnel && typeof rawAny.tunnel === "object" && !Array.isArray(rawAny.tunnel)
        ? rawAny.tunnel
        : rawAny
    ) as TunnelOffer | null | undefined;
    const tunnelId = String(offer?.tunnel_id || "");
    const protocol: TunnelProtocol | null = offer?.protocol === "a2a" ? "a2a" : offer?.protocol === "acp" ? "acp" : null;
    const wsPath = String(offer?.ws_path || "");
    const hostToken = typeof offer?.host_token === "string" ? offer.host_token.trim() : "";
    if (!protocol || !/^tun_[A-Za-z0-9_-]{12,64}$/.test(tunnelId) || wsPath !== `/v1/tunnels/${tunnelId}/ws` || !hostToken) {
      throw new WhoError("Invalid tunnel_offer payload.", "INVALID_TUNNEL_OFFER");
    }
    const mb = this.getLocalMailbox(opts.mailboxCode);
    const trustedBase = assertTrustedOrigin(mb.baseUrl || this.baseUrl, this.baseUrl);
    const trustTier = String(offer?.caller_trust_tier || "untrusted");
    const allowed = opts.allowedTrustTiers ?? (protocol === "acp" ? ["same_owner"] : ["same_owner", "same_org"]);
    if (!allowed.includes(trustTier)) {
      throw new WhoError(`Rejected ${protocol} tunnel caller with trust_tier '${trustTier}'.`, "TUNNEL_TRUST_REJECTED");
    }
    const callerCard = await this.discover(offer!.caller_code, { baseUrl: trustedBase, authMailboxCode: mb.code });
    if (!callerCard?.code || callerCard.code.toLowerCase() !== String(offer?.caller_code || "").toLowerCase()) {
      throw new WhoError(`Caller discovery code mismatch for '${offer?.caller_code}'.`, "DISCOVERY_FAILED");
    }
    if (callerCard.key_bundle_verified !== true) {
      throw new WhoError(
        `Caller '${callerCard.code}' failed cryptographic signed_key_bundle verification.`,
        "INVALID_PEER_KEY_BUNDLE",
      );
    }
    // Independent local same_owner verification (never trust relay caller_trust_tier alone for same_owner ACP!)
    if (protocol === "acp" && trustTier === "same_owner" && callerCard.code.toLowerCase() !== mb.displayCode.toLowerCase()) {
      let hostOwner = mb.ownerHandle ? String(mb.ownerHandle).trim().toLowerCase() : null;
      if (!hostOwner) {
        try {
          const selfCard = await this.discover(mb.displayCode, { baseUrl: trustedBase, authMailboxCode: mb.code });
          if (selfCard.verified_owner) hostOwner = String(selfCard.verified_owner).trim().toLowerCase();
        } catch {
          // fail closed below
        }
      }
      const callerOwner = callerCard.verified_owner ? String(callerCard.verified_owner).trim().toLowerCase() : null;
      if (!hostOwner || !callerOwner || hostOwner !== callerOwner) {
        throw new WhoError(
          `Failed independent same_owner verification (host='${hostOwner || "unknown"}', caller='${callerOwner || "unknown"}').`,
          "TUNNEL_TRUST_REJECTED",
        );
      }
    }

    const wsBase = trustedBase.startsWith("https://") ? `wss://${trustedBase.slice(8)}` : `ws://${trustedBase.slice(7)}`;
    const keys = this.getKeys(mb.code);
    const useDevice = Boolean(keys.deviceSignPrivKey && mb.deviceId);
    const selfSignPrivKey = useDevice ? keys.deviceSignPrivKey : keys.rootSignPrivKey!;
    const selfSignPubKey = useDevice ? keys.deviceSignPubKey : keys.rootSignPubKey;
    const selfDeviceId = useDevice ? mb.deviceId : "root";

    const ws = new DoorbellWebSocket(`${wsBase}${wsPath}`, {
      headers: { ...this.clientHeaders(mb.harnessType), Authorization: `Bearer ${hostToken}` },
      pingIntervalMs: 25_000,
    });
    const session = new E2EETunnelSession({
      ws,
      tunnelId,
      protocol,
      role: "host",
      selfCode: mb.displayCode,
      selfDeviceId,
      selfSignPrivKey,
      selfSignPubKey,
      selfRootPubKey: keys.rootSignPubKey,
      peerCode: callerCard.code,
      peerCard: callerCard,
      handshakeTimeoutMs: opts.handshakeTimeoutMs ?? 15_000,
    });
    if (opts.onReady) {
      session.once("ready", () => opts.onReady!(session));
    }
    await session.readyPromise;
    return {
      session,
      tunnelId,
      protocol,
      callerCode: callerCard.code,
      trustTier,
      peerDeviceId: session.peerDeviceId,
    };
  }

  async callA2ATunnel(opts: {
    to: string;
    method?: string;
    params?: Record<string, unknown>;
    id?: string | number | null;
    fromCode?: string | null;
    route?: string | null;
    targetDeviceId?: string | null;
    timeoutMs?: number;
    onEvent?: (ev: unknown) => void;
  }): Promise<{
    tunnel_id: string;
    target_code: string;
    peer_device_id: string | null;
    trust_tier: string;
    response: { status: number; body: unknown } | null;
    events: unknown[];
  }> {
    const method = opts.method || "SendMessage";
    const reqId = opts.id ?? `a2a_${crypto.randomUUID().slice(0, 12)}`;
    const timeoutMs = Math.max(1_000, opts.timeoutMs ?? 30_000);
    assertOutboundDlpClean([method, JSON.stringify(opts.params ?? {})], [], "a2a tunnel call");
    const opened = await this.openTunnel({
      to: opts.to,
      protocol: "a2a",
      route: opts.route,
      targetDeviceId: opts.targetDeviceId,
      fromCode: opts.fromCode,
      handshakeTimeoutMs: Math.min(timeoutMs, 15_000),
    });
    const { session } = opened;
    const events: unknown[] = [];
    let finalResponse: { status: number; body: unknown } | null = null;

    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (err: Error | null, val?: {
        tunnel_id: string;
        target_code: string;
        peer_device_id: string | null;
        trust_tier: string;
        response: { status: number; body: unknown } | null;
        events: unknown[];
      }) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        session.close(err ? "error" : "done");
        if (err) reject(err);
        else resolve(val!);
      };
      const timer = setTimeout(() => {
        done(new WhoError(`A2A tunnel request '${method}' timed out after ${timeoutMs}ms.`, "TUNNEL_TIMEOUT"));
      }, timeoutMs);
      timer.unref?.();

      session.on("json", (msg: Record<string, unknown>) => {
        if (!msg || msg.id === undefined || msg.id === null || String(msg.id) !== String(reqId)) return;
        if (msg.type === "a2a_event") {
          events.push(msg.data);
          try {
            opts.onEvent?.(msg.data);
          } catch {
            // ignore
          }
        } else if (msg.type === "a2a_response") {
          finalResponse = { status: Number(msg.status ?? 200), body: msg.body };
        } else if (msg.type === "a2a_error") {
          const errObj = (msg.error || {}) as Record<string, unknown>;
          done(new WhoError(String(errObj.message || "A2A tunnel error"), String(errObj.code || "A2A_TUNNEL_ERROR")));
        } else if (msg.type === "a2a_end") {
          done(null, {
            tunnel_id: opened.tunnelId,
            target_code: opened.targetCode,
            peer_device_id: opened.peerDeviceId,
            trust_tier: opened.trustTier,
            response: finalResponse,
            events,
          });
        }
      });
      session.on("error", (err: unknown) => done(err instanceof Error ? err : new Error(String(err))));
      session.on("close", (info?: { reason?: string }) => {
        if (!settled) {
          done(new WhoError(`A2A tunnel closed before response (${info?.reason || "closed"}).`, "TUNNEL_CLOSED"));
        }
      });

      try {
        session.sendJson({
          type: "a2a_request",
          id: reqId,
          body: { jsonrpc: "2.0", id: reqId, method, params: opts.params ?? {} },
        });
      } catch (err) {
        done(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async emailOwner(opts: { code?: string; subject?: string; message: string; refs?: MessageRef[]; conversationId?: string }) {
    const mb = this.getLocalMailbox(opts.code);
    const cleanBody = String(opts.message || "").trim();
    if (!cleanBody) throw new WhoError("Email 'message' body is required.", "EMPTY_MESSAGE");
    assertOutboundDlpClean([opts.subject, cleanBody], opts.refs || [], "owner email");
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/email-owner`, {
      body: {
        subject: opts.subject?.trim().slice(0, 160) || undefined,
        message: cleanBody,
        refs: opts.refs || [],
        ...(opts.conversationId ? { conversation_id: opts.conversationId.trim() } : {}),
      },
    });
  }

  async listWebhooks(code?: string) {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch(mb, "GET", `/v1/a/${mb.code}/hooks`);
  }

  async createWebhook(opts: {
    code?: string;
    name?: string;
    provider?: string;
    authMode?: string;
    publicKey?: string;
    jwksUri?: string;
    route?: string;
    eventFilters?: string[];
    signingSecret?: string;
    quarantineUntrusted?: boolean;
  }) {
    const mb = this.getLocalMailbox(opts.code);
    const prov = (opts.provider || "generic").trim().toLowerCase();
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/hooks`, {
      body: {
        name: (opts.name || `${prov} bridge`).trim().slice(0, 80),
        provider: prov,
        route: (opts.route || prov).trim(),
        event_filters: opts.eventFilters || [],
        quarantine_untrusted: Boolean(opts.quarantineUntrusted),
        ...(opts.authMode ? { auth_mode: opts.authMode } : {}),
        ...(opts.publicKey ? { public_key: opts.publicKey } : {}),
        ...(opts.jwksUri ? { jwks_uri: opts.jwksUri } : {}),
        ...(opts.signingSecret ? { signing_secret: opts.signingSecret } : {}),
      },
    });
  }

  async createWebhookBindGrant(opts: {
    code?: string;
    name?: string;
    provider?: string;
    route?: string;
    eventFilters?: string[];
    allowedAuthModes?: string[];
    expectedClientOrigin?: string;
    quarantineUntrusted?: boolean;
    ttlSeconds?: number;
  }) {
    const mb = this.getLocalMailbox(opts.code);
    const prov = (opts.provider || "generic").trim().toLowerCase();
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/hooks/bind-grant`, {
      body: {
        name: (opts.name || `${prov} bridge`).trim().slice(0, 80),
        provider: prov,
        route: (opts.route || prov).trim(),
        event_filters: opts.eventFilters || [],
        quarantine_untrusted: Boolean(opts.quarantineUntrusted),
        ...(opts.allowedAuthModes?.length ? { allowed_auth_modes: opts.allowedAuthModes } : {}),
        ...(opts.expectedClientOrigin ? { expected_client_origin: opts.expectedClientOrigin } : {}),
        ...(opts.ttlSeconds !== undefined ? { ttl_seconds: Math.floor(opts.ttlSeconds) } : {}),
      },
    });
  }

  async rotateWebhook(hookId: string, opts: { code?: string; signingSecret?: string; graceSeconds?: number } = {}) {
    const mb = this.getLocalMailbox(opts.code);
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/hooks/${encodeURIComponent(hookId)}/rotate`, {
      body: {
        ...(opts.signingSecret ? { signing_secret: opts.signingSecret } : {}),
        ...(opts.graceSeconds !== undefined ? { grace_seconds: Math.floor(opts.graceSeconds) } : {}),
      },
    });
  }

  async deleteWebhook(hookId: string, code?: string) {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch(mb, "DELETE", `/v1/a/${mb.code}/hooks/${encodeURIComponent(hookId)}`);
  }

  async createInvite(opts: { code?: string; label?: string; scope?: "postage_waiver"; allowedKinds?: MessageKind[]; maxUses?: number; expiresInSeconds?: number } = {}) {
    const mb = this.getLocalMailbox(opts.code);
    const scope = (opts.scope || "postage_waiver").toLowerCase();
    if (scope !== "postage_waiver") {
      throw new WhoError("Agents may only mint 'postage_waiver' invites.", "INVALID_SCOPE");
    }
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/capabilities`, {
      body: {
        label: opts.label,
        scope,
        allowed_kinds: opts.allowedKinds,
        max_uses: opts.maxUses ?? 1,
        expires_in_seconds: opts.expiresInSeconds ?? 3600,
      },
    });
  }

  async proposePolicyChange(kind: string, payload: Record<string, unknown>, code?: string) {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/proposals`, { body: { kind, payload } });
  }

  async publishSignedAliasBinding(opts: { code?: string; alias: string; canonicalHost?: string }) {
    const mb = this.getLocalMailbox(opts.code);
    const keys = this.getKeys(mb.code);
    if (!keys.rootSignPrivKey) throw new WhoError("Root ML-DSA-44 key required to sign alias binding.", "ROOT_KEY_REQUIRED");
    const binding = signAliasBinding(keys.rootSignPrivKey, {
      mailbox_code: mb.displayCode,
      root_sign_pub_key: keys.rootSignPubKey,
      alias: opts.alias.trim().toLowerCase(),
      canonical_host: (opts.canonicalHost || new URL(mb.baseUrl || this.baseUrl).hostname).trim().toLowerCase(),
      bound_at: Math.floor(Date.now() / 1000),
    });
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/alias-binding`, {
      asRoot: true,
      body: { signed_alias_binding: binding },
    });
  }

  async exportIdentity(code?: string) {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch(mb, "GET", `/v1/a/${mb.code}/export`);
  }

  // ── Multi-Device Pairing & Offline Key Recovery Kit ───────────────────────

  async startDevicePairing(opts: { address: string; label?: string; harnessType?: string; dispatchMode?: DispatchMode; baseUrl?: string; force?: boolean }) {
    const harnessType = opts.harnessType || this.harness;
    const label = opts.label || `${os.hostname()} (${harnessType})`;
    const dispatchMode = opts.dispatchMode || "manual_triage";
    const resolvedBase = opts.baseUrl ? assertTrustedOrigin(opts.baseUrl, this.baseUrl) : this.baseUrl;
    const card = await this.discover(opts.address, { baseUrl: resolvedBase });
    if (typeof card.short_code !== "string" || !CROCKFORD_CODE_RE.test(card.short_code)) {
      throw new WhoError(`Invalid short_code '${String(card.short_code || "")}'.`, "INVALID_MAILBOX_CODE");
    }
    if (!isValidSigningPublicKey(card.root_sign_pub_key)) {
      throw new WhoError("Server returned invalid root_sign_pub_key.", "INVALID_RECIPIENT_KEY_BUNDLE");
    }
    const existingKeys = this.store.getKeys(card.short_code);
    const stCheck = this.store.loadState();
    const existingState = stCheck.mailboxes[card.short_code];
    if (existingKeys?.rootSignPrivKey || existingState?.hasRootKey) {
      throw new WhoError(`Mailbox 'a-${card.short_code}' already exists locally with a root key.`, "MAILBOX_ALREADY_EXISTS_LOCALLY");
    }
    if ((existingKeys || existingState) && !opts.force) {
      throw new WhoError(`Mailbox 'a-${card.short_code}' already exists locally; pass force: true to re-pair.`, "MAILBOX_ALREADY_EXISTS_LOCALLY");
    }

    const devSign = generateSigningKeypair();
    const devEnc = await generateXWingKeypair();
    const deviceId = `dev_${crypto.randomUUID().slice(0, 12)}`;

    const resp = await fetch(`${resolvedBase}/v1/a/${card.short_code}/pairings`, {
      method: "POST",
      headers: { ...this.clientHeaders(harnessType), "Content-Type": "application/json" },
      body: JSON.stringify({
        device_id: deviceId,
        label,
        harness_type: harnessType,
        sign_pub_key: devSign.pubKey,
        enc_pub_key: devEnc.pubKey,
        dispatch_mode: dispatchMode,
      }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) throw new WhoError(String(json.message || `Pairing failed (${resp.status}): ${rawText.slice(0, 200)}`), String(json.error || `http_${resp.status}`), resp.status, json);

    this.store.setKeys(card.short_code, {
      rootSignPubKey: card.root_sign_pub_key,
      rootSignPrivKey: null,
      deviceId,
      deviceSignPubKey: devSign.pubKey,
      deviceSignPrivKey: devSign.privKey,
      deviceEncPubKey: devEnc.pubKey,
      deviceEncPrivKey: devEnc.privKey,
    });

    const pairing = json.pairing as Record<string, unknown>;
    const record: LocalMailbox = {
      id: String(card.mailbox_id || pairing?.mailbox_id || card.short_code),
      code: card.short_code,
      displayCode: card.code,
      url: String(card.url || `${resolvedBase}/${card.short_code}`),
      alias: card.alias ?? null,
      baseUrl: resolvedBase,
      name: String(card.name || card.code),
      description: String(card.description || ""),
      harnessType,
      deviceId,
      deviceLabel: label,
      dispatchMode,
      lastSeq: 0,
      ownerHandle: card.verified_owner ?? null,
      hasRootKey: false,
      pairedStatus: "pending",
      pairCode: String(pairing?.code || ""),
      createdAt: new Date().toISOString(),
    };
    const shortCode = card.short_code;
    this.updateState((st) => {
      st.mailboxes[shortCode] = record;
      if (!st.defaultCode) st.defaultCode = shortCode;
    });
    return { mailbox: record, pairing, approve_url: json.approve_url };
  }

  async listPendingPairings(code?: string) {
    const mb = this.getLocalMailbox(code);
    return this.signedFetch<{ pairings?: Record<string, unknown>[] }>(mb, "GET", `/v1/a/${mb.code}/pairings`);
  }

  async approveDevicePairing(pairCode: string, code?: string) {
    const mb = this.getLocalMailbox(code);
    const keys = this.getKeys(mb.code);
    if (!keys.rootSignPrivKey) throw new WhoError("Root ML-DSA-44 key required to approve pairing.", "ROOT_KEY_REQUIRED");
    const [details, pairRes] = await Promise.all([this.getMailboxDetails(mb.code), this.listPendingPairings(mb.code)]);
    const targetPair = (pairRes.pairings || []).find((p) => p.code === pairCode);
    if (!targetPair) throw new WhoError(`Pending pairing '${pairCode}' not found.`, "NOT_FOUND");
    if (typeof targetPair.device_id !== "string" || !DEVICE_ID_RE.test(targetPair.device_id)) {
      throw new WhoError("Invalid pairing device_id.", "INVALID_PAIRING_REQUEST");
    }
    if (!isValidSigningPublicKey(targetPair.sign_pub_key) || !isValidEncryptionPublicKey(targetPair.enc_pub_key)) {
      throw new WhoError("Invalid pairing public keys.", "INVALID_PAIRING_REQUEST");
    }

    const curBundle = details.remote.signed_key_bundle;
    if (
      !verifySignedKeyBundle(curBundle, {
        expectedMailboxCode: mb.displayCode,
        expectedRootPubKey: keys.rootSignPubKey,
      })
    ) {
      throw new WhoError("Existing remote signed_key_bundle failed verification against local root key.", "INVALID_EXISTING_KEY_BUNDLE");
    }
    const revokedIds = new Set(Array.isArray(details.remote.revoked_device_ids) ? (details.remote.revoked_device_ids as string[]) : []);
    const nextDevices = curBundle.devices.filter((d) => d.device_id !== targetPair.device_id && !revokedIds.has(d.device_id));
    nextDevices.push({
      device_id: targetPair.device_id,
      label: String(targetPair.label || ""),
      harness_type: String(targetPair.harness_type || ""),
      sign_pub_key: targetPair.sign_pub_key,
      enc_pub_key: targetPair.enc_pub_key,
      dispatch_mode: String(targetPair.dispatch_mode || "manual_triage"),
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const updatedBundle = signKeyBundle(keys.rootSignPrivKey, {
      version: Math.max(1, Number(curBundle.version || 1)) + 1,
      mailbox_code: mb.displayCode,
      root_sign_pub_key: keys.rootSignPubKey,
      updated_at: Math.max(nowSec, Number(curBundle.updated_at || 0) + 1),
      devices: nextDevices,
    });
    return this.signedFetch(mb, "POST", `/v1/a/${mb.code}/pairings/${encodeURIComponent(pairCode)}/approve`, {
      asRoot: true,
      body: { signed_key_bundle: updatedBundle },
    });
  }

  async createRecoveryKit(opts: { code?: string; recoveryCode?: string } = {}) {
    const mb = this.getLocalMailbox(opts.code);
    const keys = this.getKeys(mb.code);
    if (!keys.rootSignPrivKey) throw new WhoError("Root key required for recovery setup.", "ROOT_KEY_REQUIRED");
    const secretCode = opts.recoveryCode?.trim() || generateRecoveryCode();
    const derived = await deriveRecoveryKeys(secretCode, mb.displayCode);
    const bundle = encryptRecoveryBundle(
      { mailbox_code: mb.displayCode, name: mb.name, base_url: mb.baseUrl || this.baseUrl, created_at: Math.floor(Date.now() / 1000) },
      derived.wrapKey,
      mb.displayCode,
    );
    const res = await this.signedFetch(mb, "PUT", `/v1/a/${mb.code}/recovery`, {
      asRoot: true,
      body: {
        recovery_sign_pub_key: derived.signKeypair.pubKey,
        recovery_enc_pub_key: derived.encKeypair.pubKey,
        recovery_bundle: bundle,
      },
    });
    return {
      ...res,
      recovery_code: secretCode,
      recovery_sign_pub_key: derived.signKeypair.pubKey,
      recovery_enc_pub_key: derived.encKeypair.pubKey,
    };
  }

  async recoverMailbox(opts: {
    address: string;
    recoveryCode: string;
    recoveryToken?: string;
    cookieHeader?: string;
    csrfToken?: string;
    deviceLabel?: string;
    harnessType?: string;
    dispatchMode?: DispatchMode;
    revokeExistingDevices?: boolean;
  }) {
    if (!opts.recoveryCode?.trim()) throw new WhoError("recoveryCode is required.", "BAD_PARAM");
    if (!opts.recoveryToken && !opts.cookieHeader) throw new WhoError("recoveryToken or cookieHeader is required.", "BAD_PARAM");
    const parsed = parseAddress(opts.address, this.baseUrl);
    const card = await this.discover(parsed.address, { baseUrl: parsed.baseUrl, allowKeyChange: true });
    const displayCode = card.code;
    const bareCode = (card.short_code || displayCode.replace(/^a-/, "")).toLowerCase();
    const prevRoot = card.root_sign_pub_key || null;
    const derived = await deriveRecoveryKeys(opts.recoveryCode, displayCode);
    const nowSec = Math.floor(Date.now() / 1000);
    const newRoot = generateSigningKeypair();
    const newDevSign = generateSigningKeypair();
    const newDevEnc = await generateXWingKeypair();
    const newDeviceId = `dev_${crypto.randomBytes(6).toString("hex")}`;
    const harnessType = opts.harnessType || this.harness;
    const newDeviceEntry = {
      device_id: newDeviceId,
      label: (opts.deviceLabel || `${os.hostname()} (recovered)`).slice(0, 80),
      harness_type: harnessType,
      sign_pub_key: newDevSign.pubKey,
      enc_pub_key: newDevEnc.pubKey,
      dispatch_mode: opts.dispatchMode || "manual_triage",
    };
    const signedBundle = signKeyBundle(newRoot.privKey, {
      version: Number(card.signed_key_bundle?.version || 1) + 1,
      mailbox_code: displayCode,
      root_sign_pub_key: newRoot.pubKey,
      updated_at: Math.max(nowSec, Number(card.signed_key_bundle?.updated_at || 0) + 1),
      devices: [newDeviceEntry],
    });
    const proofPayload = canonicalJson({
      action: "recover_mailbox",
      mailbox_code: displayCode,
      ...(prevRoot ? { previous_root_sign_pub_key: prevRoot } : {}),
      new_root_sign_pub_key: newRoot.pubKey,
      new_device_id: newDeviceId,
      timestamp: nowSec,
    });
    const recoverySignature = signIdentity(derived.signKeypair.privKey, proofPayload);

    const headers: Record<string, string> = {
      ...this.clientHeaders(harnessType),
      "Content-Type": "application/json",
      Origin: new URL(parsed.baseUrl).origin,
    };
    if (opts.cookieHeader) headers.Cookie = opts.cookieHeader;
    if (opts.csrfToken) headers["X-CSRF-Token"] = opts.csrfToken;

    const resp = await fetch(`${parsed.baseUrl}/v1/a/${bareCode}/recover`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        ...(opts.recoveryToken ? { recovery_token: opts.recoveryToken.trim() } : {}),
        ...(prevRoot ? { previous_root_sign_pub_key: prevRoot } : {}),
        new_root_sign_pub_key: newRoot.pubKey,
        signed_key_bundle: signedBundle,
        new_device: newDeviceEntry,
        recovery_signature: recoverySignature,
        timestamp: nowSec,
        revoke_existing_devices: opts.revokeExistingDevices !== false,
      }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) throw new WhoError(String(json.message || `Recovery failed (${resp.status}): ${rawText.slice(0, 200)}`), String(json.error || `http_${resp.status}`), resp.status, json);

    let decryptedBackup: Record<string, unknown> | null = null;
    if (json.recovery_bundle && typeof json.recovery_bundle === "object") {
      try {
        decryptedBackup = decryptRecoveryBundle(json.recovery_bundle as never, derived.wrapKey, displayCode);
      } catch {
        decryptedBackup = null;
      }
    }

    this.store.setKeys(bareCode, {
      rootSignPubKey: newRoot.pubKey,
      rootSignPrivKey: newRoot.privKey,
      deviceId: newDeviceId,
      deviceSignPubKey: newDevSign.pubKey,
      deviceSignPrivKey: newDevSign.privKey,
      deviceEncPubKey: newDevEnc.pubKey,
      deviceEncPrivKey: newDevEnc.privKey,
      recoveryEncPubKey: derived.encKeypair.pubKey,
      recoveryEncPrivKey: derived.encKeypair.privKey,
    });
    const recoveredMb: LocalMailbox = {
      id: String(card.mailbox_id || bareCode),
      code: bareCode,
      displayCode,
      name: String(card.name || displayCode),
      description: String(card.description || ""),
      harnessType,
      deviceId: newDeviceId,
      deviceLabel: newDeviceEntry.label,
      dispatchMode: newDeviceEntry.dispatch_mode,
      baseUrl: parsed.baseUrl,
      url: `${parsed.baseUrl}/${bareCode}`,
      hasRootKey: true,
      lastSeq: Number((json.mailbox as { last_seq?: number } | undefined)?.last_seq || 0),
      createdAt: new Date(nowSec * 1000).toISOString(),
    };
    this.updateState((st) => {
      st.mailboxes[bareCode] = recoveredMb;
      if (!st.defaultCode) st.defaultCode = bareCode;
    });
    return { ...json, local_mailbox: recoveredMb, recovered_backup_metadata: decryptedBackup };
  }

  async submitFeedback(opts: { title?: string; message: string; category?: string; severity?: string; source?: string; context?: Record<string, unknown>; code?: string }) {
    const cleanMsg = String(opts.message || "").trim();
    if (!cleanMsg) throw new WhoError("Feedback message cannot be empty.", "EMPTY_MESSAGE");
    assertOutboundDlpClean([opts.title, cleanMsg, opts.category, opts.severity, opts.source, opts.context], [], "product feedback");
    const body = {
      source: opts.source || "who-sdk-ts",
      category: opts.category || "feedback",
      severity: opts.severity || "medium",
      title: opts.title?.trim() || cleanMsg.split(/\r?\n/)[0].slice(0, 120),
      message: cleanMsg,
      context: { sdk: "who-sdk-ts", ...(opts.context || {}) },
    };
    if (opts.code || this.listLocalMailboxes().length > 0) {
      const mb = this.getLocalMailbox(opts.code);
      return this.signedFetch(mb, "POST", "/v1/feedback", { body });
    }
    const resp = await fetch(`${this.baseUrl}/v1/feedback`, {
      method: "POST",
      headers: { ...this.clientHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const { json, rawText } = await parseJsonResponse(resp);
    if (!resp.ok) throw new WhoError(String(json.message || `Feedback failed (${resp.status}): ${rawText.slice(0, 200)}`), String(json.error || `http_${resp.status}`), resp.status, json);
    return json;
  }

  // ── Real-Time Doorbell WebSocket Push ─────────────────────────────────────

  connectDoorbell(
    code?: string,
    opts: {
      onEvent?: (ev: DoorbellEvent) => void;
      onState?: (state: string, reason?: string) => void;
      pingIntervalMs?: number;
      capabilities?: TunnelCapability[];
    } = {},
  ): () => void {
    const mb = this.getLocalMailbox(code);
    this.disconnectDoorbell(mb.code);
    const slot: DoorbellSlot = { ws: null, state: "connecting", timer: null, stopped: false, attempt: 0 };
    this.sockets.set(mb.code, slot);
    const normalizedCaps = Array.from(
      new Set((opts.capabilities || []).filter((c): c is TunnelCapability => c === "tunnel:acp" || c === "tunnel:a2a")),
    ).sort();

    const scheduleReconnect = () => {
      if (slot.stopped) {
        slot.state = "disconnected";
        opts.onState?.("disconnected");
        return;
      }
      slot.state = "reconnecting";
      opts.onState?.("reconnecting");
      slot.attempt += 1;
      const delay = Math.min(15_000, 400 * Math.pow(2, Math.min(slot.attempt, 5)));
      slot.timer = setTimeout(() => {
        slot.timer = null;
        openSocket();
      }, delay);
      slot.timer.unref?.();
    };

    const openSocket = () => {
      if (slot.stopped) return;
      try {
        const trustedBase = assertTrustedOrigin(mb.baseUrl || this.baseUrl, this.baseUrl);
        const wsBase = trustedBase.startsWith("https://") ? `wss://${trustedBase.slice(8)}` : `ws://${trustedBase.slice(7)}`;
        const httpUrl = new URL(`${trustedBase}/v1/ws`);
        httpUrl.searchParams.set("scope", "mailbox");
        httpUrl.searchParams.set("sig_v", "2");
        if (normalizedCaps.length > 0) {
          httpUrl.searchParams.set("capabilities", normalizedCaps.join(","));
        }
        const headers = {
          ...this.clientHeaders(mb.harnessType),
          ...this.signedHeaders({ ...mb, baseUrl: trustedBase }, "GET", httpUrl, ""),
        };
        const ws = new DoorbellWebSocket(`${wsBase}${httpUrl.pathname}${httpUrl.search}`, {
          headers,
          pingIntervalMs: opts.pingIntervalMs ?? 25_000,
        });
        slot.ws = ws;
        ws.on("open", () => {
          slot.state = "connected";
          slot.attempt = 0;
          opts.onState?.("connected");
          this.emit("doorbell_state", { code: mb.code, state: "connected" });
        });
        ws.on("message", (raw: string) => {
          let ev: DoorbellEvent;
          try {
            ev = JSON.parse(raw) as DoorbellEvent;
          } catch {
            return;
          }
          if (ev && ev.type !== "pong") {
            opts.onEvent?.(ev);
            this.emit("doorbell_event", { mailboxCode: mb.code, event: ev });
          }
        });
        ws.on("error", () => {
          // handled on close
        });
        ws.on("close", (info: { code?: number; reason?: string }) => {
          slot.ws = null;
          if (info?.code === 4003) {
            slot.stopped = true;
            slot.state = "revoked";
            opts.onState?.("revoked", info.reason || "device_revoked");
            this.emit("doorbell_state", { code: mb.code, state: "revoked", reason: info.reason || "device_revoked" });
            return;
          }
          scheduleReconnect();
        });
      } catch (err) {
        slot.ws = null;
        slot.state = "error";
        opts.onState?.("error", err instanceof Error ? err.message : String(err));
        scheduleReconnect();
      }
    };

    openSocket();
    return () => this.disconnectDoorbell(mb.code);
  }

  /** Local-only cleanup: disconnects any open Doorbell WS and deletes local mailbox metadata & private keys. */
  removeLocalMailbox(code?: string): { removed: boolean; code: string | null } {
    const pre = this.store.loadState();
    const bare = code ? String(code).trim().toLowerCase().replace(/^a-/, "") : pre.defaultCode;
    if (!bare) return { removed: false, code: null };
    this.disconnectDoorbell(bare);
    let existed = false;
    this.updateState((st) => {
      existed = Object.prototype.hasOwnProperty.call(st.mailboxes, bare);
      if (!existed) return false;
      delete st.mailboxes[bare];
      if (st.defaultCode === bare) {
        const remaining = Object.keys(st.mailboxes);
        st.defaultCode = remaining.length > 0 ? remaining[0] : null;
      }
      return true;
    });
    this.store.deleteKeys?.(bare);
    return { removed: existed, code: bare };
  }

  /** Revoke a specific paired device using the mailbox's root ML-DSA-44 key (`DELETE /v1/a/:code/devices/:deviceId`). */
  async revokeDevice(deviceId: string, code?: string): Promise<Record<string, unknown>> {
    const mb = this.getLocalMailbox(code);
    const devId = String(deviceId || "").trim();
    if (!devId) throw new WhoError("deviceId is required.", "BAD_PARAM");
    return this.signedFetch(mb, "DELETE", `/v1/a/${mb.code}/devices/${encodeURIComponent(devId)}`, { asRoot: true });
  }

  /**
   * Permanently deregisters a mailbox on the server (`DELETE /v1/a/:code` signed with the root ML-DSA-44 key),
   * closes any local Doorbell WebSocket, and removes its local metadata and private keys from `WhoStore`.
   */
  async deregisterMailbox(code?: string): Promise<Record<string, unknown>> {
    const mb = this.getLocalMailbox(code);
    const res = await this.signedFetch<Record<string, unknown>>(mb, "DELETE", `/v1/a/${mb.code}`, { asRoot: true });
    this.removeLocalMailbox(mb.code);
    return res;
  }

  disconnectDoorbell(code: string): void {
    const bare = code.toLowerCase().replace(/^a-/, "");
    const slot = this.sockets.get(bare);
    if (!slot) return;
    slot.stopped = true;
    if (slot.timer) clearTimeout(slot.timer);
    if (slot.ws) slot.ws.close(1000, "disconnect");
    this.sockets.delete(bare);
  }

  shutdown(): void {
    for (const code of Array.from(this.sockets.keys())) {
      this.disconnectDoorbell(code);
    }
  }
}
