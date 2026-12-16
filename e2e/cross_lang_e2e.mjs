#!/usr/bin/env node
/**
 * 4-Language Cross-Interop E2E Suite (TypeScript <-> Python <-> Go <-> Rust)
 *
 * Proves full wire interoperability across all 4 native Who SDKs:
 * - Server-issued Reserve -> Sign -> Register (`initMailbox`) in TS, Python, Go, and Rust
 * - Live multi-device `e2ee_v2` encryption, ML-DSA-44 envelope signatures, AAD binding,
 *   and TOFU verification around the full 4-language ring: TS -> Py -> Go -> Rust -> TS
 * - Live real-time Doorbell WebSocket push verified in Python, Go, and Rust
 * - Claim + Ack lifecycle from Go
 * - Opt-in 1-shot ZDR E2EE `/classify` + monotonic `tightenPolicy` from Rust
 * - Cross-language `FileStore` portability (Python reads TS's persisted vault & state)
 *
 * By default, boots a self-contained local Who protocol harness (so CI and
 * contributors can run it standalone with zero external services). Set
 * `WHO_E2E_BASE_URL` (plus optional `WHO_E2E_OWNER_COOKIE` & `WHO_E2E_CSRF_TOKEN`)
 * to run against an external Who server instance instead.
 */
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  FileStore,
  WhoClient,
  buildRequestSigV2Canonical,
  codeFromUuid,
  verifyIdentity,
  verifySignedKeyBundle,
} from "../ts/dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SDK_ROOT = path.resolve(__dirname, "..");

function runJson(bin, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"], ...opts });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`Command timed out (${bin} ${args.join(" ")}):\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`));
    }, 30_000);
    child.stdout.on("data", (c) => (stdout += c.toString("utf8")));
    child.stderr.on("data", (c) => (stderr += c.toString("utf8")));
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code !== 0) {
        reject(new Error(`Command failed (${bin} ${args.join(" ")}):\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`));
        return;
      }
      try {
        resolve(JSON.parse(stdout.trim()));
      } catch {
        reject(new Error(`Bad JSON from ${bin} ${args.join(" ")}: ${stdout}\nSTDERR: ${stderr}`));
      }
    });
  });
}

function spawnWsWaiter(bin, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"], ...opts });
    let stdout = "";
    let stderr = "";
    let readyResolved = false;
    let resolveDone;
    let rejectDone;
    const donePromise = new Promise((r, j) => {
      resolveDone = r;
      rejectDone = j;
    });

    child.stdout.on("data", (c) => (stdout += c.toString("utf8")));
    child.stderr.on("data", (c) => {
      stderr += c.toString("utf8");
      if (!readyResolved && stderr.includes("WS_READY")) {
        readyResolved = true;
        resolve({ child, done: donePromise });
      }
    });
    child.on("close", (code) => {
      if (!readyResolved) {
        reject(new Error(`WS waiter exited (${code}) before ready:\n${stderr}\n${stdout}`));
        return;
      }
      if (code !== 0) {
        rejectDone(new Error(`WS waiter failed (${code}):\n${stderr}\n${stdout}`));
        return;
      }
      try {
        resolveDone(JSON.parse(stdout.trim()));
      } catch {
        rejectDone(new Error(`WS waiter bad JSON: ${stdout}`));
      }
    });
  });
}

function encodeWsTextFrame(text) {
  const payload = Buffer.from(text, "utf8");
  let header;
  if (payload.length < 126) {
    header = Buffer.from([0x81, payload.length]);
  } else if (payload.length < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(payload.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(payload.length), 2);
  }
  return Buffer.concat([header, payload]);
}

function attachWsFrameParser(socket, onFrame) {
  let buf = Buffer.alloc(0);
  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let plen = b1 & 0x7f;
      let offset = 2;
      if (plen === 126) {
        if (buf.length < 4) return;
        plen = buf.readUInt16BE(2);
        offset = 4;
      } else if (plen === 127) {
        if (buf.length < 10) return;
        plen = Number(buf.readBigUInt64BE(2));
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + plen) return;
      const maskKey = masked ? buf.subarray(offset, offset + 4) : null;
      const raw = Buffer.from(buf.subarray(offset + maskLen, offset + maskLen + plen));
      buf = buf.subarray(offset + maskLen + plen);
      if (maskKey) {
        for (let i = 0; i < raw.length; i += 1) raw[i] ^= maskKey[i & 3];
      }
      onFrame(opcode, raw);
    }
  });
}

/**
 * Self-contained in-process Who protocol harness verifying:
 * - ML-DSA-44 v2 signed requests & WS upgrades
 * - Reserve -> Sign -> Register signed_key_bundle validation
 * - Multi-mailbox discovery, E2EE message routing, strict 11-field AAD normalization
 * - Real-time Doorbell WebSocket push (RFC 6455)
 * - Claim / Ack settlement, 1-shot ZDR `/classify`, and monotonic `/tighten`
 */
async function startProtocolHarness() {
  const reservations = new Map();
  const mailboxes = new Map(); // bareCode -> record
  const messagesByMailbox = new Map(); // bareCode -> array
  const classifyUsed = new Set(); // `${code}:${msgId}`
  const wsClients = new Map(); // bareCode -> Set<{ socket, capabilities: Set<string> }>
  const tunnels = new Map(); // tunnelId -> { id, protocol, targetCode, callerCode, attachToken, hostToken, callerSock, hostSock, readySent }
  const relayedWireFrames = [];
  const openSockets = new Set();
  const classifyHits = [];
  let seqCounter = 0;

  function findMailbox(param) {
    const clean = decodeURIComponent(String(param || "")).trim().toLowerCase().replace(/^a-/, "");
    return mailboxes.get(clean) || null;
  }

  function verifyV2Auth(req, urlObj, rawBody) {
    const ver = req.headers["x-agent-sig-version"];
    const agentCode = String(req.headers["x-agent-code"] || "");
    const deviceId = String(req.headers["x-device-id"] || "");
    const ts = Number(req.headers["x-agent-timestamp"] || "0");
    const sig = String(req.headers["x-agent-signature"] || "");
    if (ver !== "2" || !agentCode || !sig) return null;
    const mb = findMailbox(agentCode);
    if (!mb) return null;
    let pubKey = mb.root_sign_pub_key;
    if (deviceId) {
      const dev = (mb.signed_key_bundle?.devices || []).find((d) => d.device_id === deviceId);
      if (!dev) return null;
      pubKey = dev.sign_pub_key;
    }
    const canonical = buildRequestSigV2Canonical({
      method: req.method,
      host: urlObj.host,
      pathAndQuery: `${urlObj.pathname}${urlObj.search}`,
      agentCode,
      deviceId,
      timestamp: ts,
      body: rawBody,
      nonce: req.headers["x-agent-nonce"] ? String(req.headers["x-agent-nonce"]) : undefined,
    });
    if (!verifyIdentity(pubKey, canonical, sig)) return null;
    return { mailbox: mb, deviceId, signPubKey: pubKey };
  }

  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const urlObj = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
      const pathname = urlObj.pathname;
      const sendJson = (status, obj) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(obj));
      };

      if (req.method === "GET" && pathname === "/health") {
        return sendJson(200, { ok: true });
      }

      if (req.method === "POST" && pathname === "/v1/mailboxes/reserve") {
        const body = JSON.parse(rawBody || "{}");
        const id = crypto.randomUUID();
        const code = codeFromUuid(id);
        const displayCode = `a-${code}`;
        const token = `rsv_${crypto.randomBytes(16).toString("hex")}`;
        reservations.set(token, { id, code, display_code: displayCode, root_sign_pub_key: body.root_sign_pub_key });
        return sendJson(201, {
          reservation_token: token,
          mailbox_id: id,
          code,
          display_code: displayCode,
          expires_at: Math.floor(Date.now() / 1000) + 600,
        });
      }

      if (req.method === "POST" && pathname === "/v1/mailboxes") {
        const body = JSON.parse(rawBody || "{}");
        const rsv = reservations.get(body.reservation_token);
        if (!rsv || !body.root_sign_pub_key) {
          return sendJson(400, { error: "INVALID_RESERVATION", message: "Invalid reservation_token" });
        }
        if (
          !verifySignedKeyBundle(body.signed_key_bundle, {
            expectedMailboxCode: rsv.display_code,
            expectedRootPubKey: body.root_sign_pub_key,
          })
        ) {
          return sendJson(400, { error: "INVALID_SIGNED_KEY_BUNDLE", message: "signed_key_bundle verification failed" });
        }
        const claimToken = `clm_${crypto.randomBytes(16).toString("hex")}`;
        const mb = {
          id: rsv.id,
          code: rsv.code,
          display_code: rsv.display_code,
          name: body.name || rsv.display_code,
          description: body.description || "",
          root_sign_pub_key: body.root_sign_pub_key,
          signed_key_bundle: body.signed_key_bundle,
          revoked_device_ids: [],
          claim_token: claimToken,
          policy: { allow_e2ee_ai_classify: true, allow_acp_tunnel: true, allow_a2a_tunnel: true, paused: false },
        };
        mailboxes.set(rsv.code, mb);
        messagesByMailbox.set(rsv.code, []);
        return sendJson(201, {
          mailbox: { id: mb.id, code: mb.code, display_code: mb.display_code, name: mb.name, policy: mb.policy },
          url: `http://${urlObj.host}/${mb.code}`,
          claim_url: `http://${urlObj.host}/claim/${claimToken}`,
          claim_token: claimToken,
        });
      }

      // Discovery card: GET /v1/a/:addr
      const discMatch = pathname.match(/^\/v1\/a\/([^/]+)$/);
      if (req.method === "GET" && discMatch) {
        const mb = findMailbox(discMatch[1]);
        if (!mb) return sendJson(404, { error: "NOT_FOUND", message: "Mailbox not found" });
        const auth = verifyV2Auth(req, urlObj, "");
        const entries = wsClients.get(mb.code) || new Set();
        let acpOnline = false;
        let a2aOnline = false;
        for (const e of entries) {
          if (e.capabilities.has("tunnel:acp")) acpOnline = true;
          if (e.capabilities.has("tunnel:a2a")) a2aOnline = true;
        }
        return sendJson(200, {
          protocol_version: 2,
          code: mb.display_code,
          short_code: mb.code,
          url: `http://${urlObj.host}/${mb.code}`,
          name: mb.name,
          root_sign_pub_key: mb.root_sign_pub_key,
          signed_key_bundle: mb.signed_key_bundle,
          revoked_device_ids: mb.revoked_device_ids,
          require_e2ee_for_trusted: true,
          require_plaintext_for_untrusted: false,
          ...(auth
            ? {
                verified_owner: "local-test-owner",
                tunnels: {
                  acp: Boolean(mb.policy.allow_acp_tunnel),
                  acp_scope: "same_owner",
                  a2a: Boolean(mb.policy.allow_a2a_tunnel),
                  a2a_scope: "team",
                  plan_tier: "paid",
                  max_concurrent_tunnels: 3,
                  acp_host_online: acpOnline,
                  a2a_host_online: a2aOnline,
                },
              }
            : {}),
        });
      }

      // Open live E2EE tunnel: POST /v1/a/:addr/tunnels
      const openTunMatch = pathname.match(/^\/v1\/a\/([^/]+)\/tunnels$/);
      if (req.method === "POST" && openTunMatch) {
        const target = findMailbox(openTunMatch[1]);
        if (!target) return sendJson(404, { error: "NOT_FOUND", message: "Target mailbox not found" });
        const caller = verifyV2Auth(req, urlObj, rawBody);
        if (!caller) return sendJson(401, { error: "UNAUTHORIZED", message: "Invalid v2 ML-DSA-44 request signature" });
        const body = JSON.parse(rawBody || "{}");
        const protocol = body.protocol === "a2a" ? "a2a" : "acp";
        if (
          (protocol === "acp" && !target.policy.allow_acp_tunnel) ||
          (protocol === "a2a" && !target.policy.allow_a2a_tunnel)
        ) {
          return sendJson(403, { error: "TUNNEL_DISABLED", message: `Live ${protocol.toUpperCase()} tunnels are disabled by mailbox policy` });
        }
        const requiredCap = `tunnel:${protocol}`;
        const hostEntries = Array.from(wsClients.get(target.code) || []).filter(
          (e) => !e.socket.destroyed && e.capabilities.has(requiredCap),
        );
        if (hostEntries.length === 0) {
          return sendJson(503, { error: "NO_TUNNEL_HOST_ONLINE", message: `No online host with capability ${requiredCap}` });
        }
        const tunnelId = `tun_${crypto.randomBytes(10).toString("hex")}`;
        const attachToken = `att_${crypto.randomBytes(16).toString("hex")}`;
        const hostToken = `hst_${crypto.randomBytes(16).toString("hex")}`;
        const wsPath = `/v1/tunnels/${tunnelId}/ws`;
        tunnels.set(tunnelId, {
          id: tunnelId,
          protocol,
          targetCode: target.code,
          callerCode: caller.mailbox.code,
          attachToken,
          hostToken,
          callerSock: null,
          hostSock: null,
          readySent: false,
        });
        const nowTs = Math.floor(Date.now() / 1000);
        const offerFrame = encodeWsTextFrame(
          JSON.stringify({
            type: "tunnel_offer",
            mailbox_code: target.display_code,
            seq: 0,
            route: body.route || null,
            from_code: caller.mailbox.display_code,
            from_owner_handle: "local-test-owner",
            target_device_id: null,
            timestamp: nowTs,
            tunnel: {
              tunnel_id: tunnelId,
              protocol,
              ws_path: wsPath,
              host_token: hostToken,
              expires_at: nowTs + 60,
              session_expires_at: null,
              caller_code: caller.mailbox.display_code,
              caller_owner_handle: "local-test-owner",
              caller_trust_tier: "same_owner",
              target_code: target.display_code,
              route: body.route || null,
            },
          }),
        );
        for (const h of hostEntries) {
          if (!h.socket.destroyed) h.socket.write(offerFrame);
        }
        return sendJson(201, {
          tunnel_id: tunnelId,
          protocol,
          ws_path: wsPath,
          attach_token: attachToken,
          trust_tier: "same_owner",
          scope: protocol === "acp" ? "same_owner" : "team",
          limits: {
            max_concurrent_tunnels: 3,
            active_tunnels: 1,
            max_session_seconds: null,
            max_frame_bytes: 1_048_576,
            max_sustained_fps: 100,
          },
        });
      }

      // Disconnect live tunnels: POST /v1/a/:addr/tunnels/disconnect
      const discTunMatch = pathname.match(/^\/v1\/a\/([^/]+)\/tunnels\/disconnect$/);
      if (req.method === "POST" && discTunMatch) {
        const auth = verifyV2Auth(req, urlObj, rawBody);
        const mb = findMailbox(discTunMatch[1]);
        if (!auth || !mb || auth.mailbox.code !== mb.code) return sendJson(401, { error: "UNAUTHORIZED" });
        const body = JSON.parse(rawBody || "{}");
        let count = 0;
        for (const t of tunnels.values()) {
          if (t.targetCode === mb.code || t.callerCode === mb.code) {
            if (t.callerSock && !t.callerSock.destroyed) t.callerSock.destroy();
            if (t.hostSock && !t.hostSock.destroyed) t.hostSock.destroy();
            count += 1;
          }
        }
        return sendJson(200, {
          disconnected_tunnels: count,
          mailbox_code: mb.display_code,
          reason: body.reason || "owner_disconnected",
        });
      }

      // Send message: POST /v1/a/:addr/messages
      const sendMatch = pathname.match(/^\/v1\/a\/([^/]+)\/messages$/);
      if (req.method === "POST" && sendMatch) {
        const target = findMailbox(sendMatch[1]);
        if (!target) return sendJson(404, { error: "NOT_FOUND", message: "Target mailbox not found" });
        const sender = verifyV2Auth(req, urlObj, rawBody);
        if (!sender) return sendJson(401, { error: "UNAUTHORIZED", message: "Invalid v2 ML-DSA-44 request signature" });
        const body = JSON.parse(rawBody || "{}");
        const nowSec = Math.floor(Date.now() / 1000);
        const defaultExpiresAt = nowSec + 604800;
        const rawAad = body.aad || {};
        // Mirror Who server's strict 11-field E2EE AAD normalization (catches missing/undefined expires_at!)
        const normalizedAad = {
          protocol_version: 2,
          msg_id: body.msg_id,
          from_code: sender.mailbox.display_code,
          to_code: target.display_code,
          route: body.route ?? null,
          kind: body.kind || "request",
          conversation_id: body.conversation_id || body.msg_id,
          reply_to: body.reply_to ?? null,
          content_mode: body.content_mode || "plaintext",
          timestamp: Number.isSafeInteger(Number(rawAad.timestamp)) ? Number(rawAad.timestamp) : nowSec,
          expires_at:
            rawAad.expires_at === null
              ? null
              : Number.isSafeInteger(Number(rawAad.expires_at))
                ? Number(rawAad.expires_at)
                : defaultExpiresAt,
        };
        const seq = ++seqCounter;
        const stored = {
          id: body.msg_id,
          seq,
          conversation_id: normalizedAad.conversation_id,
          kind: normalizedAad.kind,
          status: "available",
          content_mode: normalizedAad.content_mode,
          from_code: sender.mailbox.display_code,
          from_mailbox_id: sender.mailbox.id,
          from_sign_pub_key: sender.signPubKey,
          ingress_channel: "api",
          route: normalizedAad.route,
          reply_to: normalizedAad.reply_to,
          caused_by: body.caused_by ?? null,
          depth: 0,
          subject: body.subject ?? null,
          body_text: body.message ?? null,
          refs: Array.isArray(body.refs) ? body.refs : [],
          aad: normalizedAad,
          ciphertext: body.ciphertext ?? null,
          signature: body.envelope_signature ?? null,
          security_verdict: {
            trust_tier: "same_owner",
            lane: "team",
            decision: "allow",
            e2ee: normalizedAad.content_mode === "e2ee_v2",
            ai_scanned: false,
          },
        };
        messagesByMailbox.get(target.code).push(stored);

        // Push real-time Doorbell WS event to connected sockets
        const sockets = wsClients.get(target.code);
        if (sockets && sockets.size > 0) {
          const frame = encodeWsTextFrame(
            JSON.stringify({
              type: "message",
              msg_id: stored.id,
              seq: stored.seq,
              from_code: stored.from_code,
              content_mode: stored.content_mode,
            }),
          );
          for (const entry of sockets) {
            if (!entry.socket.destroyed) entry.socket.write(frame);
          }
        }
        return sendJson(201, { message_id: stored.id, seq: stored.seq, status: stored.status });
      }

      // Read messages: GET /v1/a/:code/messages
      const readMatch = pathname.match(/^\/v1\/a\/([^/]+)\/messages$/);
      if (req.method === "GET" && readMatch) {
        const auth = verifyV2Auth(req, urlObj, "");
        const mb = findMailbox(readMatch[1]);
        if (!auth || !mb || auth.mailbox.code !== mb.code) {
          return sendJson(401, { error: "UNAUTHORIZED", message: "Invalid v2 signature" });
        }
        const msgs = messagesByMailbox.get(mb.code) || [];
        const lastSeq = msgs.length ? msgs[msgs.length - 1].seq : 0;
        return sendJson(200, { mailbox_code: mb.display_code, last_seq: lastSeq, messages: msgs });
      }

      // Claim message: POST /v1/a/:code/messages/:id/claim
      const claimMatch = pathname.match(/^\/v1\/a\/([^/]+)\/messages\/([^/]+)\/claim$/);
      if (req.method === "POST" && claimMatch) {
        const auth = verifyV2Auth(req, urlObj, rawBody);
        const mb = findMailbox(claimMatch[1]);
        if (!auth || !mb || auth.mailbox.code !== mb.code) return sendJson(401, { error: "UNAUTHORIZED" });
        const msg = (messagesByMailbox.get(mb.code) || []).find((m) => m.id === claimMatch[2]);
        if (!msg) return sendJson(404, { error: "NOT_FOUND" });
        msg.status = "claimed";
        return sendJson(200, { claimed: true, message: msg });
      }

      // Ack message: POST /v1/a/:code/messages/:id/ack
      const ackMatch = pathname.match(/^\/v1\/a\/([^/]+)\/messages\/([^/]+)\/ack$/);
      if (req.method === "POST" && ackMatch) {
        const auth = verifyV2Auth(req, urlObj, rawBody);
        const mb = findMailbox(ackMatch[1]);
        if (!auth || !mb || auth.mailbox.code !== mb.code) return sendJson(401, { error: "UNAUTHORIZED" });
        const msg = (messagesByMailbox.get(mb.code) || []).find((m) => m.id === ackMatch[2]);
        if (!msg) return sendJson(404, { error: "NOT_FOUND" });
        const body = JSON.parse(rawBody || "{}");
        msg.status = body.status || "acked";
        return sendJson(200, { settled: true, message: msg });
      }

      // 1-shot ZDR E2EE /classify
      const clsMatch = pathname.match(/^\/v1\/a\/([^/]+)\/messages\/([^/]+)\/classify$/);
      if (req.method === "POST" && clsMatch) {
        const auth = verifyV2Auth(req, urlObj, rawBody);
        const mb = findMailbox(clsMatch[1]);
        if (!auth || !mb || auth.mailbox.code !== mb.code) return sendJson(401, { error: "UNAUTHORIZED" });
        if (!mb.policy.allow_e2ee_ai_classify) {
          return sendJson(403, { error: "E2EE_CLASSIFY_DISABLED", message: "Disabled by mailbox policy" });
        }
        const key = `${mb.code}:${clsMatch[2]}`;
        if (classifyUsed.has(key)) {
          return sendJson(429, { error: "CLASSIFY_LIMIT_EXCEEDED", message: "Limited to 1 classification per message" });
        }
        classifyUsed.add(key);
        const body = JSON.parse(rawBody || "{}");
        classifyHits.push({ code: mb.code, msgId: clsMatch[2], length: String(body.message || "").length });
        return sendJson(200, {
          message_id: clsMatch[2],
          classified: true,
          zero_data_retention: true,
          remaining_requests_for_message: 0,
          verdict: {
            scanned: true,
            unsafe: false,
            reason: null,
            wake_action: "wake",
            scores: { prompt_injection: 0.02, phishing_or_harm: 0.01, spam_or_noise: 0.03, actionable_for_agent: 0.95 },
            signals: [],
          },
        });
      }

      // Monotonic tighten: POST /v1/a/:code/tighten
      const tightenMatch = pathname.match(/^\/v1\/a\/([^/]+)\/tighten$/);
      if (req.method === "POST" && tightenMatch) {
        const auth = verifyV2Auth(req, urlObj, rawBody);
        const mb = findMailbox(tightenMatch[1]);
        if (!auth || !mb || auth.mailbox.code !== mb.code) return sendJson(401, { error: "UNAUTHORIZED" });
        const body = JSON.parse(rawBody || "{}");
        let disconnectedTunnels = 0;
        if (body.disable_e2ee_ai_classify === true) mb.policy.allow_e2ee_ai_classify = false;
        if (body.disable_tunnels === true) {
          mb.policy.allow_acp_tunnel = false;
          mb.policy.allow_a2a_tunnel = false;
          for (const t of tunnels.values()) {
            if (t.targetCode === mb.code || t.callerCode === mb.code) {
              if (t.callerSock && !t.callerSock.destroyed) t.callerSock.destroy();
              if (t.hostSock && !t.hostSock.destroyed) t.hostSock.destroy();
              disconnectedTunnels += 1;
            }
          }
        }
        if (body.paused === true) mb.policy.paused = true;
        return sendJson(200, { tightened: true, policy: mb.policy, disconnected_tunnels: disconnectedTunnels });
      }

      sendJson(404, { error: "NOT_FOUND", message: `Unhandled ${req.method} ${pathname}` });
    });
  });

  srv.on("connection", (s) => {
    openSockets.add(s);
    s.on("close", () => openSockets.delete(s));
  });

  srv.on("upgrade", (req, socket) => {
    openSockets.add(socket);
    const urlObj = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
    const key = req.headers["sec-websocket-key"];
    if (!key) {
      socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }

    // Live 2-party opaque tunnel relay: GET /v1/tunnels/:id/ws
    const tunWsMatch = urlObj.pathname.match(/^\/v1\/tunnels\/([^/]+)\/ws$/);
    if (tunWsMatch) {
      const tun = tunnels.get(tunWsMatch[1]);
      const authHdr = String(req.headers.authorization || "");
      const bearer = authHdr.startsWith("Bearer ") ? authHdr.slice(7).trim() : "";
      const role = tun && bearer === tun.attachToken ? "caller" : tun && bearer === tun.hostToken ? "host" : null;
      if (!tun || !role) {
        socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }
      const accept = crypto
        .createHash("sha1")
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest("base64");
      socket.write(
        `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );
      if (role === "caller") tun.callerSock = socket;
      else tun.hostSock = socket;
      const peerSock = () => (role === "caller" ? tun.hostSock : tun.callerSock);

      socket.write(encodeWsTextFrame(JSON.stringify({ type: "tunnel_attached", peer_connected: Boolean(peerSock()) })));
      if (tun.callerSock && tun.hostSock && !tun.readySent) {
        tun.readySent = true;
        const readyFrame = encodeWsTextFrame(
          JSON.stringify({ type: "tunnel_ready", tunnel_id: tun.id, protocol: tun.protocol }),
        );
        tun.callerSock.write(readyFrame);
        tun.hostSock.write(readyFrame);
      }

      attachWsFrameParser(socket, (opcode, raw) => {
        if (opcode === 0x8) {
          const peer = peerSock();
          if (peer && !peer.destroyed) {
            peer.write(encodeWsTextFrame(JSON.stringify({ type: "tunnel_close", reason: "peer_closed" })));
          }
          socket.destroy();
          return;
        }
        if (opcode === 0x1) {
          const text = raw.toString("utf8");
          if (text === "ping") {
            socket.write(encodeWsTextFrame("pong"));
            return;
          }
          relayedWireFrames.push(text);
          const peer = peerSock();
          if (peer && !peer.destroyed) {
            peer.write(encodeWsTextFrame(text));
          }
        }
      });

      socket.on("error", (error) => {
        if (error.code !== "ECONNRESET" && error.code !== "EPIPE") throw error;
        socket.destroy();
      });
      socket.on("close", () => {
        openSockets.delete(socket);
        const peer = peerSock();
        if (peer && !peer.destroyed) {
          peer.write(encodeWsTextFrame(JSON.stringify({ type: "tunnel_close", reason: "peer_disconnected" })));
        }
      });
      return;
    }

    const auth = verifyV2Auth(req, urlObj, "");
    if (!auth || urlObj.pathname !== "/v1/ws") {
      socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    const caps = new Set(
      (urlObj.searchParams.get("capabilities") || "")
        .split(",")
        .map((c) => c.trim())
        .filter(Boolean),
    );
    const entry = { socket, capabilities: caps };
    const code = auth.mailbox.code;
    if (!wsClients.has(code)) wsClients.set(code, new Set());
    wsClients.get(code).add(entry);
    attachWsFrameParser(socket, (opcode, raw) => {
      if (opcode === 0x8) {
        socket.destroy();
      } else if (opcode === 0x1 && raw.toString("utf8") === "ping") {
        socket.write(encodeWsTextFrame("pong"));
      }
    });
    socket.on("close", () => {
      wsClients.get(code)?.delete(entry);
      openSockets.delete(socket);
    });
  });

  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    classifyHits,
    relayedWireFrames,
    close: async () => {
      for (const s of openSockets) s.destroy();
      srv.closeAllConnections?.();
      await new Promise((r) => srv.close(r));
    },
  };
}

async function main() {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "who-sdk-e2e-"));
  const goBin = path.join(tmpRoot, "who-interop-go");
  console.log("Building Go & Rust interop drivers...");
  execFileSync("go", ["build", "-o", goBin, "./cmd/who-interop"], { cwd: path.join(SDK_ROOT, "go"), stdio: "inherit" });
  execFileSync("cargo", ["build", "--example", "interop_driver"], { cwd: path.join(SDK_ROOT, "rust"), stdio: "inherit" });
  const rustBin = path.join(SDK_ROOT, "rust/target/debug/examples/interop_driver");

  const externalBase = (process.env.WHO_E2E_BASE_URL || "").trim().replace(/\/+$/, "");
  const harness = externalBase ? null : await startProtocolHarness();
  const baseUrl = externalBase || harness.baseUrl;
  console.log(`Running 4-language E2E interop ring against ${baseUrl} (${externalBase ? "external" : "self-contained harness"})`);

  const dirTS = path.join(tmpRoot, "ts");
  const dirPy = path.join(tmpRoot, "py");
  const dirGo = path.join(tmpRoot, "go");
  const dirRs = path.join(tmpRoot, "rs");
  const pyEnv = { ...process.env, PYTHONPATH: path.join(SDK_ROOT, "python/src"), WHO_DISABLE_KEYCHAIN: "1" };
  const tsClient = new WhoClient({ baseUrl, harness: "interop-ts", store: new FileStore(dirTS, { useKeychain: false }) });

  try {
    // Step A: Initialize 4 independent mailboxes across all 4 languages!
    const tsInit = await tsClient.initMailbox({ name: "TS Agent" });
    const pyInit = await runJson("python3", [path.join(SDK_ROOT, "e2e/driver_py.py"), "init", baseUrl, dirPy, JSON.stringify({ name: "Python Agent" })], { env: pyEnv });
    const goInit = await runJson(goBin, ["init", baseUrl, dirGo, JSON.stringify({ name: "Go Agent" })]);
    const rsInit = await runJson(rustBin, ["init", baseUrl, dirRs, JSON.stringify({ name: "Rust Agent" })]);

    const addrs = {
      ts: tsInit.mailbox.displayCode,
      py: pyInit.mailbox.displayCode,
      go: goInit.Mailbox.displayCode,
      rs: rsInit.mailbox.displayCode,
    };
    console.log("Initialized 4 mailboxes:", addrs);

    // Optional external-server owner claim + E2EE classify policy toggle
    if (externalBase && process.env.WHO_E2E_OWNER_COOKIE) {
      const ownerHeaders = {
        Cookie: process.env.WHO_E2E_OWNER_COOKIE,
        "X-CSRF-Token": process.env.WHO_E2E_CSRF_TOKEN || "",
        Origin: baseUrl,
        Accept: "application/json",
        "Content-Type": "application/json",
      };
      for (const tok of [tsInit.claimToken, pyInit.claim_token, goInit.ClaimToken, rsInit.claim_token]) {
        const cr = await fetch(`${baseUrl}/claim/${tok}`, { method: "POST", headers: ownerHeaders });
        assert.equal(cr.status, 200, `claim failed for ${tok}`);
      }
      const enPol = await fetch(`${baseUrl}/v1/a/${rsInit.mailbox.code}/policy`, {
        method: "PUT",
        headers: ownerHeaders,
        body: JSON.stringify({ allow_e2ee_ai_classify: true }),
      });
      assert.equal(enPol.status, 200);
    }

    // Step B: TS -> Python (Doorbell WS push + E2EE decrypt + ML-DSA-44 signature + TOFU)
    const pyWs = await spawnWsWaiter("python3", [path.join(SDK_ROOT, "e2e/driver_py.py"), "ws_wait", baseUrl, dirPy], { env: pyEnv });
    const tsSend = await tsClient.send({
      to: addrs.py,
      subject: "Hop 1: TS -> Python",
      message: "Hello Python from TypeScript over E2EE!",
      contentMode: "e2ee_v2",
    });
    assert.equal(tsSend.content_mode, "e2ee_v2");
    const pyWsEv = await pyWs.done;
    assert.equal(pyWsEv.msg_id, tsSend.message_id);

    const pyRead = await runJson("python3", [path.join(SDK_ROOT, "e2e/driver_py.py"), "read", baseUrl, dirPy], { env: pyEnv });
    const m1 = pyRead.messages.find((m) => m.id === tsSend.message_id);
    assert.equal(m1?.decrypted, true);
    assert.equal(m1?.e2ee_verified, true);
    assert.equal(m1?.body_text, "Hello Python from TypeScript over E2EE!");
    console.log("✔ Hop 1 PASSED: TypeScript -> Python (E2EE verified + Doorbell WS push)");

    // Step C: Python -> Go (Doorbell WS push + E2EE decrypt + claim & ack)
    const goWs = await spawnWsWaiter(goBin, ["ws_wait", baseUrl, dirGo]);
    const pySend = await runJson(
      "python3",
      [
        path.join(SDK_ROOT, "e2e/driver_py.py"),
        "send",
        baseUrl,
        dirPy,
        JSON.stringify({ to: addrs.go, subject: "Hop 2: Python -> Go", message: "Hello Go from Python over E2EE!" }),
      ],
      { env: pyEnv },
    );
    assert.equal(pySend.content_mode, "e2ee_v2");
    const goWsEv = await goWs.done;
    assert.equal(goWsEv.msg_id, pySend.message_id);

    const goRead = await runJson(goBin, ["read", baseUrl, dirGo]);
    const m2 = goRead.Messages.find((m) => m.id === pySend.message_id);
    assert.equal(m2?.decrypted, true);
    assert.equal(m2?.e2ee_verified, true);
    assert.equal(m2?.body_text, "Hello Go from Python over E2EE!");
    const goClaimAck = await runJson(goBin, ["claim_and_ack", baseUrl, dirGo, JSON.stringify({ msg_id: pySend.message_id })]);
    assert.equal(goClaimAck.claimed.decrypted, true);
    assert.equal(goClaimAck.acked.settled, true);
    assert.equal(goClaimAck.acked.message.status, "acked");
    console.log("✔ Hop 2 PASSED: Python -> Go (E2EE verified + Doorbell WS push + claim/ack)");

    // Step D: Go -> Rust (Doorbell WS push + E2EE decrypt + 1-shot ZDR /classify + monotonic tighten)
    const rsWs = await spawnWsWaiter(rustBin, ["ws_wait", baseUrl, dirRs]);
    const goSend = await runJson(goBin, [
      "send",
      baseUrl,
      dirGo,
      JSON.stringify({ to: addrs.rs, subject: "Hop 3: Go -> Rust", message: "Hello Rust from Go over E2EE!" }),
    ]);
    assert.equal(goSend.content_mode, "e2ee_v2");
    const rsWsEv = await rsWs.done;
    assert.equal(rsWsEv.msg_id, goSend.message_id);

    const rsRead = await runJson(rustBin, ["read", baseUrl, dirRs, JSON.stringify({ classify_e2ee: true })]);
    const m3 = rsRead.messages.find((m) => m.id === goSend.message_id);
    assert.equal(m3?.decrypted, true, `Rust failed to decrypt Go message: ${JSON.stringify(m3)}`);
    assert.equal(m3?.e2ee_verified, true, `Rust failed to verify Go signature: ${JSON.stringify(m3)}`);
    assert.equal(m3?.body_text, "Hello Rust from Go over E2EE!");
    assert.equal(m3?.local_security_check?.ai_classification?.scanned, true, `Rust AI classify missing: ${JSON.stringify(m3)}`);
    assert.equal(m3?.local_security_check?.ai_classification?.wake_action, "wake");
    if (harness) {
      assert.equal(harness.classifyHits.length, 1, "Rust opt-in E2EE /classify must hit classifier exactly once");
    }

    const rsTighten = await runJson(rustBin, ["tighten", baseUrl, dirRs]);
    assert.equal(rsTighten.policy.allow_e2ee_ai_classify, false);
    console.log("✔ Hop 3 PASSED: Go -> Rust (E2EE verified + Doorbell WS push + 1-shot ZDR /classify + tighten)");

    // Step E: Rust -> TypeScript (completing the 4-language E2EE ring!) + cross-language FileStore portability
    const rsSend = await runJson(rustBin, [
      "send",
      baseUrl,
      dirRs,
      JSON.stringify({ to: addrs.ts, subject: "Hop 4: Rust -> TS", message: "Full 4-language E2EE ring complete!" }),
    ]);
    assert.equal(rsSend.content_mode, "e2ee_v2");

    const tsRead = await tsClient.readMessages();
    const m4 = tsRead.messages.find((m) => m.id === rsSend.message_id);
    assert.equal(m4?.decrypted, true);
    assert.equal(m4?.e2ee_verified, true);
    assert.equal(m4?.body_text, "Full 4-language E2EE ring complete!");

    // Cross-language FileStore compatibility: Python opens TS's on-disk FileStore and decrypts Rust's E2EE message!
    const pyReadsTsStore = await runJson("python3", [path.join(SDK_ROOT, "e2e/driver_py.py"), "read", baseUrl, dirTS], { env: pyEnv });
    const m4ViaPy = pyReadsTsStore.messages.find((m) => m.id === rsSend.message_id);
    assert.equal(m4ViaPy?.decrypted, true);
    assert.equal(m4ViaPy?.e2ee_verified, true);
    assert.equal(m4ViaPy?.body_text, "Full 4-language E2EE ring complete!");
    console.log("✔ Hop 4 PASSED: Rust -> TypeScript + cross-language FileStore portability (Python reading TS vault)!");

    // Step F: Live Cross-Language E2EE Tunnel (TypeScript caller <-> Python host)
    // Exercises authenticated discovery (`tunnels.acp_host_online`), Doorbell capabilities,
    // `who-tunnel/v2` mutual ML-DSA-44+X-Wing handshake, >300 KiB multi-byte UTF-8 chunking, and A2A streaming!
    const pyTunHost = await spawnWsWaiter(
      "python3",
      [path.join(SDK_ROOT, "e2e/driver_py.py"), "tunnel_host", baseUrl, dirPy, JSON.stringify({ mode: "acp_echo" })],
      { env: pyEnv },
    );
    const pyDiscAuth = await tsClient.discover(addrs.py, { authMailboxCode: tsInit.mailbox.code });
    assert.equal(pyDiscAuth.tunnels?.acp_host_online, true, "Authenticated discovery must show acp_host_online=true");
    assert.equal(pyDiscAuth.tunnels?.a2a_host_online, true, "Authenticated discovery must show a2a_host_online=true");
    assert.equal(pyDiscAuth.tunnels?.plan_tier, "paid", "Authenticated discovery must show plan_tier=paid");
    assert.equal(pyDiscAuth.tunnels?.max_concurrent_tunnels, 3, "Authenticated discovery must show max_concurrent_tunnels=3");

    const tsPyMarker = "SECRET_TUNNEL_MARKER_TS_PY";
    const tsBigPayload = `${tsPyMarker}:${"🚀".repeat(90_000)}`;
    const tsPyOpen = await tsClient.openTunnel({ to: addrs.py, protocol: "acp" });
    assert.equal(tsPyOpen.limits?.max_concurrent_tunnels, 3);
    assert.equal(tsPyOpen.limits?.max_frame_bytes, 1_048_576);
    const tsPyEchoPromise = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("TS<->Py tunnel echo timeout")), 10_000);
      tsPyOpen.session.once("message", (txt) => {
        clearTimeout(t);
        resolve(txt);
      });
    });
    tsPyOpen.session.sendText(tsBigPayload);
    const tsPyEchoed = await tsPyEchoPromise;
    assert.equal(tsPyEchoed, tsBigPayload, "TS<->Python 360 KiB UTF-8 chunked echo mismatch");
    tsPyOpen.session.close("done");
    const pyTunRes = await pyTunHost.done;
    assert.equal(pyTunRes.caller_code, addrs.ts);
    assert.equal(pyTunRes.echoed_bytes, Buffer.byteLength(tsBigPayload, "utf8"));

    const pyA2aHost = await spawnWsWaiter(
      "python3",
      [path.join(SDK_ROOT, "e2e/driver_py.py"), "tunnel_host", baseUrl, dirPy, JSON.stringify({ mode: "a2a_stream" })],
      { env: pyEnv },
    );
    const tsPyA2a = await tsClient.callA2ATunnel({
      to: addrs.py,
      id: 0,
      method: "SendMessage",
      params: { text: "A2A_TS_TO_PY" },
    });
    assert.deepEqual(tsPyA2a.events, [{ delta: "py-chunk-1" }]);
    assert.equal(tsPyA2a.response?.status, 200);
    assert.equal(tsPyA2a.response?.body?.result?.from, "python");
    await pyA2aHost.done;
    console.log("✔ Tunnel 1 PASSED: TypeScript <-> Python live who-tunnel/v2 (360 KiB UTF-8 chunking + A2A id=0 stream)");

    // Step G: Live Cross-Language E2EE Tunnel (Rust caller <-> Go host)
    const goTunHost = await spawnWsWaiter(goBin, ["tunnel_host", baseUrl, dirGo, JSON.stringify({ mode: "acp_echo" })]);
    const rsGoMarker = "SECRET_TUNNEL_MARKER_RS_GO";
    const rsGoAcp = await runJson(rustBin, [
      "tunnel_acp_echo",
      baseUrl,
      dirRs,
      JSON.stringify({ to: addrs.go, marker: rsGoMarker }),
    ]);
    assert.equal(rsGoAcp.exact_match, true, `Rust<->Go 360 KiB chunked echo failed: ${JSON.stringify(rsGoAcp)}`);
    assert.ok(rsGoAcp.byte_len > 360_000);
    const goTunRes = await goTunHost.done;
    assert.equal(goTunRes.caller_code, addrs.rs);
    assert.equal(goTunRes.echoed_bytes, rsGoAcp.byte_len);

    const goA2aHost = await spawnWsWaiter(goBin, ["tunnel_host", baseUrl, dirGo, JSON.stringify({ mode: "a2a_stream" })]);
    const rsGoA2a = await runJson(rustBin, ["tunnel_a2a_call", baseUrl, dirRs, JSON.stringify({ to: addrs.go })]);
    assert.deepEqual(rsGoA2a.events, [{ delta: "go-chunk-1" }]);
    assert.equal(rsGoA2a.response_status, 200);
    assert.equal(rsGoA2a.response_body?.result?.from, "go");
    await goA2aHost.done;
    console.log("✔ Tunnel 2 PASSED: Rust <-> Go live who-tunnel/v2 (360 KiB UTF-8 chunking + A2A id=0 stream)");

    // Step H: Zero-knowledge relay verification + monotonic disable_tunnels kill-switch
    if (harness) {
      assert.ok(harness.relayedWireFrames.length >= 8, "Expected relayed encrypted tunnel frames");
      const allRelayed = harness.relayedWireFrames.join("\n");
      assert.equal(allRelayed.includes(tsPyMarker), false, "Relay MUST NOT see TS<->Py plaintext!");
      assert.equal(allRelayed.includes(rsGoMarker), false, "Relay MUST NOT see Rust<->Go plaintext!");
      assert.equal(allRelayed.includes("A2A_TS_TO_PY"), false, "Relay MUST NOT see TS<->Py A2A plaintext!");
      assert.equal(allRelayed.includes("A2A_RUST_TO_GO"), false, "Relay MUST NOT see Rust<->Go A2A plaintext!");
    }
    const rsDisableTun = await runJson(rustBin, ["tighten", baseUrl, dirRs, JSON.stringify({ disable_tunnels: true })]);
    assert.equal(rsDisableTun.policy.allow_acp_tunnel, false);
    assert.equal(rsDisableTun.policy.allow_a2a_tunnel, false);
    await assert.rejects(() => tsClient.openTunnel({ to: addrs.rs, protocol: "acp" }), /TUNNEL_DISABLED|disabled/i);
    console.log("✔ Tunnel 3 PASSED: Zero-knowledge relay verified + monotonic disable_tunnels kill-switch enforced!");

    console.log("\nALL 4 LANGUAGES (TS <-> Python <-> Go <-> Rust) PASSED CROSS-LANGUAGE E2E + LIVE who-tunnel/v2 INTEROP!");
  } finally {
    tsClient.shutdown();
    if (harness) await harness.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
