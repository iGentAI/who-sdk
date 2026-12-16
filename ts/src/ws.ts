import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import http from "node:http";
import https from "node:https";
import type net from "node:net";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const DEFAULT_MAX_PAYLOAD_BYTES = 1024 * 1024;
const DEFAULT_MAX_HTTP_REJECTION_BYTES = 4096;
const VALID_OPCODES = new Set([0x0, 0x1, 0x2, 0x8, 0x9, 0xa]);
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

function truncateUtf8Bytes(text: string, maxBytes = 123): Buffer {
  const buf = Buffer.from(String(text || ""), "utf8");
  if (buf.length <= maxBytes) return buf;
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end -= 1;
  return buf.subarray(0, end);
}

/**
 * RFC 6455 §7.4.1 / IANA valid Close frame status codes permitted on the wire.
 * Strictly forbids <1000, 1004, 1005, 1006, 1015, 1016-2999, and >=5000.
 */
function isValidWireCloseCode(code: number): boolean {
  if (!Number.isInteger(code)) return false;
  if (code >= 3000 && code <= 4999) return true;
  return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014);
}

function hasHeaderToken(rawHeader: string | string[] | undefined, token: string): boolean {
  const joined = Array.isArray(rawHeader) ? rawHeader.join(",") : String(rawHeader || "");
  return joined
    .split(",")
    .some((part) => part.trim().toLowerCase() === token);
}

function endSocketWithFallbackDestroy(socket: net.Socket | null, delayMs = 250): void {
  if (!socket || socket.destroyed) return;
  try {
    socket.end();
  } catch {
    socket.destroy();
    return;
  }
  const t = setTimeout(() => {
    if (!socket.destroyed) socket.destroy();
  }, delayMs);
  t.unref?.();
}

export interface DoorbellWebSocketOptions {
  headers?: Record<string, string>;
  pingIntervalMs?: number;
  pongTimeoutMs?: number;
  connectTimeoutMs?: number;
  maxPayloadBytes?: number;
}

/**
 * Zero-dependency RFC 6455 WebSocket client for Who real-time Doorbell push.
 * Enforces non-zero RSV rejection, 1 MiB frame caps, UTF-8 validation, and
 * periodic `"ping"` / `"pong"` keepalives.
 */
export class DoorbellWebSocket extends EventEmitter {
  readonly urlStr: string;
  private readonly headers: Record<string, string>;
  private readonly pingIntervalMs: number;
  private readonly pongTimeoutMs: number;
  private readonly connectTimeoutMs: number;
  private readonly maxPayloadBytes: number;
  private socket: net.Socket | null = null;
  private req: http.ClientRequest | null = null;
  private closed = false;
  private open = false;
  private buffer: Buffer = Buffer.alloc(0);
  private fragOpcode = 0;
  private fragChunks: Buffer[] = [];
  private fragBytes = 0;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private pongTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(urlStr: string, options: DoorbellWebSocketOptions = {}) {
    super();
    this.urlStr = urlStr;
    this.headers = options.headers || {};
    this.pingIntervalMs = options.pingIntervalMs ?? 25_000;
    this.pongTimeoutMs = options.pongTimeoutMs ?? 15_000;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 15_000;
    this.maxPayloadBytes = options.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
    this.connect();
  }

  private connect(): void {
    const parsed = new URL(this.urlStr);
    const isTls = parsed.protocol === "wss:" || parsed.protocol === "https:";
    const mod = isTls ? https : http;
    const wsKey = crypto.randomBytes(16).toString("base64");
    const hostname = parsed.hostname.replace(/^\[|\]$/g, "");

    const req = mod.request({
      protocol: isTls ? "https:" : "http:",
      hostname,
      port: parsed.port || (isTls ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method: "GET",
      headers: {
        ...this.headers,
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": wsKey,
      },
      timeout: this.connectTimeoutMs,
    });
    this.req = req;

    req.on("upgrade", (res, socket, head) => {
      if (this.closed) {
        socket.destroy();
        return;
      }
      const upgradeHdr = String(res.headers.upgrade || "").trim().toLowerCase();
      const expected = crypto.createHash("sha1").update(wsKey + WS_GUID).digest("base64");
      const unsolicitedExt = Boolean(
        res.headers["sec-websocket-extensions"] && String(res.headers["sec-websocket-extensions"]).trim(),
      );
      const unsolicitedProto = Boolean(
        res.headers["sec-websocket-protocol"] && String(res.headers["sec-websocket-protocol"]).trim(),
      );
      if (
        upgradeHdr !== "websocket" ||
        !hasHeaderToken(res.headers.connection, "upgrade") ||
        res.headers["sec-websocket-accept"] !== expected ||
        unsolicitedExt ||
        unsolicitedProto
      ) {
        socket.destroy();
        this.fail(new Error("Invalid WebSocket upgrade handshake headers"));
        return;
      }
      this.socket = socket;
      this.open = true;
      socket.setTimeout(0);
      socket.setNoDelay(true);
      socket.on("data", (chunk: Buffer) => this.onData(chunk));
      socket.on("error", (err) => this.fail(err));
      socket.on("close", () => this.onClose(1006, "socket_closed"));
      this.startKeepalive();
      this.emit("open");
      if (head && head.length > 0) this.onData(head);
    });

    req.on("response", (res) => {
      const chunks: Buffer[] = [];
      let total = 0;
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        const body = Buffer.concat(chunks).toString("utf8").slice(0, 240);
        const err = new Error(`WebSocket upgrade rejected (${res.statusCode}): ${body}`) as Error & { statusCode?: number };
        err.statusCode = res.statusCode;
        this.fail(err);
      };
      res.on("data", (c: Buffer) => {
        if (settled) return;
        const remaining = DEFAULT_MAX_HTTP_REJECTION_BYTES - total;
        if (remaining <= 0) {
          res.destroy();
          finish();
          return;
        }
        chunks.push(Buffer.from(c.length > remaining ? c.subarray(0, remaining) : c));
        total += Math.min(c.length, remaining);
        if (total >= DEFAULT_MAX_HTTP_REJECTION_BYTES) {
          res.destroy();
          finish();
        }
      });
      res.on("end", finish);
      res.on("error", finish);
    });

    req.on("timeout", () => req.destroy(new Error("WebSocket connect timeout")));
    req.on("error", (err) => this.fail(err));
    req.end();
  }

  private startKeepalive(): void {
    this.stopKeepalive();
    if (this.pingIntervalMs <= 0) return;
    this.pingTimer = setInterval(() => {
      if (!this.open || this.closed) return;
      try {
        this.sendText("ping");
      } catch {
        return;
      }
      if (this.pongTimeoutMs > 0 && !this.pongTimer) {
        this.pongTimer = setTimeout(() => {
          this.pongTimer = null;
          if (!this.open || this.closed) return;
          if (this.socket && !this.socket.destroyed) this.socket.destroy();
          this.fail(new Error("WebSocket pong watchdog timeout"));
        }, this.pongTimeoutMs);
        this.pongTimer.unref?.();
      }
    }, this.pingIntervalMs);
    this.pingTimer.unref?.();
  }

  private clearPongWatchdog(): void {
    if (this.pongTimer) {
      clearTimeout(this.pongTimer);
      this.pongTimer = null;
    }
  }

  private stopKeepalive(): void {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    this.clearPongWatchdog();
  }

  private sendFrame(opcode: number, payloadBuf: Buffer): void {
    if (!this.socket || this.socket.destroyed) return;
    const len = payloadBuf.length;
    const mask = crypto.randomBytes(4);
    let header: Buffer;
    if (len < 126) {
      header = Buffer.alloc(2);
      header[0] = 0x80 | (opcode & 0x0f);
      header[1] = 0x80 | len;
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | (opcode & 0x0f);
      header[1] = 0x80 | 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | (opcode & 0x0f);
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    const masked = Buffer.alloc(len);
    for (let i = 0; i < len; i += 1) masked[i] = payloadBuf[i] ^ mask[i & 3];
    this.socket.write(Buffer.concat([header, mask, masked]));
  }

  sendText(text: string): void {
    if (!this.open || this.closed) {
      throw new Error("WebSocket is not open");
    }
    this.sendFrame(0x1, Buffer.from(String(text), "utf8"));
  }

  send(text: string): void {
    this.sendText(text);
  }

  close(code = 1000, reason = "normal"): void {
    if (this.closed) return;
    this.closed = true;
    this.open = false;
    this.stopKeepalive();
    this.resetBuffers();
    if (this.socket && !this.socket.destroyed) {
      try {
        const wireCode = isValidWireCloseCode(code) ? code : 1000;
        const reasonBuf = truncateUtf8Bytes(reason, 123);
        const payload = Buffer.alloc(2 + reasonBuf.length);
        payload.writeUInt16BE(wireCode, 0);
        reasonBuf.copy(payload, 2);
        this.sendFrame(0x8, payload);
      } catch {
        // ignore
      }
      endSocketWithFallbackDestroy(this.socket);
    } else if (this.req) {
      this.req.destroy();
    }
  }

  private resetBuffers(): void {
    this.buffer = Buffer.alloc(0);
    this.fragOpcode = 0;
    this.fragChunks = [];
    this.fragBytes = 0;
  }

  private protocolError(closeCode: number, message: string): void {
    const wireCode = isValidWireCloseCode(closeCode) ? closeCode : 1002;
    const sock = this.socket;
    if (sock && !sock.destroyed) {
      try {
        const reasonBuf = truncateUtf8Bytes(message, 123);
        const payload = Buffer.alloc(2 + reasonBuf.length);
        payload.writeUInt16BE(wireCode, 0);
        reasonBuf.copy(payload, 2);
        this.sendFrame(0x8, payload);
      } catch {
        // ignore
      }
      endSocketWithFallbackDestroy(sock);
    }
    const err = new Error(message) as Error & { wsCloseCode?: number };
    err.wsCloseCode = wireCode;
    this.fail(err, { gracefulEnd: true });
  }

  private onData(chunk: Buffer): void {
    if (this.closed) return;
    this.buffer = Buffer.concat([this.buffer, chunk]);

    while (this.buffer.length >= 2 && !this.closed) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (rsv !== 0) {
        this.protocolError(1002, "Non-zero RSV bits received");
        return;
      }
      if (!VALID_OPCODES.has(opcode)) {
        this.protocolError(1002, `Invalid WebSocket opcode 0x${opcode.toString(16)}`);
        return;
      }
      const isControl = (opcode & 0x08) !== 0;
      if (isControl && (!fin || payloadLen > 125)) {
        this.protocolError(1002, "Invalid control frame");
        return;
      }
      if (masked) {
        this.protocolError(1002, "Server-to-client frames must not be masked");
        return;
      }

      if (payloadLen === 126) {
        if (this.buffer.length < 4) return;
        payloadLen = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buffer.length < 10) return;
        const bigLen = this.buffer.readBigUInt64BE(2);
        if ((bigLen >> 63n) !== 0n) {
          this.protocolError(1002, "WebSocket 64-bit payload length must have MSB=0");
          return;
        }
        if (bigLen > BigInt(this.maxPayloadBytes)) {
          this.protocolError(1009, "WebSocket frame exceeds maximum payload size");
          return;
        }
        payloadLen = Number(bigLen);
        offset = 10;
      }

      if (payloadLen > this.maxPayloadBytes) {
        this.protocolError(1009, "WebSocket frame exceeds maximum payload size");
        return;
      }
      if (this.buffer.length < offset + payloadLen) return;

      const payload = this.buffer.subarray(offset, offset + payloadLen);
      this.buffer = this.buffer.subarray(offset + payloadLen);
      this.clearPongWatchdog();

      if (opcode === 0x9) {
        this.sendFrame(0xa, payload);
        continue;
      }
      if (opcode === 0xa) continue;
      if (opcode === 0x8) {
        if (payload.length === 1) {
          this.protocolError(1002, "Invalid 1-byte close frame");
          return;
        }
        if (payload.length === 0) {
          // RFC 6455 §7.4.1: empty Close frame -> report 1005 and echo empty Close frame (never write 1005 on wire)
          if (this.socket && !this.socket.destroyed) {
            try {
              this.sendFrame(0x8, Buffer.alloc(0));
            } catch {
              // ignore
            }
          }
          this.onClose(1005, "", { gracefulEnd: true });
          return;
        }
        const code = payload.readUInt16BE(0);
        if (!isValidWireCloseCode(code)) {
          this.protocolError(1002, `Invalid close status code ${code}`);
          return;
        }
        let reason = "";
        if (payload.length > 2) {
          try {
            reason = UTF8_DECODER.decode(payload.subarray(2));
          } catch {
            this.protocolError(1007, "Invalid UTF-8 in close reason");
            return;
          }
        }
        if (this.socket && !this.socket.destroyed) {
          try {
            const echoBuf = Buffer.alloc(2);
            echoBuf.writeUInt16BE(code, 0);
            this.sendFrame(0x8, echoBuf);
          } catch {
            // ignore
          }
        }
        this.onClose(code, reason, { gracefulEnd: true });
        return;
      }

      if (opcode === 0x0) {
        if (!this.fragOpcode) {
          this.protocolError(1002, "Unexpected continuation frame");
          return;
        }
        this.fragBytes += payload.length;
        if (this.fragBytes > this.maxPayloadBytes) {
          this.protocolError(1009, "Fragmented message exceeds limit");
          return;
        }
        this.fragChunks.push(Buffer.from(payload));
        if (fin) {
          const full = Buffer.concat(this.fragChunks);
          const op = this.fragOpcode;
          this.fragOpcode = 0;
          this.fragChunks = [];
          this.fragBytes = 0;
          this.deliverData(op, full);
        }
      } else {
        if (this.fragOpcode) {
          this.protocolError(1002, "Interleaved data frame during fragmentation");
          return;
        }
        if (fin) {
          this.deliverData(opcode, payload);
        } else {
          this.fragOpcode = opcode;
          this.fragChunks = [Buffer.from(payload)];
          this.fragBytes = payload.length;
        }
      }
    }
    if (!this.closed && this.buffer.length > this.maxPayloadBytes + 16_384) {
      this.protocolError(1009, "WebSocket receive buffer exceeded limit");
    }
  }

  private deliverData(opcode: number, payload: Buffer): void {
    if (opcode === 0x1) {
      let text: string;
      try {
        text = UTF8_DECODER.decode(payload);
      } catch {
        this.protocolError(1007, "Invalid UTF-8 in text frame");
        return;
      }
      this.emit("message", text);
    } else if (opcode === 0x2) {
      this.emit("binary", payload);
    }
  }

  private fail(err: Error & { wsCloseCode?: number }, opts: { gracefulEnd?: boolean } = {}): void {
    if (this.closed) return;
    this.closed = true;
    this.open = false;
    this.stopKeepalive();
    this.resetBuffers();
    if (this.socket && !this.socket.destroyed) {
      if (opts.gracefulEnd) endSocketWithFallbackDestroy(this.socket);
      else this.socket.destroy();
    }
    this.emit("error", err);
    this.emit("close", { code: err.wsCloseCode || 1006, reason: err.message });
  }

  private onClose(code: number, reason: string, opts: { gracefulEnd?: boolean } = {}): void {
    if (this.closed) return;
    this.closed = true;
    this.open = false;
    this.stopKeepalive();
    this.resetBuffers();
    if (this.socket && !this.socket.destroyed) {
      if (opts.gracefulEnd) endSocketWithFallbackDestroy(this.socket);
      else this.socket.end();
    }
    this.emit("close", { code, reason });
  }
}
