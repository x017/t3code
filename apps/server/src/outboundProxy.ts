import * as NodeNet from "node:net";
import * as NodeTls from "node:tls";
import type * as Undici from "undici";

export type ProxyProtocol = "http:" | "https:" | "socks4:" | "socks4a:" | "socks5:" | "socks5h:";

export interface ParsedProxyUrl {
  readonly protocol: ProxyProtocol;
  readonly hostname: string;
  readonly port: number;
  readonly username: string | undefined;
  readonly password: string | undefined;
  readonly href: string;
}

export interface OutboundProxyConfig {
  readonly proxyUrl?: string | undefined;
  readonly noProxy?: string | undefined;
  readonly env?: Readonly<Record<string, string | undefined>> | undefined;
}

const DEFAULT_PROXY_PORTS: Record<ProxyProtocol, number> = {
  "http:": 8080,
  "https:": 443,
  "socks4:": 1080,
  "socks4a:": 1080,
  "socks5:": 1080,
  "socks5h:": 1080,
};

const SOCKS5_REPLY_ERRORS: Record<number, string> = {
  0x01: "general SOCKS server failure",
  0x02: "connection not allowed by ruleset",
  0x03: "network unreachable",
  0x04: "host unreachable",
  0x05: "connection refused",
  0x06: "TTL expired",
  0x07: "command not supported",
  0x08: "address type not supported",
};

export function isSocksProtocol(protocol: ProxyProtocol): boolean {
  return (
    protocol === "socks4:" ||
    protocol === "socks4a:" ||
    protocol === "socks5:" ||
    protocol === "socks5h:"
  );
}

export function parseProxyUrl(rawUrl: string): ParsedProxyUrl {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("Proxy URL cannot be empty.");
  }
  const url = new URL(trimmed);
  const rawProtocol = url.protocol.toLowerCase();
  const protocol: ProxyProtocol =
    rawProtocol === "socks:"
      ? "socks5:"
      : rawProtocol === "http:" ||
          rawProtocol === "https:" ||
          rawProtocol === "socks4:" ||
          rawProtocol === "socks4a:" ||
          rawProtocol === "socks5:" ||
          rawProtocol === "socks5h:"
        ? rawProtocol
        : (() => {
            throw new Error(`Unsupported proxy protocol: ${url.protocol}`);
          })();

  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  if (!hostname) {
    throw new Error(`Proxy URL is missing a hostname: ${rawUrl}`);
  }
  const port = url.port ? Number.parseInt(url.port, 10) : DEFAULT_PROXY_PORTS[protocol];
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid proxy port in URL: ${rawUrl}`);
  }

  return {
    protocol,
    hostname,
    port,
    username: url.username ? decodeURIComponent(url.username) : undefined,
    password: url.password ? decodeURIComponent(url.password) : undefined,
    href: url.href,
  };
}

function defaultPortForProtocol(protocol: string): string {
  if (protocol === "https:" || protocol === "wss:") return "443";
  if (protocol === "http:" || protocol === "ws:") return "80";
  return "";
}

export function shouldBypassProxy(targetUrl: URL, noProxy: string | undefined): boolean {
  if (!noProxy) return false;
  const entries = noProxy
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => entry.length > 0);
  if (entries.length === 0) return false;

  const targetHost = targetUrl.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const targetPort = targetUrl.port || defaultPortForProtocol(targetUrl.protocol.toLowerCase());

  for (const entry of entries) {
    if (entry === "*") return true;

    let patternHost = entry;
    let patternPort = "";
    if (entry.startsWith("[")) {
      const closing = entry.indexOf("]");
      if (closing !== -1) {
        patternHost = entry.slice(1, closing);
        if (entry[closing + 1] === ":") {
          patternPort = entry.slice(closing + 2);
        }
      }
    } else {
      const colonIndex = entry.lastIndexOf(":");
      if (colonIndex > 0) {
        patternHost = entry.slice(0, colonIndex);
        patternPort = entry.slice(colonIndex + 1);
      }
    }

    if (patternPort && patternPort !== targetPort) {
      continue;
    }

    if (patternHost.startsWith(".")) {
      const suffix = patternHost.slice(1);
      if (targetHost === suffix || targetHost.endsWith(patternHost)) {
        return true;
      }
    } else if (targetHost === patternHost || targetHost.endsWith(`.${patternHost}`)) {
      return true;
    }
  }

  return false;
}

export function resolveProxyForUrl(
  targetUrl: URL,
  config: OutboundProxyConfig = {},
): ParsedProxyUrl | undefined {
  // oxlint-disable-next-line t3code/no-global-process-runtime -- Fallback to process.env when no env map is passed.
  const env = config.env ?? process.env;
  const noProxy = config.noProxy ?? env.NO_PROXY ?? env.no_proxy;

  if (shouldBypassProxy(targetUrl, noProxy)) {
    return undefined;
  }

  if (config.proxyUrl?.trim()) {
    return parseProxyUrl(config.proxyUrl);
  }

  const protocol = targetUrl.protocol.toLowerCase();
  const rawProxy =
    protocol === "https:" || protocol === "wss:"
      ? (env.HTTPS_PROXY ?? env.https_proxy ?? env.ALL_PROXY ?? env.all_proxy)
      : (env.HTTP_PROXY ?? env.http_proxy ?? env.ALL_PROXY ?? env.all_proxy);

  if (!rawProxy?.trim()) {
    return undefined;
  }
  return parseProxyUrl(rawProxy);
}

function encodeIpv4(ip: string): Buffer {
  const parts = ip.split(".").map((part) => Number.parseInt(part, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  return Buffer.from(parts);
}

function encodeIpv6(ip: string): Buffer {
  const [head, tail] = ip.split("::");
  const headParts = head ? head.split(":").filter(Boolean) : [];
  const tailParts = tail !== undefined ? (tail ? tail.split(":").filter(Boolean) : []) : [];
  const missing = 8 - headParts.length - tailParts.length;
  if (missing < 0 || (tail === undefined && missing !== 0)) {
    throw new Error(`Invalid IPv6 address: ${ip}`);
  }
  const full = [...headParts, ...Array<string>(missing).fill("0"), ...tailParts];
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    buf.writeUInt16BE(Number.parseInt(full[i] ?? "0", 16), i * 2);
  }
  return buf;
}

class SocketReader {
  private buffer = Buffer.alloc(0);
  private waiters: Array<{
    bytes: number;
    resolve: (chunk: Buffer) => void;
    reject: (error: Error) => void;
  }> = [];
  private endedError: Error | undefined;

  constructor(private readonly socket: NodeNet.Socket) {
    socket.on("data", this.onData);
    socket.on("error", this.onError);
    socket.on("close", this.onClose);
  }

  private onData = (chunk: Buffer) => {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    this.flush();
  };

  private onError = (error: Error) => {
    this.fail(error);
  };

  private onClose = () => {
    this.fail(new Error("SOCKS proxy closed connection unexpectedly."));
  };

  private fail(error: Error) {
    if (this.endedError) return;
    this.endedError = error;
    for (const waiter of this.waiters) {
      waiter.reject(error);
    }
    this.waiters = [];
  }

  private flush() {
    while (this.waiters.length > 0) {
      const next = this.waiters[0]!;
      if (this.buffer.length < next.bytes) return;
      this.waiters.shift();
      const out = this.buffer.subarray(0, next.bytes);
      this.buffer = this.buffer.subarray(next.bytes);
      next.resolve(out);
    }
  }

  readExact(bytes: number): Promise<Buffer> {
    if (this.buffer.length >= bytes) {
      const out = this.buffer.subarray(0, bytes);
      this.buffer = this.buffer.subarray(bytes);
      return Promise.resolve(out);
    }
    if (this.endedError) {
      return Promise.reject(this.endedError);
    }
    return new Promise((resolve, reject) => {
      this.waiters.push({ bytes, resolve, reject });
    });
  }

  detach(): void {
    this.socket.off("data", this.onData);
    this.socket.off("error", this.onError);
    this.socket.off("close", this.onClose);
    if (this.buffer.length > 0) {
      this.socket.unshift(this.buffer);
      this.buffer = Buffer.alloc(0);
    }
  }
}

async function handshakeSocks5(
  socket: NodeNet.Socket,
  proxy: ParsedProxyUrl,
  targetHost: string,
  targetPort: number,
): Promise<void> {
  const reader = new SocketReader(socket);
  try {
    const hasAuth = proxy.username !== undefined || proxy.password !== undefined;
    const methods = hasAuth ? [0x00, 0x02] : [0x00];
    socket.write(Buffer.from([0x05, methods.length, ...methods]));

    const methodReply = await reader.readExact(2);
    if (methodReply[0] !== 0x05) {
      throw new Error(`Invalid SOCKS5 version in greeting reply: ${methodReply[0]}`);
    }
    const chosenMethod = methodReply[1];
    if (chosenMethod === 0xff) {
      throw new Error("SOCKS5 proxy rejected all authentication methods.");
    }
    if (chosenMethod === 0x02) {
      const userBuf = Buffer.from(proxy.username ?? "", "utf8");
      const passBuf = Buffer.from(proxy.password ?? "", "utf8");
      if (userBuf.length > 255 || passBuf.length > 255) {
        throw new Error("SOCKS5 username/password exceeds 255 bytes.");
      }
      socket.write(
        Buffer.concat([
          Buffer.from([0x01, userBuf.length]),
          userBuf,
          Buffer.from([passBuf.length]),
          passBuf,
        ]),
      );
      const authReply = await reader.readExact(2);
      if (authReply[1] !== 0x00) {
        throw new Error("SOCKS5 username/password authentication failed.");
      }
    } else if (chosenMethod !== 0x00) {
      throw new Error(`Unsupported SOCKS5 authentication method: ${chosenMethod}`);
    }

    const cleanHost = targetHost.replace(/^\[|\]$/g, "");
    let addrPart: Buffer;
    if (NodeNet.isIPv4(cleanHost)) {
      addrPart = Buffer.concat([Buffer.from([0x01]), encodeIpv4(cleanHost)]);
    } else if (NodeNet.isIPv6(cleanHost)) {
      addrPart = Buffer.concat([Buffer.from([0x04]), encodeIpv6(cleanHost)]);
    } else {
      const hostBuf = Buffer.from(cleanHost, "utf8");
      if (hostBuf.length > 255) {
        throw new Error("Target hostname exceeds 255 bytes for SOCKS5.");
      }
      addrPart = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
    }

    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrPart, portBuf]));

    const replyHead = await reader.readExact(4);
    if (replyHead[0] !== 0x05) {
      throw new Error(`Invalid SOCKS5 version in connect reply: ${replyHead[0]}`);
    }
    if (replyHead[1] !== 0x00) {
      const reason = SOCKS5_REPLY_ERRORS[replyHead[1]!] ?? `error code ${replyHead[1]}`;
      throw new Error(`SOCKS5 connect failed: ${reason}`);
    }

    const atyp = replyHead[3];
    if (atyp === 0x01) {
      await reader.readExact(4 + 2);
    } else if (atyp === 0x04) {
      await reader.readExact(16 + 2);
    } else if (atyp === 0x03) {
      const lenBuf = await reader.readExact(1);
      await reader.readExact(lenBuf[0]! + 2);
    } else {
      throw new Error(`Unknown SOCKS5 reply address type: ${atyp}`);
    }
  } finally {
    reader.detach();
  }
}

async function handshakeSocks4(
  socket: NodeNet.Socket,
  proxy: ParsedProxyUrl,
  targetHost: string,
  targetPort: number,
): Promise<void> {
  const reader = new SocketReader(socket);
  try {
    const cleanHost = targetHost.replace(/^\[|\]$/g, "");
    const userBuf = Buffer.from(proxy.username ?? "", "utf8");
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);

    if (NodeNet.isIPv4(cleanHost)) {
      socket.write(
        Buffer.concat([
          Buffer.from([0x04, 0x01]),
          portBuf,
          encodeIpv4(cleanHost),
          userBuf,
          Buffer.from([0x00]),
        ]),
      );
    } else {
      const hostBuf = Buffer.from(cleanHost, "utf8");
      socket.write(
        Buffer.concat([
          Buffer.from([0x04, 0x01]),
          portBuf,
          Buffer.from([0x00, 0x00, 0x00, 0x01]),
          userBuf,
          Buffer.from([0x00]),
          hostBuf,
          Buffer.from([0x00]),
        ]),
      );
    }

    const reply = await reader.readExact(8);
    if (reply[1] !== 0x5a) {
      throw new Error(`SOCKS4 connect failed with status: 0x${reply[1]?.toString(16)}`);
    }
  } finally {
    reader.detach();
  }
}

export async function connectThroughSocksProxy(
  proxy: ParsedProxyUrl,
  targetHost: string,
  targetPort: number,
  timeoutMs = 15_000,
): Promise<NodeNet.Socket> {
  const socket = await new Promise<NodeNet.Socket>((resolve, reject) => {
    const conn = NodeNet.connect({ host: proxy.hostname, port: proxy.port });
    const timer = setTimeout(() => {
      conn.destroy(
        new Error(`Timed out connecting to SOCKS proxy ${proxy.hostname}:${proxy.port}`),
      );
    }, timeoutMs);
    conn.once("connect", () => {
      clearTimeout(timer);
      resolve(conn);
    });
    conn.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

  try {
    if (proxy.protocol === "socks4:" || proxy.protocol === "socks4a:") {
      await handshakeSocks4(socket, proxy, targetHost, targetPort);
    } else {
      await handshakeSocks5(socket, proxy, targetHost, targetPort);
    }
    return socket;
  } catch (error) {
    socket.destroy();
    throw error;
  }
}

export function makeProxyDispatcher(
  undici: typeof Undici,
  config: OutboundProxyConfig = {},
  options: Pick<Undici.Agent.Options, "connect"> = {},
): Undici.Dispatcher {
  const poolCache = new Map<string, Undici.Dispatcher>();

  const getDelegate = (origin: string | URL): Undici.Dispatcher => {
    const targetUrl = origin instanceof URL ? origin : new URL(origin);
    const proxy = resolveProxyForUrl(targetUrl, config);
    const key = proxy ? proxy.href : "direct";
    const existing = poolCache.get(key);
    if (existing) return existing;

    let delegate: Undici.Dispatcher;
    if (!proxy) {
      delegate = new undici.Agent({ ...options, allowH2: false });
    } else if (!isSocksProtocol(proxy.protocol)) {
      delegate = new undici.ProxyAgent({
        uri: proxy.href,
        ...options,
        allowH2: false,
        clientFactory: (clientOrigin) => new undici.Pool(clientOrigin, { allowH2: false }),
      });
    } else {
      const baseConnect = options.connect;
      const baseTlsOptions = typeof baseConnect === "object" ? baseConnect : {};
      delegate = new undici.Agent({
        allowH2: false,
        connect: (connectOpts, callback) => {
          const port = Number(connectOpts.port) || (connectOpts.protocol === "https:" ? 443 : 80);
          connectThroughSocksProxy(proxy, connectOpts.hostname, port)
            .then((socket) => {
              if (connectOpts.protocol === "https:") {
                const tlsSocket = NodeTls.connect({
                  ...baseTlsOptions,
                  socket,
                  servername: connectOpts.servername || connectOpts.hostname,
                });
                tlsSocket.once("secureConnect", () => callback(null, tlsSocket));
                tlsSocket.once("error", (err) => callback(err, null));
              } else {
                callback(null, socket);
              }
            })
            .catch((err: unknown) => {
              callback(err instanceof Error ? err : new Error(String(err)), null);
            });
        },
      });
    }

    poolCache.set(key, delegate);
    return delegate;
  };

  return new (class OutboundProxyDispatcher extends undici.Dispatcher {
    override dispatch(
      dispatchOptions: Undici.Dispatcher.DispatchOptions,
      handler: Undici.Dispatcher.DispatchHandler,
    ): boolean {
      const origin = dispatchOptions.origin;
      if (!origin) {
        return getDelegate("http://localhost").dispatch(dispatchOptions, handler);
      }
      return getDelegate(origin).dispatch(dispatchOptions, handler);
    }

    override async close(): Promise<void> {
      await Promise.all([...poolCache.values()].map((d) => d.close()));
      poolCache.clear();
    }

    override async destroy(): Promise<void> {
      await Promise.all([...poolCache.values()].map((d) => d.destroy()));
      poolCache.clear();
    }
  })();
}
