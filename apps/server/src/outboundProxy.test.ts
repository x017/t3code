import * as NodeHttp from "node:http";
import * as NodeNet from "node:net";
import * as Undici from "undici";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";

import {
  makeProxyDispatcher,
  parseProxyUrl,
  resolveProxyForUrl,
  shouldBypassProxy,
} from "./outboundProxy.ts";

describe("parseProxyUrl", () => {
  it("parses socks5, socks5h, socks4, socks4a, socks, http, and https URLs", () => {
    expect(parseProxyUrl("socks5://127.0.0.1:1080")).toMatchObject({
      protocol: "socks5:",
      hostname: "127.0.0.1",
      port: 1080,
    });
    expect(parseProxyUrl("socks://user:pass@proxy.local:9050")).toMatchObject({
      protocol: "socks5:",
      hostname: "proxy.local",
      port: 9050,
      username: "user",
      password: "pass",
    });
    expect(parseProxyUrl("socks5h://[::1]:1081")).toMatchObject({
      protocol: "socks5h:",
      hostname: "::1",
      port: 1081,
    });
    expect(parseProxyUrl("socks4a://10.0.0.1")).toMatchObject({
      protocol: "socks4a:",
      hostname: "10.0.0.1",
      port: 1080,
    });
    expect(parseProxyUrl("http://proxy.example.com")).toMatchObject({
      protocol: "http:",
      hostname: "proxy.example.com",
      port: 8080,
    });
    expect(parseProxyUrl("https://proxy.example.com:8443")).toMatchObject({
      protocol: "https:",
      hostname: "proxy.example.com",
      port: 8443,
    });
  });

  it("rejects unsupported protocols and empty URLs", () => {
    expect(() => parseProxyUrl("")).toThrow();
    expect(() => parseProxyUrl("ftp://proxy.local:21")).toThrow(/Unsupported proxy protocol/);
  });
});

describe("shouldBypassProxy", () => {
  it("matches wildcard, domain suffixes, host:port, and IP literals", () => {
    expect(shouldBypassProxy(new URL("https://example.com"), "*")).toBe(true);
    expect(shouldBypassProxy(new URL("https://api.example.com"), ".example.com")).toBe(true);
    expect(shouldBypassProxy(new URL("https://example.com"), ".example.com")).toBe(true);
    expect(shouldBypassProxy(new URL("https://notexample.com"), ".example.com")).toBe(false);
    expect(shouldBypassProxy(new URL("http://localhost:3000"), "localhost:3000")).toBe(true);
    expect(shouldBypassProxy(new URL("http://localhost:4000"), "localhost:3000")).toBe(false);
    expect(shouldBypassProxy(new URL("http://127.0.0.1:8080"), "127.0.0.1,::1")).toBe(true);
  });
});

describe("resolveProxyForUrl", () => {
  it("resolves HTTPS_PROXY, HTTP_PROXY, ALL_PROXY, and NO_PROXY", () => {
    const env = {
      HTTP_PROXY: "http://http-proxy:8080",
      HTTPS_PROXY: "socks5://socks-proxy:1080",
      NO_PROXY: "localhost,.internal.local",
    };
    expect(resolveProxyForUrl(new URL("https://api.github.com"), { env })?.href).toBe(
      "socks5://socks-proxy:1080",
    );
    expect(resolveProxyForUrl(new URL("http://example.com"), { env })?.href).toBe(
      "http://http-proxy:8080/",
    );
    expect(resolveProxyForUrl(new URL("https://db.internal.local"), { env })).toBeUndefined();
    expect(
      resolveProxyForUrl(new URL("https://api.github.com"), {
        proxyUrl: "socks5h://override:1080",
        env,
      })?.href,
    ).toBe("socks5h://override:1080");
  });
});

describe("makeProxyDispatcher with SOCKS5 and SOCKS4", () => {
  let targetServer: NodeHttp.Server;
  let targetPort = 0;

  beforeAll(async () => {
    targetServer = NodeHttp.createServer((req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(`ok:${req.url}`);
    });
    await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
    targetPort = (targetServer.address() as NodeNet.AddressInfo).port;
  });

  afterAll(async () => {
    targetServer.closeAllConnections();
    await new Promise<void>((resolve) => targetServer.close(() => resolve()));
  });

  it("tunnels HTTP requests through a SOCKS5 proxy with username/password auth", async () => {
    const activeSockets = new Set<NodeNet.Socket>();
    const socksServer = NodeNet.createServer((clientSocket) => {
      activeSockets.add(clientSocket);
      clientSocket.on("close", () => activeSockets.delete(clientSocket));
      let stage: "greeting" | "auth" | "connect" | "tunnel" = "greeting";
      let upstream: NodeNet.Socket | undefined;

      const onData = (chunk: Buffer) => {
        if (stage === "greeting") {
          expect(chunk[0]).toBe(0x05);
          // Require username/password auth (0x02)
          clientSocket.write(Buffer.from([0x05, 0x02]));
          stage = "auth";
          return;
        }
        if (stage === "auth") {
          expect(chunk[0]).toBe(0x01);
          const uLen = chunk[1]!;
          const user = chunk.subarray(2, 2 + uLen).toString("utf8");
          const pLen = chunk[2 + uLen]!;
          const pass = chunk.subarray(3 + uLen, 3 + uLen + pLen).toString("utf8");
          expect(user).toBe("alice");
          expect(pass).toBe("secret");
          clientSocket.write(Buffer.from([0x01, 0x00]));
          stage = "connect";
          return;
        }
        if (stage === "connect") {
          expect(chunk[0]).toBe(0x05);
          expect(chunk[1]).toBe(0x01);
          const atyp = chunk[3];
          let host = "";
          let portOffset = 0;
          if (atyp === 0x01) {
            host = `${chunk[4]}.${chunk[5]}.${chunk[6]}.${chunk[7]}`;
            portOffset = 8;
          } else if (atyp === 0x03) {
            const len = chunk[4]!;
            host = chunk.subarray(5, 5 + len).toString("utf8");
            portOffset = 5 + len;
          }
          const port = chunk.readUInt16BE(portOffset);
          stage = "tunnel";
          clientSocket.off("data", onData);
          upstream = NodeNet.connect({ host, port }, () => {
            clientSocket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            clientSocket.pipe(upstream!);
            upstream!.pipe(clientSocket);
          });
          upstream.on("error", () => clientSocket.destroy());
        }
      };
      clientSocket.on("data", onData);
    });

    await new Promise<void>((resolve) => socksServer.listen(0, "127.0.0.1", resolve));
    const socksPort = (socksServer.address() as NodeNet.AddressInfo).port;

    const dispatcher = makeProxyDispatcher(Undici, {
      proxyUrl: `socks5://alice:secret@127.0.0.1:${socksPort}`,
    });

    try {
      const response = await Undici.request(`http://127.0.0.1:${targetPort}/hello-socks5`, {
        dispatcher,
      });
      expect(response.statusCode).toBe(200);
      expect(await response.body.text()).toBe("ok:/hello-socks5");
    } finally {
      await dispatcher.destroy();
      for (const s of activeSockets) s.destroy();
      await new Promise<void>((resolve) => socksServer.close(() => resolve()));
    }
  });

  it("tunnels HTTP requests through a SOCKS4 proxy", async () => {
    const activeSockets = new Set<NodeNet.Socket>();
    const socksServer = NodeNet.createServer((clientSocket) => {
      activeSockets.add(clientSocket);
      clientSocket.on("close", () => activeSockets.delete(clientSocket));
      clientSocket.once("data", (chunk) => {
        expect(chunk[0]).toBe(0x04);
        expect(chunk[1]).toBe(0x01);
        const port = chunk.readUInt16BE(2);
        const host = `${chunk[4]}.${chunk[5]}.${chunk[6]}.${chunk[7]}`;
        const upstream = NodeNet.connect({ host, port }, () => {
          clientSocket.write(Buffer.from([0x00, 0x5a, 0, 0, 0, 0, 0, 0]));
          clientSocket.pipe(upstream);
          upstream.pipe(clientSocket);
        });
        upstream.on("error", () => clientSocket.destroy());
      });
    });

    await new Promise<void>((resolve) => socksServer.listen(0, "127.0.0.1", resolve));
    const socksPort = (socksServer.address() as NodeNet.AddressInfo).port;

    const dispatcher = makeProxyDispatcher(Undici, {
      proxyUrl: `socks4://127.0.0.1:${socksPort}`,
    });

    try {
      const response = await Undici.request(`http://127.0.0.1:${targetPort}/hello-socks4`, {
        dispatcher,
      });
      expect(response.statusCode).toBe(200);
      expect(await response.body.text()).toBe("ok:/hello-socks4");
    } finally {
      await dispatcher.destroy();
      for (const s of activeSockets) s.destroy();
      await new Promise<void>((resolve) => socksServer.close(() => resolve()));
    }
  });
});
