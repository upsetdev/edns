import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import worker from "./ingress.mjs";

const env = { DNS_BRIDGE_URL: "https://bridge.example.test/dns-query", DNS_BRIDGE_SECRET: randomBytes(32).toString("hex") };
const packet = Uint8Array.from([1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1]);
const reply = packet.slice();
reply[2] = 0x84;

function stream(chunks) {
  return new ReadableStream({ start(controller) {
    for (const chunk of chunks) controller.enqueue(chunk);
    controller.close();
  } });
}

function tls(chunks, write) {
  return (address, settings) => {
    assert.deepEqual(address, { hostname: "bridge.example.test", port: 443 });
    assert.deepEqual(settings, { secureTransport: "on" });
    return {
      opened: Promise.resolve(), readable: stream(chunks),
      writable: new WritableStream({ write }), async close() {},
    };
  };
}

for (const protocol of ["tcp", "udp"]) {
  test(`${protocol} preserves DNS packets and signs the Spectrum peer`, async t => {
    const peer = protocol === "tcp" ? "[2001:db8::1]:4321" : "192.0.2.1:5432";
    const verify = t.mock.fn((body, signature) => {
      assert.equal(signature, createHmac("sha256", env.DNS_BRIDGE_SECRET).update(body).digest("hex"));
      const end = body.indexOf(10);
      const [stamp, proto, addr] = new TextDecoder().decode(body.subarray(0, end)).split(" ");
      assert.ok(Math.abs(Date.now() / 1000 - Number(stamp)) < 5);
      assert.equal(proto, protocol);
      assert.equal(addr, peer);
      assert.deepEqual(body.slice(end + 1), packet);
    });
    t.mock.method(globalThis, "fetch", async (url, { body, headers, redirect }) => {
      assert.equal(protocol, "tcp");
      assert.equal(url, env.DNS_BRIDGE_URL);
      assert.equal(redirect, "error");
      verify(body, headers["x-dns-signature"]);
      return new Response(reply, { headers: { "content-type": "application/dns-message" } });
    });
    const head = Buffer.from(`HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ${reply.length}\r\n\r\n`);
    const dial = tls([head.slice(0, -1), head.slice(-1), reply.slice(0, 5), reply.slice(5)], request => {
      assert.equal(protocol, "udp");
      const end = Buffer.from(request).indexOf("\r\n\r\n");
      const headers = new TextDecoder().decode(request.slice(0, end));
      assert.match(headers, /^POST \/dns-query HTTP\/1.1\r\nHost: bridge\.example\.test\r\n/);
      assert.ok(headers.includes(`Content-Length: ${request.length - end - 4}\r\n`));
      verify(request.slice(end + 4), headers.match(/X-DNS-Signature: (\w+)/)[1]);
    });
    const tcp = Uint8Array.from([0, packet.length, ...packet, 0, packet.length, ...packet]);
    const chunks = protocol === "tcp" ? [tcp.slice(0, 1), tcp.slice(1, 6), tcp.slice(6)] : [packet, reply, packet];
    const expected = protocol === "tcp" ? Uint8Array.from([0, reply.length, ...reply]) : reply;
    const sent = [];
    await worker.connect({
      protocol, opened: Promise.resolve({ remoteAddress: peer }),
      readable: stream(chunks),
      writable: new WritableStream({ write: data => sent.push(data) }),
    }, env, dial);
    assert.equal(verify.mock.callCount(), 2);
    assert.deepEqual(sent, [expected, expected]);
  });
}

test("UDP rejects redirects, ambiguous framing and incomplete replies", async () => {
  for (const [status, length] of [["301 Moved", "17"], ["200 OK", "18"], ["200 OK", "17\r\nContent-Length: 17"],
    ["200 OK", "17\r\nTransfer-Encoding: chunked"], ["200 OK", "1233"]]) {
    const head = Buffer.from(`HTTP/1.1 ${status}\r\nContent-Type: application/dns-message\r\nContent-Length: ${length}\r\n\r\n`);
    await assert.rejects(worker.connect({
      protocol: "udp", opened: Promise.resolve({ remoteAddress: "192.0.2.1:1234" }),
      readable: stream([packet]), writable: new WritableStream(),
    }, env, tls([Buffer.concat([head, reply])])), /Invalid DNS bridge response/);
  }
});

test("no fallback to the proxy address when client metadata is missing", async () => {
  await worker.connect({ protocol: "udp", opened: Promise.resolve({}) }, {});
});
