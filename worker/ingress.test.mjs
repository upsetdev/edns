import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import worker from "./ingress.mjs";

const env = { DNS_BRIDGE_URL: "https://bridge.example.test/dns-query", DNS_BRIDGE_SECRET: randomBytes(32).toString("hex") };
const packet = Uint8Array.from([1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1]);
const reply = packet.slice();
reply[2] = 0x84;

for (const protocol of ["tcp", "udp"]) {
  test(`${protocol} preserves DNS packets and signs the Spectrum peer`, async t => {
    const peer = protocol === "tcp" ? "[2001:db8::1]:4321" : "192.0.2.1:5432";
    const mock = t.mock.method(globalThis, "fetch", async (url, { body, headers, redirect }) => {
      assert.equal(url, env.DNS_BRIDGE_URL);
      assert.equal(redirect, "error");
      assert.equal(headers["x-dns-signature"], createHmac("sha256", env.DNS_BRIDGE_SECRET).update(body).digest("hex"));
      const end = body.indexOf(10);
      const [stamp, proto, addr] = new TextDecoder().decode(body.subarray(0, end)).split(" ");
      assert.ok(Math.abs(Date.now() / 1000 - Number(stamp)) < 5);
      assert.equal(proto, protocol);
      assert.equal(addr, peer);
      assert.deepEqual(body.slice(end + 1), packet);
      return new Response(reply, { headers: { "content-type": "application/dns-message" } });
    });
    const tcp = Uint8Array.from([0, packet.length, ...packet, 0, packet.length, ...packet]);
    const chunks = protocol === "tcp" ? [tcp.slice(0, 1), tcp.slice(1, 6), tcp.slice(6)] : [packet, reply, packet];
    const expected = protocol === "tcp" ? Uint8Array.from([0, reply.length, ...reply]) : reply;
    const sent = [];
    await worker.connect({
      protocol, opened: Promise.resolve({ remoteAddress: peer }),
      readable: new ReadableStream({ start(controller) {
        for (const chunk of chunks) controller.enqueue(chunk);
        controller.close();
      } }),
      writable: new WritableStream({ write: data => sent.push(data) }),
    }, env);
    assert.equal(mock.mock.callCount(), 2);
    assert.deepEqual(sent, [expected, expected]);
  });
}

test("no fallback to the proxy address when client metadata is missing", async () => {
  await worker.connect({ protocol: "udp", opened: Promise.resolve({}) }, {});
});
