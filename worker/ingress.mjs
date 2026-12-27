// Spectrum provides the client socket address, including the source port.
// Sign this metadata and the unmodified DNS wire message as one body.
const encoder = new TextEncoder();

async function forward(env, key, protocol, remoteAddress, packet) {
  if (packet.length < 12 || (packet[2] & 0x80)) return;
  const header = encoder.encode(`${Math.floor(Date.now() / 1000)} ${protocol} ${remoteAddress}\n`);
  const body = new Uint8Array(header.length + packet.length);
  body.set(header);
  body.set(packet, header.length);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, body));
  const response = await fetch(env.DNS_BRIDGE_URL, {
    method: "POST",
    headers: {
      "content-type": "application/octet-stream",
      "x-dns-signature": Array.from(mac, b => b.toString(16).padStart(2, "0")).join(""),
    },
    body,
    redirect: "error",
    signal: AbortSignal.timeout(4000),
  });
  if (response.status === 204) return;
  if (response.status !== 200 || response.headers.get("content-type") !== "application/dns-message") {
    throw new Error(`DNS bridge failed (${response.status})`);
  }
  const reply = new Uint8Array(await response.arrayBuffer());
  if (reply.length < 12 || reply.length > 65535 || reply[0] !== packet[0] ||
      reply[1] !== packet[1] || !(reply[2] & 0x80)) throw new Error("Invalid DNS reply");
  return reply;
}

export default {
  async connect(socket, env) {
    const { remoteAddress } = await socket.opened;
    const { protocol } = socket;
    if (!remoteAddress || !["udp", "tcp"].includes(protocol)) return;
    if (new URL(env.DNS_BRIDGE_URL).protocol !== "https:" || !env.DNS_BRIDGE_SECRET) {
      throw new Error("DNS bridge is not configured");
    }
    const key = await crypto.subtle.importKey("raw", encoder.encode(env.DNS_BRIDGE_SECRET),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const writer = socket.writable.getWriter();
    const query = packet => forward(env, key, protocol, remoteAddress, packet);
    if (protocol === "udp") {
      for await (const packet of socket.readable) {
        if (packet.length > 4096) continue;
        const reply = await query(packet);
        if (reply) await writer.write(reply);
      }
      return;
    }

    // A TCP read can split the two-byte length or include multiple messages.
    const frame = new Uint8Array(65537);
    let have = 0, need = 2, count = 0;
    for await (const chunk of socket.readable) {
      for (let pos = 0; pos < chunk.length;) {
        const n = Math.min(need - have, chunk.length - pos);
        frame.set(chunk.subarray(pos, pos + n), have);
        have += n;
        pos += n;
        if (have < need) continue;
        if (need === 2) {
          need = 2 + frame[0] * 256 + frame[1];
          if (need < 14) return;
          continue;
        }
        const reply = await query(frame.subarray(2, need));
        if (!reply) return;
        const out = new Uint8Array(reply.length + 2);
        new DataView(out.buffer).setUint16(0, reply.length);
        out.set(reply, 2);
        await writer.write(out);
        if (++count === 128) return;
        have = 0;
        need = 2;
      }
    }
  },
};
