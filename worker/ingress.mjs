// Spectrum provides the client socket address, including the source port.
// Sign this metadata and the unmodified DNS wire message as one body.
const encoder = new TextEncoder();

// Spectrum UDP flows can get Cloudflare error 1001 from global fetch().
// Send one HTTPS request over a certificate-verified TLS socket instead.
async function udpPost(dial, url, signature, body) {
  const socket = dial({ hostname: url.hostname, port: Number(url.port || 443) }, { secureTransport: "on" });
  const close = () => socket.close().catch(() => {});
  const timer = setTimeout(close, 4000);
  try {
    await socket.opened;
    const head = encoder.encode([
      `POST ${url.pathname}${url.search} HTTP/1.1`, `Host: ${url.host}`,
      "Content-Type: application/octet-stream", `X-DNS-Signature: ${signature}`,
      `Content-Length: ${body.length}`, "Connection: close", "", "",
    ].join("\r\n"));
    const request = new Uint8Array(head.length + body.length);
    request.set(head);
    request.set(body, head.length);
    await socket.writable.getWriter().write(request);

    // The bridge sends a fixed-length body. Never follow redirects or
    // interpret chunked, compressed or oversized responses as DNS packets.
    const buf = new Uint8Array(8192 + 1232);
    let used = 0, start = 0, size = 0;
    for await (const chunk of socket.readable) {
      if (used + chunk.length > buf.length) break;
      let end = Math.max(0, used - 3);
      buf.set(chunk, used);
      used += chunk.length;
      if (!start) {
        while (end + 4 <= used &&
               !(buf[end] === 13 && buf[end+1] === 10 && buf[end+2] === 13 && buf[end+3] === 10)) end++;
        if (end + 4 > used) continue;
        start = end + 4;
        const headers = new TextDecoder().decode(buf.subarray(0, end));
        const lengths = [...headers.matchAll(/^content-length:\s*(\d+)\s*$/gim)];
        if (/^HTTP\/1\.1 204 /.test(headers)) return;
        if (start > 8192 || !/^HTTP\/1\.1 200 /.test(headers) || lengths.length !== 1 ||
            !/^content-type:\s*application\/dns-message\s*$/im.test(headers) ||
            /^(transfer|content)-encoding:/im.test(headers)) break;
        size = Number(lengths[0][1]);
        if (size < 12 || size > 1232) break;
      }
      if (used === start + size) return buf.slice(start, used);
      if (used > start + size) break;
    }
    throw new Error("Invalid DNS bridge response");
  } finally {
    clearTimeout(timer);
    close();
  }
}

async function forward(url, key, protocol, remoteAddress, packet, dial) {
  if (packet.length < 12 || (packet[2] & 0x80)) return;
  const header = encoder.encode(`${Math.floor(Date.now() / 1000)} ${protocol} ${remoteAddress}\n`);
  const body = new Uint8Array(header.length + packet.length);
  body.set(header);
  body.set(packet, header.length);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, body));
  const signature = Array.from(mac, b => b.toString(16).padStart(2, "0")).join("");
  let reply;
  if (protocol === "udp") {
    reply = await udpPost(dial, url, signature, body);
    if (!reply) return;
  } else {
    const response = await fetch(url.href, {
      method: "POST",
      headers: { "content-type": "application/octet-stream", "x-dns-signature": signature },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(4000),
    });
    if (response.status === 204) return;
    if (response.status !== 200 || response.headers.get("content-type") !== "application/dns-message") {
      throw new Error(`DNS bridge failed (${response.status})`);
    }
    reply = new Uint8Array(await response.arrayBuffer());
  }
  if (reply.length < 12 || reply.length > 65535 || reply[0] !== packet[0] ||
      reply[1] !== packet[1] || !(reply[2] & 0x80)) throw new Error("Invalid DNS reply");
  return reply;
}

export default {
  async connect(socket, env, dial) {
    const { remoteAddress } = await socket.opened;
    const { protocol } = socket;
    if (!remoteAddress || !["udp", "tcp"].includes(protocol)) return;
    const url = new URL(env.DNS_BRIDGE_URL);
    if (url.protocol !== "https:" || !env.DNS_BRIDGE_SECRET) {
      throw new Error("DNS bridge is not configured");
    }
    const key = await crypto.subtle.importKey("raw", encoder.encode(env.DNS_BRIDGE_SECRET),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const writer = socket.writable.getWriter();
    const query = packet => forward(url, key, protocol, remoteAddress, packet, dial);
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
