// Minimal VLESS-over-WebSocket Worker
// Subscription: /<UUID> (base64 vless link), /<UUID>?clash=1 (Clash YAML)
const DOH_URL = 'https://cloudflare-dns.com/dns-query';
const te = new TextEncoder();
const td = new TextDecoder();

let _connect = null;
async function getConnect() {
  if (_connect) return _connect;
  try {
    const m = await import('cloudflare:sockets');
    _connect = m.connect;
  } catch (e) {
    if (typeof globalThis.connect === 'function') _connect = globalThis.connect;
  }
  return _connect;
}

function uuidBytes(s) {
  const h = (s || '').replace(/-/g, '').toLowerCase();
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) b[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return b;
}
function eq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
function ab(u8) {
  return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
}

export default {
  async fetch(request, env, ctx) {
    const uuid = (env.UUID || '').trim().toLowerCase();
    const url = new URL(request.url);
    const up = (request.headers.get('Upgrade') || '').toLowerCase();
    if (up === 'websocket') return handleWS(request, uuid, ctx);
    const p = url.pathname.replace(/^\/+/, '');
    if (uuid && p === uuid) return subResponse(request, url, uuid);
    return new Response('ok\n', { headers: { 'content-type': 'text/plain; charset=utf-8' } });
  }
};

function subResponse(request, url, uuid) {
  const host = url.hostname;
  const name = 'CF-' + host;
  const link = 'vless://' + uuid + '@' + host + ':443?encryption=none&security=tls&sni=' + host + '&type=ws&host=' + host + '&path=%2F#' + encodeURIComponent(name);
  const ua = (request.headers.get('user-agent') || '').toLowerCase();
  const q = url.searchParams;
  if (q.get('clash') === '1' || q.get('clash') === 'true' || ua.indexOf('clash') !== -1) {
    const yaml = 'proxies:\n'
      + '  - name: "' + name + '"\n'
      + '    type: vless\n'
      + '    server: ' + host + '\n'
      + '    port: 443\n'
      + '    uuid: ' + uuid + '\n'
      + '    udp: true\n'
      + '    tls: true\n'
      + '    servername: ' + host + '\n'
      + '    network: ws\n'
      + '    ws-opts:\n'
      + '      path: /\n'
      + '      headers:\n'
      + '        Host: ' + host + '\n';
    return new Response(yaml, { headers: { 'content-type': 'text/yaml; charset=utf-8' } });
  }
  return new Response(btoa(link) + '\n', { headers: { 'content-type': 'text/plain; charset=utf-8' } });
}

async function handleWS(request, uuid, ctx) {
  const pair = new WebSocketPair();
  const client = pair[0];
  const server = pair[1];
  server.accept();
  const ub = uuidBytes(uuid);
  let ctrl = null;
  const readable = new ReadableStream({
    start(c) { ctrl = c; },
    cancel() { try { server.close(); } catch (e) {} }
  });
  server.addEventListener('message', (e) => {
    const d = e.data;
    if (typeof d === 'string') { try { ctrl.enqueue(te.encode(d)); } catch (e2) {} }
    else if (d instanceof ArrayBuffer) { try { ctrl.enqueue(new Uint8Array(d)); } catch (e2) {} }
    else if (d instanceof Blob) { d.arrayBuffer().then((x) => { try { ctrl.enqueue(new Uint8Array(x)); } catch (e2) {} }).catch(() => {}); }
  });
  server.addEventListener('close', () => { try { ctrl.close(); } catch (e) {} });
  server.addEventListener('error', () => { try { ctrl.error(new Error('ws error')); } catch (e) {} });
  ctx.waitUntil(handleConn(server, readable, ub).catch(() => { try { server.close(); } catch (e) {} }));
  return new Response(null, { status: 101, webSocket: client });
}

async function handleConn(server, readable, ub) {
  const reader = readable.getReader();
  const first = await reader.read();
  if (first.done) return;
  const buf = first.value;
  if (!buf || buf.length < 18) return;
  if (!eq(buf.slice(1, 17), ub)) return;
  const addonLen = buf[17];
  let off = 18 + addonLen;
  if (buf.length < off + 4) return;
  const cmd = buf[off]; off += 1;
  const port = (buf[off] << 8) | buf[off + 1]; off += 2;
  const atype = buf[off]; off += 1;
  let addr = '';
  if (atype === 1) {
    addr = buf[off] + '.' + buf[off + 1] + '.' + buf[off + 2] + '.' + buf[off + 3];
    off += 4;
  } else if (atype === 2) {
    const l = buf[off]; off += 1;
    addr = td.decode(buf.slice(off, off + l)); off += l;
  } else if (atype === 3) {
    const g = [];
    for (let i = 0; i < 8; i++) g.push(((buf[off + i * 2] << 8) | buf[off + i * 2 + 1]).toString(16));
    addr = g.join(':');
    off += 16;
  } else return;
  const init = buf.slice(off);
  const respHead = new Uint8Array([0, 0]);
  if (cmd === 1) await relayTCP(server, reader, addr, port, init, respHead);
  else if (cmd === 2) await relayUDP(server, reader, init, respHead);
}

async function relayTCP(server, wsReader, addr, port, init, respHead) {
  const connectFn = await getConnect();
  if (!connectFn) return;
  let sock;
  try { sock = connectFn({ hostname: addr, port: port }); }
  catch (e) { return; }
  if (init.length) {
    try {
      const w = sock.writable.getWriter();
      await w.write(init);
      w.releaseLock();
    } catch (e) {}
  }
  const toWS = (async () => {
    const r = sock.readable.getReader();
    let firstOut = true;
    try {
      for (;;) {
        const res = await r.read();
        if (res.done) break;
        const value = res.value;
        if (firstOut) {
          firstOut = false;
          const out = new Uint8Array(respHead.length + value.length);
          out.set(respHead, 0);
          out.set(value, respHead.length);
          server.send(ab(out));
        } else {
          server.send(ab(value));
        }
      }
    } catch (e) {}
    try { server.close(); } catch (e) {}
  })();
  const toSock = (async () => {
    const w = sock.writable.getWriter();
    try {
      for (;;) {
        const res = await wsReader.read();
        if (res.done) break;
        await w.write(res.value);
      }
    } catch (e) {}
    try { await w.close(); } catch (e) {}
  })();
  await Promise.allSettled([toWS, toSock]);
  try { sock.close(); } catch (e) {}
}

async function relayUDP(server, wsReader, init, respHead) {
  const sendBack = async (packets) => {
    let total = respHead.length;
    for (const p of packets) total += 2 + p.length;
    const out = new Uint8Array(total);
    let o = 0;
    out.set(respHead, o); o += respHead.length;
    for (const p of packets) {
      out[o] = (p.length >> 8) & 255;
      out[o + 1] = p.length & 255;
      o += 2;
      out.set(p, o);
      o += p.length;
    }
    server.send(ab(out));
  };
  const doQueries = async (data) => {
    const resps = [];
    let o = 0;
    while (o + 2 <= data.length) {
      const len = (data[o] << 8) | data[o + 1];
      o += 2;
      if (len <= 0 || o + len > data.length) break;
      const q = data.slice(o, o + len);
      o += len;
      try {
        const r = await fetch(DOH_URL, {
          method: 'POST',
          headers: { 'content-type': 'application/dns-message', 'accept': 'application/dns-message' },
          body: ab(q)
        });
        if (r.ok) {
          const x = await r.arrayBuffer();
          resps.push(new Uint8Array(x));
        }
      } catch (e) {}
    }
    if (resps.length) await sendBack(resps);
  };
  await doQueries(init);
  try {
    for (;;) {
      const res = await wsReader.read();
      if (res.done) break;
      await doQueries(res.value);
    }
  } catch (e) {}
  try { server.close(); } catch (e) {}
}
