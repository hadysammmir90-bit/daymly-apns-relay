// Daymly → Apple Wallet push relay.
// Apple only accepts pass-update pushes signed with the pass certificate as a TLS client certificate,
// which Daymly's hosting cannot do. Daymly calls this endpoint with the phones' push tokens; it pings Apple,
// and each iPhone then fetches the updated pass from Daymly. No customer data passes through here.
const http2 = require("http2");
const crypto = require("crypto");
const forge = require("node-forge");

let cached = null;
function credentials() {
  if (cached) return cached;
  const b64 = process.env.APPLE_PASS_P12_BASE64;
  if (!b64) return null;
  const p12 = forge.pkcs12.pkcs12FromAsn1(
    forge.asn1.fromDer(forge.util.decode64(b64.replace(/\s+/g, ""))),
    process.env.APPLE_PASS_P12_PASSWORD || ""
  );
  const certBag = p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag];
  const keyBag =
    p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] ||
    p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag];
  const cert = certBag && certBag[0] && certBag[0].cert;
  const key = keyBag && keyBag[0] && keyBag[0].key;
  if (!cert || !key) return null;
  const topic =
    process.env.APPLE_PASS_TYPE_ID ||
    String((cert.subject.getField({ type: "0.9.2342.19200300.100.1.1" }) || {}).value || "");
  cached = { cert: forge.pki.certificateToPem(cert), key: forge.pki.privateKeyToPem(key), topic };
  return cached;
}

function same(a, b) {
  const x = Buffer.from(String(a || "")), y = Buffer.from(String(b || ""));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function send(session, topic, token) {
  return new Promise((resolve) => {
    const req = session.request({
      ":method": "POST",
      ":path": `/3/device/${token}`,
      "apns-topic": topic,
      // Wallet pass updates: empty payload, immediate priority. A "background" push type would force priority 5,
      // which lets iOS hold the update for minutes to save battery.
      "apns-priority": "10",
      "content-type": "application/json",
    });
    let status = 0, body = "";
    req.setEncoding("utf8");
    req.on("response", (h) => { status = h[":status"]; });
    req.on("data", (d) => { body += d; });
    req.on("end", () => resolve({ token, status, reason: body.slice(0, 80) }));
    req.on("error", (e) => resolve({ token, status: 0, reason: String(e.message).slice(0, 80) }));
    req.setTimeout(10000, () => { req.close(); resolve({ token, status: 0, reason: "timeout" }); });
    req.end("{}");
  });
}

module.exports = async (req, res) => {
  if (req.method === "GET") return res.status(200).json({ ok: true, configured: !!credentials() });
  if (req.method !== "POST" || !process.env.RELAY_SECRET || !same(req.headers["x-relay-key"], process.env.RELAY_SECRET))
    return res.status(404).send("Not found");
  const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : req.body || {};
  const tokens = (Array.isArray(body.tokens) ? body.tokens : [])
    .filter((t) => typeof t === "string" && /^[0-9a-fA-F]{8,256}$/.test(t))
    .slice(0, 50);
  let c;
  try { c = credentials(); } catch (e) { c = null; }
  if (!c || !c.topic) return res.status(503).json({ error: "certificate" });
  if (!tokens.length) return res.status(200).json({ results: [] });
  const session = http2.connect("https://api.push.apple.com", { cert: c.cert, key: c.key });
  session.on("error", () => {});
  try {
    const results = await Promise.all(tokens.map((t) => send(session, c.topic, t)));
    return res.status(200).json({ results });
  } finally {
    session.close();
  }
};
