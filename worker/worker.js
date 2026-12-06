// "ניהול הבית" — שרת (Cloudflare Worker)
// Bindings: D1 database named DB
// Secrets:  FAMILY_CODE (קוד משפחתי), ADMIN_CODE (קוד מנהל), ANTHROPIC_API_KEY (לקריאת קבלות, לא חובה)
// Optional variable: MODEL (ברירת מחדל claude-sonnet-5-5), ORIGIN (ברירת מחדל https://tomeramr.github.io)

const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS exp(id TEXT PRIMARY KEY, data TEXT NOT NULL, del INTEGER NOT NULL DEFAULT 0, upd INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS exp_upd ON exp(upd)",
  "CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS pres(name TEXT PRIMARY KEY, adding INTEGER NOT NULL DEFAULT 0, seen INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS blob(id TEXT PRIMARY KEY, type TEXT NOT NULL, b64 TEXT NOT NULL, upd INTEGER NOT NULL)",
];
const ADMIN_KEYS = new Set(["logo", "title", "sub", "pos", "splash", "stext"]);
const IMG_TYPES = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);
const ID_RE = /^[A-Za-z0-9_-]{6,40}$/;
const SCAN_PER_DAY = 120;
let ready = false;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function sha256hex(s) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function same(a, b) {
  a = String(a || ""); b = String(b || "");
  let r = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return r === 0 && a.length > 0;
}
const rid = () => [...crypto.getRandomValues(new Uint8Array(12))].map((b) => b.toString(16).padStart(2, "0")).join("");

function scanPrompt(today) {
  return `The image is a photo of a purchase receipt or invoice, most likely Israeli (Hebrew, prices in shekels). Today is ${today}.
Read it and reply with only one JSON object, no other text:
{"amount": number or null, "store": string, "date": "YYYY-MM-DD" or null, "category": "food"|"bills"|"fun"|"car"|"other", "summary": string, "pay": "card"|"cash"|null, "receipt_no": string or null, "installments": integer or null}
- amount: the final total actually paid (after discounts, including VAT), as a number.
- store: the business name as printed, short, in Hebrew if printed in Hebrew.
- date: the purchase date. Israeli receipts write dates as DD/MM/YY or DD/MM/YYYY.
- category: food = supermarket, grocery, bakery, food shopping; bills = electricity, water, arnona/municipal tax, gas, phone, internet; fun = restaurant, cafe, takeaway, cinema, outings; car = fuel, garage, parking, tolls, car wash; other = anything else.
- summary: up to 35 characters in Hebrew naming the main items, or "".
- pay: "card" if paid by credit/debit card (e.g. אשראי, ויזה, מאסטרקארד, ישראכרט, אמריקן אקספרס, digits of a card), "cash" if cash (מזומן), otherwise null.
- receipt_no: the receipt / invoice / transaction number as printed (מס' קבלה, חשבונית מס, מס' עסקה, אסמכתא), digits and letters only, or null.
- installments: number of credit-card payments if the receipt shows a payment plan (תשלומים, e.g. "3 תשלומים"), otherwise null. amount stays the full total.
If the image is not a receipt or the total cannot be read, set amount to null.`;
}

async function getSettings(db) {
  const r = await db.prepare("SELECT v FROM kv WHERE k='main'").first();
  return r ? JSON.parse(r.v) : null;
}
function cleanSetting(k, v) {
  if (typeof v === "number") return Number.isFinite(v) ? v : 0;
  if (typeof v === "boolean") return v;
  if (typeof v === "string") return v.slice(0, 120);
  return null;
}

export default {
  async fetch(req, env) {
    const origin = env.ORIGIN || "https://tomeramr.github.io";
    const H = {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Headers": "content-type,x-family,x-admin,x-name",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      "Access-Control-Max-Age": "86400",
      Vary: "Origin",
    };
    if (req.method === "OPTIONS") return new Response(null, { headers: H });
    const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...H, "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
    try {
      const url = new URL(req.url), p = url.pathname;
      if (p === "/" || p === "") return J({ ok: true, app: "ניהול הבית" });
      if (!env.DB) return J({ error: "no_db" }, 500);
      if (!env.FAMILY_CODE) return J({ error: "no_family_code" }, 500);
      if (!ready) { await env.DB.batch(SCHEMA.map((s) => env.DB.prepare(s))); ready = true; }
      const db = env.DB, now = Date.now();

      // Images are loaded by <img src>, so they use a token derived from the family code.
      if (p === "/api/blob" && req.method === "GET") {
        const tok = await sha256hex(env.FAMILY_CODE + ":blob");
        if (!same(url.searchParams.get("t"), tok)) return new Response("forbidden", { status: 403, headers: H });
        const r = await db.prepare("SELECT type,b64 FROM blob WHERE id=?").bind(url.searchParams.get("id") || "").first();
        if (!r) return new Response("not found", { status: 404, headers: H });
        const bin = Uint8Array.from(atob(r.b64), (c) => c.charCodeAt(0));
        return new Response(bin, { headers: { ...H, "content-type": r.type, "cache-control": "private, max-age=31536000, immutable" } });
      }

      if (!same(req.headers.get("x-family"), env.FAMILY_CODE)) { await sleep(600); return J({ error: "auth" }, 401); }
      const isAdmin = !!env.ADMIN_CODE && same(req.headers.get("x-admin"), env.ADMIN_CODE);
      let name = "";
      try { name = decodeURIComponent(req.headers.get("x-name") || "").trim().slice(0, 30); } catch (e) {}
      const body = req.method === "POST" ? await req.json().catch(() => ({})) : {};

      if (p === "/api/login") {
        return J({ ok: true, admin: isAdmin, adminTried: !!req.headers.get("x-admin"), scan: !!env.ANTHROPIC_API_KEY, tok: await sha256hex(env.FAMILY_CODE + ":blob") });
      }

      if (p === "/api/sync") {
        const since = Math.max(0, +url.searchParams.get("since") || 0);
        if (name) await db.prepare("INSERT INTO pres(name,adding,seen) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET adding=excluded.adding, seen=excluded.seen").bind(name, url.searchParams.get("adding") === "1" ? 1 : 0, now).run();
        const [e, k, pr] = await db.batch([
          db.prepare("SELECT id,data,del,upd FROM exp WHERE upd>? ORDER BY upd LIMIT 2000").bind(since),
          db.prepare("SELECT v FROM kv WHERE k='main'"),
          db.prepare("SELECT name,adding FROM pres WHERE seen>?").bind(now - 20000),
        ]);
        return J({
          now, admin: isAdmin,
          exp: e.results.map((r) => (r.del ? { id: r.id, del: true, upd: r.upd } : { ...JSON.parse(r.data), id: r.id, upd: r.upd })),
          more: e.results.length === 2000,
          settings: k.results[0] ? JSON.parse(k.results[0].v) : null,
          online: pr.results.map((r) => ({ name: r.name, adding: !!r.adding })),
        });
      }

      if (p === "/api/put" && req.method === "POST") {
        const docs = Array.isArray(body.docs) ? body.docs.slice(0, 50) : [];
        const st = [];
        for (const d of docs) {
          if (!d || !ID_RE.test(d.id || "")) return J({ error: "bad_id" }, 400);
          const { id, upd, del, ...data } = d;
          const s = JSON.stringify(data);
          if (s.length > 8000) return J({ error: "too_big" }, 400);
          st.push(db.prepare("INSERT INTO exp(id,data,del,upd) VALUES(?,?,0,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, del=0, upd=excluded.upd").bind(id, s, now));
        }
        if (st.length) await db.batch(st);
        return J({ ok: true, upd: now });
      }

      if (p === "/api/del" && req.method === "POST") {
        const ids = (Array.isArray(body.ids) ? body.ids : []).filter((i) => ID_RE.test(i)).slice(0, 100);
        if (ids.length) await db.batch(ids.map((id) => db.prepare("INSERT INTO exp(id,data,del,upd) VALUES(?,'{}',1,?) ON CONFLICT(id) DO UPDATE SET data='{}', del=1, upd=excluded.upd").bind(id, now)));
        return J({ ok: true });
      }

      if (p === "/api/settings" && req.method === "POST") {
        const cur = (await getSettings(db)) || {};
        const next = { ...cur };
        for (const [k, v] of Object.entries(body.data || {})) {
          if (!/^[a-z]{1,20}$/.test(k)) continue;
          if (ADMIN_KEYS.has(k) && !isAdmin) continue;
          const c = cleanSetting(k, v);
          if (c !== null) next[k] = c;
        }
        await db.prepare("INSERT INTO kv(k,v) VALUES('main',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(next)).run();
        return J({ ok: true, settings: next });
      }

      if (p === "/api/blob" && req.method === "POST") {
        const type = String(body.type || "");
        const b64 = String(body.b64 || "");
        if (!IMG_TYPES.has(type)) return J({ error: "unsupported_type" }, 400);
        if (!b64 || b64.length > 1400000 || !/^[A-Za-z0-9+/=]+$/.test(b64)) return J({ error: "too_large" }, 400);
        const id = rid();
        await db.prepare("INSERT INTO blob(id,type,b64,upd) VALUES(?,?,?,?)").bind(id, type, b64, now).run();
        return J({ ok: true, id });
      }

      if (p === "/api/blobdel" && req.method === "POST") {
        await db.prepare("DELETE FROM blob WHERE id=?").bind(String(body.id || "")).run();
        return J({ ok: true });
      }

      if (p === "/api/scan" && req.method === "POST") {
        if (!env.ANTHROPIC_API_KEY) return J({ error: "sampling_disabled" }, 400);
        const type = String(body.type || "image/jpeg"), b64 = String(body.b64 || "");
        if (!IMG_TYPES.has(type) || !b64 || b64.length > 6000000) return J({ error: "image_rejected" }, 400);
        const day = new Date(now + 2 * 3600e3).toISOString().slice(0, 10);
        const c = await db.prepare("SELECT v FROM meta WHERE k=?").bind("scan:" + day).first();
        const n = c ? +c.v : 0;
        if (n >= SCAN_PER_DAY) return J({ error: "rate_limited" }, 429);
        await db.prepare("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind("scan:" + day, String(n + 1)).run();
        const today = /^\d{4}-\d\d-\d\d$/.test(body.today || "") ? body.today : day;
        const r = await fetch("https://api.anthropic.com/v1/messages", {
          method: "POST",
          headers: { "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
          body: JSON.stringify({
            model: env.MODEL || "claude-sonnet-5-5",
            max_tokens: 700,
            messages: [{ role: "user", content: [
              { type: "image", source: { type: "base64", media_type: type, data: b64 } },
              { type: "text", text: scanPrompt(today) },
            ] }],
          }),
        });
        const j = await r.json().catch(() => null);
        if (!r.ok || !j) return J({ error: r.status === 429 ? "rate_limited" : "upstream_error", detail: j && j.error && j.error.message }, 502);
        const text = (j.content || []).filter((x) => x.type === "text").map((x) => x.text).join("");
        const m = text.match(/\{[\s\S]*\}/);
        let result = null;
        try { result = m ? JSON.parse(m[0]) : null; } catch (e) {}
        if (!result) return J({ error: "invalid_json" }, 502);
        return J({ ok: true, result });
      }

      return J({ error: "not_found" }, 404);
    } catch (e) {
      return J({ error: "server_error", detail: String(e && e.message || e).slice(0, 200) }, 500);
    }
  },
};
