"use strict";
var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  try {
    return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
  } catch (e) {
    throw mod = 0, e;
  }
};

// ../pangkalan/api/_lib.js
var require_lib = __commonJS({
  "../pangkalan/api/_lib.js"(exports2, module2) {
    "use strict";
    var crypto = require("crypto");
    var DEV = process.env.PANGKALAN_DEV === "1" && !process.env.VERCEL;
    var URL_ = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
    var TOK = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
    var SESSION_TTL = 7 * 24 * 3600;
    var COOKIE = DEV ? "pk" : "__Host-pk";
    var MAX_BLOB = 9e5;
    var mem = /* @__PURE__ */ new Map();
    var memGet = (k) => {
      const e = mem.get(k);
      if (!e) return null;
      if (e.x && e.x < Date.now()) {
        mem.delete(k);
        return null;
      }
      return e.v;
    };
    var StoreError = class extends Error {
    };
    async function cmd(args) {
      if (!URL_ || !TOK) throw new StoreError("Penyimpanan server belum disiapkan.");
      const r = await fetch(URL_, { method: "POST", headers: { Authorization: "Bearer " + TOK, "Content-Type": "application/json" }, body: JSON.stringify(args) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || j.error) throw new StoreError("Penyimpanan server menolak permintaan.");
      return j.result;
    }
    var store = {
      async get(k) {
        if (DEV && !URL_) return memGet(k);
        return cmd(["GET", k]);
      },
      async set(k, v, { ex, nx } = {}) {
        if (DEV && !URL_) {
          if (nx && memGet(k) != null) return null;
          mem.set(k, { v, x: ex ? Date.now() + ex * 1e3 : 0 });
          return "OK";
        }
        const a = ["SET", k, v];
        if (ex) a.push("EX", ex);
        if (nx) a.push("NX");
        return cmd(a);
      },
      async del(k) {
        if (DEV && !URL_) {
          mem.delete(k);
          return 1;
        }
        return cmd(["DEL", k]);
      },
      async incr(k, ex) {
        if (DEV && !URL_) {
          const e = mem.get(k), live = e && (!e.x || e.x >= Date.now());
          const n2 = (live ? +e.v : 0) + 1;
          mem.set(k, { v: String(n2), x: live ? e.x : Date.now() + ex * 1e3 });
          return n2;
        }
        const n = await cmd(["INCR", k]);
        if (n === 1) await cmd(["EXPIRE", k, ex]);
        return n;
      }
    };
    var ready = () => DEV && !URL_ || URL_ && TOK;
    function send(res, status, obj, extra) {
      res.statusCode = status;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("X-Content-Type-Options", "nosniff");
      if (extra) for (const [k, v] of Object.entries(extra)) res.setHeader(k, v);
      res.end(JSON.stringify(obj));
    }
    function guard(req, res, methods) {
      if (!methods.includes(req.method)) {
        send(res, 405, { error: "Metode tidak diizinkan." }, { Allow: methods.join(", ") });
        return false;
      }
      if (req.headers["x-pk"] !== "1") {
        send(res, 403, { error: "Permintaan ditolak." });
        return false;
      }
      const o = req.headers.origin;
      if (o) {
        let h = "";
        try {
          h = new URL(o).host;
        } catch {
        }
        if (h !== req.headers.host) {
          send(res, 403, { error: "Permintaan ditolak." });
          return false;
        }
      }
      if (!ready()) {
        send(res, 503, { error: "Penyimpanan server belum disiapkan." });
        return false;
      }
      return true;
    }
    function bodyOf(req) {
      let b = req.body;
      if (typeof b === "string") {
        try {
          b = JSON.parse(b);
        } catch {
          return null;
        }
      }
      return b && typeof b === "object" && !Array.isArray(b) ? b : null;
    }
    var ipHash = (req) => crypto.createHash("sha256").update(String((req.headers["x-forwarded-for"] || req.socket && req.socket.remoteAddress || "").split(",")[0].trim())).digest("hex").slice(0, 24);
    var sha = (t) => crypto.createHash("sha256").update(t).digest("hex");
    function cookieOf(req, name) {
      const m = String(req.headers.cookie || "").split(/;\s*/).find((c) => c.startsWith(name + "="));
      return m ? m.slice(name.length + 1) : "";
    }
    function setCookie(res, token) {
      const base = COOKIE + "=" + (token || "") + "; Path=/; HttpOnly; SameSite=Strict" + (DEV ? "" : "; Secure");
      res.setHeader("Set-Cookie", token ? base + "; Max-Age=" + SESSION_TTL : base + "; Max-Age=0");
    }
    var P = { N: 32768, r: 8, p: 1, len: 64 };
    var scrypt = (pw, salt, o) => new Promise((ok, no) => crypto.scrypt(pw.normalize("NFKC"), salt, o.len, { N: o.N, r: o.r, p: o.p, maxmem: 128 * 1024 * 1024 }, (e, k) => e ? no(e) : ok(k)));
    async function hashPw(pw) {
      const salt = crypto.randomBytes(16), k = await scrypt(pw, salt, P);
      return ["scrypt", P.N, P.r, P.p, salt.toString("base64"), k.toString("base64")].join("$");
    }
    async function checkPw(pw, rec) {
      const [, N, r, p, s, h] = String(rec || "").split("$");
      const want = Buffer.from(h || "", "base64");
      if (!want.length) {
        await scrypt(pw, crypto.randomBytes(16), P);
        return false;
      }
      const got = await scrypt(pw, Buffer.from(s, "base64"), { N: +N, r: +r, p: +p, len: want.length });
      return got.length === want.length && crypto.timingSafeEqual(got, want);
    }
    var DUMMY = "scrypt$32768$8$1$AAAAAAAAAAAAAAAAAAAAAA==$" + Buffer.alloc(64).toString("base64");
    var COMMON = /* @__PURE__ */ new Set(["password123", "passw0rd123", "1234567890", "12345678910", "qwertyuiop", "qwerty12345", "iloveyou123", "admin12345", "password1234", "abcdefghij", "kataSandi123".toLowerCase(), "arsip12345", "sandi12345"]);
    var okUser = (u) => typeof u === "string" && /^[a-z0-9][a-z0-9_.-]{2,31}$/.test(u);
    function pwProblem(pw, user) {
      if (typeof pw !== "string") return "Password tidak valid.";
      if (pw.length < 10) return "Password minimal 10 karakter.";
      if (pw.length > 128) return "Password maksimal 128 karakter.";
      if (/^(.)\1+$/.test(pw) || COMMON.has(pw.toLowerCase())) return "Password terlalu mudah ditebak.";
      if (user && pw.toLowerCase().includes(user)) return "Password tidak boleh memuat username.";
      return "";
    }
    async function newSession(res, name, uid) {
      const token = crypto.randomBytes(32).toString("base64url");
      await store.set("s:" + sha(token), JSON.stringify({ u: name, id: uid }), { ex: SESSION_TTL });
      setCookie(res, token);
      return token;
    }
    async function session(req) {
      const t = cookieOf(req, COOKIE);
      if (!/^[A-Za-z0-9_-]{43}$/.test(t)) return null;
      const raw = await store.get("s:" + sha(t));
      if (!raw) return null;
      let s;
      try {
        s = JSON.parse(raw);
      } catch {
        return null;
      }
      const ur = await store.get("u:" + s.u);
      if (!ur) return null;
      let u;
      try {
        u = JSON.parse(ur);
      } catch {
        return null;
      }
      return u.id === s.id ? { name: s.u, user: u, token: t } : null;
    }
    async function limit(key, max, ex) {
      return await store.incr("rl:" + key, ex) <= max;
    }
    var handle = (fn) => async (req, res) => {
      try {
        await fn(req, res);
      } catch (e) {
        send(res, e instanceof StoreError ? 503 : 500, { error: e instanceof StoreError ? e.message : "Terjadi kesalahan di server." });
      }
    };
    module2.exports = { store, send, guard, bodyOf, ipHash, sha, cookieOf, setCookie, hashPw, checkPw, DUMMY, okUser, pwProblem, newSession, session, limit, handle, MAX_BLOB, COOKIE, DEV, crypto };
  }
});

// ../pangkalan/api/register.js
var require_register = __commonJS({
  "../pangkalan/api/register.js"(exports2, module2) {
    "use strict";
    var L = require_lib();
    module2.exports = L.handle(async (req, res) => {
      if (!L.guard(req, res, ["POST"])) return;
      const b = L.bodyOf(req);
      if (!b) return L.send(res, 400, { error: "Data tidak valid." });
      const user = typeof b.username === "string" ? b.username.trim().toLowerCase() : "";
      if (!L.okUser(user)) return L.send(res, 400, { error: "Username 3 sampai 32 karakter: huruf kecil, angka, titik, garis bawah, atau strip." });
      const bad = L.pwProblem(b.password, user);
      if (bad) return L.send(res, 400, { error: bad });
      if (!await L.limit("reg:" + L.ipHash(req), 8, 3600)) return L.send(res, 429, { error: "Terlalu banyak pendaftaran. Coba lagi nanti." });
      const id = L.crypto.randomBytes(12).toString("hex");
      const ok = await L.store.set("u:" + user, JSON.stringify({ id, pw: await L.hashPw(b.password), at: Date.now() }), { nx: true });
      if (!ok) return L.send(res, 409, { error: "Username sudah dipakai. Pilih yang lain." });
      await L.newSession(res, user, id);
      L.send(res, 201, { user });
    });
  }
});

// ../pangkalan/api/login.js
var require_login = __commonJS({
  "../pangkalan/api/login.js"(exports2, module2) {
    "use strict";
    var L = require_lib();
    module2.exports = L.handle(async (req, res) => {
      if (!L.guard(req, res, ["POST"])) return;
      const b = L.bodyOf(req);
      if (!b || typeof b.password !== "string" || b.password.length > 128) return L.send(res, 400, { error: "Data tidak valid." });
      const user = typeof b.username === "string" ? b.username.trim().toLowerCase() : "";
      const fail = "Username atau password salah.";
      if (!L.okUser(user)) return L.send(res, 401, { error: fail });
      const ik = "lgi:" + L.ipHash(req), uk = "lgu:" + user;
      const nIp = +await L.store.get("rl:" + ik) || 0, nU = +await L.store.get("rl:" + uk) || 0;
      if (nIp >= 30 || nU >= 8) return L.send(res, 429, { error: "Terlalu banyak percobaan. Tunggu 15 menit lalu coba lagi." });
      const raw = await L.store.get("u:" + user);
      let u = null;
      if (raw) {
        try {
          u = JSON.parse(raw);
        } catch {
          u = null;
        }
      }
      const good = await L.checkPw(b.password, u ? u.pw : L.DUMMY);
      if (!u || !good) {
        await L.limit(ik, 1e9, 900);
        await L.limit(uk, 1e9, 900);
        return L.send(res, 401, { error: fail });
      }
      await L.store.del("rl:" + uk);
      await L.newSession(res, user, u.id);
      L.send(res, 200, { user });
    });
  }
});

// ../pangkalan/api/logout.js
var require_logout = __commonJS({
  "../pangkalan/api/logout.js"(exports2, module2) {
    "use strict";
    var L = require_lib();
    module2.exports = L.handle(async (req, res) => {
      if (!L.guard(req, res, ["POST"])) return;
      const t = L.cookieOf(req, L.COOKIE);
      if (/^[A-Za-z0-9_-]{43}$/.test(t)) await L.store.del("s:" + L.sha(t));
      L.setCookie(res, null);
      L.send(res, 200, { ok: true });
    });
  }
});

// ../pangkalan/api/me.js
var require_me = __commonJS({
  "../pangkalan/api/me.js"(exports2, module2) {
    "use strict";
    var L = require_lib();
    module2.exports = L.handle(async (req, res) => {
      if (!L.guard(req, res, ["GET"])) return;
      const s = await L.session(req);
      if (!s) return L.send(res, 200, { user: null });
      let meta = null;
      const d = await L.store.get("d:" + s.name);
      if (d) {
        try {
          const j = JSON.parse(d);
          meta = { rows: j.rows, saved: j.saved };
        } catch {
          meta = null;
        }
      }
      L.send(res, 200, { user: s.name, data: meta });
    });
  }
});

// ../pangkalan/api/data.js
var require_data = __commonJS({
  "../pangkalan/api/data.js"(exports2, module2) {
    "use strict";
    var L = require_lib();
    module2.exports = L.handle(async (req, res) => {
      if (!L.guard(req, res, ["GET", "PUT", "DELETE"])) return;
      const s = await L.session(req);
      if (!s) return L.send(res, 401, { error: "Silakan masuk dulu." });
      const key = "d:" + s.name;
      if (req.method === "GET") {
        const d = await L.store.get(key);
        return L.send(res, 200, { data: d ? JSON.parse(d) : null });
      }
      if (req.method === "DELETE") {
        await L.store.del(key);
        return L.send(res, 200, { ok: true });
      }
      if (!await L.limit("sv:" + s.name, 120, 3600)) return L.send(res, 429, { error: "Terlalu sering menyimpan. Coba lagi nanti." });
      const b = L.bodyOf(req);
      if (!b || typeof b.blob !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(b.blob) || b.blob.length > L.MAX_BLOB) return L.send(res, 413, { error: "Data terlalu besar atau tidak valid. Kurangi jumlah baris." });
      const rows = Number.isInteger(b.rows) && b.rows >= 0 && b.rows <= 5e3 ? b.rows : 0;
      const saved = (/* @__PURE__ */ new Date()).toISOString();
      await L.store.set(key, JSON.stringify({ blob: b.blob, rows, saved }));
      L.send(res, 200, { ok: true, saved, rows });
    });
  }
});

// ../pangkalan/api/account.js
var require_account = __commonJS({
  "../pangkalan/api/account.js"(exports2, module2) {
    "use strict";
    var L = require_lib();
    module2.exports = L.handle(async (req, res) => {
      if (!L.guard(req, res, ["DELETE"])) return;
      const s = await L.session(req);
      if (!s) return L.send(res, 401, { error: "Silakan masuk dulu." });
      const b = L.bodyOf(req);
      if (!b || typeof b.password !== "string" || b.password.length > 128) return L.send(res, 400, { error: "Masukkan password untuk menghapus akun." });
      if (!await L.limit("lgu:" + s.name, 8, 900)) return L.send(res, 429, { error: "Terlalu banyak percobaan. Tunggu 15 menit." });
      if (!await L.checkPw(b.password, s.user.pw)) return L.send(res, 401, { error: "Password salah." });
      await L.store.del("d:" + s.name);
      await L.store.del("u:" + s.name);
      await L.store.del("s:" + L.sha(s.token));
      L.setCookie(res, null);
      L.send(res, 200, { ok: true });
    });
  }
});

// ../pangkalan/serverless/entry.js
var R = { register: require_register(), login: require_login(), logout: require_logout(), me: require_me(), data: require_data(), account: require_account() };
module.exports = (req, res) => {
  let p = "";
  try {
    p = new URL(req.url, "http://x").searchParams.get("p") || "";
  } catch {
  }
  if (!p) {
    const m = /^\/api\/([a-z]+)/.exec(req.url || "");
    p = m ? m[1] : "";
  }
  if (!Object.prototype.hasOwnProperty.call(R, p)) {
    res.statusCode = 404;
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "no-store");
    return res.end('{"error":"Tidak ditemukan."}');
  }
  return R[p](req, res);
};
