const MAX_PNG_BYTES = 256 * 1024;
const MAX_TOKENS_PER_ACCOUNT = 10;
const AUTH_ATTEMPTS = 10;
const AUTH_WINDOW_SECONDS = 600;
const PBKDF2_ITERATIONS = 25000;
const USERNAME_RE = /^[A-Za-z0-9_]{3,16}$/;
const TEXTURE_RE = /^([0-9a-f]{64})\.png$/;
const PROFILE_PREFIX = "/api/yggdrasil/sessionserver/session/minecraft/profile/";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

class ApiError extends Error {
  constructor(status, detail) {
    super(detail);
    this.status = status;
    this.detail = detail;
  }
}

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "*",
  "access-control-allow-headers": "*",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...CORS },
  });
}

const toHex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => Uint8Array.from(hex.match(/../g), (pair) => parseInt(pair, 16));
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

function toBase64(bytes) {
  let binary = "";
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary);
}

const sha256 = async (data) => toHex(await crypto.subtle.digest("SHA-256", data));

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function offlineUuid(username) {
  const digest = new Uint8Array(await crypto.subtle.digest("MD5", encoder.encode("OfflinePlayer:" + username)));
  digest[6] = (digest[6] & 0x0f) | 0x30;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  return toHex(digest);
}

let schemaReady = false;

async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS players (key TEXT PRIMARY KEY, username TEXT NOT NULL, uuid TEXT NOT NULL, salt TEXT NOT NULL, pw_hash TEXT NOT NULL, tokens TEXT NOT NULL, slim INTEGER NOT NULL DEFAULT 0, skin TEXT)"),
    db.prepare("CREATE INDEX IF NOT EXISTS players_uuid ON players (uuid)"),
    db.prepare("CREATE TABLE IF NOT EXISTS textures (hash TEXT PRIMARY KEY, data BLOB NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS attempts (ip TEXT NOT NULL, ts INTEGER NOT NULL)"),
    db.prepare("CREATE INDEX IF NOT EXISTS attempts_ip ON attempts (ip, ts)"),
  ]);
  schemaReady = true;
}

const findPlayer = (db, username) =>
  db.prepare("SELECT * FROM players WHERE key = ?").bind((username || "").toLowerCase()).first();

const pruneTextures = (db) =>
  db.prepare("DELETE FROM textures WHERE hash NOT IN (SELECT skin FROM players WHERE skin IS NOT NULL)").run();

function signingKeyText(env) {
  const text = (env.SIGNING_KEY || "").replace(/\s+/g, "");
  if (!text) throw new ApiError(500, "missing_signing_key");
  return text;
}

const privateKey = (env) =>
  crypto.subtle.importKey("pkcs8", fromBase64(signingKeyText(env)), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" }, true, ["sign"]);

async function publicPem(env) {
  const jwk = await crypto.subtle.exportKey("jwk", await privateKey(env));
  const publicKey = await crypto.subtle.importKey(
    "jwk",
    { kty: "RSA", n: jwk.n, e: jwk.e },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" },
    true,
    ["verify"],
  );
  const body = toBase64(await crypto.subtle.exportKey("spki", publicKey)).match(/.{1,64}/g).join("\n");
  return `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`;
}

async function hashPassword(env, password, saltHex) {
  const pepper = await crypto.subtle.importKey(
    "raw",
    encoder.encode("password-pepper:" + signingKeyText(env)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const peppered = await crypto.subtle.sign("HMAC", pepper, encoder.encode(password));
  const material = await crypto.subtle.importKey("raw", peppered, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: fromHex(saltHex), iterations: PBKDF2_ITERATIONS },
    material,
    256,
  );
  return toHex(bits);
}

async function limitAttempts(db, request) {
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const now = Math.floor(Date.now() / 1000);
  await db.prepare("DELETE FROM attempts WHERE ts < ?").bind(now - AUTH_WINDOW_SECONDS).run();
  const row = await db.prepare("SELECT COUNT(*) AS total FROM attempts WHERE ip = ?").bind(ip).first();
  if (row.total >= AUTH_ATTEMPTS) throw new ApiError(429, "too_many_requests");
  await db.prepare("INSERT INTO attempts (ip, ts) VALUES (?, ?)").bind(ip, now).run();
}

async function newToken(existing) {
  const token = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const tokens = [...existing, await sha256(encoder.encode(token))].slice(-MAX_TOKENS_PER_ACCOUNT);
  return { token, tokens: JSON.stringify(tokens) };
}

async function authenticate(db, username, token) {
  const player = await findPlayer(db, username);
  if (!player || (token || "").length < 32) throw new ApiError(401, "bad_token");
  const digest = await sha256(encoder.encode(token));
  if (!JSON.parse(player.tokens).some((stored) => safeEqual(digest, stored))) throw new ApiError(401, "bad_token");
  return player;
}

function indexOfBytes(haystack, needle, from) {
  for (let i = from; i <= haystack.length - needle.length; i++) {
    let j = 0;
    while (j < needle.length && haystack[i + j] === needle[j]) j++;
    if (j === needle.length) return i;
  }
  return -1;
}

function parseMultipart(body, boundary) {
  const marker = encoder.encode("--" + boundary);
  const separator = encoder.encode("\r\n\r\n");
  const fields = {};
  let start = indexOfBytes(body, marker, 0);
  while (start !== -1) {
    const headerStart = start + marker.length + 2;
    const next = indexOfBytes(body, marker, start + marker.length);
    if (next === -1) break;
    const headerEnd = indexOfBytes(body, separator, headerStart);
    if (headerEnd !== -1 && headerEnd < next) {
      const headers = decoder.decode(body.subarray(headerStart, headerEnd));
      const name = /content-disposition:[^\r\n]*?;\s*name=(?:"([^"]*)"|([^;\r\n]+))/i.exec(headers);
      if (name) fields[name[1] ?? name[2].trim()] = body.subarray(headerEnd + 4, next - 2);
    }
    start = next;
  }
  return fields;
}

async function readForm(request) {
  const type = request.headers.get("content-type") || "";
  if (Number(request.headers.get("content-length") || 0) > MAX_PNG_BYTES + 16 * 1024) {
    throw new ApiError(400, "file_too_big");
  }
  const boundary = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(type);
  if (type.startsWith("multipart/form-data") && boundary) {
    const body = new Uint8Array(await request.arrayBuffer());
    const parts = parseMultipart(body, boundary[1] ?? boundary[2].trim());
    const text = (name) => (parts[name] ? decoder.decode(parts[name]) : "");
    return { text, file: parts.file };
  }
  const params = new URLSearchParams(await request.text());
  return { text: (name) => params.get(name) || "", file: undefined };
}

function validateSkin(data) {
  if (!data) throw new ApiError(400, "bad_png");
  if (data.length > MAX_PNG_BYTES) throw new ApiError(400, "file_too_big");
  const signature = [137, 80, 78, 71, 13, 10, 26, 10];
  const end = [0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130];
  if (
    data.length < 57 ||
    !signature.every((b, i) => data[i] === b) ||
    decoder.decode(data.subarray(12, 16)) !== "IHDR" ||
    indexOfBytes(data, end, 33) === -1
  ) {
    throw new ApiError(400, "bad_png");
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const width = view.getUint32(16);
  const height = view.getUint32(20);
  if (![64, 128, 256].includes(width) || (height !== width && height !== width / 2)) {
    throw new ApiError(400, "bad_size");
  }
}

const publicBase = (env, url) => (env.PUBLIC_URL || url.origin).replace(/\/+$/, "");

async function meta(env, url) {
  return json({
    meta: {
      serverName: "ZetLauncher Skins",
      implementationName: "ZetYggdrasil",
      implementationVersion: "3.0.0",
      "feature.no_mojang_namespace": true,
    },
    skinDomains: [new URL(publicBase(env, url)).hostname],
    signaturePublickey: await publicPem(env),
  });
}

async function profile(env, url) {
  const uuid = url.pathname.slice(PROFILE_PREFIX.length).replaceAll("-", "").toLowerCase();
  const player = await env.DB.prepare("SELECT * FROM players WHERE uuid = ?").bind(uuid).first();
  if (!player) return new Response(null, { status: 204, headers: CORS });

  const textures = {};
  if (player.skin) {
    textures.SKIN = { url: `${publicBase(env, url)}/textures/${player.skin}.png` };
    if (player.slim) textures.SKIN.metadata = { model: "slim" };
  }
  const payload = { timestamp: Date.now(), profileId: uuid, profileName: player.username, textures };
  const value = toBase64(encoder.encode(JSON.stringify(payload)));
  const property = { name: "textures", value };
  if (["false", "0"].includes((url.searchParams.get("unsigned") || "").toLowerCase())) {
    property.signature = toBase64(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", await privateKey(env), encoder.encode(value)));
  }
  return json({ id: uuid, name: player.username, properties: [property] });
}

async function lookup(env, request) {
  const names = await request.json().catch(() => null);
  if (!Array.isArray(names)) throw new ApiError(422, "bad_request");
  const found = [];
  for (const name of names.slice(0, 10)) {
    const player = await findPlayer(env.DB, String(name));
    if (player) found.push({ id: player.uuid, name: player.username });
  }
  return json(found);
}

const session = (player, token) => json({ status: "ok", username: player.username, uuid: player.uuid, token });

async function register(env, request) {
  const form = await readForm(request);
  const username = form.text("username");
  const password = form.text("password");
  await limitAttempts(env.DB, request);
  if (!USERNAME_RE.test(username)) throw new ApiError(400, "bad_username");
  if (password.length < 6 || password.length > 64) throw new ApiError(400, "bad_password");
  if (await findPlayer(env.DB, username)) throw new ApiError(409, "nick_taken");

  const salt = toHex(crypto.getRandomValues(new Uint8Array(16)));
  const hash = await hashPassword(env, password, salt);
  const uuid = await offlineUuid(username);
  const { token, tokens } = await newToken([]);
  const result = await env.DB.prepare(
    "INSERT OR IGNORE INTO players (key, username, uuid, salt, pw_hash, tokens) VALUES (?, ?, ?, ?, ?, ?)",
  ).bind(username.toLowerCase(), username, uuid, salt, hash, tokens).run();
  if (!result.meta.changes) throw new ApiError(409, "nick_taken");
  return session({ username, uuid }, token);
}

async function login(env, request) {
  const form = await readForm(request);
  await limitAttempts(env.DB, request);
  const player = await findPlayer(env.DB, form.text("username"));
  const hash = await hashPassword(env, form.text("password"), player ? player.salt : "00".repeat(16));
  if (!player || !safeEqual(hash, player.pw_hash)) throw new ApiError(401, "bad_credentials");

  const { token, tokens } = await newToken(JSON.parse(player.tokens));
  await env.DB.prepare("UPDATE players SET tokens = ? WHERE key = ?").bind(tokens, player.key).run();
  return session(player, token);
}

async function logout(env, request) {
  const form = await readForm(request);
  const player = await authenticate(env.DB, form.text("username"), form.text("token"));
  const digest = await sha256(encoder.encode(form.text("token")));
  const tokens = JSON.parse(player.tokens).filter((stored) => !safeEqual(digest, stored));
  await env.DB.prepare("UPDATE players SET tokens = ? WHERE key = ?").bind(JSON.stringify(tokens), player.key).run();
  return json({ status: "ok" });
}

async function uploadSkin(env, request) {
  const form = await readForm(request);
  const player = await authenticate(env.DB, form.text("username"), form.text("token"));
  validateSkin(form.file);
  const slim = ["true", "1", "yes", "on"].includes(form.text("slim").toLowerCase()) ? 1 : 0;
  const hash = await sha256(form.file);
  await env.DB.batch([
    env.DB.prepare("INSERT OR IGNORE INTO textures (hash, data) VALUES (?, ?)").bind(hash, form.file.slice().buffer),
    env.DB.prepare("UPDATE players SET skin = ?, slim = ? WHERE key = ?").bind(hash, slim, player.key),
  ]);
  await pruneTextures(env.DB);
  return json({ status: "ok", uuid: player.uuid, username: player.username });
}

async function resetSkin(env, request) {
  const form = await readForm(request);
  const player = await authenticate(env.DB, form.text("username"), form.text("token"));
  await env.DB.prepare("UPDATE players SET skin = NULL, slim = 0 WHERE key = ?").bind(player.key).run();
  await pruneTextures(env.DB);
  return json({ status: "ok" });
}

async function texture(env, filename) {
  const match = TEXTURE_RE.exec(filename);
  const row = match && (await env.DB.prepare("SELECT data FROM textures WHERE hash = ?").bind(match[1]).first());
  if (!row) throw new ApiError(404, "not_found");
  return new Response(new Uint8Array(row.data), {
    headers: { "content-type": "image/png", "cache-control": "public, max-age=31536000, immutable", ...CORS },
  });
}

async function route(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method === "HEAD" ? "GET" : request.method;

  if (method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  await ensureSchema(env.DB);

  if (method === "GET") {
    if (path === "/" || path === "/health") {
      const row = await env.DB.prepare("SELECT COUNT(*) AS total FROM players").first();
      return json({ status: "ok", players: row.total });
    }
    if (path === "/api/yggdrasil" || path === "/api/yggdrasil/") return meta(env, url);
    if (path.startsWith(PROFILE_PREFIX)) return profile(env, url);
    if (path.startsWith("/textures/")) return texture(env, path.slice("/textures/".length));
  }
  if (method === "POST") {
    if (path === "/api/yggdrasil/api/profiles/minecraft") return lookup(env, request);
    if (path === "/api/register") return register(env, request);
    if (path === "/api/login") return login(env, request);
    if (path === "/api/logout") return logout(env, request);
    if (path === "/api/upload-skin") return uploadSkin(env, request);
    if (path === "/api/reset-skin") return resetSkin(env, request);
  }
  throw new ApiError(404, "not_found");
}

export default {
  async fetch(request, env) {
    try {
      return await route(request, env);
    } catch (error) {
      if (error instanceof ApiError) return json({ detail: error.detail }, error.status);
      console.error(error);
      return json({ detail: "server_error" }, 500);
    }
  },
};
