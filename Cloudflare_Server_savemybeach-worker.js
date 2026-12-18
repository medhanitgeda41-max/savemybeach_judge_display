// Save My Beach server - Cloudflare Worker
// The ONLY thing allowed to read or write the Save My Beach Firebase database.
// The phone app asks this Worker; the Worker checks who is asking first.
//
// Cloudflare > Worker > Settings > Variables and Secrets:
//   FIREBASE_SA     (Secret)  the whole service-account JSON file from Firebase
//   SESSION_SECRET  (Secret)  a long random text (signs logins)
//   ADMIN_CODE      (Secret)  the admin password (you, or the municipality)
//   GROQ_API_KEY    (Secret)  Groq key, for the vision AI that checks photos
//   FIREBASE_DB     (Text)    e.g. https://savemybeach-default-rtdb.firebaseio.com
//   ALLOWED_ORIGIN  (Text)    the app's address, e.g. https://savemybeach.onrender.com
//   VISION_MODEL    (Text, optional) a Groq model that reads images (see console.groq.com/docs/vision)
//   GUARD_CODE      (Secret)  pass code guards type to register     MUNI_CODE (Secret) the same for municipality staff
//   DEMO_MODE       (Text, optional) "off" closes every demonstration login. Demo data lives only under /demo in the database.
//   VISION_TIMEOUT_MS, DUP_HASH, DUP_MATCH, PHONE_MIN (Text, optional) tuning, see docs/DEPLOYMENT_GUIDE.md
//   RETENTION_DAYS  (Text, optional) delete photos and round locations older than this many days. Not set = nothing is deleted.
//   AI_MODE         (Text, optional) which AI is used when the person has not picked one in the app:
//                   "smart" (default) = your trained model first, Groq only if it is not sure;
//                   "trained" = only your trained model; "groq" = always Groq. The app has a switch for this.
// Cloudflare > Worker > Settings > Triggers > Cron: "* * * * *" (every minute) moves unanswered urgent alerts on.

const DEFAULT_VISION = "qwen/qwen3.8-27b";
const ITER = 10000;
const MAX_TRIES = 5, LOCK_MIN = 15;
const ESCALATE_MIN = 5;          // urgent alert not accepted in 5 minutes -> next guard
const COLLECT_MIN = 30;          // minutes to finish a clean-up (shown to the visitor)
// a clean-up can be finished at ANY registered bin, until the end of the same day (UAE time), at least 2 hours
const COLLECT_LIMIT_MIN = 30;    // a clean-up (pick up -> bin photo) must be finished within 30 minutes
const collectUntil = t => t + COLLECT_LIMIT_MIN * 60e3;
const MAX_KMH = 130;             // pickup -> bin faster than this is impossible (fake location)
const MAX_GPS_ERR = 60;          // GPS must be accurate to 60 m at the bin
const BIN_DAY_LIMIT = 6;         // one phone: at most 6 clean-ups at the same bin per day
const BIN_RADIUS_M = 35;         // "at the bin" = within 35 m (phone GPS is not exact)
const noQr = ({ qr, reports, ...x }) => ({ ...x, hasQr: !!qr, ...(reports ? { reports: Object.values(reports).map(r => ({ what: r.what, time: r.time })) } : {}) });   // never send a bin secret, or who reported the bin
const DAILY_POINTS_CAP = 150;    // most points one phone can earn from clean-ups per day
const DAILY_PHOTOS = 40;         // most photos one phone can send per day
const enc = new TextEncoder();

class ApiError extends Error { constructor(status, code) { super(code); this.status = status; this.code = code; } }
const bad = code => new ApiError(400, code || "bad");

// ---------- helpers ----------
const b64u = buf => { let s = ""; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const b64uStr = s => b64u(enc.encode(s));
const fromB64u = s => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const hex = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, "0")).join("");
function safeEq(a, b) { a = String(a); b = String(b); if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
const KEY = s => String(s || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40) || "_none_";
const str = (v, n) => String(v ?? "").trim().slice(0, n);
const num = (v, lo, hi) => { const x = Number(v); return Number.isFinite(x) && x >= lo && x <= hi ? x : null; };
const pushKey = () => Date.now().toString(36).padStart(9, "0") + hex(crypto.getRandomValues(new Uint8Array(4)));
const day = (t = Date.now()) => new Date(t + 4 * 3600e3).toISOString().slice(0, 10);          // UAE date
const code6 = () => { const a = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; let s = ""; for (const b of crypto.getRandomValues(new Uint8Array(6))) s += a[b % a.length]; return s; };
function distM(a, b, c, d) {                     // metres between two GPS points
  const R = 6371000, r = x => x * Math.PI / 180;
  const h = Math.sin(r(c - a) / 2) ** 2 + Math.cos(r(a)) * Math.cos(r(c)) * Math.sin(r(d - b) / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}
function photoOk(p) {                            // small JPEG made by the app (about 30-120 KB)
  return typeof p === "string" && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(p) && p.length < 300000;
}
const HASH = s => String(s || "").replace(/[^0-9a-f]/g, "").slice(0, 16);
function hamming(a, b) { if (a.length !== 16 || b.length !== 16) return 64; let d = 0; for (let i = 0; i < 16; i++) { let x = parseInt(a[i], 16) ^ parseInt(b[i], 16); while (x) { d += x & 1; x >>= 1; } } return d; }

// ---------- Firebase (service account -> Google access token) ----------
let gTok = null, gTokExp = 0;
async function googleToken(env) {
  if (gTok && Date.now() < gTokExp - 120000) return gTok;
  if (!env.FIREBASE_SA) throw new ApiError(500, "setup");
  const sa = JSON.parse(env.FIREBASE_SA);
  const now = Math.floor(Date.now() / 1000);
  const head = b64uStr(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64uStr(JSON.stringify({ iss: sa.client_email, aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600,
    scope: "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email" }));
  const der = Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s/g, "")), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(head + "." + claim));
  const r = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + head + "." + claim + "." + b64u(sig) });
  const j = await r.json();
  if (!j.access_token) throw new ApiError(500, "dbauth");
  gTok = j.access_token; gTokExp = Date.now() + (j.expires_in || 3600) * 1000;
  return gTok;
}
// env.NS = "demo/" for demonstration logins: every path is then inside /demo, so demo work can never touch real records
const inSpace = (env, path) => ((env.NS || "") + path).replace(/\/$/, "");
async function fbRaw(env, path, method, body, query = "", headers = {}) {
  if (!env.FIREBASE_DB) throw new ApiError(500, "setup");
  const tok = await googleToken(env);
  for (let i = 0; ; i++) {
    const r = await fetch(`${env.FIREBASE_DB}/${inSpace(env, path)}.json?access_token=${tok}${query}`, {
      method, headers: { "Content-Type": "application/json", ...headers }, body: body === undefined ? undefined : JSON.stringify(body) }).catch(() => null);
    if (r && (r.ok || r.status === 412)) return r;
    if (method !== "GET" || i >= 1) throw new ApiError(502, "db");            // reads are tried twice, writes are never repeated blindly
  }
}
const fb = async (env, path, method = "GET", body, query = "") => (await fbRaw(env, path, method, body, query)).json();
// change one place safely when several requests arrive together: read it with its version (ETag), write only if nobody changed it
// meanwhile, otherwise read again. fn(current) returns the new value, or undefined to stop without writing.
async function txn(env, path, fn) {
  for (let i = 0; i < 15; i++) {
    const r = await fbRaw(env, path, "GET", undefined, "", { "X-Firebase-ETag": "true" }), tag = r.headers.get("ETag"), cur = await r.json();
    if (!tag) throw new ApiError(502, "db");
    const next = fn(cur); if (next === undefined) return { ok: false, value: cur };
    const w = await fbRaw(env, path, "PUT", next, "", { "if-match": tag });
    if (w.status !== 412) return { ok: true, value: next, before: cur };
    await new Promise(z => setTimeout(z, 15 + Math.random() * 40 * (i + 1)));
  }
  throw new ApiError(503, "busy");
}
const plus = n => ({ ".sv": { increment: n } });                              // counters the database adds up itself
const fbMulti = (env, updates) => fb(env, "", "PATCH", updates);

// ---------- PINs, lockouts, logins ----------
async function pbkdf2(secret, salt, iter) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: iter }, k, 256));
}
async function makeHash(secret) { const salt = hex(crypto.getRandomValues(new Uint8Array(16))); return `p2$${ITER}$${salt}$${await pbkdf2(secret, salt, ITER)}`; }
async function checkHash(stored, secret) { if (!stored) return false; const [, it, salt, h] = stored.split("$"); return safeEq(await pbkdf2(secret, salt, +it), h); }
async function getLock(env, key) { const l = await fb(env, `locks/${key}`); if (l && l.until > Date.now()) throw new ApiError(429, "locked"); return l; }
async function failed(env, key, l) {
  const n = (l && l.until && l.until <= Date.now()) ? 1 : ((l && l.n) || 0) + 1;
  await fb(env, `locks/${key}`, "PUT", { n, until: n >= MAX_TRIES ? Date.now() + LOCK_MIN * 60000 : 0 });
}
async function hmac(env, s) {
  if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 16) throw new ApiError(500, "setup");
  const k = await crypto.subtle.importKey("raw", enc.encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(await crypto.subtle.sign("HMAC", k, enc.encode(s)));
}
async function makeToken(env, t, id, days, extra = {}) { const p = b64uStr(JSON.stringify({ t, id, exp: Date.now() + days * 864e5, ...(env.NS ? { ns: "demo" } : {}), ...extra })); return p + "." + await hmac(env, p); }
async function who(env, req, type) {
  const [p, s] = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").split(".");
  if (!p || !s || !safeEq(await hmac(env, p), s)) throw new ApiError(401, "auth");
  let d; try { d = JSON.parse(new TextDecoder().decode(fromB64u(p))); } catch { throw new ApiError(401, "auth"); }
  if (!d.exp || d.exp < Date.now() || d.t !== type || (env.NS === "demo/" && d.ns !== "demo" && type !== "m") || (d.ns === "demo" && env.NS !== "demo/")) throw new ApiError(401, "auth");
  return d;
}
async function guardOf(env, req) {
  const d = await who(env, req, "g");
  const g = await fb(env, `guards/${KEY(d.id)}`);
  if (!g || !g.active || g.ver !== d.v) throw new ApiError(401, "auth");      // removed, or PIN changed
  return { gid: KEY(d.id), g };
}

// ---------- vision AI (Groq) ----------
function parseJson(text) {
  text = String(text || "").replace(/<think>[\s\S]*?<\/think>/g, "");
  const a = text.indexOf("{"), b = text.lastIndexOf("}");
  if (a < 0 || b <= a) return null;
  try { return JSON.parse(text.slice(a, b + 1)); } catch { return null; }
}
let visionNote = null;
// "smart" (default): our trained model first, Groq only when the model is not sure
// "trained": only our trained model     "groq": always the Groq vision AI
const aiMode = env => { const m = String(env.AI_MODE || "smart").toLowerCase(); return ["trained", "groq", "smart"].includes(m) ? m : "smart"; };
const trainedOnly = env => aiMode(env) === "trained";
const SURE = 0.75;               // smart mode: trained model at least 75% sure -> no Groq call needed
// our model alone may only decide the harmless cases (clean beach, small litter). Anything that would wake up a guard
// (animal, oil, a lot of litter, dangerous waste) is always double-checked by the Groq AI when it is available.
const GUARD_LABELS = ["trapped_animal", "oil_tar", "heavy_litter", "hazardous_waste"];
const phoneSure = p => !!(p && p.label && FROM_PHONE[p.label] && p.label !== "other" && !GUARD_LABELS.includes(p.label) && !p.ood && (p.conf || 0) >= SURE);
async function vision(env, prompt, photos, model) {
  if (trainedOnly(env)) { visionNote = "Trained model only"; return null; }
  if (!env.GROQ_API_KEY) { visionNote = "No GROQ_API_KEY set"; return null; }
  const content = [{ type: "text", text: prompt }, ...photos.map(url => ({ type: "image_url", image_url: { url } }))], name = model || env.VISION_MODEL || DEFAULT_VISION, t0 = Date.now();
  let out = null;
  for (let i = 0; i < 2 && !out; i++) {
    try {
      const r = await fetch("https://api.groq.com/openai/v1/chat/completions", {
        method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + env.GROQ_API_KEY }, signal: AbortSignal.timeout(+env.VISION_TIMEOUT_MS || 15000),
        body: JSON.stringify({ model: name, temperature: 0.1, max_tokens: 900, messages: [{ role: "user", content }] }) });
      if (!r.ok) { const t = (await r.text()).slice(0, 300); console.log(JSON.stringify({ at: "vision", status: r.status, t })); visionNote = `Groq error ${r.status}: ${t.slice(0, 160)}`; if (r.status >= 500) continue; break; }
      const j = await r.json();
      out = parseJson(j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content);
      visionNote = out ? "ok" : "Groq answered but not in the expected format";
      const u = j.usage || {}; await fb(env, `usage/${day()}`, "PATCH", { calls: plus(1), tokIn: plus(u.prompt_tokens || 0), tokOut: plus(u.completion_tokens || 0), ms: plus(Date.now() - t0) }).catch(() => {});
      break;
    } catch (e) { console.log(JSON.stringify({ at: "vision", error: e && e.message })); visionNote = "Groq not reachable: " + (e && e.message); if (e && e.name === "TimeoutError") break; }
  }
  if (!out) await fb(env, `usage/${day()}/failed`, "PUT", plus(1)).catch(() => {});
  return out;
}
const CHECK_PROMPT = `You are the safety analyst of a beach-protection app in Al Dhafra, UAE. A member of the public sent this photo.
Study it carefully and judge HOW SERIOUS the situation is before anyone is alerted. Answer ONLY with JSON:
{"is_beach":true|false (false if the photo is NOT taken outdoors on a beach, coast or sea shore - e.g. a room, a screen, a street, food, a selfie),
 "category":"trapped_animal|oil_tar|large_debris|small_litter|fine|unclear",
 "waste_category":"plastic_bottle|plastic_cup|paper_cup|cup|paper_packaging|cardboard|aluminium_can|food_wrapper|plastic_bag|disposable_container|glass_item|broken_glass|fishing_hook|fishing_net|sharp_metal|medical_waste|syringe|battery|electronic_waste|chemical_container|oil_contamination|unknown_substance|natural_debris|seaweed|seashells|wildlife|dead_marine_animal|mixed_waste|unidentifiable|none",
 "material_certain":true|false (false if you cannot really tell the material, e.g. paper or plastic cup: then use the broader word "cup"),
 "objects":[{"category":"one waste_category","count":number}] (every different kind of item, worst first),
 "near_danger":"none|rocks|surf|steep edge|traffic|restricted sign" (a danger next to the item that a person would have to approach),
 "people_visible":true|false (a person who could be recognised),
 "severity":1-5,
 "reasons":["2 to 4 short reasons for the severity, what you actually see"],
 "animal":"species or empty","alive":true|false|null,"distress":"none|low|high",
 "count":number of separate litter items you can see (0 if none),
 "items":"short list e.g. 3 plastic bottles, 1 can",
 "size":"small|medium|large|very large",
 "area_m2":rough area covered by the oil or litter in square metres (0 if none),
 "near_water":true|false,
 "people_risk":true|false,
 "hazard":"none|glass|needle|chemical|sharp metal|fire|hook|net|battery|medical|oil",
 "safe_to_pick_up":true|false,
 "title":"max 8 words for a guard",
 "bring":"what a guard should bring, max 6 words",
 "summary":"one sentence for a beach guard"}
Categories: trapped_animal = a live or freshly stranded animal tangled, trapped, stranded or covered in oil (turtle, dugong, dolphin, bird, fish).
oil_tar = oil, tar balls, oil sheen, oil or chemical drums/barrels. large_debris = ghost nets, piles of rubbish, large dead animals, tyres, wrecks, anything over about 1 metre.
small_litter = a few small items a person can carry (bottles, cans, cups, bags, caps). fine = clean beach, seaweed, shells, crabs, healthy animals, people.
unclear = not a beach photo, too dark or blurry.
Severity scale:
 5 critical = a live protected animal in distress (turtle, dugong, dolphin) or a large/spreading oil spill, or danger to people now.
 4 serious = any trapped or oiled animal, oil or tar near the water, chemical drums, ghost nets in the water, sharp/medical waste.
 3 moderate = big piles of rubbish, nets on the sand, small tar patches, a dead large animal.
 2 minor = a few small litter items a visitor can safely carry to a bin.
 1 none = nothing harmful.
Be strict: do not raise severity for things you cannot see. If you are not sure what the item is, use "unidentifiable" and category "unclear": never guess.`;
const DEMO_PROMPT = CHECK_PROMPT.replace(/true\|false \(false if the photo is NOT[^)]*\)/, "true (this is an indoor demonstration, so always true: judge the item as if it lay on a beach)").replace("unclear = not a beach photo, too dark or blurry.", "unclear = too dark or blurry, or you cannot tell what it is. An item indoors, in a hand or on a table is judged as litter.");
const MATCH_PROMPT = `Two photos from a beach clean-up app. Photo 1 = litter found on the beach. Photo 2 = taken at a rubbish bin.
Answer ONLY with JSON: {"inBin":true|false,"sameTrash":true|false,"countInBin":number,"reason":"max 12 words"}
inBin = photo 2 clearly shows litter going into or lying inside a rubbish bin or bag at a bin.
sameTrash = the litter in photo 2 looks like the same kind and amount of items as photo 1 (same bottles/cans/bags, same colours and brands), not a different or random photo.
If photo 2 shows a bin with no new litter going in, or a photo of a screen, inBin = false.`;

const VERIFY_PROMPT = `You are the verification agent of a beach-protection app. Before a beach guard is sent, you check that a report is REAL.
Claimed problem: {CLAIM}. Look at the photo very critically and answer ONLY with JSON:
{"genuine_photo":true|false,"fake_signs":["e.g. screenshot, photo of a screen or poster, stock/internet image, watermark, drawing, edited"],
 "shows_claim":true|false,"outdoor_coast":true|false,"verdict":"confirm|reject|unsure","reason":"max 15 words"}
genuine_photo = a real phone camera photo taken outdoors right now, not a picture of a screen, a printout, a drawing or an image from the internet.
shows_claim = the photo really shows the claimed problem. outdoor_coast = a beach, shore, sea, mangrove or coastal area.
verdict reject only when you are fairly sure the report is fake or shows no such problem.`;

// The agent: several automatic checks before any guard is disturbed. It can confirm, flag, merge or reject on its own.
async function agentCheck(env, r, photo, rid) {
  const checks = [], add = (name, ok, detail) => checks.push({ name, ok, detail });
  let verdict = "confirm", reason = "", mergeWith = null;
  // 1) same problem already reported nearby? -> merge instead of a second alert
  const recent = await fb(env, "reports", "GET", undefined, '&orderBy="time"&limitToLast=60') || {};
  for (const [id, o] of Object.entries(recent)) {
    if (!o || id === rid || o.category !== r.category || ["done", "rejected", "merged", "removed"].includes(o.status)) continue;
    if (Date.now() - o.time < 3 * 3600e3 && o.lat != null && r.lat != null && distM(o.lat, o.lng, r.lat, r.lng) < 80) { mergeWith = id; break; }
  }
  add("Not already reported nearby", !mergeWith, mergeWith ? "Same problem reported within 80 m in the last 3 hours - added as a witness" : "No open report of this nearby");
  // 2) inside the area the beach team covers?
  const area = await fb(env, "settings/area");
  if (r.demo && env.NS) add("Demonstration", true, "Place and date are not checked in the demonstration");
  else if (r.demo) add("Demo photo", true, "Chosen from the gallery for a demo - location and photo date not checked, no points");
  else if (area && area.lat != null && r.lat != null) {
    const d = distM(area.lat, area.lng, r.lat, r.lng), inside = d <= area.km * 1000;
    add("Inside the patrolled area", inside, inside ? `${(d / 1000).toFixed(1)} km from the centre` : `${(d / 1000).toFixed(1)} km away - outside the ${area.km} km area`);
    if (!inside) { verdict = "reject"; reason = "Outside the beaches covered by the team"; }
  }
  // 3) was the photo just taken?
  if (r.demo) { /* demo: photo date not checked */ }
  else if (r.takenAt) {
    const age = (Date.now() - r.takenAt) / 60000, fresh = age < (r.queued ? 12 * 60 : 120) && age > -10;   // saved offline: up to 12 h
    add("Photo is new", fresh, fresh ? `Taken ${Math.max(0, Math.round(age))} min ago` : `Photo is ${Math.round(age / 60)} h old (from the gallery)`);
    if (!fresh && verdict !== "reject") { verdict = r.category === "trapped_animal" ? "unsure" : "reject"; reason = reason || "Old photo from the gallery, not taken now"; }
  } else add("Photo is new", true, "No date in the photo - not checked");
  // 4) how reliable has this phone been?
  const hist = await fb(env, "reports", "GET", undefined, `&orderBy="uid"&equalTo="${r.uid}"&limitToLast=30`) || {};
  const rej = Object.values(hist).filter(o => o && o.status === "rejected").length, ok = Object.values(hist).filter(o => o && o.status === "done").length;
  const trusted = rej < 3 || ok > rej;
  add("Reporter history", trusted, `${ok} solved, ${rej} rejected before`);
  if (!trusted && verdict === "confirm") verdict = "unsure";
  if (r.dup) { add("Photo not sent before", false, "This photo looks like one we already have"); if (verdict === "confirm") verdict = "unsure"; }   // never stops a danger report by itself
  // 5) second opinion from a stronger AI model, looking for fakes
  const useAi = !env.NS && (aiMode(env) === "groq" || (aiMode(env) === "smart" && r.src === "ai"));
  const v = useAi ? await vision(env, VERIFY_PROMPT.replace("{CLAIM}", `${r.category.replace("_", " ")} - ${r.title}`), [photo], env.VERIFY_MODEL) : null;
  if (v) {
    const fakes = Array.isArray(v.fake_signs) ? v.fake_signs.map(x => str(x, 60)).filter(Boolean).slice(0, 3) : [];
    add("Real camera photo", v.genuine_photo !== false && !fakes.length, v.genuine_photo === false || fakes.length ? "Looks fake: " + (fakes.join(", ") || "not a real photo") : "Looks like a real photo");
    add("Shows the problem", v.shows_claim !== false, v.shows_claim === false ? "The photo does not show " + r.category.replace("_", " ") : "Matches the report");
    add("Coastal place", v.outdoor_coast !== false, v.outdoor_coast === false ? "Not a beach or coast" : "Beach / coast");
    const fake = v.genuine_photo === false || fakes.length > 0;
    if (v.verdict === "reject" || fake || v.shows_claim === false) {
      // never auto-reject a live animal just because of doubts - a person looks at it instead
      if (r.category === "trapped_animal" && !fake) verdict = verdict === "reject" ? "reject" : "unsure";
      else { verdict = "reject"; reason = reason || str(v.reason, 120) || (fake ? "The photo looks fake" : "The photo does not show the problem"); }
    } else if (v.verdict === "unsure" && verdict === "confirm") verdict = "unsure";
  } else if (!useAi && !env.NS) {
    const sure = (r.conf || 0) >= 0.75;
    add("Trained model is sure", sure, `${Math.round((r.conf || 0) * 100)}% sure`);
    if (!sure && verdict === "confirm" && r.category !== "trapped_animal") verdict = "unsure";
  } else add("Second AI opinion", true, "Not available - checked by the first AI only");
  if (mergeWith && verdict !== "reject") verdict = "merge";
  return { verdict, reason, checks, mergeWith, at: Date.now() };
}

// ================= IMAGE CHECKS ON THE SERVER (no AI, no library) =================
// The phone can send any "fingerprint" it wants, so the server makes its own from the real pixels of the JPEG.
// It only needs a small grey picture, and a JPEG already holds one: the average of every 8x8 block (the "DC" values).
// Baseline JPEG only (what phone browsers write). Anything else returns null -> "unknown", never "fine".
const ZIG_OK = 64;
function jpegSmall(u8) {
  if (u8[0] !== 0xFF || u8[1] !== 0xD8) return null;
  const qt = {}, hd = {}, ha = {}; let o = 2, fr = null, ri = 0;
  const table = (a, i) => {                                      // Huffman table as a 16-bit lookup in two steps (fast)
    const cnt = a.subarray(i, i + 16), vals = a.subarray(i + 16), fast = new Int16Array(512).fill(-1), min = new Int32Array(18), max = new Int32Array(18).fill(-1), ptr = new Int32Array(18); let c = 0, k = 0;
    for (let l = 1; l <= 16; l++) { ptr[l] = k; min[l] = c; for (let n = 0; n < cnt[l - 1]; n++, k++, c++) if (l <= 9) { const s = c << (9 - l); for (let z = 0; z < 1 << (9 - l); z++) fast[s + z] = l << 8 | vals[k]; } max[l] = cnt[l - 1] ? c - 1 : -1; c <<= 1; }
    return { fast, min, max, ptr, vals, size: 16 + k };
  };
  while (o < u8.length - 4) {
    if (u8[o] !== 0xFF) { o++; continue; }
    const m = u8[o + 1]; if (m === 0xFF) { o++; continue; } if (m === 0xD8 || (m >= 0xD0 && m <= 0xD7)) { o += 2; continue; }
    const len = u8[o + 2] << 8 | u8[o + 3], s = o + 4, end = o + 2 + len;
    if (m === 0xDB) { let p = s; while (p < end) { const pq = u8[p] >> 4, id = u8[p] & 15; qt[id] = pq ? u8[p + 1] << 8 | u8[p + 2] : u8[p + 1]; p += 1 + (pq ? 128 : 64); } }
    else if (m === 0xC4) { let p = s; while (p < end) { const t = table(u8, p + 1), id = u8[p] & 15; (u8[p] >> 4 ? ha : hd)[id] = t; p += 1 + t.size; } }
    else if (m === 0xC0 || m === 0xC1) { fr = { h: u8[s + 1] << 8 | u8[s + 2], w: u8[s + 3] << 8 | u8[s + 4], c: [] }; for (let i = 0; i < u8[s + 5]; i++) { const q = s + 6 + i * 3; fr.c.push({ id: u8[q], H: u8[q + 1] >> 4, V: u8[q + 1] & 15, q: u8[q + 2], pred: 0 }); } }
    else if (m === 0xC2 || (m > 0xC4 && m < 0xD0 && m !== 0xC8 && m !== 0xCC)) return null;   // progressive or unusual
    else if (m === 0xDD) ri = u8[s] << 8 | u8[s + 1];
    else if (m === 0xDA) { if (!fr || !fr.c.length) return null; for (let i = 0; i < u8[s]; i++) { const c = fr.c.find(x => x.id === u8[s + 1 + i * 2]); if (!c) return null; c.dc = hd[u8[s + 2 + i * 2] >> 4]; c.ac = ha[u8[s + 2 + i * 2] & 15]; } if (u8[s] !== fr.c.length) return null; o = end; break; }
    o = end;
  }
  if (!fr || !fr.w || !fr.h || fr.w > 4000 || fr.h > 4000 || fr.c.some(c => !c.dc || !c.ac || !c.H || !c.V)) return null;
  const Hm = Math.max(...fr.c.map(c => c.H)), Vm = Math.max(...fr.c.map(c => c.V)), mx = Math.ceil(fr.w / 8 / Hm), my = Math.ceil(fr.h / 8 / Vm), Y = fr.c[0], W = mx * Y.H, g = new Float32Array(W * my * Y.V);
  let buf = 0, n = 0, bad = false;
  const fill = () => { while (n <= 16) { let b = o < u8.length ? u8[o++] : 0; if (b === 0xFF) { if (u8[o] === 0) o++; else { o--; b = 0; if (o >= u8.length - 1) bad = true; } } buf = (buf << 8 | b) & 0xFFFFFF | 0; n += 8; } };
  const huff = t => { if (n <= 16) fill(); const f = t.fast[(buf >> (n - 9)) & 511]; if (f >= 0) { n -= f >> 8; return f & 255; } for (let l = 10; l <= 16; l++) { const c = (buf >> (n - l)) & ((1 << l) - 1); if (t.max[l] >= 0 && c <= t.max[l] && c >= t.min[l]) { n -= l; return t.vals[t.ptr[l] + c - t.min[l]]; } } bad = true; return 0; };
  const bits = k => { if (!k) return 0; if (n < k) fill(); const v = (buf >> (n - k)) & ((1 << k) - 1); n -= k; return v; };
  let act = 0, blocks = 0, left = ri;
  for (let y = 0; y < my && !bad; y++) for (let x = 0; x < mx && !bad; x++) {
    if (ri && !left) { n = 0; buf = 0; while (o < u8.length - 1 && !(u8[o] === 0xFF && u8[o + 1] >= 0xD0 && u8[o + 1] <= 0xD7)) o++; o += 2; left = ri; for (const c of fr.c) c.pred = 0; }
    left--;
    for (const c of fr.c) for (let v = 0; v < c.V; v++) for (let h = 0; h < c.H; h++) {
      const s = huff(c.dc); if (s) { if (s > 11) { bad = true; break; } const d = bits(s); c.pred += d < 1 << (s - 1) ? d - (1 << s) + 1 : d; }
      for (let k = 1; k < ZIG_OK; k++) { const r = huff(c.ac), z = r & 15; if (!z) { if (r !== 0xF0) break; k += 15; continue; } k += r >> 4; if (n < z) fill(); n -= z; if (c === Y && k > 9) act++; }
      if (c === Y) { g[(y * Y.V + v) * W + x * Y.H + h] = Math.max(0, Math.min(255, c.pred * qt[c.q] / 8 + 128)); blocks++; }
    }
  }
  if (bad) return null;
  const w = Math.max(1, Math.floor(fr.w / 8 * Y.H / Hm)), hh = Math.max(1, Math.floor(fr.h / 8 * Y.V / Vm)), out = new Float32Array(w * hh);
  for (let y = 0; y < hh; y++) out.set(g.subarray(y * W, y * W + w), y * w);
  return { w, h: hh, d: out, detail: act / blocks };
}
function gridOf(im, N, crop = 1, rot = 0, px = 0.5, py = 0.5) {   // area average to N x N from one part of the photo (px, py = 0.5 is the centre), turned 0/90/180/270; rot 4 = mirrored
  const g = new Float32Array(N * N), cw = im.w * crop, ch = im.h * crop, x0 = (im.w - cw) * px, y0 = (im.h - ch) * py;
  for (let j = 0; j < N; j++) for (let i = 0; i < N; i++) {
    const a = x0 + i * cw / N, b = x0 + (i + 1) * cw / N, c = y0 + j * ch / N, d = y0 + (j + 1) * ch / N; let s = 0, n = 0;
    for (let y = Math.floor(c); y < Math.max(Math.floor(c) + 1, Math.ceil(d)) && y < im.h; y++) for (let x = Math.floor(a); x < Math.max(Math.floor(a) + 1, Math.ceil(b)) && x < im.w; x++) { s += im.d[y * im.w + x]; n++; }
    const [q, r] = rot === 1 ? [N - 1 - j, i] : rot === 2 ? [N - 1 - i, N - 1 - j] : rot === 3 ? [j, N - 1 - i] : rot === 4 ? [N - 1 - i, j] : [i, j]; g[r * N + q] = n ? s / n : 0;
  }
  return g;
}
const COS16 = Array.from({ length: 9 }, (_, u) => Float32Array.from({ length: 16 }, (_, x) => Math.cos((2 * x + 1) * u * Math.PI / 32)));
function pHash(g) {                                              // 64-bit perceptual hash (DCT) of a 16x16 grid, as 16 hex letters
  const t = []; for (let v = 0; v < 9; v++) { const row = []; for (let y = 0; y < 16; y++) { let s = 0; for (let x = 0; x < 16; x++) s += g[y * 16 + x] * COS16[v][x]; row.push(s); } t.push(row); }
  const c = []; for (let u = 0; u < 8; u++) for (let v = 0; v < 8; v++) { const uu = u || v ? u : 8; let s = 0; for (let y = 0; y < 16; y++) s += t[v][y] * COS16[uu][y]; c.push(s); }
  const med = [...c].sort((a, b) => a - b)[32]; let h = ""; for (let i = 0; i < 64; i += 4) h += ((c[i] > med) << 3 | (c[i + 1] > med) << 2 | (c[i + 2] > med) << 1 | (c[i + 3] > med)).toString(16); return h;
}
const CROPS = [1, 0.9, 0.8];
const thumb64 = g => { let s = ""; for (const v of g) s += String.fromCharCode(Math.round(v)); return btoa(s); };
const unthumb = s => Float32Array.from(atob(s), c => c.charCodeAt(0));
function ncc(a, b) { const n = a.length; let x = 0, y = 0; for (let i = 0; i < n; i++) { x += a[i]; y += b[i]; } x /= n; y /= n; let p = 0, q = 0, r = 0; for (let i = 0; i < n; i++) { const u = a[i] - x, v = b[i] - y; p += u * v; q += u * u; r += v * v; } return q && r ? p / Math.sqrt(q * r) : 0; }
const PARTS = [[1, .5, .5], [.9, .5, .5], [.8, .5, .5], [.9, 0, 0], [.9, 1, 0], [.9, 0, 1], [.9, 1, 1]];      // whole photo, two centre crops, four corner crops
function fingerprint(im) { const g = PARTS.map(([c, x, y]) => gridOf(im, 16, c, 0, x, y)); return { h: g.map(pHash).join(""), t: g.map(thumb64) }; }
const variantsOf = im => { const v = []; for (let c = 0; c < 3; c++) for (let r = 0; r < (c ? 4 : 5); r++) { const g = gridOf(im, 16, CROPS[c], r), h = pHash(g); v.push({ c, g, h, a: parseInt(h.slice(0, 8), 16) | 0, b: parseInt(h.slice(8), 16) | 0 }); } return v; };
const bits32 = x => { x -= x >>> 1 & 0x55555555; x = (x & 0x33333333) + (x >>> 2 & 0x33333333); return Math.imul(x + (x >>> 4) & 0x0F0F0F0F, 0x01010101) >>> 24; };
function hashDistance(im, stored, variants) {                    // smallest number of different bits (0-64) over turns, mirror and small crops on either side
  let best = 64; for (let j = 0; j * 16 + 16 <= stored.length; j++) { const p = parseInt(stored.substr(j * 16, 8), 16) | 0, q = parseInt(stored.substr(j * 16 + 8, 8), 16) | 0; for (const { c, a, b } of variants) if (c === 0 || j === 0) { const d = bits32(a ^ p) + bits32(b ^ q); if (d < best) best = d; } }
  return best;
}
function thumbMatch(variants, thumbs) { const T = Object.values(thumbs).map(unthumb); let best = -1; for (const { c, g } of variants) for (let j = 0; j < T.length; j++) if (c === 0 || j === 0) best = Math.max(best, ncc(g, T[j])); return best; }
function imageQuality(im) {                                      // "acceptable" or the reason it is not; null = could not read
  if (!im) return null; let m = 0, v = 0; for (const x of im.d) m += x; m /= im.d.length; for (const x of im.d) v += (x - m) ** 2; const sd = Math.sqrt(v / im.d.length);
  return m < 28 ? "too_dark" : m > 242 ? "too_bright" : sd < 4 && im.detail < 1 ? "blank" : "acceptable";
}

// ================= SAFETY RULES (fixed code, separate from the AI's own words) =================
// Scale: 1 ordinary litter · 2 minor concern · 3 not certain, a person checks · 4 suspected dangerous · 5 serious danger.
// The AI can only make a case MORE serious here, never less. Nothing in this app ever promises that an item is safe to touch.
const WASTE_RISK = { plastic_bottle: 1, plastic_cup: 1, paper_cup: 1, cup: 1, paper_packaging: 1, cardboard: 1, aluminium_can: 1, food_wrapper: 1, plastic_bag: 1, disposable_container: 1,
  glass_item: 3, broken_glass: 4, fishing_hook: 4, fishing_net: 4, sharp_metal: 4, battery: 4, electronic_waste: 4, medical_waste: 5, syringe: 5, chemical_container: 5, oil_contamination: 5, unknown_substance: 5,
  natural_debris: 1, seaweed: 1, seashells: 1, wildlife: 4, dead_marine_animal: 4, mixed_waste: 1, unidentifiable: 3, none: 1 };
const DANGER_WORDS = [["broken_glass", 4, /\b(broken|shattered|smashed|cracked)\s+(\w+\s+){0,2}(glass|bottle)|\bshards?\b|glass (pieces|fragments)/], ["glass_item", 3, /\bglass\b/], ["syringe", 5, /\b(syringe|needle|lancet)s?\b/],
  ["medical_waste", 5, /\b(medical|blood|bandage|iv bag|scalpel)\b/], ["fishing_hook", 4, /\b(fish(ing)? ?hook|hook)s?\b/], ["fishing_net", 4, /\b(fishing|ghost) (net|line)s?\b/], ["sharp_metal", 4, /\b(sharp|rusty|jagged)\b|\b(razor|blade|nail|knife)s?\b/],
  ["battery", 4, /\bbatter(y|ies)\b/], ["electronic_waste", 4, /\belectronics?\b|\bcircuit\b/], ["chemical_container", 5, /\b(chemical|acid|bleach|pesticide|solvent|fuel|gas canister|drum|barrel)s?\b/], ["oil_contamination", 5, /\b(oil|tar) (spill|slick|sheen|patch|ball|leak)s?\b|\btar\b/],
  ["unknown_substance", 5, /\bunknown (liquid|substance|powder|fluid|chemical)s?\b|\bleaking\b/]];
const HAZARD_FIELD = { glass: ["broken_glass", 4], needle: ["syringe", 5], chemical: ["chemical_container", 5], "sharp metal": ["sharp_metal", 4], fire: ["unknown_substance", 5], hook: ["fishing_hook", 4], net: ["fishing_net", 4], battery: ["battery", 4], medical: ["medical_waste", 5], oil: ["oil_contamination", 5] };
function assessSafety({ ai, phone, category, route, severity, src }) {
  let risk = 1, waste = "unidentifiable", staff = false, top = 0; const why = [], rules = [], hit = (r, rule, text) => { if (text && r >= 3 && (r > top)) { top = r; why[0] = text; } if (r > risk) risk = r; rules.push(rule); };   // one clear reason: the most serious one
  const objects = (Array.isArray(ai && ai.objects) ? ai.objects : []).slice(0, 12).map(o => ({ category: WASTE_RISK[o && o.category] ? o.category : "unidentifiable", count: Math.max(1, Math.min(60, Math.round(Number(o && o.count) || 1))) }));
  if (ai) {
    waste = WASTE_RISK[ai.waste_category] ? ai.waste_category : category === "fine" ? "none" : category === "small_litter" ? (ai.waste_category ? "unidentifiable" : "mixed_waste") : "unidentifiable";
    if (["plastic_cup", "paper_cup"].includes(waste) && ai.material_certain !== true) { waste = "cup"; rules.push("material_not_certain"); }        // say "cup" rather than guess paper or plastic
    for (const o of objects) if (["plastic_cup", "paper_cup"].includes(o.category) && ai.material_certain !== true) o.category = "cup";
    if (new Set(objects.map(o => o.category)).size > 1 && WASTE_RISK[waste] <= 1) waste = "mixed_waste";
    for (const o of objects) if (WASTE_RISK[o.category] >= 3) hit(WASTE_RISK[o.category], "object_" + o.category, `Possible ${o.category.replace(/_/g, " ")}: staff only.`);   // mixed waste takes the highest risk
    if (WASTE_RISK[waste] >= 3 && !(category === "fine" && waste === "wildlife")) hit(WASTE_RISK[waste], "category_" + waste, `Possible ${waste.replace(/_/g, " ")}: staff only.`);
    const hz = HAZARD_FIELD[String(ai.hazard || "none").toLowerCase()]; if (hz) hit(hz[1], "hazard_" + hz[0], `Possible ${hz[0].replace(/_/g, " ")}: staff only.`);
    const words = [ai.items, ai.title, ai.summary, ...(Array.isArray(ai.reasons) ? ai.reasons : [])].join(" . ").toLowerCase().replace(/\b(no|not|without|free of|nor)\b[^.,;]*/g, " ");
    if (category !== "fine" && category !== "notbeach") for (const [k, r, re] of DANGER_WORDS) if (re.test(words)) hit(r, "words_" + k, `The description mentions ${k.replace(/_/g, " ")}: staff only.`);
    if (ai.safe_to_pick_up === false && category === "small_litter") hit(3, "ai_says_unsafe", "The AI would not call it safe to pick up.");
    if (ai.near_danger && ai.near_danger !== "none" && category !== "fine") { hit(3, "dangerous_place", `Close to ${str(ai.near_danger, 20)}: do not go near, report it.`); staff = true; }
    if (phone && ["trapped_animal", "oil_tar", "hazardous_waste"].includes(phone.label) && phone.conf >= 0.8 && !phone.ood && !phone.unsure && ["small_litter", "fine"].includes(category)) hit(3, "models_disagree", "Our two AI models do not agree, so a person checks.");
  } else {
    if (phone.label === "hazardous_waste") hit(4, "phone_hazard", "Possible dangerous waste: staff only.");
    waste = phone.label === "clean_beach" && category === "fine" ? "none" : phone.label === "oil_tar" ? "oil_contamination" : phone.label === "trapped_animal" ? "wildlife" : phone.label === "plastic_waste" && category === "small_litter" ? "mixed_waste" : "unidentifiable";
  }
  if (category === "trapped_animal" || category === "oil_tar") hit(Math.max(4, severity >= 5 ? 5 : 4), "always_staff_" + category); else if (category === "large_debris") hit(3, "large_or_many"); else if (category === "unclear") hit(3, "not_certain");
  if (risk >= 3 && ["collect", "fine"].includes(route)) route = risk >= 5 ? "urgent" : risk === 4 ? "high" : "review";
  if (risk >= 4 && route === "review") route = risk >= 5 ? "urgent" : "high";
  if (risk >= 3) severity = Math.max(severity, risk);
  if (risk === 1 && route === "collect" && severity >= 2) risk = severity >= 3 ? 2 : 1;
  staff ||= risk >= 3;
  return { route, severity, why, out: { waste_category: waste, objects, risk, recommended_action: route === "collect" ? "follow_site_guidance" : route === "fine" || route === "notbeach" ? "none" : "keep_distance_and_report",
    requires_staff_review: staff, rules, not_verified: src === "phone" && route === "collect", people_visible: !!(ai && ai.people_visible), model_version: src === "ai" ? "" : "phone-model", classification_confidence: src === "phone" && phone.conf ? phone.conf : null } };
}
// what the other parts of the system read: one fixed shape, no free text
const structured = (card, dup, quality) => ({ waste_category: card.waste_category, classification_confidence: card.classification_confidence, object_count: card.count || null, hazard_level: ["", "low", "minor", "uncertain", "high", "critical"][card.risk], risk_level: card.risk,
  recommended_action: card.recommended_action, requires_staff_review: card.requires_staff_review, duplicate_suspected: !!dup, image_quality: quality || "unknown", model_version: card.model_version });

// ================= SAME PHOTO TWICE? =================
async function readPhoto(photo) {                                // data URL -> bytes, exact fingerprint, small grey picture; hidden camera data is removed
  let u8 = Uint8Array.from(atob(photo.slice(photo.indexOf(",") + 1)), c => c.charCodeAt(0)), clean = photo;
  let o = 2; const keep = [u8.subarray(0, 2)]; let cutAny = false;
  while (o < u8.length - 4 && u8[o] === 0xFF && u8[o + 1] !== 0xDA) { const len = 2 + (u8[o + 2] << 8 | u8[o + 3]), m = u8[o + 1]; if ((m >= 0xE1 && m <= 0xEF) || m === 0xFE) cutAny = true; else keep.push(u8.subarray(o, o + len)); o += len; }
  if (cutAny) { keep.push(u8.subarray(o)); const out = new Uint8Array(keep.reduce((s, x) => s + x.length, 0)); let p = 0; for (const x of keep) { out.set(x, p); p += x.length; } u8 = out;
    let t = ""; for (let i = 0; i < out.length; i += 8192) t += String.fromCharCode(...out.subarray(i, i + 8192)); clean = "data:image/jpeg;base64," + btoa(t); }
  let im = null; try { im = jpegSmall(u8); } catch { im = null; }
  return { photo: clean, sha: hex(await crypto.subtle.digest("SHA-256", u8)), im, quality: imageQuality(im) };
}
const DUP = env => ({ hash: +env.DUP_HASH || 10, match: +env.DUP_MATCH || 0.92 });        // measured values, see docs/TESTING_REPORT.md
async function findDuplicate(env, P, oldHash, skip = []) {
  const all = Object.entries(await fb(env, "fp", "GET", undefined, '&orderBy="$key"&limitToLast=800') || {}).filter(([, x]) => x && !skip.includes(x.ref));
  const exact = all.find(([, x]) => x.s === P.sha); if (exact) return { layer: "exact", id: exact[0], ref: exact[1].ref, uid: exact[1].u, score: 1 };
  if (oldHash && await fb(env, `hashes/${oldHash}`)) return { layer: "phone-fingerprint", id: oldHash, ref: "", uid: (await fb(env, `hashes/${oldHash}/uid`)) || "", score: 1 };
  if (!P.im) return null;
  const v = variantsOf(P.im), T = DUP(env), near = all.map(([id, x]) => [id, x, x.h ? hashDistance(P.im, x.h, v) : 64]).filter(x => x[2] <= T.hash).sort((a, b) => a[2] - b[2]).slice(0, 3);
  for (const [id, x, d] of near) { const t = await fb(env, `fpx/${id}`), m = t ? thumbMatch(v, t) : 0; if (m >= T.match) return { layer: "perceptual", id, ref: x.ref, uid: x.u, score: Math.round(m * 100) / 100, bits: d }; }
  return null;
}
function saveFingerprint(P, uid, ref, oldHash) { if (!P || !P.sha) return {}; const id = pushKey(), f = P.fp || (P.im ? fingerprint(P.im) : { h: "", t: null }); return { [`fp/${id}`]: { s: P.sha, h: f.h, u: uid, ref, time: Date.now() }, ...(f.t ? { [`fpx/${id}`]: f.t } : {}), ...(oldHash ? { [`hashes/${oldHash}`]: { uid, time: Date.now() } } : {}) }; }
// two photos of the same place? Tries small shifts and zooms, because nobody stands in exactly the same spot twice. Supporting evidence only.
function sceneCompare(a, b) {
  if (!a || !b) return null; const A = gridOf(a, 24); let best = -1;
  for (const z of [1, 0.85, 0.7]) { const B = gridOf(b, Math.round(24 / z)), n = Math.round(24 / z), A2 = A; for (let dy = 0; dy <= n - 24 || dy === 0; dy += 2) for (let dx = 0; dx <= n - 24 || dx === 0; dx += 2) { const w = new Float32Array(576); for (let y = 0; y < 24; y++) for (let x = 0; x < 24; x++) w[y * 24 + x] = B[(y + dy) * n + x + dx]; best = Math.max(best, ncc(A2, w)); } }
  for (const s of [-4, -2, 2, 4]) { const m = 24 - Math.abs(s), p = [], q = []; for (let y = 0; y < 24; y++) for (let x = 0; x < m; x++) { p.push(A[y * 24 + x + Math.max(0, s)]); q.push(A[0]); } const B = gridOf(b, 24); q.length = 0; for (let y = 0; y < 24; y++) for (let x = 0; x < m; x++) q.push(B[y * 24 + x + Math.max(0, -s)]); best = Math.max(best, ncc(p, q)); }
  return Math.round(best * 100) / 100;
}

// ================= BINS, ZONES, BEACHES =================
const BIN_STATES = ["ok", "full", "maintenance", "out_of_service"];
const binOpen = x => !!x && (!x.state || x.state === "ok");                  // bins from before have no state: they are open
// ----- which bin? close AND not full -----
// The guard sets how full each bin is (about every 2 hours). Between two checks the litter that visitors put in is added to that number.
const BIN_CHECK_MS = 2 * 3600e3, BIN_FULL = 90, BIN_LITRES = 100, BIN_BONUS = 5, BIN_EXTRA_WALK = 300;
function fillOf(x) {                                                          // 0-100, or null when nobody has checked it yet
  const s = x.sensor; if (s && !s.sim && !s.invalid && s.fill != null && s.at > (x.levelAt || 0)) return Math.round(s.fill);
  return x.level == null ? null : Math.min(100, Math.round(x.level + (x.added || 0) / (x.litres || BIN_LITRES) * 100));
}
// Heuristic score in metres, lower is better: the distance, plus a penalty that grows faster and faster as the bin fills up
// (25% = +13 m, 50% = +50 m, 75% = +113 m, 90% = +162 m). Not checked, or checked more than 6 hours ago = treated as at least half full.
const levelFresh = x => fillOf(x) != null && Date.now() - Math.max(x.levelAt || 0, (x.sensor && !x.sensor.sim && x.sensor.at) || 0) <= 6 * 3600e3;
function binScore(x, dist) { let f = fillOf(x); if (!levelFresh(x)) f = Math.max(f ?? 0, 50); return dist + 200 * (f / 100) ** 2; }
function rankBins(B, lat, lng, n = 3) {
  const all = Object.entries(B || {}).filter(([, x]) => binOpen(x) && x.lat != null).map(([id, x]) => { const d = distM(lat, lng, x.lat, x.lng); return { id, x, d, f: fillOf(x), s: binScore(x, d) }; }).sort((a, b) => a.d - b.d);
  if (!all.length) return [];
  const room = all.filter(b => (b.f ?? 0) < BIN_FULL), pool = room.length ? room : all, close = pool.filter(b => b.d <= pool[0].d + BIN_EXTRA_WALK).sort((a, b) => a.s - b.s);   // never sent much further than the closest bin with space
  // the bonus needs a recent check by a guard: without it nobody knows that this is the best bin
  return [...close, ...all.filter(b => !close.includes(b))].slice(0, n).map((b, i) => ({ id: b.id, name: b.x.name || "", lat: b.x.lat, lng: b.x.lng, photo: !!b.x.photo, dist: Math.round(b.d), fill: b.f, ...(i === 0 && room.length && levelFresh(b.x) ? { best: true, bonus: BIN_BONUS } : {}) }));
}
const inZone = (Z, lat, lng) => lat == null ? null : Object.values(Z || {}).find(z => z && distM(lat, lng, z.lat, z.lng) <= z.r) || null;
const binSign = async (env, id) => (await hmac(env, "bin:" + (env.NS || "") + id)).slice(0, 16);
async function binFromQr(env, qr) {                                           // "binId.signature" from the sticker; a made-up code is refused
  const [id, sig] = String(qr || "").split("."); if (!id || !sig) return null;
  return safeEq(sig, await binSign(env, KEY(id))) ? KEY(id) : null;
}
// how far a clean-up has been proven. A photo can show the litter is gone or is in a bin; it can never prove everything, so the words stay careful.
const verifOf = c => c.verif || ({ open: "reported", checking: "evidence", held: "pending", done: c.reviewedBy ? "staff" : "auto", rejected: "rejected" })[c.status] || c.status;

// phone model labels -> categories (used when the vision AI is not available)
const PHONE_MIN = 0.75;          // the phone model alone must be at least 75% sure, otherwise a person checks (Milestone 3 used 60%)
// trained model classes -> categories. "other" = something else on the beach (the model can't name it -> a closer look)
// optional classes you can add by training with more photos: not_beach, hazardous_waste
const FROM_PHONE = { trapped_animal: "trapped_animal", oil_tar: "oil_tar", plastic_waste: "small_litter", clean_beach: "fine", other: "unclear",
                     not_beach: "notbeach", hazardous_waste: "large_debris", heavy_litter: "large_debris" };   // heavy_litter = a lot of litter -> beach team
const LEVEL = { trapped_animal: "urgent", oil_tar: "urgent", large_debris: "high" };
// more trash = more points
const POINT_STEPS = [[2, 5], [5, 10], [10, 20], [20, 35], [40, 60], [Infinity, 80]];   // [up to N items, points]
function collectPoints(n) { if (n <= 0) return 0; for (const [max, pts] of POINT_STEPS) if (n <= max) return pts; return 80; }
// reward levels by ALL points ever earned (spending points never lowers your level)
const LEVELS = [{ id: "bronze", name: "Bronze", min: 0 }, { id: "silver", name: "Silver", min: 300 }, { id: "gold", name: "Gold", min: 800 }, { id: "platinum", name: "Platinum", min: 1500 }];
const levelOf = earned => LEVELS.filter(l => earned >= l.min).pop();
const OFFER_CATS = ["food", "drinks", "beach_gear", "rentals", "clothes", "shoes", "watches", "other"];
const ALDHAFRA_TOWNS = ["Madinat Zayed", "Ruwais", "Al Mirfa", "Liwa", "Ghayathi", "Al Sila'", "Delma", "Al Dhannah", "All Al Dhafra"];

// ---------- alerts: nearest on-duty guard ----------
async function onDutyGuards(env) {
  const G = await fb(env, "guards") || {};
  return Object.entries(G).filter(([, g]) => g && g.active && g.onDuty && Date.now() - (g.seen || 0) < 20 * 60000);
}
function nearest(list, lat, lng, skip = []) {
  const c = list.filter(([id]) => !skip.includes(id)).map(([id, g]) => [id, (g.lat != null && lat != null) ? distM(lat, lng, g.lat, g.lng) : 1e9]);
  c.sort((a, b) => a[1] - b[1]);
  return c.length ? c[0][0] : null;
}
async function assign(env, rid, r) {
  const gid = nearest(await onDutyGuards(env), r.lat, r.lng, r.tried || []);
  const up = {};
  if (gid) {
    const G = await fb(env, `guards/${gid}`) || {};
    up[`reports/${rid}/guard`] = gid; up[`reports/${rid}/assignedAt`] = Date.now(); up[`reports/${rid}/tried`] = [...(r.tried || []), gid];
    if (G.lat != null && r.lat != null) up[`reports/${rid}/assignedDist`] = Math.round(distM(r.lat, r.lng, G.lat, G.lng));
  }
  else up[`reports/${rid}/escalated`] = true;                                // nobody on duty -> admin / municipality sees it in red
  await fbMulti(env, up);
  return gid;
}
async function escalate(env) {                     // called every minute (cron) and whenever guards/admin look
  const R = await fb(env, "reports", "GET", undefined, '&orderBy="status"&equalTo="new"') || {};
  for (const [rid, r] of Object.entries(R)) {
    if (!r || r.level !== "urgent") continue;
    if (!r.guard || Date.now() - (r.assignedAt || 0) > ESCALATE_MIN * 60000) {
      if (r.guard && !r.escalated) await fb(env, `reports/${rid}/escalated`, "PUT", true);
      await assign(env, rid, r);
    }
  }
}
// every report must show on the guard's map: if a report has no GPS (old ones, or the demo account without location),
// it is placed at the beach (the area the guard set, or Mirfa beach) and marked "approximate"
const DEMO_SPOT = { lat: 24.1016, lng: 53.4839 };
// the demo visitor may use demo shops only: the demo shop account, or any shop with "demo" in its name (e.g. "Demo Beach Bistro")
const demoShopOk = o => !!o && (o.sid === "sdemo" || /demo/i.test(String(o.shop || "")));
function placeReports(R, area) {
  const c = area && area.lat != null ? area : DEMO_SPOT;
  for (const r of Object.values(R || {})) if (r && (r.lat == null || r.lng == null)) { r.lat = c.lat; r.lng = c.lng; r.approx = true; }
  return R;
}
function publicReport(rid, r, lat, lng) {          // what a guard sees: never who reported it
  return { id: rid, level: r.level, category: r.category, title: r.title, summary: r.summary, bring: r.bring, animal: r.animal || "",
           severity: r.severity || 0, reasons: r.reasons || [], aiBy: r.src === "ai" ? "groq" : "trained", aiConf: r.conf || 0, aiLabel: r.label || "", agent: r.agent ? { verdict: r.agent.verdict, checks: r.agent.checks || [] } : null, witnesses: r.witnesses || 1, nearWater: !!r.nearWater, peopleRisk: !!r.peopleRisk, area: r.area || 0,
           items: r.items || "", lat: r.lat, lng: r.lng, time: r.time, status: r.status, escalated: !!r.escalated, guard: r.guard || "", acceptedAt: r.acceptedAt || null,
           dist: (lat != null && r.lat != null) ? Math.round(distM(lat, lng, r.lat, r.lng)) : null };
}

// Points ledger: one change to one person's record, done in a single safe step. Every entry has a name (event id),
// so the same clean-up, report or refund can never be paid twice, and the balance can never go below zero.
const asKey = s => String(s).replace(/[^A-Za-z0-9_-]/g, "").slice(0, 60);
async function ledger(env, uid, event, pts, why, { cap = 0, trash = 0, need = null, also = null, extra = {} } = {}) {
  const ev = asKey(event), today = day(); let out = { points: 0, paid: 0, already: false };
  await txn(env, `users/${uid}`, u0 => {
    const u = u0 || { points: 0, since: Date.now() }, bal = u.points || 0; let p = pts;
    if (u.history && u.history[ev]) { out = { points: bal, paid: u.history[ev].pts, already: true, trash: u.trash || 0 }; return undefined; }
    if (cap) { const got = u.capDay && u.capDay.d === today ? u.capDay.p : 0; p = Math.max(0, Math.min(pts, cap - got)); u.capDay = { d: today, p: got + p }; }
    if (p < 0 && bal + p < 0) throw bad("points");
    if (need != null && (u.earned || bal) < need) throw bad("level");
    u.earned = (u.earned || bal) + (extra.refund ? 0 : Math.max(0, p)); u.points = bal + p; if (trash) u.trash = (u.trash || 0) + trash;
    u.history = { ...(u.history || {}), [ev]: { pts: p, why, time: Date.now(), bal: u.points, ...extra } };
    if (also) also(u);
    out = { points: u.points, paid: p, already: false, trash: u.trash || 0, capped: p < pts }; return u;
  });
  return out;
}
const addPoints = async (env, uid, pts, why, extra = {}) => (await ledger(env, uid, extra.event || pushKey(), pts, why, { extra: { ...(extra.cid ? { cid: extra.cid } : {}), ...(extra.rid ? { rid: extra.rid } : {}) } })).points;
const audit = (env, by, what, target, detail = "") => fb(env, `audit/${pushKey()}`, "PUT", { by: str(by, 60), what, target: str(target, 80), detail: str(detail, 200), time: Date.now() }).catch(e => console.log(JSON.stringify({ at: "audit", error: e && e.message })));
const logCase = (by, what, note = "", to = "") => ({ [`log/${pushKey()}`]: { by: str(by, 60), what, time: Date.now(), ...(note ? { note: str(note, 200) } : {}), ...(to ? { to } : {}) } });
const casePatch = (rid, o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [`reports/${rid}/${k}`, v]));
const refOf = id => "SMB-" + String(id).slice(-6).toUpperCase();                // short number the visitor and the guard can read to each other
function stageOf(r) {                                                        // the six steps of a case, worked out from the saved fields (old cases too)
  if (["rejected", "merged", "removed"].includes(r.status)) return r.status;
  if (r.status === "done") return r.closedAt ? "closed" : "resolved";
  if (r.status === "accepted") return "progress";
  return r.level === "review" ? "reported" : r.ackAt ? "acknowledged" : r.guard ? "assigned" : "reported";
}
const DEFAULT_SLA = { urgentAck: 5, urgentSolve: 60, highAck: 30, highSolve: 240 };   // minutes; the municipality can change them
const overdue = (r, sla, now = Date.now()) => { if (["done", "rejected", "merged", "removed"].includes(r.status)) return ""; const u = r.level === "urgent" ? "urgent" : "high", m = (now - (r.reopenedAt || r.time)) / 60000;
  return m > sla[u + "Solve"] ? "solve" : !r.ackAt && !r.acceptedAt && m > sla[u + "Ack"] ? "ack" : ""; };

// ================= ACTIONS =================
const A = {};

// ----- beachgoer (anonymous phone, no name or phone number) -----
A["u.start"] = async (env, b, req) => {
  const ip = asKey(b64uStr((await hmac(env, "ip" + day() + (req.headers.get("CF-Connecting-IP") || "local"))).slice(0, 12)));   // never the address itself
  const n = (await fb(env, `rate/${day()}/${ip}`)) || 0; if (n >= (+env.NEW_PHONES_PER_IP || 300)) throw new ApiError(429, "limit");
  await fb(env, `rate/${day()}/${ip}`, "PUT", plus(1));
  const uid = "u" + hex(crypto.getRandomValues(new Uint8Array(8)));
  await fb(env, `users/${uid}`, "PUT", { points: 0, since: Date.now() });
  return { uid, token: await makeToken(env, "u", uid, 3650) };
};
A["u.home"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  let [u, offers, bins, SH] = await Promise.all([fb(env, `users/${uid}`), allOffers(env), fb(env, "bins"), fb(env, "shops")]);
  const contact = sid => { const x = sid && SH && SH[sid]; return x ? { ...(x.wa ? { wa: x.wa } : {}), ...(x.web ? { web: x.web } : {}) } : {}; };
  const ids = Object.entries((u && u.mine) || {}).sort((a, b) => b[1] - a[1]).slice(0, 15).map(x => x[0]);
  const cids = Object.entries((u && u.cleanups) || {}).sort((a, b) => b[1] - a[1]).slice(0, 15).map(x => x[0]);
  const [reps, cols] = await Promise.all([Promise.all(ids.map(id => fb(env, `reports/${id}`))), Promise.all(cids.map(id => fb(env, `collects/${id}`)))]);
  const mine = {}; ids.forEach((id, i) => { if (reps[i]) mine[id] = reps[i]; });
  const codes = await myVouchers(env, uid, u);
  if (codes.changed) u = await fb(env, `users/${uid}`);
  const held = cols.filter(c => c && c.status === "held");
  return { account: (u && u.account) || "", demoUser: uid === "udemo", orders: await myOrders(env, u),

    points: (u && u.points) || 0,
    trash: (u && u.trash) || 0,                                         // pieces of trash this person put in a bin
    earned: (u && (u.earned || u.points)) || 0,
    level: levelOf((u && (u.earned || u.points)) || 0), levels: LEVELS, pointSteps: POINT_STEPS.map(([m, p]) => [m === Infinity ? null : m, p]),
    history: Object.values((u && u.history) || {}).sort((a, b) => b.time - a.time).slice(0, 15),
    codes: codes.list, pending: held.reduce((s, c) => s + collectPoints(c.count || 1) + (c.bonus || 0), 0), demo: !!env.NS,
    offers: Object.entries(offers || {}).filter(([, o]) => o).map(([id, o]) => ({ id, ...o, ...contact(o.sid) })),
    bins: Object.entries(bins || {}).filter(([, x]) => binOpen(x)).slice(0, 50).map(([id, x]) => noQr({ id, ...x })), binCount: Object.keys(bins || {}).length,
    reports: Object.entries(mine).map(([id, r]) => ({ id, kind: "report", level: r.level, severity: r.severity || 0, title: r.title, status: r.status, stage: stageOf(r), ref: refOf(id), time: r.time, reason: r.rejectReason || "" }))
      .concat(cids.map((id, i) => cols[i] && { id, kind: "cleanup", title: cols[i].items || `${cols[i].count} items`, status: cols[i].status, verif: verifOf(cols[i]), points: cols[i].points || 0, time: cols[i].time, reason: cols[i].reason || "" }).filter(Boolean))
      .sort((a, b) => b.time - a.time),
    checks: Object.values((u && u.checks) || {}).sort((a, b) => b.time - a.time).slice(0, 10),
  };
};

// STEP 1 - one photo -> the AI studies it and judges how serious it is. Nothing is sent to anyone yet.
const SEV_WORD = ["", "None", "Minor", "Moderate", "Serious", "Critical"];
function decide(ai, phone, userCount) {
  let category, src; const minPhone = PHONE_MIN;
  if (ai && ai.category) { category = String(ai.category); src = "ai"; }
  else { category = phone.ood ? "notbeach" : phone.conf >= minPhone ? (FROM_PHONE[phone.label] || "unclear") : "unclear"; src = "phone"; }
  if (ai && ai.is_beach === false) category = "notbeach";                // step 1: is it even a beach?
  if (!["trapped_animal", "oil_tar", "large_debris", "small_litter", "fine", "unclear", "notbeach"].includes(category)) category = "unclear";
  const baseSev = { trapped_animal: 4, oil_tar: 4, large_debris: 3, small_litter: 2, fine: 1, unclear: 2, notbeach: 1 }[category];
  let severity = Math.round(Number(ai && ai.severity)) || baseSev;
  if (!ai && phone.conf >= 0.85 && (category === "trapped_animal" || category === "oil_tar")) severity = 5;   // trained model is very sure
  severity = Math.max(1, Math.min(5, severity));
  const hazard = ai && ai.hazard && ai.hazard !== "none" ? str(ai.hazard, 30) : (!ai && phone.label === "hazardous_waste" ? "sharp or chemical" : "");
  const count = Math.max(0, Math.min(60, Math.round(Number(ai && ai.count) || Number(userCount) || 0)));
  // rules on top of the AI, so one wrong answer can't send people into danger or spam the guards
  if (category === "small_litter" && (hazard || (ai && ai.safe_to_pick_up === false))) { category = "large_debris"; severity = Math.max(severity, 4); }
  // size, severity and amount decide: only big / serious / a lot -> a guard; a few small items -> the person cleans up
  if (category === "small_litter" && (severity >= 3 || count > 40 || (ai && ["large", "very large"].includes(ai.size)) || (ai && Number(ai.area_m2) >= 10))) category = "large_debris";
  if (category === "trapped_animal") severity = Math.max(severity, ai && ai.alive === false ? 3 : 4);
  if (category === "oil_tar") severity = Math.max(severity, 3);
  if (category === "fine" || category === "notbeach") severity = 1;
  let route;
  if (category === "notbeach") route = "notbeach";
  else if (category === "fine") route = "fine";
  else if (category === "small_litter") route = "collect";
  else if (category === "unclear") route = "review";
  else route = (severity >= 4 || category === "trapped_animal") ? "urgent" : "high";
  const reasons = Array.isArray(ai && ai.reasons) ? ai.reasons.slice(0, 4).map(r => str(r, 120)).filter(Boolean) : [];
  if (!reasons.length && src === "phone") {
    const pct = Math.round((phone.conf || 0) * 100), what = { trapped_animal: "an animal in trouble", oil_tar: "oil or tar", plastic_waste: "plastic or litter", clean_beach: "a clean beach", other: "nothing harmful" }[phone.label] || "unknown";
    reasons.push(phone.label ? `Our trained model is ${pct}% sure this shows ${what}.` : "Our trained model could not read this photo.");
    if (category === "unclear") reasons.push(`It is less than ${Math.round(minPhone * 100)}% sure, so a person from the beach team checks it.`);
    if (category === "trapped_animal") reasons.push("Animals in trouble always go to the nearest guard straight away.");
    if (category === "oil_tar") reasons.push("Oil and tar are harmful to wildlife and people, so a guard is alerted.");
    if (category === "small_litter") reasons.push("It looks like small, ordinary litter.");
    if (category === "notbeach") reasons.push(phone.ood ? "Our model says this doesn't look like any beach photo it knows." : "Only photos taken on the beach can be reported.");
    if (phone.label === "heavy_litter" && category === "large_debris") reasons.push("A lot of litter in one place: too much for one person, so the beach team is told.");
  }
  if (!reasons.length) reasons.push("Checked by the vision AI.");
  const safe = assessSafety({ ai, phone, category, route, severity, src });         // fixed rules, they do not trust the AI's own "safe" answer
  route = safe.route; severity = safe.severity; for (const x of safe.why) if (!reasons.includes(x)) reasons.unshift(x);
  return {
    ...safe.out, route, category, severity, severityWord: SEV_WORD[severity], reasons, src, hazard, count,
    animal: str(ai && ai.animal, 40), alive: ai ? ai.alive ?? null : null, distress: str(ai && ai.distress, 10),
    items: str(ai && ai.items, 120), size: str(ai && ai.size, 12), area: Math.max(0, Math.round(Number(ai && ai.area_m2) || 0)),
    nearWater: !!(ai && ai.near_water), peopleRisk: !!(ai && ai.people_risk),
    title: str(ai && ai.title, 80) || ({ trapped_animal: "Animal in trouble", oil_tar: "Oil or tar on the beach", large_debris: "Large or dangerous waste", small_litter: "Small litter", fine: "Looks fine", unclear: "Needs a check", notbeach: "This is not a beach photo" })[category],
    bring: str(ai && ai.bring, 60) || ({ trapped_animal: "cutter, gloves, towel", oil_tar: "gloves, bags, absorbent pads", large_debris: "gloves, large bags" })[category] || "",
    summary: str(ai && ai.summary, 200), confidence: src === "phone" ? phone.conf || null : null, phone,   // a language model has no real confidence number, so none is shown
  };
}
A["analyze"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  if (!photoOk(b.photo)) throw bad("photo");
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180), acc = num(b.acc, 0, 100000);
  const DU = uid === "udemo";                                // the old shared demo account (off unless VISITOR_DEMO = on)
  const demo = !!b.demo && !DU && !env.NS;                   // photo chosen from the gallery for a demo: no points, marked DEMO for the guard
  const hash = demo || DU ? "" : HASH(b.hash), today = day();
  const cnt = (await fb(env, `daily/${today}/${uid}/photos`)) || 0;
  if (cnt >= (DU ? 300 : DAILY_PHOTOS)) throw new ApiError(429, "limit");
  await fb(env, `daily/${today}/${uid}/photos`, "PUT", plus(1));
  const P = await readPhoto(b.photo);
  if (["too_dark", "too_bright", "blank"].includes(P.quality)) throw bad("quality");          // nothing to see: take it again, or report without a photo
  const [dup, Z] = await Promise.all([demo || DU ? null : findDuplicate(env, P, hash), fb(env, "settings/zones")]);
  const phone = { label: str(b.label, 20), conf: num(b.conf, 0, 1) || 0, ood: !!b.ood };   // ood = our model says "doesn't look like a beach photo"
  const skipAi = aiMode(env) === "smart" && phoneSure(phone);          // our model is sure -> free, no Groq call
  phone.unsure = phone.ood; if (env.NS) phone.ood = false;                               // the demonstration may be shown indoors: the real AI still judges the item, only the "is it a beach" question is skipped
  const ai = skipAi ? null : await vision(env, env.NS ? DEMO_PROMPT : CHECK_PROMPT, [P.photo]); if (ai && env.NS) { ai.is_beach = true; if (ai.category === "fine" && WASTE_RISK[ai.waste_category] && !["none", "natural_debris", "seaweed", "seashells", "wildlife"].includes(ai.waste_category)) ai.category = "small_litter"; }
  const card = decide(ai, phone, b.userCount);
  card.ai = card.src === "ai" ? "groq" : "trained"; if (card.src === "ai") card.model_version = env.VISION_MODEL || DEFAULT_VISION;
  card.aiDown = card.src !== "ai" && !skipAi && !trainedOnly(env);
  if (card.aiDown && ["fine", "notbeach"].includes(card.route)) Object.assign(card, { route: "review", category: "unclear", title: "Needs a check", risk: 3, severity: 3, waste_category: "unidentifiable", requires_staff_review: true, recommended_action: "keep_distance_and_report", reasons: ["The photo AI did not answer, so a person should check."] });   // the small phone model alone may never say "all fine"
  const zone = card.route === "collect" ? inZone(Z, lat, lng) : null;
  if (zone) { card.route = "review"; card.zone = str(zone.name, 50) || "report only"; card.risk = Math.max(card.risk, 3); card.severity = Math.max(card.severity, 3); card.requires_staff_review = true; card.recommended_action = "keep_distance_and_report"; card.reasons.unshift("Picking up is switched off in this area: report only."); }
  const result = structured(card, dup, P.quality);
  if (card.route === "notbeach") return { route: "notbeach", card, result };   // not a beach -> nothing is saved or sent
  if (card.route === "fine") { await fb(env, `users/${uid}/checks/${pushKey()}`, "PUT", { title: card.title, severity: 1, route: "fine", time: Date.now() }); return { route: "fine", card, result }; }
  const aid = pushKey(), takenAt = demo ? null : num(b.takenAt, 1.5e12, 4e12);
  const up = { [`pending/${aid}`]: { uid, card, lat, lng, acc, hash, sha: P.sha, fp: P.im ? fingerprint(P.im) : null, dup: dup ? { layer: dup.layer, ref: dup.ref || "", score: dup.score } : null, time: Date.now(), takenAt, queued: !!b.queued, ...(demo || DU || env.NS ? { demo: true } : {}), ...(DU ? { du: true } : {}) },
    [`photos/p_${aid}`]: P.photo, [`users/${uid}/checks/${aid}`]: { title: card.title, severity: card.severity, route: card.route, time: Date.now() } };
  if (dup) up[`reviews/${aid}`] = { type: "duplicate", uid, layer: dup.layer, score: dup.score, otherRef: dup.ref || "", otherPerson: !!dup.uid && dup.uid !== uid, route: card.route, status: "seen", time: Date.now() };
  await fbMulti(env, up);
  const bins = card.route === "collect" && lat != null ? rankBins(await fb(env, "bins"), lat, lng) : [];
  return { route: card.route, card, result, analysisId: aid, bins, points: card.route === "collect" && !demo ? collectPoints(Math.max(card.count, 1)) : 0, minutes: COLLECT_MIN, demo,
    duplicate: dup ? { decision: "suspected_duplicate", message: "This photo looks like one we already have." } : null };   // never says whose photo it was, or where
};

// STEP 2 - the person read the AI's analysis and pressed "Send" (or "Start clean-up")
A["submit"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  const aid = KEY(b.id), P = await fb(env, `pending/${aid}`);
  if (!P || P.uid !== uid) throw bad("noanalysis");
  if (Date.now() - P.time > 20 * 60000) { await fbMulti(env, { [`pending/${aid}`]: null, [`photos/p_${aid}`]: null }); throw bad("old"); }
  let lat = num(b.lat, -90, 90) ?? P.lat, lng = num(b.lng, -180, 180) ?? P.lng, acc = num(b.acc, 0, 100000) ?? P.acc, approx = false;
  const c = P.card, danger = c.route !== "collect";
  if (lat == null && !P.du && !danger) throw bad("location");
  if (lat == null) {                                        // a danger is worth reporting even when the phone has no position: place it on the beach, marked approximate
    const a = await fb(env, "settings/area"), m = a && a.lat != null ? a : DEMO_SPOT, j = () => (Math.random() - 0.5) * 0.003; lat = m.lat + j(); lng = m.lng + j(); approx = true;
  }
  if (!["urgent", "high", "review", "collect"].includes(c.route)) throw bad("notsure");
  if (P.demo && !P.du && !env.NS && c.route === "collect") throw bad("demo");            // gallery demo photos can't start a clean-up or earn points
  if (c.route === "collect" && c.not_verified && !b.confirmed && !b.queued) throw bad("confirm");   // the photo AI did not check it: the person must first confirm what they see
  const claim = await txn(env, `pending/${aid}`, x => x && !x.claimed ? { ...x, claimed: Date.now() } : undefined);   // two taps at once: only one goes on
  if (!claim.ok) throw bad("noanalysis");
  const photo = await fb(env, `photos/p_${aid}`), img = { sha: P.sha, fp: P.fp || { h: "", t: null } };
  const up = { [`pending/${aid}`]: null, [`photos/p_${aid}`]: null };
  if (c.route === "collect") {
    const cid = pushKey(), ranked = rankBins(await fb(env, "bins"), lat, lng), best = ranked[0] && ranked[0].best ? ranked[0].id : null; let countBy = "ai";
    if (!c.count && b.userCount) { c.count = Math.max(1, Math.min(20, Math.round(num(b.userCount, 1, 20) || 1))); countBy = "person"; }
    // clean-ups done offline are sent later: the pickup time is the time the photo was taken on the phone (max 24 h ago)
    const pickupAt = b.queued && P.queued ? Math.min(Date.now(), Math.max(Date.now() - 864e5, num(b.pickupAt, 1.5e12, 4e12) || Date.now())) : Date.now();
    up[`collects/${cid}`] = { uid, count: Math.max(c.count, 1), countBy, items: c.items, waste: c.waste_category, lat, lng, acc, time: pickupAt, status: "open", verif: "reported", hash: P.hash || "", day: day(), ...(best ? { best } : {}), ...(P.dup ? { dup: P.dup, flags: ["duplicate_photo"] } : {}), ...(env.NS ? { demo: true } : {}), ...(pickupAt < Date.now() - 60e3 ? { offline: true } : {}) };
    up[`photos/c_${cid}_before`] = photo; up[`users/${uid}/cleanups/${cid}`] = Date.now();
    if (P.dup) { up[`reviews/${aid}/collect`] = cid; up[`reviews/${aid}/status`] = "open"; }
    Object.assign(up, saveFingerprint(img, uid, cid, P.hash));
    await fbMulti(env, up);
    return { route: "collect", collectId: cid, bins: ranked, points: collectPoints(Math.max(c.count, 1)), minutes: COLLECT_MIN, until: collectUntil(Date.now()), pendingReview: !!P.dup };
  }
  const rid = pushKey(), level = c.route;                    // urgent | high | review
  const r = { uid, category: c.category, waste: c.waste_category, risk: c.risk, rules: c.rules || [], level, severity: c.severity, reasons: c.reasons, title: c.title, summary: c.summary, bring: c.bring,
              animal: c.animal, items: c.items, nearWater: c.nearWater, peopleRisk: c.peopleRisk, area: c.area,
              lat, lng, acc, time: Date.now(), status: "new", src: c.src, conf: c.phone.conf, label: c.phone.label, hash: P.hash || "", note: str(b.note, 200),
              takenAt: P.takenAt || null, queued: !!P.queued, ...(P.dup ? { dup: P.dup } : {}), ...(c.zone ? { zone: c.zone } : {}), ...(P.demo ? { demo: true } : {}), ...(approx ? { approx: true } : {}) };
  return fileReport(env, uid, rid, r, photo, { ...up, ...saveFingerprint(img, uid, rid, P.hash) });
};
async function fileReport(env, uid, rid, r, photo, up = {}) {       // shared by photo reports and reports without a photo
  const level = r.level, agent = level === "review" || !photo ? null : await agentCheck(env, r, photo, rid);
  if (agent) r.agent = agent;
  if (agent && agent.verdict === "reject") { r.status = "rejected"; r.rejectedBy = "AI agent"; r.rejectReason = agent.reason; }
  if (agent && agent.verdict === "merge") { r.status = "merged"; r.mergedInto = agent.mergeWith; }
  r.log = { [pushKey()]: { by: "visitor", what: "reported", time: r.time } };
  up[`reports/${rid}`] = r; if (photo) up[`photos/r_${rid}`] = photo;
  up[`users/${uid}/mine/${rid}`] = Date.now();
  if (r.status === "merged") up[`reports/${r.mergedInto}/witnesses`] = ((await fb(env, `reports/${r.mergedInto}/witnesses`)) || 1) + 1;
  await fbMulti(env, up);
  const guard = r.status === "new" && (level === "urgent" || level === "high") ? await assign(env, rid, r) : null;
  return { route: r.status === "rejected" ? "rejected" : r.status === "merged" ? "merged" : level, reportId: rid, ref: refOf(rid), guardAlerted: !!guard, reason: r.rejectReason || "", checks: agent ? agent.checks : [] };
}
// Report a danger WITHOUT a photo: nobody has to go closer, and it still works when the AI is down
const MANUAL = { glass: ["large_debris", "high", 4, "broken_glass", "Broken glass or sharp item"], needle: ["large_debris", "urgent", 5, "syringe", "Needle or medical waste"], chemical: ["large_debris", "urgent", 5, "chemical_container", "Chemical, drum or unknown liquid"], oil: ["oil_tar", "urgent", 5, "oil_contamination", "Oil or tar"],
  animal: ["trapped_animal", "urgent", 4, "wildlife", "Animal in trouble"], net: ["large_debris", "high", 4, "fishing_net", "Net, hook or rope"], large: ["large_debris", "high", 3, "mixed_waste", "Large or heavy waste"], other: ["unclear", "review", 3, "unidentifiable", "Something a person should check"] };
A["report.manual"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u"), m = Object.hasOwn(MANUAL, b.kind) ? MANUAL[b.kind] : null; if (!m) throw bad("bad");
  const n = (await fb(env, `daily/${day()}/${uid}/manual`)) || 0; if (n >= 10) throw new ApiError(429, "limit");
  await fb(env, `daily/${day()}/${uid}/manual`, "PUT", plus(1));
  let lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180), approx = false;
  if (lat == null || lng == null) { const a = await fb(env, "settings/area"), c = a && a.lat != null ? a : DEMO_SPOT; lat = c.lat; lng = c.lng; approx = true; }
  return fileReport(env, uid, pushKey(), { uid, category: m[0], level: m[1], severity: m[2], risk: m[2], waste: m[3], title: m[4], reasons: ["Reported by a visitor without a photo."], summary: "", bring: "", animal: "", items: "", nearWater: false, peopleRisk: false, area: 0, lat, lng, acc: num(b.acc, 0, 1e5),
    time: Date.now(), status: "new", src: "person", conf: 0, label: "", note: str(b.note, 200), noPhoto: true, ...(env.NS ? { demo: true } : {}), ...(approx ? { approx: true } : {}) }, null);
};
A["discard"] = async (env, b, req) => {           // the person changed their mind
  const { id: uid } = await who(env, req, "u");
  const aid = KEY(b.id), P = await fb(env, `pending/${aid}`);
  if (P && P.uid === uid) await fbMulti(env, { [`pending/${aid}`]: null, [`photos/p_${aid}`]: null, ...(P.dup ? { [`reviews/${aid}/status`]: "withdrawn" } : {}) });
  return {};
};
// optional: a photo of the cleared spot, taken from the same place (supporting evidence, never required)
const CLEARED_PROMPT = `Two photos from a beach clean-up app. Photo 1 = litter on the beach. Photo 2 = said to be the same spot after the litter was picked up.
Answer ONLY with JSON: {"same_place":"yes|no|unsure","litter_gone":"yes|no|unsure","reason":"max 12 words"}. Light, waves, people and the camera angle may differ. If you are not sure, say unsure.`;
A["collect.cleared"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u"), cid = KEY(b.cid), c = await fb(env, `collects/${cid}`);
  if (!c || c.uid !== uid) throw bad("nocollect"); if (c.status !== "open") throw bad("done"); if (!photoOk(b.photo)) throw bad("photo");
  const before = await fb(env, `photos/c_${cid}_before`), P = await readPhoto(b.photo), Q = await readPhoto(before), v = await vision(env, CLEARED_PROMPT, [before, P.photo]), scene = sceneCompare(Q.im, P.im);
  const yn = x => ["yes", "no"].includes(x) ? x : "unsure", cleared = { scene, samePlace: v ? yn(v.same_place) : "unsure", gone: v ? yn(v.litter_gone) : "unsure", time: Date.now(), ...(P.sha === Q.sha ? { samePhoto: true } : {}) };
  if (cleared.samePhoto) throw bad("reused");
  await fbMulti(env, { [`collects/${cid}/cleared`]: cleared, [`photos/c_${cid}_cleared`]: P.photo });
  return { cleared };
};

// bins near the person, saved on the phone so the nearest bin can be found even without internet
A["u.binPhoto"] = async (env, b, req) => {               // photo of a bin, so the visitor knows what to look for
  await who(env, req, "u");
  const id = String(b.id || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40); if (!id) throw bad("nophoto");
  const p = await fb(env, `photos/bin_${id}`); return { photo: typeof p === "string" ? p : null };
};
// TRIAL DISCOUNT (the poster): 50 points = 50% off a drink at the shop with the poster. Always offered, no shop account needed.
// Turn it off with the Cloudflare variable TRIAL_OFFER = off.
const TRIAL_ID = "trial50";
const trialOffer = env => String(env.TRIAL_OFFER || "on").toLowerCase() === "off" ? null
  : { title: "50% off a drink", shop: "The shop with the Save My Beach poster", cost: 50, cat: "drink", level: "bronze", trial: true };
async function allOffers(env) { const O = await fb(env, "offers") || {}; const t = trialOffer(env); return t ? { [TRIAL_ID]: t, ...O } : O; }
async function unlockedOffers(env, before, after) {      // discounts the person can now afford (and couldn't before)
  const O = await allOffers(env);
  return Object.entries(O).map(([id, o]) => ({ id, ...o })).filter(o => o.cost > before && o.cost <= after).sort((a, c) => c.cost - a.cost).slice(0, 3);
}
A["u.bins"] = async (env, b, req) => {
  await who(env, req, "u");
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180); if (lat == null || lng == null) throw bad("location");
  const all = Object.entries(await fb(env, "bins") || {}).filter(([, x]) => binOpen(x));
  const near = all.map(([id, x]) => ({ id, name: x.name, lat: x.lat, lng: x.lng, d: distM(lat, lng, x.lat, x.lng) })).filter(x => x.d < 15000).sort((a, b) => a.d - b.d).slice(0, 300);
  return { bins: near.map(({ id, name, lat, lng }) => ({ id, name, lat, lng })), at: Date.now() };
};
// at the bin: photo of the trash going in -> every check runs here on the server -> points, or a person decides
A["collect.finish"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u"), DU = uid === "udemo", cid = KEY(b.cid);
  if (!photoOk(b.photo)) throw bad("photo");
  // only ONE request may finish a clean-up, even if the phone sends it three times at once
  const lock = await txn(env, `collects/${cid}`, c => !c || c.uid !== uid ? undefined : c.status === "open" || (c.status === "checking" && Date.now() - (c.lockAt || 0) > 120e3) ? { ...c, status: "checking", lockAt: Date.now() } : undefined);
  if (!lock.ok) { if (!lock.value || lock.value.uid !== uid) throw bad("nocollect"); throw bad(lock.value.status === "expired" ? "late" : "done"); }
  const c = lock.before; let closed = false;
  const close = async (status, verif, extra = {}) => { closed = true; await fbMulti(env, Object.fromEntries(Object.entries({ status, verif, lockAt: null, ...extra }).map(([k, v]) => [`collects/${cid}/${k}`, v]))); };
  try {
    // dropped at the bin while offline -> the drop time is when the photo was taken (between the pickup and now)
    const dropAt = b.queued ? Math.min(Date.now(), Math.max(c.time, num(b.dropAt, 1.5e12, 4e12) || Date.now())) : Date.now();
    if (dropAt > collectUntil(c.time)) { await close("expired", "expired"); throw bad("late"); }
    const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180), acc = num(b.acc, 0, 100000) || 0, manual = !!b.manual, flags = [...(c.flags || [])];
    const B0 = await fb(env, "bins") || {}, qrBin = b.qr ? await binFromQr(env, b.qr) : null; if (b.qr && (!qrBin || !B0[qrBin])) throw bad("badqr");
    if (lat == null && !DU && !qrBin && !manual) throw bad("location");
    let bins = lat == null ? [] : Object.entries(B0).filter(([, x]) => x && x.lat != null).map(([id, x]) => [id, distM(lat, lng, x.lat, x.lng)]).sort((x, y) => x[1] - y[1]);
    if (qrBin) bins = [[qrBin, lat == null ? 0 : distM(lat, lng, B0[qrBin].lat, B0[qrBin].lng)]];
    if (DU && !bins.length) bins = [["demo", 0]];
    // Weak GPS is not the visitor's fault: the bin's signed sticker helps, or a person checks it ("manual")
    const reach = BIN_RADIUS_M + Math.min(acc, 40), farQr = qrBin && lat != null && bins[0][1] > 150 + Math.min(acc, 500);
    if (!DU && !manual) { if (acc > MAX_GPS_ERR && !qrBin) throw bad("gpsweak"); if (!bins.length || farQr || (!qrBin && bins[0][1] > reach)) throw bad("farbin"); }
    if (manual && (lat == null || acc > MAX_GPS_ERR || !bins.length || bins[0][1] > reach)) flags.push("location_not_verified");
    if (!qrBin && c.best) { const i = bins.findIndex(([id, d]) => id === c.best && d <= reach); if (i > 0) bins.unshift(bins.splice(i, 1)[0]); }   // two bins side by side: GPS cannot tell them apart, so the visitor gets the benefit
    if (!bins.length) bins = [["unknown", null]];
    const bonus = c.best && bins[0][0] === c.best && !flags.includes("location_not_verified") ? BIN_BONUS : 0;
    // travel check: nobody walks or drives faster than 130 km/h from the pickup spot to the bin
    const travel = !DU && c.lat != null && lat != null ? distM(c.lat, c.lng, lat, lng) : 0, mins = Math.max(0.5, (dropAt - c.time) / 60000), kmh = Math.round(travel / 1000 / (mins / 60));
    if (travel > 2000 && kmh > MAX_KMH) flags.push("impossible_travel");
    const takenAt = num(b.takenAt, 1.5e12, 4e12);               // the bin photo must be new (the phone's date can be wrong, so this only asks for a new photo)
    if (!DU && takenAt && (takenAt < c.time - 120e3 || dropAt - takenAt > 15 * 60e3)) throw bad("oldphoto");
    const bkey = `daily/${day()}/${uid}/bins/${KEY(bins[0][0])}`, binUses = (await fb(env, bkey)) || 0;
    if (binUses >= BIN_DAY_LIMIT && !DU) throw bad("binlimit");
    const hash = DU ? "" : HASH(b.hash), P = await readPhoto(b.photo), beforeUrl = await fb(env, `photos/c_${cid}_before`), Q = beforeUrl ? await readPhoto(beforeUrl) : null;
    if (Q && !DU && (P.sha === Q.sha || (hash && hash === c.hash) || (P.im && Q.im && thumbMatch(variantsOf(P.im), fingerprint(Q.im).t) >= 0.97))) throw bad("reused");   // the bin photo is just the first photo again
    const dup = DU ? null : await findDuplicate(env, P, hash, [cid]); if (dup) flags.push("duplicate_photo");
    // unusual patterns never punish anyone: they only send the clean-up to a person
    const u = await fb(env, `users/${uid}`) || {}, recent = Object.values(u.recent || {}).filter(x => x && Date.now() - x.t < 600e3), last = Object.values(u.recent || {}).sort((x, y) => y.t - x.t)[0];
    if (!DU && recent.length >= 4) flags.push("many_in_ten_minutes");
    if (!DU && last && last.la != null && lat != null) { const d = distM(last.la, last.ln, lat, lng), h = Math.max(1 / 60, (Date.now() - last.t) / 3600e3); if (d > 3000 && d / 1000 / h > MAX_KMH) flags.push("impossible_travel"); }

    // sim = how alike the two photos look to our trained model (computed on the phone, 0..1); measured on real photos: same scene 0.64-0.89, unrelated about 0.45
    const sim = num(b.sim, -1, 1), trainedBin = () => {
      const lbl = str(b.label, 20), conf = num(b.conf, 0, 1) || 0;
      if (["clean_beach", "not_beach"].includes(lbl) && conf >= 0.8) return { inBin: false, sameTrash: false, reason: "Our trained model could not see any trash in the bin photo." };
      if (sim != null && sim < 0.25) return { inBin: true, sameTrash: false, reason: "The trash in the bin looks different from the trash you picked up." };
      if (lbl === "plastic_waste" && conf >= 0.5 && (sim == null || sim >= 0.70)) return { inBin: true, sameTrash: true, countInBin: c.count || 1 };
      return null;                                                    // not sure -> Groq compares the two photos (or a person)
    };
    let m = aiMode(env) === "groq" ? null : trainedBin(), by = m ? "phone-model" : "";
    if ((!m || (m.sameTrash === false && !trainedOnly(env))) && !trainedOnly(env) && beforeUrl) { const g = await vision(env, MATCH_PROMPT, [beforeUrl, P.photo]); if (g) { m = g; by = "vision-ai"; } }
    if (by === "phone-model" && aiMode(env) === "groq") m = null;
    const up = { [`photos/c_${cid}_after`]: P.photo, [bkey]: plus(1), ...saveFingerprint({ ...P, fp: null }, uid, cid, hash) };
    const proof = { bin: bins[0][0], ...(bonus ? { bonus } : {}), endTime: dropAt, flags: [...new Set(flags)], check: { binDist: bins[0][1] == null ? null : Math.round(bins[0][1]), acc: Math.round(acc), travel: Math.round(travel), kmh, sim: sim == null ? null : Math.round(sim * 100) / 100, label: str(b.label, 20), conf: num(b.conf, 0, 1) || 0, qr: !!qrBin, by, inBin: m ? !!m.inBin : null, sameTrash: m ? !!m.sameTrash : null } };
    const n = Math.max(1, Math.min(c.count || 1, Math.round(Number(m && m.countInBin)) || (c.countBy === "person" ? 2 : c.count || 1)));   // a number only the person gave is not paid in full without a check
    await fbMulti(env, up);
    if (m && (!m.inBin || !m.sameTrash) && !manual) {
      const reason = str(m.reason, 120) || (!m.inBin ? "We could not see the trash in the bin." : "This does not look like the same trash.");
      await close("rejected", "rejected", { ...proof, reason }); return { result: "rejected", decision: "insufficient_evidence", collectId: cid, canAppeal: true, reason };
    }
    if (B0[bins[0][0]]) await fb(env, `bins/${bins[0][0]}/added`, "PUT", plus(litresOf(c.items, n)));      // this bin is now a little fuller
    if (!m || proof.flags.length || (m && (!m.inBin || !m.sameTrash))) {          // no AI answer, or something unusual -> a person checks, points wait
      await close("held", "pending", proof);
      return { result: "held", decision: proof.flags.includes("duplicate_photo") ? "suspected_duplicate" : "pending_review", collectId: cid, why: proof.flags[0] || "no_ai_answer", points: collectPoints(n) + bonus };
    }
    const paid = await ledger(env, uid, "clean_" + cid, collectPoints(n) + bonus, `Cleaned ${n} item${n > 1 ? "s" : ""}${bonus ? ", best bin" : ""}`, { cap: DU ? 0 : DAILY_POINTS_CAP, trash: n, extra: { cid },
      also: x => { const k = Object.entries({ ...(x.recent || {}), [cid]: { t: Date.now(), ...(lat != null ? { la: +lat.toFixed(2), ln: +lng.toFixed(2) } : {}) } }).sort((p, q) => q[1].t - p[1].t).slice(0, 5); x.recent = Object.fromEntries(k); } });   // only the last five, rounded to about 1 km
    await close("done", "auto", { ...proof, points: paid.paid, count: n });
    return { result: "done", decision: "accepted", points: paid.paid, bonus, total: paid.points, trash: paid.trash, items: n, capped: !!paid.capped, unlocked: await unlockedOffers(env, paid.points - paid.paid, paid.points), qr: !!qrBin,
      verified: "automatic", note: "The photos and the place match. A photo cannot prove everything, so staff may still spot-check." };
  } catch (e) { if (!closed) await fbMulti(env, { [`collects/${cid}/status`]: "open", [`collects/${cid}/lockAt`]: null }).catch(() => {}); throw e; }
};
A["collect.appeal"] = async (env, b, req) => {                  // "I think this is wrong": a person looks at it
  const { id: uid } = await who(env, req, "u"), cid = KEY(b.cid);
  const t = await txn(env, `collects/${cid}`, c => c && c.uid === uid && c.status === "rejected" && !c.reviewedBy && !c.appeal ? { ...c, status: "held", verif: "pending", appeal: { time: Date.now(), note: str(b.note, 200) } } : undefined);
  if (!t.ok) throw bad("done"); return {};
};
A["collect.cancel"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  await txn(env, `collects/${KEY(b.cid)}`, c => c && c.uid === uid && c.status === "open" ? { ...c, status: "cancelled", verif: "cancelled" } : undefined); return {};
};

// ================= VOUCHERS =================
// camp/{offer} counts what was given out and used. A voucher is: reserve a place in the campaign -> make a unique code -> take the points -> switch the code on.
const campOf = o => ({ stock: num(o.stock, 1, 1e6), budget: num(o.budget, 0, 1e7), value: num(o.value, 0, 1e5) });
async function reserve(env, oid, o) {
  const L = campOf(o); let why = "";
  const t = await txn(env, `camp/${oid}`, c0 => { const c = c0 || { issued: 0, back: 0, used: 0 }, live = (c.issued || 0) - (c.back || 0);
    if (o.paused) { why = "paused"; return undefined; } if (L.stock && live + 1 > L.stock) { why = "soldout"; return undefined; } if (L.budget != null && L.value && (live + 1) * L.value > L.budget) { why = "budget"; return undefined; }
    return { ...c, issued: (c.issued || 0) + 1 }; });
  if (!t.ok) throw bad(why || "soldout");
}
const giveBack = (env, oid) => fb(env, `camp/${oid}/back`, "PUT", plus(1));
async function issueVoucher(env, uid, oid, o, extra = {}) {
  const need = LEVELS.find(l => l.id === (o.level || "bronze")) || LEVELS[0], t = Date.now(), until = t + (num(o.days, 1, 365) || 30) * 864e5;
  await reserve(env, oid, o);
  let code = ""; const rec = { uid, offer: oid, shop: o.shop, title: o.title, time: t, until, used: false, state: "reserved", cost: o.cost, value: campOf(o).value ?? null, ...(o.sid ? { sid: o.sid } : {}), ...(extra.order ? { order: extra.order } : {}) };
  for (let i = 0; i < 8 && !code; i++) { const c = code8(); if ((await txn(env, `redeemed/${c}`, x => x ? undefined : rec)).ok) code = c; }
  if (!code) { await giveBack(env, oid); throw new ApiError(503, "busy"); }
  const v = { code, shop: o.shop, title: o.title, time: t, until, cost: o.cost, offer: oid };
  try {
    const bal = await ledger(env, uid, "buy_" + code, -o.cost, extra.why || `Discount: ${o.title} at ${o.shop}`, { need: need.min, also: u => { u.codes = { ...(u.codes || {}), [code]: v }; if (extra.order) u.orders = { ...(u.orders || {}), [extra.order]: t }; } });
    await fb(env, `redeemed/${code}/state`, "PUT", "active").catch(() => {});   // the points are already taken: the code stays good even if this write fails
    return { ...v, points: bal.points };
  } catch (e) { await fb(env, `redeemed/${code}`, "DELETE").catch(() => {}); await giveBack(env, oid).catch(() => {}); throw e; }
}
async function voidVoucher(env, code, state, why) {                   // cancelled or expired before use: the points come back, once
  const t = await txn(env, `redeemed/${code}`, r => r && !r.used && !["cancelled", "expired"].includes(r.state) ? { ...r, state, endedAt: Date.now() } : undefined);
  if (!t.ok) return null; const r = t.value, p = num(r.cost, 1, 1e6);
  if (p) await ledger(env, r.uid, "back_" + code, p, why, { extra: { refund: true } });
  if (r.offer) await giveBack(env, KEY(r.offer)); return r;
}
async function myVouchers(env, uid, u) {
  const mine = Object.values((u && u.codes) || {}).filter(c => c && c.code).sort((a, b) => b.time - a.time).slice(0, 10); let changed = false;
  const list = await Promise.all(mine.map(async c => { const r = await fb(env, `redeemed/${c.code}`); let state = !r ? "active" : r.used ? "used" : ["cancelled", "expired"].includes(r.state) ? r.state : "active";
    if (state === "active" && c.until < Date.now() && r) { if (r.cost) { await voidVoucher(env, c.code, "expired", `Expired voucher, points returned: ${c.title}`); changed = true; } state = "expired"; }
    return { ...c, state, usedAt: r && r.used ? r.used : null, order: (r && r.order) || "" }; }));
  return { list, changed };
}
A["reward.redeem"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u"), oid = KEY(b.offer), isTrial = oid === TRIAL_ID, o = isTrial ? await trialFull(env) : await fb(env, `offers/${oid}`);
  if (!o) throw bad("nooffer");
  if (uid === "udemo" && !isTrial && !demoShopOk(o)) throw new ApiError(403, "demouser");
  return issueVoucher(env, uid, oid, o);
};
A["voucher.cancel"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u"), code = VCODE(b.code), r = code && await fb(env, `redeemed/${code}`);
  if (!r || r.uid !== uid) throw bad("nocode"); if (r.order) throw bad("bad"); if (!r.cost) throw bad("toolate");
  if (!await voidVoucher(env, code, "cancelled", `Voucher cancelled, points returned: ${r.title || ""}`)) throw bad("usedcode"); return {};
};
const VCODE = v => { const c = String(v || "").toUpperCase().replace(/^SMBV:/, "").replace(/[^A-Z0-9]/g, ""); return c.length >= 6 && c.length <= 8 ? c : ""; };
const code8 = () => (code6() + code6()).slice(0, 8);
async function trialFull(env) { const t = trialOffer(env); if (!t) return null; const p = await fb(env, "settings/trial") || {}; return { ...t, ...(p.sid ? { sid: p.sid, shop: p.shop || t.shop } : {}), ...(p.stock ? { stock: p.stock } : {}), ...(p.budget ? { budget: p.budget } : {}), ...(p.value ? { value: p.value } : {}) }; }

// ================= ACCOUNTS =================
// Visitors: an optional username + password, so points, vouchers and reports come back on any phone.
// Guards: their own account (name, username, password). To register they need the beach pass code (GUARD_CODE, or ADMIN_CODE).
// No email or phone number is ever asked for. Passwords are stored only as PBKDF2 hashes.
const UNAME = s => String(s || "").trim().toLowerCase();
const okName = u => /^[a-z0-9_.]{3,20}$/.test(u);
const DEMO_USER = { user: "demo", pass: "demo2026" };     // demo visitor account: can try everything, cannot use real vouchers
A["u.signup"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");           // keeps everything already earned on this phone
  const user = UNAME(b.user), pass = String(b.pass || "");
  if (!okName(user) || user === DEMO_USER.user) throw bad("uname");
  if (pass.length < 6 || pass.length > 64) throw bad("upass");
  if (await fb(env, `accounts/${user}`)) throw bad("taken");
  const u = await fb(env, `users/${uid}`) || {};
  if (u.account) throw bad("hasacc");
  await fbMulti(env, { [`accounts/${user}`]: { uid, hash: await makeHash(pass), since: Date.now() }, [`users/${uid}/account`]: user });
  return { user, token: await makeToken(env, "u", uid, 3650) };
};
A["u.signin"] = async (env, b) => {
  const user = UNAME(b.user), pass = String(b.pass || "");
  if (String(env.VISITOR_DEMO || "off") === "on" && user === DEMO_USER.user && pass === DEMO_USER.pass) {   // demo visitor: OFF unless VISITOR_DEMO = on
    const d = await fb(env, "users/udemo");
    if (!d) await fb(env, "users/udemo", "PUT", { points: 1000, earned: 1000, since: Date.now(), account: "demo", demo: true });
    else if ((d.points || 0) < 600) await fbMulti(env, { "users/udemo/points": 1000, "users/udemo/earned": Math.max(d.earned || 0, 1000) });   // top up so anyone can try a voucher
    return { user: "demo", demo: true, token: await makeToken(env, "u", "udemo", 7) };
  }
  const l = await getLock(env, "acc_" + KEY(user));
  const a = okName(user) ? await fb(env, `accounts/${user}`) : null;
  if (!a || !await checkHash(a.hash, pass)) { await failed(env, "acc_" + KEY(user), l); throw new ApiError(403, "login"); }
  return { user, token: await makeToken(env, "u", a.uid, 3650) };
};

A["g.signup"] = async (env, b) => {
  const code = env.GUARD_CODE || env.ADMIN_CODE, l = await getLock(env, "gsignup");
  if (!code || code === demoCode(env) || !safeEq(String(b.code || ""), code)) { await failed(env, "gsignup", l); throw new ApiError(403, "passcode"); }
  const user = UNAME(b.user), pass = String(b.pass || ""), name = str(b.name, 40);
  if (!name) throw bad("name");
  if (!okName(user)) throw bad("uname");
  if (pass.length < 6 || pass.length > 64) throw bad("upass");
  if (await fb(env, `guardNames/${user}`)) throw bad("taken");
  const gid = "G" + hex(crypto.getRandomValues(new Uint8Array(4)));
  await fbMulti(env, { [`guards/${gid}`]: { name, user, pin: await makeHash(pass), active: true, onDuty: true, ver: 1, added: Date.now(), seen: Date.now() },
                       [`guardNames/${user}`]: gid });
  return { gid, name, token: await makeToken(env, "g", gid, 30, { v: 1 }) };
};
A["g.signin"] = async (env, b) => {
  const user = UNAME(b.user), l = await getLock(env, "gs_" + KEY(user));
  const gid = okName(user) ? await fb(env, `guardNames/${user}`) : null;
  const g = gid ? await fb(env, `guards/${gid}`) : null;
  if (!g || !g.active || !await checkHash(g.pin, String(b.pass || ""))) { await failed(env, "gs_" + KEY(user), l); throw new ApiError(403, "login"); }
  await fbMulti(env, { [`guards/${gid}/onDuty`]: true, [`guards/${gid}/seen`]: Date.now() });
  return { gid, name: g.name, token: await makeToken(env, "g", gid, 30, { v: g.ver }) };
};

// ================= MUNICIPALITY DASHBOARD (municipality.html) =================
// Municipality staff see the big picture per beach: high-level alerts with their location, and visitor clean-ups as
// totals only (never who, never where). Accounts: m.signup needs MUNI_CODE (Cloudflare secret; ADMIN_CODE works if unset).
// Demo login (on until MUNI_DEMO = off): user "municipality-demo", password "mamzar2026".
const MUNI_BEACHES = [                                   // for now only Al Mamzar; add more beaches here later
  { id: "almamzar", name: "Al Mamzar Beach", nameAr: "شاطئ الممزر", lat: 25.3095, lng: 55.3465, r: 2500 },
];
const MUNI_DEMO = { user: "municipality-demo", pass: "mamzar2026" };
const muniDemoOn = env => String(env.MUNI_DEMO || "on").toLowerCase() !== "off";
const litresOf = (items, n) => {                         // rough size of the collected trash, for planning collection
  const t = String(items || "").toLowerCase(), per = /bag/.test(t) ? 1.0 : /bottle/.test(t) ? 0.6 : /can\b|cans/.test(t) ? 0.4 : /cup/.test(t) ? 0.35 : 0.5;
  return Math.max(1, n || 1) * per;
};
A["m.signup"] = async (env, b) => {
  const code = env.MUNI_CODE || env.ADMIN_CODE, l = await getLock(env, "msignup");
  if (!code || !safeEq(String(b.code || ""), code)) { await failed(env, "msignup", l); throw new ApiError(403, "passcode"); }
  const user = UNAME(b.user), pass = String(b.pass || ""), name = str(b.name, 50);
  if (!name) throw bad("name");
  if (!okName(user) || user === MUNI_DEMO.user) throw bad("uname");
  if (pass.length < 8 || pass.length > 64) throw bad("upass");
  if (await fb(env, `muniUsers/${user}`)) throw bad("taken");
  await fb(env, `muniUsers/${user}`, "PUT", { name, hash: await makeHash(pass), added: Date.now() });
  return { name, token: await makeToken(env, "m", user, 7) };
};
A["m.signin"] = async (env, b) => {
  const user = UNAME(b.user), pass = String(b.pass || "");
  if (user === MUNI_DEMO.user && pass === MUNI_DEMO.pass && muniDemoOn(env)) return { name: "Demo officer", demo: true, token: await makeToken(env, "m", "demo", 1) };
  const l = await getLock(env, "ms_" + KEY(user));
  const m = okName(user) ? await fb(env, `muniUsers/${user}`) : null;
  if (!m || !await checkHash(m.hash, pass)) { await failed(env, "ms_" + KEY(user), l); throw new ApiError(403, "login"); }
  return { name: m.name, token: await makeToken(env, "m", user, 7) };
};
A["m.overview"] = async (env, b, req) => {
  const me = await who(env, req, "m");
  const [R, C, B] = await Promise.all([fb(env, "reports", "GET", undefined, '&orderBy="time"&limitToLast=500'),
    fb(env, "collects", "GET", undefined, '&orderBy="time"&limitToLast=1000'), fb(env, "bins")]);
  const beachOf = (lat, lng) => lat == null ? null : MUNI_BEACHES.find(x => distM(lat, lng, x.lat, x.lng) <= x.r) || null;
  const now = Date.now(), dayKey = t => new Date(t + 4 * 36e5).toISOString().slice(0, 10);
  const days = Array.from({ length: 14 }, (_, i) => dayKey(now - (13 - i) * 864e5));
  const out = MUNI_BEACHES.map(x => ({ id: x.id, name: x.name, nameAr: x.nameAr, lat: x.lat, lng: x.lng, cleanups: 0, items: 0, litres: 0,
    alertsOpen: 0, urgentOpen: 0, solved: 0, solveMins: [], bins: 0, binsFull: 0, perDay: Object.fromEntries(days.map(d => [d, 0])) }));
  const byId = Object.fromEntries(out.map(x => [x.id, x]));
  for (const c of Object.values(C || {})) {                          // clean-ups: counted per beach, never located
    if (!c || c.status !== "done") continue;
    const bch = beachOf(c.lat, c.lng); if (!bch) continue;
    const o = byId[bch.id], n = Math.max(1, c.count || 1);
    o.cleanups++; o.items += n; o.litres += litresOf(c.items, n);
    const d = dayKey(c.endTime || c.time); if (d in o.perDay) o.perDay[d]++;
  }
  for (const bn of Object.values(B || {})) { const bch = bn && beachOf(bn.lat, bn.lng); if (bch) { byId[bch.id].bins++; if (bn.state === "full" || (fillOf(bn) ?? 0) >= BIN_FULL) byId[bch.id].binsFull++; } }
  const alerts = [];
  for (const [id, r] of Object.entries(R || {})) {                   // high-level alerts, with where they are
    if (!r || !["urgent", "high"].includes(r.level) || ["rejected", "merged", "removed"].includes(r.status)) continue;
    const bch = beachOf(r.lat, r.lng); if (!bch) continue;
    const o = byId[bch.id], solved = r.status === "done";
    if (solved) { o.solved++; if (r.doneAt) o.solveMins.push((r.doneAt - r.time) / 60000); }
    else { o.alertsOpen++; if (r.level === "urgent") o.urgentOpen++; }
    alerts.push({ id, beach: bch.id, level: r.level, title: str(r.title, 80), category: r.category || "", lat: r.lat, lng: r.lng, time: r.time,
      status: solved ? "solved" : r.acceptedAt ? "guard on the way" : r.escalated ? "no guard yet" : "sent to guard", doneAt: r.doneAt || null });
  }
  return { demo: me.id === "demo", updated: now, days, alerts: alerts.sort((a, b) => b.time - a.time).slice(0, 100),
    beaches: out.map(o => ({ ...o, litres: Math.round(o.litres * 10) / 10, kg: Math.round(o.items * 0.025 * 10) / 10, bags: Math.ceil(o.litres / 30 * 10) / 10,
      avgSolveMin: o.solveMins.length ? Math.round(o.solveMins.reduce((s, v) => s + v, 0) / o.solveMins.length) : null, solveMins: undefined,
      perDay: days.map(d => o.perDay[d]) })) };
};

// ----- guards (invite only) -----
A["g.join"] = async (env, b) => {
  const code = String(b.invite || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8);
  const pin = String(b.pin || "");
  if (!/^\d{4,8}$/.test(pin)) throw bad("pin");
  const l = await getLock(env, "inv_" + (code || "x"));
  const inv = await fb(env, `invites/${code}`);
  if (!inv || inv.exp < Date.now()) { await failed(env, "inv_" + (code || "x"), l); throw new ApiError(403, "invite"); }
  const g = await fb(env, `guards/${inv.gid}`);
  if (!g || !g.active) throw new ApiError(403, "invite");
  const ver = (g.ver || 0) + 1;
  await fbMulti(env, { [`guards/${inv.gid}/pin`]: await makeHash(pin), [`guards/${inv.gid}/ver`]: ver, [`invites/${code}`]: null });
  return { gid: inv.gid, name: g.name, token: await makeToken(env, "g", inv.gid, 30, { v: ver }) };
};
A["g.login"] = async (env, b) => {
  const gid = KEY(String(b.gid || "").toUpperCase());
  const l = await getLock(env, "g_" + gid);
  const g = await fb(env, `guards/${gid}`);
  if (!g || !g.active || !await checkHash(g.pin, String(b.pin || ""))) { await failed(env, "g_" + gid, l); throw new ApiError(403, "login"); }
  return { gid, name: g.name, token: await makeToken(env, "g", gid, 30, { v: g.ver }) };
};
A["g.duty"] = async (env, b, req) => {
  const { gid } = await guardOf(env, req);
  const up = { [`guards/${gid}/onDuty`]: !!b.on, [`guards/${gid}/seen`]: Date.now() };
  if (b.station) up[`guards/${gid}/station`] = str(b.station, 50);
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180);
  if (lat != null && lng != null) { up[`guards/${gid}/lat`] = lat; up[`guards/${gid}/lng`] = lng; }
  await fbMulti(env, up);
  return { onDuty: !!b.on };
};
A["g.alerts"] = async (env, b, req) => {                 // the guard app asks every 10 s while on duty
  const { gid, g } = await guardOf(env, req);
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180);
  const up = { [`guards/${gid}/seen`]: Date.now() };
  if (lat != null && lng != null) { up[`guards/${gid}/lat`] = lat; up[`guards/${gid}/lng`] = lng; }
  await fbMulti(env, up);
  await escalate(env);
  const R = await fb(env, "reports", "GET", undefined, '&orderBy="time"&limitToLast=100') || {};
  const mine = [], open = [];
  for (const [rid, r] of Object.entries(R)) {
    if (!r || r.level === "review") continue;
    if (r.guard === gid && (r.status === "new" || r.status === "accepted")) mine.push(publicReport(rid, r, lat, lng));

  }
  const doneToday = Object.values(R).filter(r => r && r.doneBy === gid && day(r.doneAt) === day()).length;
  return { name: g.name, station: g.station || "", onDuty: !!g.onDuty, mine: mine.sort((a, b) => (b.severity || 0) - (a.severity || 0) || a.time - b.time), open, doneToday };
};
A["g.photo"] = async (env, b, req) => {
  await guardOf(env, req);
  const rid = KEY(b.id);
  if (!await fb(env, `reports/${rid}`)) throw bad("noreport");
  return { photo: await fb(env, `photos/r_${rid}`) };
};
A["g.accept"] = async (env, b, req) => {
  const { gid } = await guardOf(env, req);
  const rid = KEY(b.id), r = await fb(env, `reports/${rid}`);
  if (!r || r.status !== "new") throw bad("taken");
  const t = await txn(env, `reports/${rid}`, x => x && x.status === "new" ? { ...x, status: "accepted", guard: gid, acceptedAt: Date.now(), ackAt: x.ackAt || Date.now(), log: { ...(x.log || {}), [pushKey()]: { by: "guard " + gid, what: "accepted", time: Date.now() } } } : undefined);
  if (!t.ok) throw bad("taken"); return {};
};
A["g.done"] = async (env, b, req) => {
  const { gid } = await guardOf(env, req);
  const rid = KEY(b.id), r = await fb(env, `reports/${rid}`);
  if (!r || r.status === "done") throw bad("done");
  if (r.guard !== gid) throw new ApiError(403, "notyours");
  const up = { [`reports/${rid}/status`]: "done", [`reports/${rid}/doneAt`]: Date.now(), [`reports/${rid}/doneBy`]: gid, [`reports/${rid}/note`]: str(b.note, 200) };
  if (photoOk(b.photo)) up[`photos/r_${rid}_after`] = b.photo;
  await fbMulti(env, up);
  const pts = r.category === "trapped_animal" ? 50 : 20;                     // thank the person who reported it
  if (r.uid && r.uid !== "deleted") await ledger(env, r.uid, "rep2_" + rid, pts, r.category === "trapped_animal" ? "Your report helped save an animal" : "Your report was cleaned up", { extra: { rid } });
  return {};
};

// ----- admin (municipality / your team) -----
async function adminOf(env, req) {          // the beach pass code (admin/demo) OR a guard's own account
  try { return { ...(await who(env, req, "a")), gid: null }; }
  catch (e) { const { gid, g } = await guardOf(env, req); return { id: gid, gid, g }; }
}
A["a.login"] = async (env, b) => {
  const l = await getLock(env, "admin");
  if (!env.ADMIN_CODE || !safeEq(String(b.code || ""), env.ADMIN_CODE)) { await failed(env, "admin", l); throw new ApiError(403, "login"); }
  return { token: await makeToken(env, "a", "admin", 1, { r: "admin" }) };
};
// ---------------- SIMPLE BEACH GUARD: one pass code, four jobs ----------------
// GUARD_CODE (Cloudflare secret) is the guard's pass code. If it is not set, ADMIN_CODE works.
// DEMO_CODE (optional secret, default "2026") opens a VIEW-ONLY demo account: it can see everything but change nothing.
// Set DEMO_CODE to "off" to turn the demo account off.
const demoCode = env => (env.DEMO_CODE || "2026") === "off" ? "" : (env.DEMO_CODE || "2026");
A["s.login"] = async (env, b) => {
  const l = await getLock(env, "sguard"), code = env.GUARD_CODE || env.ADMIN_CODE, given = String(b.code || "");
  const dc = demoCode(env);                                    // checked first: the demo code is public, so it stays view-only even if GUARD_CODE is the same
  if (dc && safeEq(given, dc)) return { token: await makeToken(env, "a", "demo", 1), demo: true };
  if (code && safeEq(given, code)) return { token: await makeToken(env, "a", "guardcode", 7) };   // the real guard: stays logged in 7 days. Not an admin.
  await failed(env, "sguard", l); throw new ApiError(403, "login");
};
// everything a demo account may NOT do (it can still read alerts, the map, photos, bins and discounts)
const DEMO_BLOCKED = new Set(["a.area", "a.aiTest", "a.override", "a.guardAdd", "a.guardInvite", "a.guardRemove", "a.binAdd", "a.binImportGov", "a.binClearGov", "a.binRemove",
  "a.offerAdd", "a.offerEdit", "a.offerRemove", "a.review", "a.collectReview", "a.binUpdate", "a.binQr", "a.beachAdd", "a.beachRemove", "s.step", "s.status", "a.reportDelete", "a.offerSave"]);   // demo can also use the discount assistant
// The demo code is printed in the app and the README, so anyone can use it. It therefore only shows things and changes nothing.
function isDemoToken(req) {
  try { const p = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").split(".")[0]; return JSON.parse(new TextDecoder().decode(fromB64u(p))).id === "demo"; } catch { return false; }
}
// the live map for the guard: every report, clean-up, bin and shop, with locations (photos are loaded one by one)
// BEACHES: a guard stands on a beach and saves it (name + GPS + size). Every report then shows which beach it is on.
A["a.beachAdd"] = async (env, b, req) => {
  await adminOf(env, req);
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180); if (lat == null || lng == null) throw bad("location");
  const name = str(b.name, 50); if (!name) throw bad("name");
  const km = num(b.km, 0.2, 10) ?? 1;
  const id = pushKey(); await fb(env, `beaches/${id}`, "PUT", { name, lat, lng, km, time: Date.now() });
  return { id };
};
A["a.beachRemove"] = async (env, b, req) => { await adminOf(env, req); await fb(env, `beaches/${KEY(b.id)}`, "DELETE"); return {}; };
const beachList = BB => Object.entries(BB || {}).filter(([, x]) => x && x.lat != null).map(([id, x]) => ({ id, name: x.name, lat: x.lat, lng: x.lng, km: x.km || 1 }));
function beachOf(list, lat, lng) {             // the nearest saved beach that contains this point
  if (lat == null) return "";
  let best = null; for (const x of list) { const d = distM(lat, lng, x.lat, x.lng); if (d <= x.km * 1000 && (!best || d < best.d)) best = { d, name: x.name }; }
  return best ? best.name : "";
}
A["s.map"] = async (env, b, req) => {
  await adminOf(env, req);
  const beaches = beachList(await fb(env, "beaches"));
  const [R, C, B, O, A0] = await Promise.all([fb(env, "reports", "GET", undefined, '&orderBy="time"&limitToLast=200'), fb(env, "collects", "GET", undefined, '&orderBy="time"&limitToLast=200'),
    fb(env, "bins"), fb(env, "offers"), fb(env, "settings/area")]);
  placeReports(R, A0);
  const reports = Object.entries(R || {}).map(([id, r]) => ({ ...publicReport(id, r), approx: !!r.approx, demo: !!r.demo, ead: r.ead || null, rejectReason: r.rejectReason || "", acc: r.acc || 0 }))
    .filter(r => ["urgent", "high"].includes(r.level)).sort((a, c) => c.time - a.time).map(r => ({ ...r, beach: beachOf(beaches, r.lat, r.lng) }));
  const collects = Object.entries(C || {}).filter(([, c]) => c).map(([id, c]) => ({ id, lat: c.lat ?? null, lng: c.lng ?? null, count: c.count || 0, items: c.items || "", status: c.status, points: c.points || 0,
    time: c.time, endTime: c.endTime || null, bin: c.bin || "" })).sort((a, c) => c.time - a.time);
  // bins: every bin the guard tagged + official bins near the beach (max 3,000, nearest first)
  const pts = reports.concat(collects).filter(x => x.lat != null);
  const ctr = A0 && A0.lat != null ? A0 : pts[0] || null;
  let bins = Object.entries(B || {}).map(([id, x]) => ({ id, name: x.name || "", lat: x.lat, lng: x.lng, src: x.src || "" })).filter(x => x.lat != null);
  if (ctr) bins = bins.map(x => ({ ...x, d: distM(ctr.lat, ctr.lng, x.lat, x.lng) })).filter(x => x.src !== "tadweer" || x.d < 25000).sort((a, c) => a.d - c.d).map(({ d, ...x }) => x);
  bins = bins.filter(x => x.src !== "tadweer").concat(bins.filter(x => x.src === "tadweer").slice(0, 3000));
  const shops = {};
  for (const [id, o] of Object.entries(O || {})) if (o && o.lat != null) (shops[o.shop] ||= { shop: o.shop, lat: o.lat, lng: o.lng, offers: [] }).offers.push({ id, title: o.title, cost: o.cost });
  return { reports, collects, bins, shops: Object.values(shops), area: A0 || null, beaches };
};
// dangerous reports for the guard: AI analysis, location, nearest bin as a landmark
A["s.alerts"] = async (env, b, req) => {
  const me = await adminOf(env, req);
  if (me.gid) {                                            // this guard is on duty here: used to send each alert to the NEAREST guard
    const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180), up = { [`guards/${me.gid}/seen`]: Date.now(), [`guards/${me.gid}/onDuty`]: b.off ? false : true };
    if (lat != null && lng != null) { up[`guards/${me.gid}/lat`] = lat; up[`guards/${me.gid}/lng`] = lng; }
    await fbMulti(env, up);
  }
  await escalate(env);                                     // nobody took an urgent alert in time -> the next nearest guard
  const G = await fb(env, "guards") || {}, sla = await getSla(env), contacts = Object.values(await fb(env, "settings/contacts") || {});
  const [R, B, A0, O, BB] = await Promise.all([fb(env, "reports", "GET", undefined, '&orderBy="time"&limitToLast=100'), fb(env, "bins"), fb(env, "settings/area"), fb(env, "offers"), fb(env, "beaches")]);
  placeReports(R, A0);
  const beaches = beachList(BB);
  const bins = Object.entries(B || {}).map(([id, x]) => ({ id, ...x }));
  const list = Object.entries(R || {}).map(([id, r]) => ({ id, ...r }))
    .filter(r => ["urgent", "high"].includes(r.level) && !["rejected", "merged", "removed"].includes(r.status))
    .map(r => {
      const nb = r.lat == null ? null : bins.map(x => ({ name: x.name, d: distM(r.lat, r.lng, x.lat, x.lng) })).sort((a, c) => a.d - c.d)[0];
      return { id: r.id, level: r.level, category: r.category, title: r.title, severity: r.severity, reasons: r.reasons || [], summary: r.summary || "",
               demo: !!r.demo, animal: r.animal || "", items: r.items || "", peopleRisk: !!r.peopleRisk, nearWater: !!r.nearWater, area: r.area || 0, bring: r.bring || "",
               lat: r.lat, lng: r.lng, approx: !!r.approx, acc: r.acc || 0, time: r.time, status: r.status, witnesses: r.witnesses || 1, src: r.src, conf: r.conf || 0,
               landmark: nb ? { name: nb.name, dist: Math.round(nb.d) } : null, ead: r.ead || null, note: r.note || "", beach: beachOf(beaches, r.lat, r.lng),
               guard: r.guard || "", guardName: r.guard && G[r.guard] ? G[r.guard].name : "", mine: !!(me.gid && r.guard === me.gid), assignedDist: r.assignedDist ?? null, escalated: !!r.escalated,
               ref: refOf(r.id), stage: stageOf(r), overdue: overdue(r, sla), waste: r.waste || "", risk: r.risk || r.severity || 3, noPhoto: !!r.noPhoto, doneAt: r.doneAt || null, reopens: r.reopens || 0, dup: !!r.dup, resolution: r.resolution || "" };
    }).sort((a, c) => (a.status === "done") - (c.status === "done") || (a.level === "urgent" ? 0 : 1) - (c.level === "urgent" ? 0 : 1) || c.time - a.time);
  const C0 = await fb(env, "collects", "GET", undefined, '&orderBy="time"&limitToLast=200');
  const onDuty = Object.values(G).filter(g => g && g.active && g.onDuty && Date.now() - (g.seen || 0) < 20 * 60000).length;
  return { alerts: list, beaches, beach: A0 || null, bins: bins.filter(x => x.src !== "tadweer").length, binsDue: bins.filter(x => x.src !== "tadweer" && (!x.levelAt || Date.now() - x.levelAt > BIN_CHECK_MS)).length, offers: Object.keys(O || {}).length,
           cleanups: Object.values(C0 || {}).filter(c => c && c.status === "done").length, guardsOnDuty: onDuty, me: me.gid ? { gid: me.gid, name: me.g.name } : null, contacts, checks: (await A["s.checks"](env, {}, req).then(x => x.reports.length + x.cleanups.length).catch(() => 0)), space: env.NS ? "demo" : "field" };
};
A["a.reportDelete"] = async (env, b, req) => {                // a guard removes a reported case (fake, duplicate, test or no longer needed)
  await adminOf(env, req);
  const rid = KEY(b.id), r = await fb(env, `reports/${rid}`); if (!r) throw bad("noreport");
  if (isDemoToken(req) && !r.demo) throw new ApiError(403, "demo");       // the demo guard can remove demo reports only
  const me = await adminOf(env, req);                          // the case is hidden, not erased: the history and who removed it stay
  await fbMulti(env, { ...casePatch(rid, { status: "removed", removedAt: Date.now(), ...logCase(nameOf(me), "removed", str(b.note, 200)) }) }); await audit(env, nameOf(me), "case.remove", rid);
  return {};
};
A["s.status"] = async (env, b, req) => {                      // on my way / solved / sent to the environment agency
  const me = await adminOf(env, req);
  const rid = KEY(b.id), r = await fb(env, `reports/${rid}`); if (!r) throw bad("noreport");
  if (isDemoToken(req) && !r.demo) throw new ApiError(403, "demo");      // the demo guard can work on demo reports only
  // the reporter earns points when a guard confirms the report: +10 when a guard is on the way, the rest when it is solved
  const paidOk = r.uid && (!r.demo || r.uid === "udemo");                // gallery demo photos from normal accounts earn nothing
  const total = r.category === "trapped_animal" ? 50 : 30;
  if (b.status === "ead") { await fb(env, `reports/${rid}/ead`, "PUT", { time: Date.now(), how: str(b.how, 20) || "call" }); return {}; }
  const payee = paidOk && r.uid !== "deleted", by = nameOf(me);
  if (b.status === "accepted") {
    const t = await txn(env, `reports/${rid}`, x => x && x.status === "new" ? { ...x, status: "accepted", level: x.level === "review" ? "high" : x.level, acceptedAt: Date.now(), ackAt: x.ackAt || Date.now(), paid1: !!payee || null, ...(me.gid ? { guard: me.gid } : {}), log: { ...(x.log || {}), [pushKey()]: { by, what: "accepted", time: Date.now() } } } : undefined);
    if (!t.ok) throw bad("done");
    const p = payee && !r.paid1 ? (await ledger(env, r.uid, "rep1_" + rid, 10, "A beach guard is on the way to your report", { extra: { rid } })).paid : 0;
    return { points: p };
  }
  if (b.status === "done") {
    const up0 = photoOk(b.photo) ? (await readPhoto(b.photo)).photo : null;
    const t = await txn(env, `reports/${rid}`, x => x && ["new", "accepted"].includes(x.status) ? { ...x, status: "done", doneAt: Date.now(), ackAt: x.ackAt || Date.now(), resolution: str(b.note, 200) || null, ...(up0 ? { afterPhoto: true } : {}), ...(me.gid ? { doneBy: me.gid } : {}), log: { ...(x.log || {}), [pushKey()]: { by, what: "done", time: Date.now(), ...(b.note ? { note: str(b.note, 200) } : {}) } } } : undefined);
    if (!t.ok) throw bad("done");
    if (up0) await fb(env, `photos/r_${rid}_after`, "PUT", up0);
    const pts = payee && !r.paid2 ? total - (r.paid1 || t.before.paid1 ? 10 : 0) : 0;      // a reopened case is never paid twice
    if (pts > 0) { await fb(env, `reports/${rid}/paid2`, "PUT", true); const L = await ledger(env, r.uid, "rep2_" + rid, pts, r.category === "trapped_animal" ? "Your report helped save an animal" : "Your report was solved by the beach guard", { extra: { rid } }); return { points: L.already ? 0 : L.paid }; }
    return { points: 0 };
  }
  throw bad("status");
};
A["a.dash"] = async (env, b, req) => {
  await adminOf(env, req);
  await escalate(env);
  const [R, G, B, O, C, inv] = await Promise.all([fb(env, "reports", "GET", undefined, '&orderBy="time"&limitToLast=200'), fb(env, "guards"), fb(env, "bins"), fb(env, "offers"),
    fb(env, "collects", "GET", undefined, '&orderBy="time"&limitToLast=200'), fb(env, "invites")]);
  const reports = Object.entries(R || {}).map(([id, r]) => ({ ...publicReport(id, r), src: r.src, label: r.label, conf: r.conf, acceptedAt: r.acceptedAt || null, doneAt: r.doneAt || null,
    assignedDist: r.assignedDist ?? null, note: r.note || "", rejectReason: r.rejectReason || "", mergedInto: r.mergedInto || "" }));
  const area = await fb(env, "settings/area");
  const done = reports.filter(r => r.doneAt && r.acceptedAt);
  const collects = Object.entries(C || {}).map(([id, c]) => ({ id, count: c.count, items: c.items, status: c.status, points: c.points || 0, time: c.time, reason: c.reason || "", check: c.check || null, endTime: c.endTime || null }));
  const invites = {}; for (const [code, i] of Object.entries(inv || {})) if (i && i.exp > Date.now()) invites[i.gid] = code;
  return {
    reports: reports.sort((a, b) => b.time - a.time),
    collects: collects.sort((a, b) => b.time - a.time),
    guards: Object.entries(G || {}).filter(([, g]) => g && g.active).map(([id, g]) => ({ id, name: g.name, team: g.team, zone: g.zone, station: g.station || "", lat: g.lat ?? null, lng: g.lng ?? null, onDuty: !!g.onDuty && Date.now() - (g.seen || 0) < 20 * 60000, joined: !!g.pin, invite: invites[id] || "" })),
    bins: Object.entries(B || {}).map(([id, x]) => noQr({ id, ...x, fill: fillOf(x), due: !x.levelAt || Date.now() - x.levelAt > BIN_CHECK_MS })),
    offers: Object.entries(O || {}).map(([id, o]) => ({ id, ...o })),
    area: area || null,
    stats: {
      autoRejected: reports.filter(r => r.status === "rejected" && r.rejectReason).length, merged: reports.filter(r => r.status === "merged").length,
      reports: reports.length, urgent: reports.filter(r => r.level === "urgent").length, solved: reports.filter(r => r.status === "done").length,
      avgAcceptMin: done.length ? Math.round(done.reduce((s, r) => s + (r.acceptedAt - r.time), 0) / done.length / 6000) / 10 : null,
      avgSolveMin: done.length ? Math.round(done.reduce((s, r) => s + (r.doneAt - r.time), 0) / done.length / 6000) / 10 : null,
      cleanups: collects.filter(c => c.status === "done").length, itemsCleaned: collects.filter(c => c.status === "done").reduce((s, c) => s + (c.count || 0), 0),
    },
  };
};
A["a.area"] = async (env, b, req) => {                  // the patrolled area (centre + radius); outside it the agent rejects
  await adminOf(env, req);
  if (b.clear) { await fb(env, "settings/area", "DELETE"); return {}; }
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180), km = num(b.km, 0.2, 300);
  if (lat == null || lng == null || km == null) throw bad("area");
  await fb(env, "settings/area", "PUT", { lat, lng, km }); return {};
};
A["a.aiTest"] = async (env, b, req) => {                // is Groq working? (a tiny 1-pixel test)
  await adminOf(env, req);
  const px = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=";
  const out = await vision(env, 'Answer ONLY with JSON {"ok":true}', [px]);
  return { working: !!out, note: visionNote, model: env.VISION_MODEL || DEFAULT_VISION, verifyModel: env.VERIFY_MODEL || env.VISION_MODEL || DEFAULT_VISION };
};
A["a.override"] = async (env, b, req) => {              // a person disagrees with the agent: send it to a guard after all
  await adminOf(env, req);
  const rid = KEY(b.id), r = await fb(env, `reports/${rid}`); if (!r) throw bad("noreport");
  if (!["rejected", "merged", "removed"].includes(r.status)) throw bad("notrejected");
  await fbMulti(env, { [`reports/${rid}/status`]: "new", [`reports/${rid}/overriddenAt`]: Date.now() });
  await assign(env, rid, { ...r, status: "new" });
  return {};
};
A["a.photo"] = async (env, b, req) => {
  await adminOf(env, req);
  const k = String(b.key || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 60);
  if (!/^(r|c|bin)_[A-Za-z0-9_-]+?(_before|_after|_cleared)?$/.test(k)) throw bad("nophoto");
  const p = await fb(env, `photos/${k}`); return { photo: typeof p === "string" ? p : null };
};
A["a.guardAdd"] = async (env, b, req) => {
  await adminOnly(env, req);
  const name = str(b.name, 40); if (!name) throw bad("name");
  const gid = "G" + code6().slice(0, 4);
  const invite = code6();
  await fbMulti(env, { [`guards/${gid}`]: { name, team: str(b.team, 60), zone: str(b.zone, 60), active: true, onDuty: false, ver: 0, added: Date.now() },
                       [`invites/${invite}`]: { gid, exp: Date.now() + 864e5 } });
  return { gid, invite };
};
A["a.guardInvite"] = async (env, b, req) => {          // new invite (lost phone, forgot PIN): the old login stops working when it is used
  await adminOnly(env, req);
  const gid = KEY(b.gid), g = await fb(env, `guards/${gid}`);
  if (!g || !g.active) throw bad("noguard");
  const invite = code6();
  await fb(env, `invites/${invite}`, "PUT", { gid, exp: Date.now() + 864e5 });
  return { gid, invite };
};
A["a.guardRemove"] = async (env, b, req) => { await adminOnly(env, req); const gid = KEY(b.gid); await fbMulti(env, { [`guards/${gid}/active`]: false, [`guards/${gid}/onDuty`]: false }); return {}; };
A["a.binAdd"] = async (env, b, req) => {
  await adminOf(env, req);
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180); if (lat == null || lng == null) throw bad("location");
  const id = pushKey(), acc = num(b.acc, 0, 100000);
  const bin = { name: str(b.name, 40) || "Bin", lat, lng, ...(acc != null ? { acc: Math.round(acc) } : {}), time: Date.now() };
  const up = { [`bins/${id}`]: bin };
  if (photoOk(b.photo)) { up[`photos/bin_${id}`] = b.photo; bin.photo = true; }
  await fbMulti(env, up);
  // first bin of the beach also sets the beach area (1.5 km around it) if none is set yet
  if (b.beach && !(await fb(env, "settings/area"))) await fb(env, "settings/area", "PUT", { lat, lng, km: 1.5, name: str(b.beach, 40) });
  return { id };
};
// official bin locations: Abu Dhabi open data (Center of Waste Management - Tadweer), layer "Bins Locations"
const GOV_BINS = "https://arcgis.sdi.abudhabi.ae/agspublish/rest/services/OpenData/ADSDI_OpenData/FeatureServer/803/query";
const ALDHAFRA_BOX = [51.4, 22.5, 53.95, 24.75];      // Al Dhafra region (west of Abu Dhabi city), lng/lat box
A["a.binImportGov"] = async (env, b, req) => {           // import the official Tadweer bins of Al Dhafra (about 7,000)
  await adminOf(env, req);
  let box = ALDHAFRA_BOX, area = null;
  if (b.scope === "area") {                              // optional: only inside the patrolled area
    area = await fb(env, "settings/area");
    if (!area || area.lat == null) throw bad("noarea");
    const km = Math.min(area.km, 30), dLat = km / 111, dLng = km / (111 * Math.cos(area.lat * Math.PI / 180));
    box = [area.lng - dLng, area.lat - dLat, area.lng + dLng, area.lat + dLat];
  }
  const env4 = box.map(v => (+v).toFixed(5)).join(",");
  let up = {}, found = 0;
  const flush = async () => { if (Object.keys(up).length) { await fbMulti(env, up); up = {}; } };
  for (let off = 0, page = 0; page < 6; page++, off += 2000) {
    const q = `${GOV_BINS}?where=1%3D1&geometry=${env4}&geometryType=esriGeometryEnvelope&inSR=4326&spatialRel=esriSpatialRelIntersects` +
              `&outFields=OID,Name&returnGeometry=true&outSR=4326&resultOffset=${off}&resultRecordCount=2000&orderByFields=OID&f=json`;
    let j; try { const r = await fetch(q); j = await r.json(); } catch { throw new ApiError(502, "govdown"); }
    const feats = (j && j.features) || [];
    for (const f of feats) {
      const lng = Number(f.geometry && f.geometry.x), lat = Number(f.geometry && f.geometry.y), oid = String((f.attributes && f.attributes.OID) ?? "").replace(/[^\w-]/g, "");
      if (!isFinite(lat) || !isFinite(lng) || !oid) continue;
      if (area && distM(area.lat, area.lng, lat, lng) > Math.min(area.km, 30) * 1000) continue;
      const nm = str(f.attributes && f.attributes.Name, 30);
      up[`bins/t_${oid}`] = { name: "Official bin" + (nm ? " " + nm : " #" + oid), lat: +lat.toFixed(6), lng: +lng.toFixed(6), src: "tadweer" };
      found++;
    }
    await flush();
    if (feats.length < 2000) break;
  }
  return { added: found };
};
A["a.binClearGov"] = async (env, b, req) => {            // remove all imported official bins
  await adminOnly(env, req);
  const B = await fb(env, "bins") || {}, up = {};
  for (const [id, x] of Object.entries(B)) if (x && x.src === "tadweer") up[`bins/${id}`] = null;
  if (Object.keys(up).length) await fbMulti(env, up);
  return { removed: Object.keys(up).length };
};
A["a.binRemove"] = async (env, b, req) => { await adminOf(env, req); await fb(env, `bins/${KEY(b.id)}`, "DELETE"); return {}; };

// ================= DISCOUNT ASSISTANT (beach guard) =================
// 1) The guard uploads a photo of a shop's brochure, menu, poster or website -> the Groq vision AI reads every
//    discount and adds them one by one. If it can't read the shop name (or a discount), it asks the guard.
// 2) A small chat: "make the Danie burger 40%", "delete the coffee at Mirfa Café", "rename Danie to Danie Café",
//    "move Mirfa Café here" - the AI turns it into changes, the server checks and applies them.
const OFFER_SCAN_PROMPT = `You read photos of shop discount brochures, menus, posters, flyers or website screenshots for a beach rewards app in Al Dhafra, UAE.
List EVERY discount or deal you can read. Answer ONLY with JSON:
{"is_offer_image":true|false (false if the photo shows no shop deals at all),
 "shop_name":"the shop or brand name exactly as written, or null if you cannot read it",
 "offers":[{"item":"what the deal is on, max 5 words, e.g. Burger meal","discount":"short label, e.g. 30% off | Free | Buy 1 get 1 | 5 AED off",
            "percent":number 1-100 or null,"price_aed":normal price in AED or null,"category":"food|drinks|beach_gear|rentals|clothes|shoes|watches|other"}],
 "missing":"what you could not read, or empty"}
Do not invent deals that are not in the image. Translate Arabic text to short English for "item", keep the shop name as written.`;
function fairPoints(o) {                     // fair ladder: about 65 points per AED of value (30% off a 10 AED burger = 200 points)
  const pct = num(o.percent, 1, 100), price = num(o.price_aed, 0.5, 100000), d = String(o.discount || "").toLowerCase();
  let value = pct && price ? price * pct / 100 : /free/.test(d) && price ? price : null;
  const aed = d.match(/(\d+(?:\.\d+)?)\s*(?:aed|dhs?|درهم)\s*off/); if (!value && aed) value = +aed[1];
  if (value) return Math.min(3000, Math.max(100, Math.round(value * 65 / 10) * 10));
  if (/free|1\s*\+\s*1|buy\s*1\s*get\s*1|bogo/.test(d)) return 400;
  const p = pct || +((d.match(/(\d{1,3})\s*%/) || [])[1] || 0);
  return p >= 50 ? 400 : p >= 40 ? 300 : p >= 30 ? 200 : p >= 20 ? 150 : 100;
}
const cleanDisc = o => { const d = str(o.discount, 20); if (d) return d; const p = num(o.percent, 1, 100); return p ? `${Math.round(p)}% off` : ""; };
async function shopInfo(env) {
  const O = await fb(env, "offers") || {};
  const list = Object.entries(O).filter(([, o]) => o).map(([id, o]) => ({ id, shop: o.shop, item: o.item || o.title, disc: o.disc || "", cost: o.cost, cat: o.cat || "other", lat: o.lat ?? null, lng: o.lng ?? null }));
  return { O, list };
}
async function saveScannedOffers(env, shop, offers, pos) {
  const { list } = await shopInfo(env);
  const old = list.filter(o => o.shop.toLowerCase() === shop.toLowerCase());
  const where = old.find(o => o.lat != null) || pos || null;
  const shopName = old[0] ? old[0].shop : shop;                 // keep the existing spelling of a known shop
  const added = [], updated = [], up = {};
  for (const o of offers.slice(0, 20)) {
    const item = str(o.item, 40), disc = cleanDisc(o); if (!item || !disc) continue;
    const cost = fairPoints(o), cat = OFFER_CATS.includes(o.category) ? o.category : "other", title = str(`${disc} ${item}`, 60);
    const same = old.find(x => String(x.item || "").toLowerCase() === item.toLowerCase());
    if (same) { up[`offers/${same.id}/disc`] = disc; up[`offers/${same.id}/title`] = title; up[`offers/${same.id}/cost`] = cost; up[`offers/${same.id}/cat`] = cat; updated.push({ id: same.id, item, disc, cost }); }
    else {
      const id = pushKey();
      up[`offers/${id}`] = { shop: shopName, item, disc, title, cost, cat, level: "bronze", town: "All Al Dhafra", src: "ai", added: Date.now(),
        ...(where && where.lat != null ? { lat: where.lat, lng: where.lng } : {}) };
      added.push({ id, item, disc, cost });
    }
  }
  if (Object.keys(up).length) await fbMulti(env, up);
  return { shop: shopName, added, updated, located: !!(where && where.lat != null) };
}
A["a.offerScan"] = async (env, b, req) => {
  await adminOf(env, req);
  if (!(typeof b.photo === "string" && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.photo) && b.photo.length < 1400000)) throw bad("photo");
  if (!env.GROQ_API_KEY || trainedOnly(env)) throw new ApiError(503, "noai");
  const r = await vision(env, OFFER_SCAN_PROMPT + (b.shop ? `\nThe guard says the shop is called "${str(b.shop, 40)}".` : ""), [b.photo]);
  if (!r) throw new ApiError(502, "ai");
  const offers = (Array.isArray(r.offers) ? r.offers : []).filter(o => o && o.item);
  if (r.is_offer_image === false || !offers.length) return { need: "nooffers", note: str(r.missing, 200) };
  const shop = str(b.shop, 40) || str(r.shop_name, 40);
  const draft = offers.map(o => ({ item: str(o.item, 40), discount: cleanDisc(o), percent: num(o.percent, 1, 100), price_aed: num(o.price_aed, 0.5, 100000), category: o.category }));
  if (!shop) return { need: "shop", draft };                                   // ask the guard for the shop name
  const noDisc = draft.filter(o => !o.discount);
  if (noDisc.length === draft.length) return { need: "discount", shop, draft };  // nothing readable as a discount
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180);
  return { ...(await saveScannedOffers(env, shop, draft, lat != null && lng != null ? { lat, lng } : null)), skipped: noDisc.map(o => o.item) };
};
A["a.offerSave"] = async (env, b, req) => {        // the guard filled in what the AI couldn't read (shop name / discounts)
  await adminOf(env, req);
  const shop = str(b.shop, 40); if (!shop) throw bad("offer");
  const draft = (Array.isArray(b.draft) ? b.draft : []).slice(0, 20).map(o => ({ item: str(o.item, 40), discount: str(o.discount, 20), percent: num(o.percent, 1, 100), price_aed: num(o.price_aed, 0.5, 100000), category: o.category }));
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180);
  return saveScannedOffers(env, shop, draft, lat != null && lng != null ? { lat, lng } : null);
};
async function groqJson(env, system, user) {
  if (!env.GROQ_API_KEY || trainedOnly(env)) throw new ApiError(503, "noai");
  for (const model of [env.TEXT_MODEL, "llama-3.3-70b-versatile", "llama-3.1-8b-instant"].filter(Boolean)) {
    const r = await fetch("https://api.groq.com/openai/v1/chat/completions", { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + env.GROQ_API_KEY },
      body: JSON.stringify({ model, temperature: 0.1, max_tokens: 700, response_format: { type: "json_object" }, messages: [{ role: "system", content: system }, { role: "user", content: user }] }) }).catch(() => null);
    if (!r || !r.ok) continue;
    const j = await r.json(), out = parseJson(j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content);
    if (out) return out;
  }
  throw new ApiError(502, "ai");
}
const SHOP_BOT_PROMPT = `You are the friendly discount assistant of a beach rewards app in Al Dhafra, UAE, talking with a beach guard. You get the current list of shop discounts, details of the last photo the guard sent (and sometimes the photo itself), and the guard's message.
You are free to chat: answer ANY question helpfully and naturally, like a smart friend - about the discounts, the shops, the photo (what is in it, the text on it, its size, width, height, length in pixels, file size), maths, ideas, or anything else. Reply in the guard's language (Arabic if they write Arabic).
If the message asks for a change to the discounts, also turn it into actions. Answer ONLY with JSON: {"reply":"your answer, short and friendly (up to 6 sentences)","actions":[...]} (actions = [] when nothing should change)
Actions (use ONLY ids from the list):
 {"op":"edit","id":"...","disc":"e.g. 40% off","item":"...","cost":points,"cat":"food|drinks|beach_gear|rentals|clothes|shoes|watches|other"} (only the fields that change)
 {"op":"delete","id":"..."}
 {"op":"add","shop":"...","item":"...","disc":"...","percent":number|null,"price_aed":number|null,"cat":"..."}
 {"op":"rename_shop","from":"exact shop name","to":"new name"}
 {"op":"delete_shop","shop":"exact shop name"}
 {"op":"move_shop","shop":"exact shop name"} (put the shop at the guard's current GPS position)
 {"op":"show","shop":"exact shop name or empty for all"}
If a CHANGE is unclear or missing (which shop? which item? what discount?), make NO actions and ask one short question in "reply". Never invent changes the guard did not ask for.
When the guard says to change a discount percentage, leave "cost" out (the app sets fair points), unless the guard gives points.`;
A["a.shopBot"] = async (env, b, req) => {
  await adminOf(env, req);
  const msg = str(b.msg, 500); if (!msg) throw bad("bad");
  const { list } = await shopInfo(env);
  const history = (Array.isArray(b.history) ? b.history : []).slice(-6).map(m => `${m && m.role === "bot" ? "Assistant" : "Guard"}: ${str(m && m.text, 300)}`).join("\n");
  const im = b.img && typeof b.img === "object" ? b.img : null;
  const imgInfo = im ? `LAST PHOTO THE GUARD SENT: original ${num(im.ow, 1, 1e5) || "?"} x ${num(im.oh, 1, 1e5) || "?"} px (width x height), ${num(im.kb, 0, 1e6) || "?"} KB, name "${str(im.name, 60)}"; sent to the AI at ${num(im.w, 1, 1e5) || "?"} x ${num(im.h, 1, 1e5) || "?"} px.\n\n` : "";
  const ask = `CURRENT DISCOUNTS:\n${JSON.stringify(list.map(({ id, shop, item, disc, cost, cat }) => ({ id, shop, item, disc, cost, cat })))}\n\n${imgInfo}${history ? "EARLIER:\n" + history + "\n\n" : ""}GUARD: ${msg}`;
  let out = null;
  if (typeof b.photo === "string" && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.photo) && b.photo.length < 1400000) {
    if (!env.GROQ_API_KEY || trainedOnly(env)) throw new ApiError(503, "noai");
    out = await vision(env, SHOP_BOT_PROMPT + "\n\nThe photo is attached: look at it to answer.\n\n" + ask, [b.photo]);
  }
  if (!out) out = await groqJson(env, SHOP_BOT_PROMPT, ask);
  const ids = new Set(list.map(o => o.id)), shops = [...new Set(list.map(o => o.shop))];
  const findShop = n => shops.find(x => x.toLowerCase() === String(n || "").toLowerCase().trim());
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180);
  const up = {}, done = [], gone = new Set(); let show = null;
  const live = () => list.filter(o => !gone.has(o.id));          // never touch a discount that was just deleted
  for (const a of (Array.isArray(out.actions) ? out.actions : []).slice(0, 20)) {
    if (!a || typeof a !== "object") continue;
    if (a.op === "edit" && ids.has(a.id) && !gone.has(a.id)) {
      const o = list.find(x => x.id === a.id), disc = a.disc != null ? str(a.disc, 20) : o.disc, item = a.item != null ? str(a.item, 40) : o.item;
      if (!item) continue;
      const cost = a.cost != null ? Math.round(num(a.cost, 1, 10000) || o.cost) : a.disc != null ? fairPoints({ discount: disc }) : o.cost;
      Object.assign(up, { [`offers/${a.id}/disc`]: disc, [`offers/${a.id}/item`]: item, [`offers/${a.id}/title`]: str(`${disc} ${item}`, 60), [`offers/${a.id}/cost`]: cost,
        ...(OFFER_CATS.includes(a.cat) ? { [`offers/${a.id}/cat`]: a.cat } : {}) });
      done.push(`✏️ ${o.shop}: ${disc} ${item} · ${cost} ⭐`);
    } else if (a.op === "delete" && ids.has(a.id) && !gone.has(a.id)) {
      const o = list.find(x => x.id === a.id); for (const k of Object.keys(up)) if (k.startsWith(`offers/${a.id}/`)) delete up[k];
      up[`offers/${a.id}`] = null; gone.add(a.id); done.push(`🗑️ ${o.shop}: ${o.item}`); }
    else if (a.op === "add") {
      const shop = findShop(a.shop) || str(a.shop, 40), item = str(a.item, 40), disc = cleanDisc({ discount: a.disc, percent: a.percent });
      if (!shop || !item || !disc) continue;
      const where = list.find(x => x.shop === shop && x.lat != null) || (lat != null && lng != null ? { lat, lng } : null), id = pushKey();
      up[`offers/${id}`] = { shop, item, disc, title: str(`${disc} ${item}`, 60), cost: fairPoints({ discount: disc, percent: a.percent, price_aed: a.price_aed }), cat: OFFER_CATS.includes(a.cat) ? a.cat : "other",
        level: "bronze", town: "All Al Dhafra", src: "ai", added: Date.now(), ...(where ? { lat: where.lat, lng: where.lng } : {}) };
      done.push(`➕ ${shop}: ${disc} ${item}`);
    } else if (a.op === "rename_shop" && findShop(a.from) && str(a.to, 40)) {
      const from = findShop(a.from), to = str(a.to, 40);
      live().filter(o => o.shop === from).forEach(o => { up[`offers/${o.id}/shop`] = to; }); done.push(`🏪 ${from} → ${to}`);
    } else if (a.op === "delete_shop" && findShop(a.shop)) {
      const s0 = findShop(a.shop); live().filter(o => o.shop === s0).forEach(o => { for (const k of Object.keys(up)) if (k.startsWith(`offers/${o.id}/`)) delete up[k]; up[`offers/${o.id}`] = null; gone.add(o.id); }); done.push(`🗑️ ${s0}`);
    } else if (a.op === "move_shop" && findShop(a.shop) && lat != null && lng != null) {
      const s0 = findShop(a.shop); live().filter(o => o.shop === s0).forEach(o => { up[`offers/${o.id}/lat`] = lat; up[`offers/${o.id}/lng`] = lng; }); done.push(`📍 ${s0}`);
    } else if (a.op === "show") show = findShop(a.shop) || "";
  }
  if (Object.keys(up).length) await fbMulti(env, up);
  return { reply: str(out.reply, 1200) || (done.length ? "Done." : "Sorry, I didn't understand. Try: “make the Danie burger 40%”."), done, show };
};

A["a.offerAdd"] = async (env, b, req) => {
  await adminOf(env, req);
  const shop = str(b.shop, 40), title = str(b.title, 60), cost = Math.round(num(b.cost, 1, 10000) || 0);
  if (!shop || !title || !cost) throw bad("offer");
  const cat = OFFER_CATS.includes(b.cat) ? b.cat : "other", level = LEVELS.some(l => l.id === b.level) ? b.level : "bronze";
  const town = ALDHAFRA_TOWNS.includes(b.town) ? b.town : "All Al Dhafra";
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180);               // where the shop is (shown on the map)
  const item = str(b.item, 40), disc = str(b.disc, 20);
  const id = pushKey(); await fb(env, `offers/${id}`, "PUT", { shop, title, cost, cat, level, town, value: str(b.value, 30), ...(item ? { item, disc } : {}), ...(lat != null && lng != null ? { lat, lng } : {}) }); return { id };
};
A["a.offerEdit"] = async (env, b, req) => {                // change a discount: percentage, item, points, type, shop name
  await adminOf(env, req);
  const id = KEY(b.id), o = await fb(env, `offers/${id}`); if (!o) throw bad("nooffer");
  const up = {};
  if (b.shop != null) { const v = str(b.shop, 40); if (!v) throw bad("offer"); up.shop = v; }
  if (b.item != null) { const v = str(b.item, 40); if (!v) throw bad("offer"); up.item = v; }
  if (b.disc != null) up.disc = str(b.disc, 20);
  if (b.cost != null) { const v = Math.round(num(b.cost, 1, 10000) || 0); if (!v) throw bad("offer"); up.cost = v; }
  if (b.cat != null && OFFER_CATS.includes(b.cat)) up.cat = b.cat;
  const n = { ...o, ...up };
  if (n.item) up.title = `${n.disc ? n.disc + " " : ""}${n.item}`.slice(0, 60);
  if (b.title != null && !n.item) up.title = str(b.title, 60) || o.title;
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180); if (lat != null && lng != null) { up.lat = lat; up.lng = lng; }
  await fbMulti(env, Object.fromEntries(Object.entries(up).map(([k, v]) => [`offers/${id}/${k}`, v])));
  return { offer: { id, ...o, ...up } };
};
A["a.offerRemove"] = async (env, b, req) => { await adminOf(env, req); await fb(env, `offers/${KEY(b.id)}`, "DELETE"); return {}; };
A["a.review"] = async (env, b, req) => {                // a person decides on an unclear report
  const me = await adminOf(env, req), by = nameOf(me), rid = KEY(b.id), reject = b.decision === "reject", level = b.decision === "urgent" ? "urgent" : "high", note = str(b.note, 200);
  const t = await txn(env, `reports/${rid}`, r => r && r.level === "review" && r.status === "new" ? { ...r, ...(reject ? { status: "rejected", rejectReason: note || "A beach guard checked it: no danger" } : { level, ackAt: Date.now(), severity: Math.max(r.severity || 3, level === "urgent" ? 4 : 3) }), log: { ...(r.log || {}), [pushKey()]: { by, what: reject ? "checked: no danger" : "checked: " + level, time: Date.now(), ...(note ? { note } : {}) } } } : undefined);
  if (!t.ok) throw bad("noreport"); if (!reject) await assign(env, rid, t.value); await audit(env, by, "report.review", rid, b.decision); return {};
};
A["a.collectReview"] = async (env, b, req) => {          // clean-ups the computer could not decide: approve or refuse
  const me = await adminOf(env, req), by = nameOf(me), cid = KEY(b.id);
  const t = await txn(env, `collects/${cid}`, c => c && c.status === "held" ? { ...c, status: b.ok ? "done" : "rejected", verif: b.ok ? "staff" : "rejected", reviewedBy: by, reviewedAt: Date.now(), ...(b.ok ? { points: collectPoints(c.count || 1) + (c.bonus || 0), endTime: c.endTime || Date.now() } : { reason: str(b.note, 120) || "Checked by the beach team" }) } : undefined);
  if (!t.ok) throw bad("nocollect"); const c = t.value; await audit(env, by, "cleanup.review", cid, b.ok ? "approved" : "refused");
  if (!b.ok || !c.uid || c.uid === "deleted") return { points: 0 };
  const L = await ledger(env, c.uid, "clean_" + cid, collectPoints(c.count || 1) + (c.bonus || 0), `Cleaned ${c.count || 1} items (checked by a person)`, { cap: DAILY_POINTS_CAP, trash: c.count || 1, extra: { cid } });
  if (L.paid !== c.points) await fb(env, `collects/${cid}/points`, "PUT", L.paid); return { points: L.paid };
};
A["a.redeemCheck"] = async (env, b, req) => {            // a shop asks: is this discount code real and unused?
  await adminOf(env, req);
  const code = String(b.code || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8);
  if (code.length < 6) throw bad("nocode");
  const r = await fb(env, `redeemed/${code}`); if (!r || !r.shop) throw bad("nocode");
  const me = await adminOf(env, req); let used = !!r.used || ["cancelled", "expired"].includes(r.state) || !!(r.until && r.until < Date.now());   // for shops without their own login (the poster shop)
  if (b.use && !used) { const t = await txn(env, `redeemed/${code}`, x => x && !x.used && !["cancelled", "expired"].includes(x.state) ? { ...x, used: Date.now(), state: "used" } : undefined); if (!t.ok) used = true; else { if (r.offer) await fb(env, `camp/${KEY(r.offer)}/used`, "PUT", plus(1)); await audit(env, nameOf(me), "voucher.use", code); } }
  return { shop: r.shop, used, time: r.time };
};

// ================= SHOPS + ORDERS (like a delivery app) =================
// A shop has its own site: it signs up, adds discounts (the AI can read a menu photo), and gets orders.
// A visitor spends points on a discount and chooses: "Deliver to my spot" (GPS pin on the beach) or "Pick up".
// The visitor pays the rest of the price to the shop in person. Save My Beach charges the shop a small fee per completed order.
const FEE_AED = 2, DELIVER_KM = 10;
const cleanWa = v => { const d = String(v || "").replace(/[^\d]/g, "").replace(/^00/, ""); return d.length >= 8 && d.length <= 15 ? (d.startsWith("0") ? "971" + d.slice(1) : d) : ""; };   // UAE 05x -> 9715x
const cleanWeb = v => { let u = String(v || "").trim(); if (!u) return ""; if (!/^https?:\/\//i.test(u)) u = "https://" + u; try { const x = new URL(u); return /^https?:$/.test(x.protocol) && x.hostname.includes(".") ? x.href.slice(0, 200) : ""; } catch { return ""; } };
const DEMO_SHOP = { user: "demoshop", pass: "shop2026", sid: "sdemo" };
async function shopOf(env, req) {
  const d = await who(env, req, "s"), sid = KEY(d.id);
  const s = await fb(env, `shops/${sid}`); if (!s) throw new ApiError(401, "auth");
  return { sid, s };
}
async function ensureDemoShop(env) {
  if (await fb(env, `shops/${DEMO_SHOP.sid}`)) return;
  const at = { lat: 24.1016, lng: 53.4839 }, t = Date.now();
  await fbMulti(env, { [`shops/${DEMO_SHOP.sid}`]: { name: "Demo Beach Café", user: DEMO_SHOP.user, demo: true, ...at, delivery: true, since: t, web: "https://savemybeach.onrender.com/" },
    [`offers/sdemo1`]: { shop: "Demo Beach Café", sid: "sdemo", item: "Cold water", disc: "Free", title: "Free Cold water", cost: 100, cat: "drinks", level: "bronze", ...at, added: t },
    [`offers/sdemo2`]: { shop: "Demo Beach Café", sid: "sdemo", item: "Burger meal", disc: "30% off", title: "30% off Burger meal", cost: 200, cat: "food", level: "bronze", ...at, added: t } });
}
A["sh.signup"] = async (env, b) => {
  const user = UNAME(b.user), pass = String(b.pass || ""), name = str(b.name, 40), l = await getLock(env, "ssignup");
  if (!name) throw bad("name");
  if (!okName(user) || user === DEMO_SHOP.user) throw bad("uname");
  if (pass.length < 6 || pass.length > 64) throw bad("upass");
  if (await fb(env, `shopNames/${user}`)) { await failed(env, "ssignup", l); throw bad("taken"); }
  const sid = "S" + hex(crypto.getRandomValues(new Uint8Array(5)));
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180);
  const wa = cleanWa(b.whatsapp), web = cleanWeb(b.website);           // both optional
  await fbMulti(env, { [`shops/${sid}`]: { name, user, hash: await makeHash(pass), delivery: true, since: Date.now(), ...(lat != null && lng != null ? { lat, lng } : {}), ...(wa ? { wa } : {}), ...(web ? { web } : {}) }, [`shopNames/${user}`]: sid });
  return { sid, name, token: await makeToken(env, "s", sid, 60) };
};
A["sh.signin"] = async (env, b) => {
  const user = UNAME(b.user), pass = String(b.pass || "");
  if (user === DEMO_SHOP.user && pass === DEMO_SHOP.pass) return A["demo.start"](env, { role: "merchant" });   // the demo shop lives in the demonstration space
  const l = await getLock(env, "ss_" + KEY(user));
  const sid = okName(user) ? await fb(env, `shopNames/${user}`) : null, s = sid ? await fb(env, `shops/${sid}`) : null;
  if (!s || !await checkHash(s.hash, pass)) { await failed(env, "ss_" + KEY(user), l); throw new ApiError(403, "login"); }
  return { sid, name: s.name, token: await makeToken(env, "s", sid, 60) };
};
A["sh.home"] = async (env, b, req) => {
  const { sid, s } = await shopOf(env, req);
  const [O, R, CAMP, TX, TR] = await Promise.all([fb(env, "offers"), fb(env, `shopOrders/${sid}`), fb(env, "camp"), fb(env, `shopTx/${sid}`), trialFull(env)]);
  const tx = Object.entries(TX || {}).map(([code, x]) => ({ code, ...x })).sort((a, b) => b.time - a.time), mine = Object.entries(O || {}).filter(([, o]) => o && o.sid === sid); if (TR && TR.sid === sid) mine.push([TRIAL_ID, TR]);
  const ids = Object.entries(R || {}).sort((a, b) => b[1] - a[1]).slice(0, 40).map(x => x[0]);
  const orders = (await Promise.all(ids.map(id => fb(env, `orders/${id}`)))).map((o, i) => o && { id: ids[i], ...o, uid: undefined }).filter(Boolean);
  const done = orders.filter(o => o.status === "done"), month = new Date().toISOString().slice(0, 7);
  return { shop: { id: sid, name: s.name, lat: s.lat ?? null, lng: s.lng ?? null, delivery: s.delivery !== false, demo: !!s.demo, whatsapp: s.wa || "", website: s.web || "" },
    offers: mine.map(([id, o]) => { const c = (CAMP || {})[id] || {}, live = (c.issued || 0) - (c.back || 0); return { id, item: o.item || "", disc: o.disc || "", title: o.title, cost: o.cost, cat: o.cat, price: o.price ?? null, trial: id === TRIAL_ID, paused: !!o.paused, stock: o.stock || null, left: o.stock ? Math.max(0, o.stock - live) : null, budget: o.budget || null, value: o.value ?? null, issued: live, used: c.used || 0 }; }),
    tx: tx.slice(0, 100), owed: Math.round(tx.reduce((s, x) => s + (x.value || 0), 0) * 100) / 100, txCount: tx.length,
    orders, stats: { orders: orders.length, done: done.length, fee: done.filter(o => new Date(o.time).toISOString().slice(0, 7) === month).length * FEE_AED, feeEach: FEE_AED } };
};
A["sh.scan"] = async (env, b, req) => {          // AI reads a menu / brochure photo and FILLS the form. The shop checks it and publishes.
  await shopOf(env, req);
  if (!(typeof b.photo === "string" && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.photo) && b.photo.length < 1400000)) throw bad("photo");
  if (!env.GROQ_API_KEY || trainedOnly(env)) throw new ApiError(503, "noai");
  const r = await vision(env, OFFER_SCAN_PROMPT, [b.photo]); if (!r) throw new ApiError(502, "ai");
  const draft = (Array.isArray(r.offers) ? r.offers : []).filter(o => o && o.item).slice(0, 20)
    .map(o => ({ item: str(o.item, 40), disc: cleanDisc(o), price: num(o.price_aed, 0.5, 100000), cat: OFFER_CATS.includes(o.category) ? o.category : "other", cost: fairPoints(o) })).filter(o => o.disc);
  return { draft };
};
A["sh.offerSave"] = async (env, b, req) => {     // add or edit the shop's own discounts; the app sets fair points
  const { sid, s } = await shopOf(env, req);
  const O = await fb(env, "offers") || {}, up = {}; let n = 0;
  for (const o of (Array.isArray(b.offers) ? b.offers : []).slice(0, 20)) {
    const item = str(o && o.item, 40), disc = str(o && o.disc, 20); if (!item || !disc) continue;
    const id = o.id && O[KEY(o.id)] && O[KEY(o.id)].sid === sid ? KEY(o.id) : pushKey();
    up[`offers/${id}`] = { shop: s.name, sid, item, disc, title: str(`${disc} ${item}`, 60), cost: fairPoints({ discount: disc, price_aed: num(o.price, 0.5, 100000) }), ...(num(o.price, 0.5, 100000) ? { price: num(o.price, 0.5, 100000) } : {}),
      ...(num(o.stock, 1, 1e6) ? { stock: Math.round(num(o.stock, 1, 1e6)) } : {}), ...(num(o.budget, 1, 1e7) ? { budget: num(o.budget, 1, 1e7) } : {}), ...(num(o.value, 0, 1e5) ? { value: num(o.value, 0, 1e5) } : {}), ...(o.paused ? { paused: true } : {}), ...(env.NS ? { demo: true } : {}), cat: OFFER_CATS.includes(o.cat) ? o.cat : "other", level: "bronze", added: (O[id] && O[id].added) || Date.now(), ...(s.lat != null ? { lat: s.lat, lng: s.lng } : {}) };
    n++;
  }
  if (!n) throw bad("offer");
  await fbMulti(env, up); return { saved: n };
};
A["sh.offerRemove"] = async (env, b, req) => {
  const { sid } = await shopOf(env, req), id = KEY(b.id), o = await fb(env, `offers/${id}`);
  if (!o || o.sid !== sid) throw bad("nooffer");
  await fb(env, `offers/${id}`, "DELETE"); return {};
};
A["sh.settings"] = async (env, b, req) => {      // shop location (stand at the shop) and delivery on/off
  const { sid } = await shopOf(env, req), up = {};
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180);
  if (lat != null && lng != null) {
    Object.assign(up, { [`shops/${sid}/lat`]: lat, [`shops/${sid}/lng`]: lng });
    for (const [id, o] of Object.entries(await fb(env, "offers") || {})) if (o && o.sid === sid) Object.assign(up, { [`offers/${id}/lat`]: lat, [`offers/${id}/lng`]: lng });
  }
  if (typeof b.delivery === "boolean") up[`shops/${sid}/delivery`] = b.delivery;
  if (typeof b.whatsapp === "string") up[`shops/${sid}/wa`] = cleanWa(b.whatsapp) || null;
  if (typeof b.website === "string") up[`shops/${sid}/web`] = cleanWeb(b.website) || null;
  if (Object.keys(up).length) await fbMulti(env, up);
  return {};
};
const ORDER_NEXT = { accepted: ["new"], onway: ["accepted"], ready: ["accepted"], done: ["accepted", "onway", "ready"], rejected: ["new", "accepted"] };
async function refund(env, o, why) {                // points go back once, and the code stops working
  const r = await fb(env, `redeemed/${o.code}`); if (r && r.cost) return voidVoucher(env, o.code, "cancelled", why);
  await ledger(env, o.uid, "back_" + o.code, o.cost, why, { extra: { refund: true } }); await fb(env, `redeemed/${o.code}/used`, "PUT", Date.now());   // orders made before this version
}
A["sh.order"] = async (env, b, req) => {         // the shop moves an order on: accepted -> on the way / ready -> done (or rejected)
  const { sid } = await shopOf(env, req), id = KEY(b.id), o = await fb(env, `orders/${id}`), to = String(b.status || "");
  if (!o || o.sid !== sid) throw bad("noorder");
  if (!ORDER_NEXT[to] || !ORDER_NEXT[to].includes(o.status)) throw bad("bad");
  if (to === "done" && String(b.code || "").toUpperCase() !== o.code) throw bad("nocode");    // hand-over: the visitor shows the code
  const t = await txn(env, `orders/${id}`, x => x && ORDER_NEXT[to].includes(x.status) ? { ...x, status: to, [`at_${to}`]: Date.now() } : undefined); if (!t.ok) throw bad("bad");
  if (to === "done") await fbMulti(env, { [`redeemed/${o.code}/state`]: "used", [`camp/${KEY(o.offer)}/used`]: plus(1), [`shopTx/${sid}/${o.code}`]: { title: o.title, value: ((await fb(env, `redeemed/${o.code}`)) || {}).value ?? null, time: Date.now(), offer: o.offer } });
  await fbMulti(env, { [`orders/${id}/status`]: to, ...(to === "done" ? { [`redeemed/${o.code}/used`]: Date.now(), [`shops/${sid}/fees/${id}`]: FEE_AED } : {}) });
  if (to === "rejected") await refund(env, o, `Refund: ${o.shop} could not take the order`);
  return { status: to };
};
A["order.create"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  const oid = KEY(b.offer), o = await fb(env, `offers/${oid}`); if (!o) throw bad("nooffer");
  if (uid === "udemo" && !demoShopOk(o)) throw new ApiError(403, "demouser");     // the demo visitor can only order from the demo shop
  if (!o.sid) throw bad("noorderhere");                                                       // old discount without a shop account
  const s = await fb(env, `shops/${o.sid}`); if (!s) throw bad("nooffer");
  const u = await fb(env, `users/${uid}`) || {};
  if ((u.points || 0) < o.cost) throw bad("points");
  const need = LEVELS.find(l => l.id === (o.level || "bronze")) || LEVELS[0];
  if ((u.earned || u.points || 0) < need.min) throw bad("level");
  const mode = b.mode === "deliver" ? "deliver" : "pickup", lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180);
  if (mode === "deliver") {
    if (s.delivery === false) throw bad("nodelivery");
    if (lat == null || lng == null) throw bad("location");
    if (s.lat != null && distM(lat, lng, s.lat, s.lng) > DELIVER_KM * 1000) throw bad("toofar");
  }
  const id = pushKey(), t = Date.now(), v = await issueVoucher(env, uid, oid, o, { order: id, why: `Order: ${o.title} at ${s.name}` });
  await fbMulti(env, { [`orders/${id}`]: { sid: o.sid, shop: s.name, offer: oid, title: o.title, cost: o.cost, uid, code: v.code, mode, status: "new", time: t, ...(mode === "deliver" ? { lat, lng, spot: str(b.spot, 80) } : {}) }, [`shopOrders/${o.sid}/${id}`]: t });
  return { id, code: v.code, status: "new", points: v.points };
};
A["order.cancel"] = async (env, b, req) => {      // the visitor can cancel until the shop accepts: points come back
  const { id: uid } = await who(env, req, "u"), id = KEY(b.id), o = await fb(env, `orders/${id}`);
  if (!o || o.uid !== uid) throw bad("noorder");
  if (o.status !== "new") throw bad("toolate");
  const t = await txn(env, `orders/${id}`, x => x && x.status === "new" ? { ...x, status: "cancelled" } : undefined); if (!t.ok) throw bad("toolate"); await refund(env, o, `Refund: order cancelled`);
  return {};
};
async function myOrders(env, u) {
  const ids = Object.entries((u && u.orders) || {}).sort((a, b) => b[1] - a[1]).slice(0, 8).map(x => x[0]);
  return (await Promise.all(ids.map(id => fb(env, `orders/${id}`)))).map((o, i) => o && { id: ids[i], shop: o.shop, title: o.title, code: o.code, mode: o.mode, status: o.status, time: o.time, spot: o.spot || "" }).filter(Boolean);
}

// ================= GUARD: CASES AND CHECKS =================
const isAdmin = me => me.id === "admin" && me.r === "admin";            // the ADMIN_CODE login only, not the shared guard code
async function adminOnly(env, req) { const me = await who(env, req, "a"); if (!isAdmin(me)) throw new ApiError(403, "admin"); return me; }
const nameOf = me => me.gid ? "guard " + (me.g.name || me.gid) : env0(me);
const env0 = me => me.id === "demo" ? "demo guard" : me.id === "admin" ? "admin" : "shared guard code";
const getSla = async env => ({ ...DEFAULT_SLA, ...(await fb(env, "settings/sla") || {}) });
A["s.case"] = async (env, b, req) => {                                 // one case with its whole history
  await adminOf(env, req); const rid = KEY(b.id), r = await fb(env, `reports/${rid}`); if (!r) throw bad("noreport");
  const G = await fb(env, "guards") || {};
  return { id: rid, ref: refOf(rid), stage: stageOf(r), log: Object.values(r.log || {}).sort((x, y) => x.time - y.time), guards: Object.entries(G).filter(([, g]) => g && g.active).map(([id, g]) => ({ id, name: g.name })), hasAfter: !!r.afterPhoto };
};
A["s.step"] = async (env, b, req) => {                                 // acknowledge, assign, close, reopen, merge (accepted / done stay in s.status)
  const me = await adminOf(env, req), by = nameOf(me), rid = KEY(b.id), to = String(b.to || ""), note = str(b.note, 200), target = KEY(b.target); let points = 0;
  let G = null, M = null; if (to === "assign") { G = await fb(env, `guards/${target}`); if (!G || !G.active) throw bad("noguard"); }
  if (to === "merge") { M = await fb(env, `reports/${target}`); if (!M || target === rid || ["merged", "removed", "rejected"].includes(M.status)) throw bad("noreport"); }
  const t = await txn(env, `reports/${rid}`, r => {
    if (!r) return undefined; const s = stageOf(r), log = (what, more = {}) => ({ ...(r.log || {}), [pushKey()]: { by, what, time: Date.now(), ...(note ? { note } : {}), ...more } });
    if (to === "ack" && ["reported", "assigned"].includes(s) && r.level !== "review") return { ...r, ackAt: Date.now(), ackBy: by, log: log("acknowledged") };
    if (to === "assign" && ["reported", "acknowledged", "assigned", "progress"].includes(s) && r.level !== "review") return { ...r, guard: target, assignedAt: Date.now(), status: "new", acceptedAt: null, tried: [...(r.tried || []), target], log: log("assigned", { to: str(G.name, 40) }) };
    if (to === "close" && s === "resolved") return { ...r, closedAt: Date.now(), log: log("closed") };
    if (to === "reopen" && ["resolved", "closed"].includes(s)) return { ...r, status: "new", closedAt: null, doneAt: null, doneBy: null, acceptedAt: null, ackAt: null, reopenedAt: Date.now(), reopens: (r.reopens || 0) + 1, log: log("reopened") };
    if (to === "merge" && ["reported", "acknowledged", "assigned", "progress"].includes(s)) return { ...r, status: "merged", mergedInto: target, log: log("merged", { to: refOf(target) }) };
    return undefined;
  });
  if (!t.ok) throw bad(t.value ? "step" : "noreport");
  if (to === "merge") await fb(env, `reports/${target}/witnesses`, "PUT", plus(t.value.witnesses || 1));
  await audit(env, by, "case." + to, rid, note); return { stage: stageOf(t.value), points };
};
A["s.checks"] = async (env, b, req) => {                               // everything a person must decide: unclear reports and held clean-ups
  await adminOf(env, req);
  const [R, C] = await Promise.all([fb(env, "reports", "GET", undefined, '&orderBy="level"&equalTo="review"&limitToLast=60'), fb(env, "collects", "GET", undefined, '&orderBy="status"&equalTo="held"&limitToLast=60')]);
  const reports = Object.entries(R || {}).filter(([, r]) => r && r.status === "new").map(([id, r]) => ({ id, ref: refOf(id), title: r.title, category: r.category, waste: r.waste || "", risk: r.risk || 3, reasons: r.reasons || [], note: r.note || "", time: r.time, lat: r.lat, lng: r.lng, approx: !!r.approx, noPhoto: !!r.noPhoto, zone: r.zone || "", demo: !!r.demo }));
  const cleanups = Object.entries(C || {}).filter(([, c]) => c).map(([id, c]) => ({ id, count: c.count, items: c.items || "", flags: c.flags || [], check: c.check || null, cleared: c.cleared || null, dup: c.dup ? { layer: c.dup.layer, ref: c.dup.ref || "", score: c.dup.score } : null, appeal: c.appeal || null, reason: c.reason || "", time: c.time, endTime: c.endTime || null, points: collectPoints(c.count || 1), demo: !!c.demo }));
  return { reports: reports.sort((x, y) => y.time - x.time), cleanups: cleanups.sort((x, y) => y.time - x.time) };
};
A["a.binUpdate"] = async (env, b, req) => {                            // state, what it takes, inspection, size
  const me = await adminOf(env, req), id = KEY(b.id), x = await fb(env, `bins/${id}`); if (!x) throw bad("nobin"); const up = {};
  if (BIN_STATES.includes(b.state)) { up.state = b.state; up.stateAt = Date.now(); up.stateFrom = "staff"; }
  if (typeof b.level === "number" && num(b.level, 0, 100) != null) {           // how full it is now: starts the count again
    up.level = Math.round(b.level); up.levelAt = Date.now(); up.added = null; up.reports = null; up.inspectedAt = Date.now();
    if (up.level >= 100) Object.assign(up, { state: "full", stateAt: Date.now(), stateFrom: "staff" }); else if (x.state === "full") Object.assign(up, { state: "ok", stateAt: Date.now() });
  }
  if (b.inspected) { up.inspectedAt = Date.now(); up.reports = null; }
  if (b.name != null && str(b.name, 40)) up.name = str(b.name, 40); if (b.note != null) up.maintenance = str(b.note, 120); if (num(b.litres, 1, 20000)) up.litres = num(b.litres, 1, 20000);
  if (Array.isArray(b.accepts)) up.accepts = b.accepts.filter(k => WASTE_RISK[k] === 1).slice(0, 12);
  await fbMulti(env, Object.fromEntries(Object.entries(up).map(([k, v]) => [`bins/${id}/${k}`, v]))); await audit(env, nameOf(me), "bin.update", id, JSON.stringify(up)); return { level: up.level ?? null };
};
A["a.binQr"] = async (env, b, req) => { await adminOf(env, req); const id = KEY(b.id); if (!await fb(env, `bins/${id}`)) throw bad("nobin"); return { qr: id + "." + await binSign(env, id) }; };
A["u.binReport"] = async (env, b, req) => {                            // a visitor says a bin is full or broken (staff confirm it)
  const { id: uid } = await who(env, req, "u"), id = KEY(b.id); if (!await fb(env, `bins/${id}`)) throw bad("nobin");
  await fb(env, `bins/${id}/reports/${uid}`, "PUT", { what: b.what === "broken" ? "broken" : "full", time: Date.now() }); return {};
};
A["u.delete"] = async (env, b, req) => {                               // the person removes their own account, photos and places
  const { id: uid } = await who(env, req, "u"), u = await fb(env, `users/${uid}`); if (!u) return {}; const up = { [`users/${uid}`]: null };
  if (u.account) up[`accounts/${u.account}`] = null;
  for (const cid of Object.keys(u.cleanups || {})) for (const k of ["before", "after", "cleared"]) up[`photos/c_${cid}_${k}`] = null;
  for (const cid of Object.keys(u.cleanups || {}).slice(-300)) { const c = await fb(env, `collects/${cid}/status`); if (c) { up[`collects/${cid}/uid`] = "deleted"; if (c === "open" || c === "held") up[`collects/${cid}/status`] = "cancelled"; } if (Object.keys(up).length > 30 && Object.keys(up).length % 160 === 0) break; }
  for (const rid of Object.keys(u.mine || {}).slice(-100)) if (await fb(env, `reports/${rid}/status`)) up[`reports/${rid}/uid`] = "deleted";      // open dangers stay visible to guards, without the person
  for (const c of Object.values(u.codes || {})) if (c && c.code && !(await fb(env, `redeemed/${c.code}/used`))) up[`redeemed/${c.code}/state`] = "cancelled";
  await fbMulti(env, up); return {};
};

// ================= MERCHANTS: CHECK AND USE A VOUCHER =================
async function voucherFor(env, sid, code) {
  const r = code ? await fb(env, `redeemed/${code}`) : null; if (!r) throw bad("nocode");
  if (!r.sid || r.sid !== sid) throw new ApiError(403, "wrongshop");                         // never shows another shop's voucher
  if (r.state === "reserved" && !(await fb(env, `users/${r.uid}/codes/${code}`))) throw bad("nocode");
  const until = r.until || r.time + 30 * 864e5, state = r.used ? "used" : ["cancelled", "expired"].includes(r.state) ? r.state : until < Date.now() ? "expired" : "valid";
  return { r, pub: { code, title: r.title || "", shop: r.shop, state, until, usedAt: r.used || null, value: r.value ?? null, order: !!r.order } };
}
A["sh.check"] = async (env, b, req) => {
  const { sid } = await shopOf(env, req), l = await getLock(env, "vc_" + sid);
  try { return { voucher: (await voucherFor(env, sid, VCODE(b.code))).pub }; } catch (e) { if (e.code === "nocode") await failed(env, "vc_" + sid, l); throw e; }
};
A["sh.use"] = async (env, b, req) => {                                 // can succeed only once, however many phones press the button
  const { sid } = await shopOf(env, req), l = await getLock(env, "vc_" + sid), code = VCODE(b.code); let v;
  try { v = await voucherFor(env, sid, code); } catch (e) { if (e.code === "nocode") await failed(env, "vc_" + sid, l); throw e; }
  if (v.pub.order) throw bad("useorder"); if (v.pub.state !== "valid") throw bad(v.pub.state === "used" ? "usedcode" : v.pub.state === "expired" ? "expiredcode" : "cancelledcode");
  const t = await txn(env, `redeemed/${code}`, r => r && r.sid === sid && !r.used && !["cancelled", "expired"].includes(r.state) ? { ...r, used: Date.now(), state: "used" } : undefined);
  if (!t.ok) throw bad("usedcode");
  await fbMulti(env, { [`shopTx/${sid}/${code}`]: { title: v.r.title || "", value: v.r.value ?? null, time: t.value.used, offer: v.r.offer || "" }, [`camp/${KEY(v.r.offer)}/used`]: plus(1) });
  await audit(env, "shop " + sid, "voucher.use", code); return { voucher: { ...v.pub, state: "used", usedAt: t.value.used } };
};

// ================= MUNICIPALITY: SETTINGS, SURVEYS, ANALYSIS =================
async function officer(env, req, write) { const me = await who(env, req, "m"); if (write && me.id === "demo" && env.NS !== "demo/") throw new ApiError(403, "demo"); return me; }
const DEMO_BEACHES = [                                              // Al Dhafra examples (centre points are approximate). Save My Beach is NOT deployed there.
  { id: "almirfa", name: "Al Mirfa Beach", nameAr: "شاطئ المرفأ", lat: 24.1016, lng: 53.4839, r: 2500 }, { id: "aldhannah", name: "Jebel Dhanna / Al Dhannah", nameAr: "جبل الظنة", lat: 24.1677, lng: 52.6386, r: 2500 }, { id: "alsila", name: "Al Sila' Waterfront", nameAr: "واجهة السلع البحرية", lat: 24.0782, lng: 51.7856, r: 2500 }];
async function muniBeaches(env) { const S = await fb(env, "settings/mbeaches") || {}; return [...(env.NS ? DEMO_BEACHES : MUNI_BEACHES), ...Object.entries(S).filter(([, x]) => x).map(([id, x]) => ({ id, ...x }))]; }
// groups of reports that lie close together (DBSCAN). eps in metres, at least `min` points in a group
function dbscan(P, eps, min) {
  const cell = new Map(), X = P.map(p => p.lng * 111195 * Math.cos(p.lat * Math.PI / 180)), Y = P.map(p => p.lat * 111195), id = (x, y) => x + ":" + y;
  P.forEach((_, i) => { const k = id(Math.floor(X[i] / eps), Math.floor(Y[i] / eps)); cell.has(k) ? cell.get(k).push(i) : cell.set(k, [i]); });
  const near = i => { const o = [], cx = Math.floor(X[i] / eps), cy = Math.floor(Y[i] / eps); for (let a = -1; a < 2; a++) for (let b = -1; b < 2; b++) for (const j of cell.get(id(cx + a, cy + b)) || []) if ((X[i] - X[j]) ** 2 + (Y[i] - Y[j]) ** 2 <= eps * eps) o.push(j); return o; };
  const lab = new Int32Array(P.length), queued = new Uint8Array(P.length); let c = 0;                // 0 = not seen, -1 = alone
  for (let i = 0; i < P.length; i++) { if (lab[i]) continue; const q = near(i); if (q.length < min) { lab[i] = -1; continue; } c++; for (const j of q) queued[j] = 1; lab[i] = c;
    for (let k = 0; k < q.length; k++) { const j = q[k]; if (lab[j] > 0) continue; const alone = lab[j] === -1; lab[j] = c; if (alone) continue; const m = near(j); if (m.length >= min) for (const z of m) if (!queued[z]) { queued[z] = 1; q.push(z); } } }
  const out = Array.from({ length: c }, () => []); P.forEach((p, i) => { if (lab[i] > 0) out[lab[i] - 1].push(p); }); return out;
}
const median = a => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y), m = s.length >> 1; return Math.round((s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2) * 10) / 10; };
const mean = a => a.length ? Math.round(a.reduce((s, x) => s + x, 0) / a.length * 10) / 10 : null;
const MIN_PEOPLE = 3, MIN_GROUP = 5;                                  // a place is only shown when at least 3 different people sent something there
A["m.data"] = async (env, b, req) => {
  const me = await officer(env, req), now = Date.now(), to = Math.min(now, num(b.to, 1.5e12, 4e12) ?? now), from = num(b.from, 1.5e12, to) ?? to - 30 * 864e5, span = Math.min(to - from, 400 * 864e5), prev = from - span;
  const LIM = 2000, range = `&orderBy="time"&startAt=${Math.floor(prev)}&endAt=${Math.ceil(to)}&limitToLast=${LIM}`;
  const [R, C, B, SET, O, CAMP, SURV, USE, MB, DEV] = await Promise.all([fb(env, "reports", "GET", undefined, range), fb(env, "collects", "GET", undefined, range), fb(env, "bins"), fb(env, "settings"), allOffers(env), fb(env, "camp"), fb(env, "surveys"), fb(env, "usage"), muniBeaches(env), fb(env, "devices")]);
  const S = SET || {}; if (O[TRIAL_ID]) O[TRIAL_ID] = await trialFull(env); const sla = { ...DEFAULT_SLA, ...(S.sla || {}) }, want = Array.isArray(b.beaches) && b.beaches.length ? new Set(b.beaches.map(String)) : null, cat = str(b.cat, 40), beaches = MB.filter(x => !want || want.has(x.id));
  const beachAt = (lat, lng) => { if (lat == null) return null; let best = null; for (const x of MB) { const d = distM(lat, lng, x.lat, x.lng); if (d <= x.r && (!best || d < best.d)) best = { d, id: x.id }; } return best && (!want || want.has(best.id)) ? best.id : null; };
  const W = S.weights || {}, dk = t => day(t), days = []; for (let t = from; dk(t) <= dk(to) && days.length < 400; t += 864e5) days.push(dk(t)); if (days.at(-1) !== dk(to)) days.push(dk(to));
  const blank = () => ({ cleanups: 0, verified: 0, staffVerified: 0, pending: 0, rejected: 0, started: 0, items: 0, reports: 0, hazards: 0, open: 0, resolved: 0, duplicates: 0, people: new Set(), ack: [], solve: [], points: 0, cats: {}, risks: {}, kg: 0, kgLow: 0, kgHigh: 0, kgItems: 0, litres: 0, litItems: 0 });
  const cur = blank(), old = blank(), perDay = Object.fromEntries(days.map(d => [d, { c: 0, v: 0, h: 0, p: new Set() }])), binUse = {}, pts = [], alerts = [];
  for (const [id, c] of Object.entries(C || {})) {
    if (!c) continue; const bid = beachAt(c.lat, c.lng); if (!bid || (cat && c.waste !== cat)) continue; const t = c.endTime || c.time, X = c.time >= from ? cur : old, vf = verifOf(c), n = Math.max(1, c.count || 1);
    X.started++; if (c.uid && c.uid !== "deleted") X.people.add(c.uid); if ((c.flags || []).includes("duplicate_photo")) X.duplicates++;
    if (vf === "pending") X.pending++; if (vf === "rejected") X.rejected++;
    if (["auto", "staff"].includes(vf)) { X.cleanups++; X.verified++; if (vf === "staff") X.staffVerified++; X.items += n; X.points += c.points || 0; const k = c.waste || "not_recorded"; X.cats[k] = (X.cats[k] || 0) + n;
      const w = W[k]; if (w && w.g) { X.kg += n * w.g / 1000; X.kgLow += n * (w.g - (w.pm || 0)) / 1000; X.kgHigh += n * (w.g + (w.pm || 0)) / 1000; X.kgItems += n; } if (w && w.l) { X.litres += n * w.l; X.litItems += n; }
      if (X === cur && c.bin) binUse[c.bin] = (binUse[c.bin] || 0) + 1; }
    if (X === cur) { const d = perDay[dk(t)]; if (d) { d.c++; if (["auto", "staff"].includes(vf)) d.v++; if (c.uid) d.p.add(c.uid); } if (vf !== "cancelled") pts.push({ lat: c.lat, lng: c.lng, u: c.uid, k: "litter", waste: c.waste || "", t, b: bid }); }
  }
  for (const [id, r] of Object.entries(R || {})) {
    if (!r || ["rejected", "removed"].includes(r.status)) continue; const bid = beachAt(r.lat, r.lng); if (!bid || (cat && r.waste !== cat)) continue; const X = r.time >= from ? cur : old, st = stageOf(r);
    X.reports++; if (r.uid && r.uid !== "deleted") X.people.add(r.uid); if (st === "merged") continue;
    if (r.level !== "review") { X.hazards++; const k = r.risk || Math.max(3, r.severity || 3); X.risks[k] = (X.risks[k] || 0) + 1; const a = r.ackAt || r.acceptedAt; if (a) X.ack.push((a - r.time) / 60000); if (r.status === "done") { X.resolved++; if (r.doneAt) X.solve.push((r.doneAt - r.time) / 60000); } else X.open++; }
    if (X === cur) { const d = perDay[dk(r.time)]; if (d) { d.h++; if (r.uid) d.p.add(r.uid); } pts.push({ lat: r.lat, lng: r.lng, u: r.uid, k: "hazard", waste: r.waste || r.category, t: r.time, b: bid });
      alerts.push({ id, ref: refOf(id), beach: bid, level: r.level, risk: r.risk || r.severity || 3, title: str(r.title, 80), category: r.category || "", waste: r.waste || "", lat: r.lat, lng: r.lng, approx: !!r.approx, time: r.time, stage: st, overdue: overdue(r, sla, now), ackMin: r.ackAt || r.acceptedAt ? Math.round(((r.ackAt || r.acceptedAt) - r.time) / 60000) : null, solveMin: r.doneAt ? Math.round((r.doneAt - r.time) / 60000) : null, reopens: r.reopens || 0 }); }
  }
  const groups = dbscan(pts.slice(-1500), 80, MIN_GROUP).map(g => { const u = new Set(g.map(x => x.u)).size, w = {}; for (const x of g) w[x.waste || x.k] = (w[x.waste || x.k] || 0) + 1;
    return { lat: +(g.reduce((s, x) => s + x.lat, 0) / g.length).toFixed(4), lng: +(g.reduce((s, x) => s + x.lng, 0) / g.length).toFixed(4), n: g.length, people: u, hazards: g.filter(x => x.k === "hazard").length, days: new Set(g.map(x => dk(x.t))).size, top: Object.entries(w).sort((x, y) => y[1] - x[1])[0][0], beach: g[0].b, strength: u >= 8 && g.length >= 15 ? "strong" : u >= 5 && g.length >= 8 ? "medium" : "weak" }; });
  const hotspots = groups.filter(g => g.people >= MIN_PEOPLE).sort((x, y) => y.n - x.n).slice(0, 20), cells = {};
  for (const p of pts) { const k = p.lat.toFixed(3) + "," + p.lng.toFixed(3), c = cells[k] ||= { lat: +p.lat.toFixed(3), lng: +p.lng.toFixed(3), n: 0, u: new Set() }; c.n++; c.u.add(p.u); }
  const bins = Object.entries(B || {}).filter(([, x]) => x && beachAt(x.lat, x.lng)).slice(0, 1500).map(([id, x]) => { const s = x.sensor, age = s ? (now - s.at) / 60000 : null, rep = Object.values(x.reports || {}).filter(q => now - q.time < 7 * 864e5);
    return { id, name: x.name || "", beach: beachAt(x.lat, x.lng), lat: x.lat, lng: x.lng, state: x.state || "ok", used: binUse[id] || 0, inspectedAt: x.inspectedAt || null, maintenance: x.maintenance || "", accepts: x.accepts || [], visitorReports: rep.length, sensor: s ? { fill: s.fill, battery: s.battery ?? null, temp: s.temp ?? null, at: s.at, stale: age > 180, simulated: !!s.sim, invalid: !!s.invalid } : null }; });
  const fin = X => { const { people, ack, solve, ...y } = X; return { ...y, people: people.size, ackMean: mean(ack), ackMedian: median(ack), solveMean: mean(solve), solveMedian: median(solve), ackN: ack.length, solveN: solve.length, kg: X.kgItems ? Math.round(X.kg * 100) / 100 : null, kgLow: Math.round(X.kgLow * 100) / 100, kgHigh: Math.round(X.kgHigh * 100) / 100, litres: X.litItems ? Math.round(X.litres * 10) / 10 : null }; };
  const cN = fin(cur), pN = fin(old), surveys = Object.entries(SURV || {}).filter(([, x]) => x && (!want || want.has(x.beach))).map(([id, x]) => ({ id, ...x, per100: Math.round(x.count / x.length * 1000) / 10 })).sort((x, y) => x.date < y.date ? -1 : 1);
  const camps = Object.entries(O || {}).filter(([, o]) => o).map(([id, o]) => { const c = (CAMP || {})[id] || {}, v = num(o.value, 0, 1e5); return { id, shop: o.shop, title: o.title, cost: o.cost, stock: o.stock || null, budget: o.budget || null, value: v, issued: (c.issued || 0) - (c.back || 0), used: c.used || 0, demo: !!o.demo || !!env.NS }; });
  const ai = Object.entries(USE || {}).filter(([d]) => d >= dk(from) && d <= dk(to)).reduce((s, [, x]) => ({ calls: s.calls + (x.calls || 0), failed: s.failed + (x.failed || 0), tokIn: s.tokIn + (x.tokIn || 0), tokOut: s.tokOut + (x.tokOut || 0), ms: s.ms + (x.ms || 0) }), { calls: 0, failed: 0, tokIn: 0, tokOut: 0, ms: 0 });
  return { demo: me.id === "demo", space: env.NS ? "demo" : "field", updated: now, from, to, prevFrom: prev, truncated: Object.keys(C || {}).length >= LIM || Object.keys(R || {}).length >= LIM, allBeaches: MB.map(({ id, name, nameAr, lat, lng, r }) => ({ id, name, nameAr, lat, lng, r })),
    now: cN, before: pN, days, perDay: days.map(d => ({ c: perDay[d].c, v: perDay[d].v, h: perDay[d].h, p: perDay[d].p.size })), alerts: alerts.sort((x, y) => y.time - x.time).slice(0, 300), hotspots, hidden: groups.length - hotspots.length, cells: Object.values(cells).filter(c => c.u.size >= MIN_PEOPLE).map(c => ({ lat: c.lat, lng: c.lng, n: c.n })), bins, surveys, camps, ai,
    devices: Object.entries(DEV || {}).filter(([, d]) => d).map(([id, d]) => ({ id, bin: d.bin, simulated: !!d.sim, lastAt: d.lastAt || null })),
    settings: { sla, weights: W, zones: S.zones || {}, finance: S.finance || null, contacts: S.contacts || {}, trial: S.trial || {} }, recs: recommend({ cur: cN, old: pN, hotspots, bins, alerts, beaches: MB, from, to, pts }) };
};
// advice made from the numbers, each with its proof. No numbers -> no advice.
function recommend({ cur, old, hotspots, bins, alerts, beaches, from, to, pts }) {
  const out = [], nm = id => (beaches.find(x => x.id === id) || {}).name || "", add = (k, beach, data, strength) => out.push({ k, beach: nm(beach), beachId: beach, data, strength, from, to });
  for (const h of hotspots.slice(0, 4)) add("hotspot", h.beach, { n: h.n, people: h.people, days: h.days, top: h.top, lat: h.lat, lng: h.lng }, h.strength);
  const g = alerts.filter(a => /glass/.test(a.waste)); if (g.length >= 3) add("glass", g[0].beach, { n: g.length }, g.length >= 8 ? "medium" : "weak");
  const late = alerts.filter(a => a.overdue); if (late.length) add("overdue", late[0].beach, { n: late.length }, "strong");
  for (const x of bins.filter(x => x.visitorReports >= 2 || x.state === "full" || x.state === "maintenance" || (x.sensor && !x.sensor.stale && !x.sensor.invalid && x.sensor.fill >= 85)).slice(0, 4)) add("bin", x.beach, { name: x.name, state: x.state, reports: x.visitorReports, fill: x.sensor ? x.sensor.fill : null, simulated: !!(x.sensor && x.sensor.simulated) }, x.visitorReports >= 3 || x.state !== "ok" ? "medium" : "weak");
  for (const h of hotspots.slice(0, 6)) { const d = bins.filter(x => x.state === "ok").map(x => distM(h.lat, h.lng, x.lat, x.lng)).sort((a, b) => a - b)[0]; if (d == null || d > 150) { add("placement", h.beach, { dist: d == null ? null : Math.round(d), n: h.n, people: h.people }, h.strength); break; } }
  const hr = new Array(24).fill(0); for (const p of pts) hr[new Date(p.t + 4 * 36e5).getUTCHours()]++; if (pts.length >= 30) { let s = 0, best = 0; for (let i = 0; i < 24; i++) { const v = hr[i] + hr[(i + 1) % 24] + hr[(i + 2) % 24]; if (v > best) { best = v; s = i; } } if (best / pts.length >= 0.4) add("schedule", pts[0].b, { from: s, to: (s + 3) % 24, share: Math.round(best / pts.length * 100), n: pts.length }, pts.length >= 80 ? "medium" : "weak"); }
  if (cur.started >= 10 && cur.started - cur.verified - cur.pending > cur.started * 0.5) add("signs", beaches[0].id, { started: cur.started, verified: cur.verified }, "weak");
  return out;
}
const SETTING = {                                                   // every setting is checked before it is saved
  sla: v => { const o = {}; for (const k of Object.keys(DEFAULT_SLA)) { const x = num(v && v[k], 1, 10080); if (x == null) throw bad("value"); o[k] = Math.round(x); } return o; },
  weights: v => { const o = {}; for (const [k, x] of Object.entries(v || {})) if (WASTE_RISK[k] && x) { const g = num(x.g, 0.01, 1e5), l = num(x.l, 0.001, 1e4), src = str(x.source, 120); if (!g && !l) continue; if (!src) throw bad("source"); o[k] = { ...(g ? { g } : {}), ...(l ? { l } : {}), pm: num(x.pm, 0, 1e5) || 0, source: src, at: Date.now() }; } return o; },
  zones: v => Object.fromEntries(Object.values(v || {}).slice(0, 30).map(z => { const lat = num(z.lat, -90, 90), lng = num(z.lng, -180, 180), r = num(z.r, 5, 20000), name = str(z.name, 50); if (lat == null || lng == null || !r || !name) throw bad("value"); return [pushKey(), { name, lat, lng, r }]; })),
  mbeaches: v => Object.fromEntries(Object.values(v || {}).slice(0, 30).map(z => { const lat = num(z.lat, -90, 90), lng = num(z.lng, -180, 180), r = num(z.r, 50, 20000), name = str(z.name, 50); if (lat == null || lng == null || !r || !name) throw bad("value"); return [/^b[a-z0-9]{12,30}$/.test(z.id) ? z.id : "b" + pushKey(), { name, nameAr: str(z.nameAr, 50) || name, lat, lng, r }]; })),
  finance: v => { const o = {}; for (const k of ["beaches", "price", "ai", "hosting", "maintenance", "support", "sponsor", "voucher", "participants", "cleanupsEach", "fixed", "pilotBudget", "rewardBudget"]) { const x = num(v && v[k], 0, 1e8); if (x != null) o[k] = x; } return o; },
  contacts: v => Object.fromEntries(Object.values(v || {}).slice(0, 8).map(c => { const name = str(c.name, 50), phone = str(c.phone, 20).replace(/[^\d+ ]/g, ""); if (!name || phone.length < 3) throw bad("value"); return [pushKey(), { name, phone }]; })),
  trial: v => ({ sid: KEY(v && v.sid) === "_none_" ? "" : KEY(v && v.sid), shop: str(v && v.shop, 40), stock: num(v && v.stock, 1, 1e6) || 0, budget: num(v && v.budget, 0, 1e7) || 0, value: num(v && v.value, 0, 1e5) || 0 }) };
A["m.set"] = async (env, b, req) => { const me = await officer(env, req, true), k = String(b.key || ""); if (!Object.hasOwn(SETTING, k)) throw bad("bad"); const v = SETTING[k](b.value); await fb(env, `settings/${k}`, "PUT", Object.keys(v).length ? v : null); await audit(env, "officer " + me.id, "settings." + k, k); return { value: v }; };
A["m.surveyAdd"] = async (env, b, req) => {
  const me = await officer(env, req, true), length = num(b.length, 10, 20000), count = num(b.count, 0, 1e6), date = /^\d{4}-\d\d-\d\d$/.test(b.date) ? b.date : null, beach = (await muniBeaches(env)).find(x => x.id === b.beach); if (!length || count == null || !date || !beach || date > day()) throw bad("value");
  const id = pushKey(); await fb(env, `surveys/${id}`, "PUT", { beach: beach.id, section: str(b.section, 50), zone: b.zone === "reference" ? "reference" : "pilot", phase: b.phase === "followup" ? "followup" : "baseline", length, count: Math.round(count), kg: num(b.kg, 0, 1e5), date, time: str(b.time, 5), weather: str(b.weather, 40), visitors: str(b.visitors, 40), cleaning: str(b.cleaning, 60), note: str(b.note, 200), by: me.id, at: Date.now() }); return { id };
};
A["m.surveyRemove"] = async (env, b, req) => { const me = await officer(env, req, true), id = KEY(b.id); await fb(env, `surveys/${id}`, "DELETE"); await audit(env, "officer " + me.id, "survey.remove", id); return {}; };
A["m.deviceAdd"] = async (env, b, req) => {                            // the key is shown once; only its fingerprint is kept
  const me = await officer(env, req, true), bin = KEY(b.bin); if (!await fb(env, `bins/${bin}`)) throw bad("nobin");
  const id = "D" + hex(crypto.getRandomValues(new Uint8Array(4))), key = hex(crypto.getRandomValues(new Uint8Array(24)));
  await fb(env, `devices/${id}`, "PUT", { bin, key: hex(await crypto.subtle.digest("SHA-256", enc.encode(key))), sim: !!env.NS || !!b.simulated, added: Date.now() }); await audit(env, "officer " + me.id, "device.add", id); return { device: id, key };
};
A["m.deviceRemove"] = async (env, b, req) => { const me = await officer(env, req, true), id = KEY(b.id); await fb(env, `devices/${id}`, "DELETE"); await audit(env, "officer " + me.id, "device.remove", id); return {}; };

// ================= BIN SENSORS (optional, ready for later) =================
async function saveReading(env, id, d, b) {
  const at = num(b.at, 1.5e12, 4e12) ?? Date.now(), fill = num(b.fill, 0, 100), kg = num(b.kg, 0, 2000), battery = num(b.battery, 0, 100), temp = num(b.temp, -20, 90);
  if (Math.abs(Date.now() - at) > 15 * 60e3) throw bad("clock"); if (at <= (d.lastAt || 0)) throw bad("replay");
  const invalid = fill == null, limit = (await fb(env, "settings/fillLimit")) || 85, old = await fb(env, `bins/${d.bin}`); if (!old) throw bad("nobin");
  const up = { [`devices/${id}/lastAt`]: at, [`bins/${d.bin}/sensor`]: { fill: invalid ? (old.sensor && old.sensor.fill) ?? null : fill, at: invalid ? (old.sensor && old.sensor.at) || at : at, ...(battery != null ? { battery } : {}), ...(temp != null ? { temp } : {}), ...(d.sim ? { sim: true } : {}), ...(invalid ? { invalid: true } : {}) } };
  if (!invalid) { up[`readings/${d.bin}/${pushKey()}`] = { fill, ...(kg != null ? { kg } : {}), ...(battery != null ? { battery } : {}), at, ...(d.sim ? { sim: true } : {}) };
    if ((!d.sim || env.NS) && fill >= limit && binOpen(old)) Object.assign(up, { [`bins/${d.bin}/state`]: "full", [`bins/${d.bin}/stateAt`]: at, [`bins/${d.bin}/stateFrom`]: "sensor" });   // a simulated sensor never changes a real bin
    if ((!d.sim || env.NS) && fill < limit - 25 && old.state === "full" && old.stateFrom === "sensor") Object.assign(up, { [`bins/${d.bin}/state`]: "ok", [`bins/${d.bin}/stateAt`]: at }); }
  await fbMulti(env, up); if (invalid) throw bad("reading"); return { saved: true, simulated: !!d.sim };
}
A["iot.reading"] = async (env, b) => {
  const id = KEY(b.device), d = await fb(env, `devices/${id}`); if (!d || !safeEq(hex(await crypto.subtle.digest("SHA-256", enc.encode(String(b.key || "")))), d.key)) throw new ApiError(401, "auth"); return saveReading(env, id, d, b);
};
A["demo.sensor"] = async (env, b, req) => {                            // the sensor simulator: works only inside the demonstration
  await officer(env, req, true); if (env.NS !== "demo/") throw new ApiError(403, "demo"); const bin = KEY(b.bin), id = "sim" + bin.slice(0, 20), kind = String(b.kind || ""), fill = { empty: 4, part: 45, nearly: 80, full: 97 }[kind];
  if (kind === "offline") { const at = Date.now() - 6 * 3600e3; await fbMulti(env, { [`bins/${bin}/sensor/at`]: at, [`bins/${bin}/sensor/sim`]: true, [`bins/${bin}/sensor/fill`]: 40, [`bins/${bin}/sensor/invalid`]: null }); return { stale: true }; }
  if (fill == null && kind !== "invalid") throw bad("bad");
  const d = await fb(env, `devices/${id}`) || { bin, sim: true, key: "none", lastAt: 0 }; await fb(env, `devices/${id}`, "PUT", d);
  try { return await saveReading(env, id, d, { at: Date.now(), fill: kind === "invalid" ? 250 : fill, battery: 88, temp: 31 }); } catch (e) { if (e.code === "reading") return { refused: true }; throw e; }
};

// ================= DEMONSTRATION (everything under /demo, never mixed with real records) =================
const demoOn = env => String(env.DEMO_MODE || "on").toLowerCase() !== "off", demoEnv = env => ({ ...env, NS: "demo/" });
const DEMO_PIC = t => "data:image/svg+xml;utf8," + encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" width="480" height="300"><rect width="480" height="300" fill="#DCE5E3"/><text x="240" y="140" font-family="sans-serif" font-size="26" fill="#0F3A44" text-anchor="middle">${t}</text><text x="240" y="176" font-family="sans-serif" font-size="17" fill="#4A6068" text-anchor="middle">Demonstration record - no real photo</text></svg>`);
function demoData(now = Date.now()) {                                   // invented records for showing the system. The same every time, moved to today's date.
  let z = 20261; const rnd = () => (z = (z * 16807) % 2147483647) / 2147483647, pick = a => a[Math.floor(rnd() * a.length)], D = 864e5, root = { bins: {}, reports: {}, collects: {}, photos: {}, users: {}, offers: {}, shops: {}, camp: {}, shopTx: {}, redeemed: {}, surveys: {}, guards: {}, settings: {} }; let k = 0;
  const key = t => Math.floor(t).toString(36).padStart(9, "0") + "d" + (k++).toString(36).padStart(4, "0"), M = 1 / 111000, spot = (b, dx, dy, s) => ({ lat: +(b.lat + (dy + (rnd() - .5) * s) * M).toFixed(6), lng: +(b.lng + (dx + (rnd() - .5) * s) * M / Math.cos(b.lat * Math.PI / 180)).toFixed(6) });
  DEMO_BEACHES.forEach((b, i) => { for (let j = 0; j < [6, 4, 3][i]; j++) { const id = `bin${i}${j}`; root.bins[id] = { name: `DEMO-${["MIR", "DHA", "SIL"][i]}-${j + 1}`, ...spot(b, (j - 2) * 160, j % 2 ? 40 : -40, 10), time: now - 60 * D, state: i === 0 && j === 3 ? "maintenance" : "ok", inspectedAt: now - (j + 1) * 2 * D, litres: 120, demo: true }; } });
  root.bins.bin01.sensor = { fill: 38, battery: 91, temp: 30, at: now - 12 * 60e3, sim: true }; root.bins.bin02.sensor = { fill: 88, battery: 74, temp: 31, at: now - 9 * 60e3, sim: true }; root.bins.bin02.state = "full"; root.bins.bin02.stateFrom = "sensor"; root.bins.bin04.sensor = { fill: 52, battery: 12, at: now - 9 * 3600e3, sim: true };
  root.bins.bin03.reports = { x1: { what: "full", time: now - D }, x2: { what: "broken", time: now - 2 * D } }; root.bins.bin03.maintenance = "Lid broken (demo)";
  for (let i = 0; i < 24; i++) root.users["dv" + i] = { points: 0, since: now - 70 * D, demo: true };
  const cats = ["plastic_bottle", "plastic_bottle", "plastic_bottle", "cup", "cup", "food_wrapper", "aluminium_can", "plastic_bag", "paper_packaging"], area = [[0, 320, 60], [0, 320, 60], [0, -310, 30], [0, 0, 0], [1, 60, 20], [1, 60, 20], [2, 0, 0]];
  for (let i = 0; i < 190; i++) { const a = pick(area), b = DEMO_BEACHES[a[0]], d = Math.floor(Math.pow(rnd(), 1.35) * 59), t = now - d * D - (2 + rnd() * 3) * 3600e3 - 60e3, id = key(t), r = rnd(), st = r < .78 ? "done" : r < .84 ? "held" : r < .9 ? "rejected" : r < .95 ? "expired" : "cancelled", n = 1 + Math.floor(rnd() * 4), u = "dv" + Math.floor(rnd() * 24), hot = a[1] !== 0;
    root.collects[id] = { uid: u, count: n, countBy: "ai", waste: pick(cats), ...spot(b, a[1], a[2], hot ? 70 : 900), time: t, status: st, verif: { done: rnd() < .12 ? "staff" : "auto", held: "pending" }[st] || st, demo: true, ...(st === "done" ? { points: collectPoints(n), endTime: t + 8 * 60e3, bin: `bin${a[0]}${Math.floor(rnd() * 3)}` } : {}), ...(st === "held" ? { endTime: t + 9 * 60e3, flags: [pick(["duplicate_photo", "location_not_verified", "many_in_ten_minutes"])] } : {}) }; }
  const hz = [["broken_glass", "Broken glass near the steps", "high", 4, "large_debris"], ["broken_glass", "Glass pieces in the sand", "high", 4, "large_debris"], ["fishing_net", "Fishing net on the shore", "high", 4, "large_debris"], ["oil_contamination", "Dark oily patches", "urgent", 5, "oil_tar"], ["wildlife", "Turtle caught in a rope", "urgent", 5, "trapped_animal"], ["chemical_container", "Unknown blue drum", "urgent", 5, "large_debris"], ["sharp_metal", "Rusty metal sheet", "high", 4, "large_debris"]];
  root.guards = { gdemo1: { name: "Demo guard A", active: true, onDuty: false, ver: 1, demo: true }, gdemo2: { name: "Demo guard B", active: true, onDuty: false, ver: 1, demo: true } };
  for (let i = 0; i < 34; i++) { const h = i < 3 ? hz[[1, 3, 2][i]] : pick(hz), bi = i < 3 ? 0 : pick([0, 0, 1, 2]), t = i === 0 ? now - 4 * 60e3 : i === 1 ? now - 26 * 60e3 : i === 2 ? now - 7 * 3600e3 : now - (1 + rnd() * 57) * D, id = key(t), done = i >= 3, ack = t + (3 + rnd() * 18) * 60e3, sv = ack + (15 + rnd() * 120) * 60e3;
    root.reports[id] = { uid: "dv" + Math.floor(rnd() * 24), category: h[4], waste: h[0], risk: h[3], level: h[2], severity: h[3], title: h[1], reasons: ["Demonstration record."], ...spot(DEMO_BEACHES[bi], i % 3 ? 150 : 320, 50, 500), time: t, demo: true, src: "demo", status: done ? "done" : "new", ...(done || i === 2 ? { ackAt: ack } : {}), ...(done ? { guard: "gdemo1", acceptedAt: ack + 60e3, doneAt: sv, doneBy: "gdemo1" } : {}), log: { a1: { by: "visitor", what: "reported", time: t }, ...(done ? { a2: { by: "guard Demo guard A", what: "accepted", time: ack }, a3: { by: "guard Demo guard A", what: "done", time: sv } } : {}) } };
    root.photos["r_" + id] = DEMO_PIC(h[0].replace(/_/g, " ")); }
  { const t = now - 40 * 60e3, id = key(t); root.reports[id] = { uid: "dv3", category: "unclear", waste: "unidentifiable", risk: 3, level: "review", severity: 3, title: "Something a person should check", reasons: ["Demonstration record."], ...spot(DEMO_BEACHES[0], 30, 20, 50), time: t, demo: true, src: "demo", status: "new", noPhoto: true }; }
  root.shops.sdemo = { name: "Demo Beach Café", user: "demoshop", demo: true, lat: DEMO_BEACHES[0].lat, lng: DEMO_BEACHES[0].lng, delivery: true, since: now - 60 * D }; root.shops.sdemo2 = { name: "Demo Kayak Hut", user: "demoshop2", demo: true, since: now - 60 * D };
  root.offers = { sdemo1: { shop: "Demo Beach Café", sid: "sdemo", item: "Cold water", disc: "Free", title: "Free Cold water", cost: 50, cat: "drinks", level: "bronze", lat: DEMO_BEACHES[0].lat, lng: DEMO_BEACHES[0].lng, stock: 100, budget: 300, value: 2, demo: true }, sdemo2: { shop: "Demo Beach Café", sid: "sdemo", item: "Coffee", disc: "50% off", title: "50% off Coffee", cost: 60, cat: "drinks", level: "bronze", lat: DEMO_BEACHES[0].lat, lng: DEMO_BEACHES[0].lng, stock: 300, budget: 1500, value: 5, demo: true }, sdemo3: { shop: "Demo Kayak Hut", sid: "sdemo2", item: "Reusable bottle", disc: "30% off", title: "30% off Reusable bottle", cost: 200, cat: "beach_gear", level: "bronze", stock: 40, budget: 600, value: 15, demo: true } };
  root.settings = { trial: { sid: "sdemo", shop: "Demo Beach Café", stock: 300, budget: 1500, value: 5 }, area: { lat: DEMO_BEACHES[0].lat, lng: DEMO_BEACHES[0].lng, km: 150, name: "Al Dhafra (demo)" }, zones: { z1: { name: "Rocks (demo)", lat: DEMO_BEACHES[0].lat + 400 * M, lng: DEMO_BEACHES[0].lng, r: 90 } } };
  for (const [o, n] of [["sdemo1", 21], ["sdemo2", 34], ["trial50", 12]]) { const O = o === "trial50" ? { title: "50% off a drink", value: 5 } : root.offers[o]; let used = 0; for (let i = 0; i < n; i++) if (rnd() < .7) { used++; (root.shopTx.sdemo ||= {})["DEMO" + (k++).toString(36).toUpperCase()] = { title: O.title, value: O.value, time: now - rnd() * 50 * D, offer: o }; } root.camp[o] = { issued: n, used, back: 0 }; }
  [["pilot", "baseline", 52, 46], ["reference", "baseline", 52, 41], ["pilot", "followup", 24, 33], ["reference", "followup", 24, 40], ["pilot", "followup", 3, 27], ["reference", "followup", 3, 42]].forEach(([zone, phase, d, count], i) => { root.surveys["s" + i] = { beach: "almirfa", section: zone === "pilot" ? "Demo section A" : "Demo section B", zone, phase, length: 100, count, date: day(now - d * D), time: "07:30", weather: "Clear", visitors: "Low", cleaning: "Daily 06:00", by: "demo", demo: true, at: now - d * D }; });
  root.meta = { seeded: now }; return root;
}
async function demoReset(env) { if (env.NS !== "demo/") throw new ApiError(500, "setup"); await fb(env, "", "PUT", demoData()); }   // writes only to /demo: the path is fixed by env.NS
A["demo.start"] = async (env0, b) => {
  if (!demoOn(env0)) throw new ApiError(403, "demooff"); const env = demoEnv(env0), m = await fb(env, "meta"); if (!m || Date.now() - m.seeded > 864e5) await demoReset(env);
  if (b.role === "guard") return { demo: true, name: "Demo guard", token: await makeToken(env, "a", "demo", 1) };
  if (b.role === "merchant") return { demo: true, sid: "sdemo", name: "Demo Beach Café", token: await makeToken(env, "s", "sdemo", 1) };
  if (b.role === "municipality") return { demo: true, name: "Demo officer", token: await makeToken(env0, "m", "demo", 1) };
  const uid = "d" + hex(crypto.getRandomValues(new Uint8Array(8))); await fb(env, `users/${uid}`, "PUT", { points: 45, earned: 45, since: Date.now(), account: "demo-visitor", demo: true, history: { start: { pts: 45, why: "Demo start points", time: Date.now(), bal: 45 } } });
  return { demo: true, user: "demo-visitor", uid, spot: { lat: DEMO_BEACHES[0].lat, lng: DEMO_BEACHES[0].lng }, token: await makeToken(env, "u", uid, 1) };
};
A["demo.reset"] = async (env, b, req) => { if (env.NS !== "demo/") throw new ApiError(403, "demo"); const t = peek(req); await who(env, req, t && t.t); await demoReset(env); return { reset: true }; };
const peek = req => { try { return JSON.parse(new TextDecoder().decode(fromB64u((req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").split(".")[0]))); } catch { return null; } };

// ================= CLEANING UP OLD DATA (only when RETENTION_DAYS is set) =================
async function tidy(env) {
  const now = Date.now(), cutKey = t => Math.floor(t).toString(36).padStart(9, "0"), old = async (path, t, n = 60) => Object.entries(await fb(env, path, "GET", undefined, `&orderBy="time"&endAt=${Math.floor(t)}&limitToLast=${n}`) || {}), up = {};
  for (const [id] of await old("idem", now - 2 * 864e5, 200)) up[`idem/${id}`] = null;
  const d = num(env.RETENTION_DAYS, 1, 3650);
  if (d) { for (const [id] of await old("pending", now - 864e5)) { up[`pending/${id}`] = null; up[`photos/p_${id}`] = null; }
    const cur = await fb(env, "sys/tidy") || {}, end = cutKey(now - d * 864e5), step = async k => Object.entries(await fb(env, k, "GET", undefined, `&orderBy="$key"&startAt="${cur[k] || "0"}"&endAt="${end}"&limitToFirst=60`) || {}).filter(([id]) => id !== cur[k]);
    const C = await step("collects"), R0 = await step("reports"), R = R0.filter(([, r]) => ["done", "rejected", "merged", "removed"].includes(r.status));   // walks forward a little every hour; open cases are kept
    if (C.length) up["sys/tidy/collects"] = C.at(-1)[0]; if (R0.length) up["sys/tidy/reports"] = R0.at(-1)[0];
    for (const [id, c] of C) { for (const k of ["before", "after", "cleared"]) up[`photos/c_${id}_${k}`] = null; up[`collects/${id}/tidy`] = true; if (c.lat != null) { up[`collects/${id}/lat`] = +c.lat.toFixed(3); up[`collects/${id}/lng`] = +c.lng.toFixed(3); } }
    for (const [id] of R) { up[`photos/r_${id}`] = null; up[`photos/r_${id}_after`] = null; up[`reports/${id}/tidy`] = true; } }
  if (Object.keys(up).length) await fbMulti(env, up); return Object.keys(up).length;
}

// the same request sent twice (weak signal, double tap, phone back online) is answered once: the second time gets the first answer
const ONCE = new Set(["analyze", "submit", "report.manual", "collect.finish", "reward.redeem", "order.create"]);
async function once(env, b, req, fn) {
  if (!ONCE.has(b.action) || typeof b.idem !== "string" || b.idem.length < 8) return fn(env, b, req);
  const d = peek(req), k = asKey((await hmac(env, `${d && d.id}|${b.action}|${b.idem.slice(0, 80)}`)).slice(0, 32)), path = `idem/${k}`;
  const t = await txn(env, path, x => !x || (!x.out && Date.now() - x.time > 120e3) ? { time: Date.now() } : undefined);
  if (!t.ok) { if (t.value && t.value.out) return { ...JSON.parse(t.value.out), replay: true }; throw new ApiError(409, "working"); }
  try { const out = await fn(env, b, req), s = JSON.stringify(out); await fb(env, path, "PUT", { time: Date.now(), out: s.length < 60000 ? s : "{}" }); return out; }
  catch (e) { await fb(env, path, "DELETE").catch(() => {}); throw e; }
}
// a light brake per address, in memory only (each Cloudflare machine counts for itself)
const hits = new Map(); function brake(ip) { const m = Math.floor(Date.now() / 60000), h = hits.get(ip); if (hits.size > 5000) hits.clear(); if (!h || h.m !== m) { hits.set(ip, { m, n: 1 }); return; } if (++h.n > 600) throw new ApiError(429, "slow"); }

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const allowed = (env.ALLOWED_ORIGIN || "").split(",").map(s => s.trim()).filter(Boolean);
    const okOrigin = !origin || allowed.length === 0 || allowed.includes(origin) || /^https:\/\/[a-z0-9-]+\.onrender\.com$/.test(origin) /* any of our Render sites: visitor, guard, shop */ || origin === "app://savemybeach" || origin === "https://appassets.androidplatform.net";   // the Windows and Android apps
    const cors = { "Access-Control-Allow-Origin": origin && okOrigin ? origin : (allowed[0] || "*"),
      "Access-Control-Allow-Methods": "POST, OPTIONS", "Access-Control-Allow-Headers": "Content-Type, Authorization", "Vary": "Origin" };
    if (request.method === "OPTIONS") return new Response(null, { headers: cors });
    if (request.method !== "POST") return new Response("Save My Beach server is running ✓", { headers: cors });
    try {
      if (!okOrigin) throw new ApiError(403, "origin");
      brake(request.headers.get("CF-Connecting-IP") || "local");
      const raw = await request.text();
      if (raw.length > ((raw.startsWith('{"action":"a.offerScan"') || raw.startsWith('{"action":"a.shopBot"') || raw.startsWith('{"action":"sh.scan"')) ? 1500000 : 400000)) throw bad("big");   // brochure photos need more detail
      let b; try { b = JSON.parse(raw || "{}"); } catch { throw bad("bad"); }
      const fn = Object.hasOwn(A, b.action) ? A[b.action] : null;
      if (!fn) throw bad("bad");
      if ((DEMO_BLOCKED.has(b.action) || (b.action === "a.redeemCheck" && b.use)) && isDemoToken(request) && !(T1 => T1 && T1.ns === "demo")(peek(request))) throw new ApiError(403, "demo");   // demo = view only
      // the person can pick the AI in the app: "trained" (our model) or "groq" (Groq vision AI)
      const T0 = peek(request), space = T0 && T0.ns === "demo" ? demoEnv(env) : T0 && T0.t === "m" && b.demo === true && demoOn(env) ? demoEnv(env) : env;   // checked again in who(): a token cannot change its own space
      if (space.NS && T0.t === "m") { const m = await fb(space, "meta"); if (!m) await demoReset(space); }
      const E = (b.ai === "trained" || b.ai === "smart" || (b.ai === "groq" && env.GROQ_API_KEY)) ? { ...space, AI_MODE: b.ai } : space;
      const out = await once(E, b, request, fn);
      if (b.action === "u.home") { out.groqReady = !!env.GROQ_API_KEY; out.aiDefault = aiMode(env); }
      return json({ ok: true, ...out }, 200, cors);
    } catch (e) {
      const status = e instanceof ApiError ? e.status : 500;
      if (!(e instanceof ApiError)) console.log(JSON.stringify({ at: "server", error: e && e.message, stack: String(e && e.stack).slice(0, 600) })); else if (status >= 500) console.log(JSON.stringify({ at: "server", code: e.code }));
      return json({ ok: false, error: e instanceof ApiError ? e.code : "server" }, status, cors);
    }
  },
  async scheduled(event, env, ctx) { if (new Date().getUTCMinutes() === 7) ctx.waitUntil(tidy(env).catch(e => console.log(JSON.stringify({ at: "tidy", error: e && e.message })))); ctx.waitUntil(escalate(env).catch(e => console.log("escalate", e && e.message))); },
};
function json(obj, status, headers) { return new Response(JSON.stringify(obj), { status, headers: { ...headers, "Content-Type": "application/json" } }); }
