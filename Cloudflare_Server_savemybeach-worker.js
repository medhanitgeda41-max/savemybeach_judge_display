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
const noQr = ({ qr, ...x }) => ({ ...x, hasQr: !!qr });   // never send a bin's QR secret to anyone but the guard who prints it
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
async function fb(env, path, method = "GET", body, query = "") {
  if (!env.FIREBASE_DB) throw new ApiError(500, "setup");
  const tok = await googleToken(env);
  const r = await fetch(`${env.FIREBASE_DB}/${path}.json?access_token=${tok}${query}`, {
    method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!r.ok) throw new ApiError(502, "db");
  return r.json();
}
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
async function makeToken(env, t, id, days, extra = {}) { const p = b64uStr(JSON.stringify({ t, id, exp: Date.now() + days * 864e5, ...extra })); return p + "." + await hmac(env, p); }
async function who(env, req, type) {
  const [p, s] = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").split(".");
  if (!p || !s || !safeEq(await hmac(env, p), s)) throw new ApiError(401, "auth");
  let d; try { d = JSON.parse(new TextDecoder().decode(fromB64u(p))); } catch { throw new ApiError(401, "auth"); }
  if (!d.exp || d.exp < Date.now() || d.t !== type) throw new ApiError(401, "auth");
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
  try {
    const content = [{ type: "text", text: prompt }, ...photos.map(url => ({ type: "image_url", image_url: { url } }))];
    const r = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + env.GROQ_API_KEY },
      body: JSON.stringify({ model: model || env.VISION_MODEL || DEFAULT_VISION, temperature: 0.1, max_tokens: 600, messages: [{ role: "user", content }] }) });
    if (!r.ok) { const t = (await r.text()).slice(0, 300); console.log("vision http", r.status, t); visionNote = `Groq error ${r.status}: ${t.slice(0, 160)}`; return null; }
    const j = await r.json();
    const out = parseJson(j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content);
    visionNote = out ? "ok" : "Groq answered but not in the expected format";
    return out;
  } catch (e) { console.log("vision error", e && e.message); visionNote = "Groq not reachable: " + (e && e.message); return null; }
}
const CHECK_PROMPT = `You are the safety analyst of a beach-protection app in Al Dhafra, UAE. A member of the public sent this photo.
Study it carefully and judge HOW SERIOUS the situation is before anyone is alerted. Answer ONLY with JSON:
{"is_beach":true|false (false if the photo is NOT taken outdoors on a beach, coast or sea shore - e.g. a room, a screen, a street, food, a selfie),
 "category":"trapped_animal|oil_tar|large_debris|small_litter|fine|unclear",
 "severity":1-5,
 "reasons":["2 to 4 short reasons for the severity, what you actually see"],
 "animal":"species or empty","alive":true|false|null,"distress":"none|low|high",
 "count":number of separate litter items you can see (0 if none),
 "items":"short list e.g. 3 plastic bottles, 1 can",
 "size":"small|medium|large|very large",
 "area_m2":rough area covered by the oil or litter in square metres (0 if none),
 "near_water":true|false,
 "people_risk":true|false,
 "hazard":"none|glass|needle|chemical|sharp metal|fire",
 "safe_to_pick_up":true|false,
 "title":"max 8 words for a guard",
 "bring":"what a guard should bring, max 6 words",
 "summary":"one sentence for a beach guard",
 "confidence":0 to 1}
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
Be strict: do not raise severity for things you cannot see.`;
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
    if (!o || id === rid || o.category !== r.category || ["done", "rejected", "merged"].includes(o.status)) continue;
    if (Date.now() - o.time < 3 * 3600e3 && o.lat != null && r.lat != null && distM(o.lat, o.lng, r.lat, r.lng) < 80) { mergeWith = id; break; }
  }
  add("Not already reported nearby", !mergeWith, mergeWith ? "Same problem reported within 80 m in the last 3 hours - added as a witness" : "No open report of this nearby");
  // 2) inside the area the beach team covers?
  const area = await fb(env, "settings/area");
  if (r.demo) add("Demo photo", true, "Chosen from the gallery for a demo - location and photo date not checked, no points");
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
  // 5) second opinion from a stronger AI model, looking for fakes
  const useAi = aiMode(env) === "groq" || (aiMode(env) === "smart" && r.src === "ai");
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
  } else if (!useAi) {
    const sure = (r.conf || 0) >= 0.75;
    add("Trained model is sure", sure, `${Math.round((r.conf || 0) * 100)}% sure`);
    if (!sure && verdict === "confirm" && r.category !== "trapped_animal") verdict = "unsure";
  } else add("Second AI opinion", true, "Not available - checked by the first AI only");
  if (mergeWith && verdict !== "reject") verdict = "merge";
  return { verdict, reason, checks, mergeWith, at: Date.now() };
}

// phone model labels -> categories (used when the vision AI is not available)
const MIN_CONF = 0.6;            // trained model must be at least 60% sure, otherwise a person checks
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

async function addPoints(env, uid, pts, why, extra = {}) {
  const u = await fb(env, `users/${uid}`) || {};
  const total = (u.points || 0) + pts;
  await fbMulti(env, { [`users/${uid}/points`]: total, [`users/${uid}/earned`]: (u.earned || u.points || 0) + Math.max(0, pts),
    [`users/${uid}/history/${pushKey()}`]: { pts, why, time: Date.now(), ...extra } });
  return total;
}

// ================= ACTIONS =================
const A = {};

// ----- beachgoer (anonymous phone, no name or phone number) -----
A["u.start"] = async (env) => {
  const uid = "u" + hex(crypto.getRandomValues(new Uint8Array(8)));
  await fb(env, `users/${uid}`, "PUT", { points: 0, since: Date.now() });
  return { uid, token: await makeToken(env, "u", uid, 3650) };
};
A["u.home"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  const [u, offers, bins, SH] = await Promise.all([fb(env, `users/${uid}`), allOffers(env), fb(env, "bins"), fb(env, "shops")]);
  const contact = sid => { const x = sid && SH && SH[sid]; return x ? { ...(x.wa ? { wa: x.wa } : {}), ...(x.web ? { web: x.web } : {}) } : {}; };
  const ids = Object.entries((u && u.mine) || {}).sort((a, b) => b[1] - a[1]).slice(0, 15).map(x => x[0]);
  const cids = Object.entries((u && u.cleanups) || {}).sort((a, b) => b[1] - a[1]).slice(0, 15).map(x => x[0]);
  const [reps, cols] = await Promise.all([Promise.all(ids.map(id => fb(env, `reports/${id}`))), Promise.all(cids.map(id => fb(env, `collects/${id}`)))]);
  const mine = {}; ids.forEach((id, i) => { if (reps[i]) mine[id] = reps[i]; });
  return { account: (u && u.account) || "", demoUser: uid === "udemo", orders: await myOrders(env, u),

    points: (u && u.points) || 0,
    trash: (u && u.trash) || 0,                                         // pieces of trash this person put in a bin
    earned: (u && (u.earned || u.points)) || 0,
    level: levelOf((u && (u.earned || u.points)) || 0), levels: LEVELS, pointSteps: POINT_STEPS.map(([m, p]) => [m === Infinity ? null : m, p]),
    history: Object.values((u && u.history) || {}).sort((a, b) => b.time - a.time).slice(0, 15),
    codes: Object.values((u && u.codes) || {}).sort((a, b) => b.time - a.time).slice(0, 10),
    offers: Object.entries(offers || {}).filter(([, o]) => o).map(([id, o]) => ({ id, ...o, ...contact(o.sid) })),
    bins: Object.entries(bins || {}).slice(0, 50).map(([id, x]) => noQr({ id, ...x })), binCount: Object.keys(bins || {}).length,
    reports: Object.entries(mine).map(([id, r]) => ({ id, kind: "report", level: r.level, severity: r.severity || 0, title: r.title, status: r.status, time: r.time, reason: r.rejectReason || "" }))
      .concat(cids.map((id, i) => cols[i] && { id, kind: "cleanup", title: cols[i].items || `${cols[i].count} items`, status: cols[i].status, points: cols[i].points || 0, time: cols[i].time, reason: cols[i].reason || "" }).filter(Boolean))
      .sort((a, b) => b.time - a.time),
    checks: Object.values((u && u.checks) || {}).sort((a, b) => b.time - a.time).slice(0, 10),
  };
};

// STEP 1 - one photo -> the AI studies it and judges how serious it is. Nothing is sent to anyone yet.
const SEV_WORD = ["", "None", "Minor", "Moderate", "Serious", "Critical"];
function decide(ai, phone, userCount) {
  let category, src;
  if (ai && ai.category) { category = String(ai.category); src = "ai"; }
  else { category = phone.ood ? "notbeach" : phone.conf >= MIN_CONF ? (FROM_PHONE[phone.label] || "unclear") : "unclear"; src = "phone"; }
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
    if (category === "unclear") reasons.push(`It is less than ${Math.round(MIN_CONF * 100)}% sure, so a person from the beach team checks it.`);
    if (category === "trapped_animal") reasons.push("Animals in trouble always go to the nearest guard straight away.");
    if (category === "oil_tar") reasons.push("Oil and tar are harmful to wildlife and people, so a guard is alerted.");
    if (category === "small_litter") reasons.push("Small litter is safe to pick up and bring to a bin.");
    if (category === "notbeach") reasons.push(phone.ood ? "Our model says this doesn't look like any beach photo it knows." : "Only photos taken on the beach can be reported.");
    if (phone.label === "heavy_litter" && category === "large_debris") reasons.push("A lot of litter in one place: too much for one person, so the beach team is told.");
  }
  if (!reasons.length) reasons.push("Checked by the vision AI.");
  return {
    route, category, severity, severityWord: SEV_WORD[severity], reasons, src, hazard, count,
    animal: str(ai && ai.animal, 40), alive: ai ? ai.alive ?? null : null, distress: str(ai && ai.distress, 10),
    items: str(ai && ai.items, 120), size: str(ai && ai.size, 12), area: Math.max(0, Math.round(Number(ai && ai.area_m2) || 0)),
    nearWater: !!(ai && ai.near_water), peopleRisk: !!(ai && ai.people_risk),
    title: str(ai && ai.title, 80) || ({ trapped_animal: "Animal in trouble", oil_tar: "Oil or tar on the beach", large_debris: "Large or dangerous waste", small_litter: "Small litter", fine: "Looks fine", unclear: "Needs a check", notbeach: "This is not a beach photo" })[category],
    bring: str(ai && ai.bring, 60) || ({ trapped_animal: "cutter, gloves, towel", oil_tar: "gloves, bags, absorbent pads", large_debris: "gloves, large bags" })[category] || "",
    summary: str(ai && ai.summary, 200), confidence: Number(ai && ai.confidence) || phone.conf || 0, phone,
  };
}
A["analyze"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  if (!photoOk(b.photo)) throw bad("photo");
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180), acc = num(b.acc, 0, 100000);
  const DU = uid === "udemo";                                // the shared demo account: judges can try the whole flow from anywhere
  const demo = !!b.demo && !DU;                              // photo chosen from the gallery for a demo: no points, marked DEMO for the guard
  const hash = demo || DU ? "" : HASH(b.hash);
  const today = day();
  const cnt = (await fb(env, `daily/${today}/${uid}/photos`)) || 0;
  if (cnt >= (DU ? 300 : DAILY_PHOTOS)) throw new ApiError(429, "limit");
  await fb(env, `daily/${today}/${uid}/photos`, "PUT", cnt + 1);
  if (hash && await fb(env, `hashes/${hash}`)) throw bad("reused");            // the same photo can count only once
  const phone = { label: str(b.label, 20), conf: num(b.conf, 0, 1) || 0, ood: !!b.ood };   // ood = our model says "doesn't look like a beach photo"
  const skipAi = aiMode(env) === "smart" && phoneSure(phone);          // our model is sure -> free, no Groq call
  const card = decide(skipAi ? null : await vision(env, CHECK_PROMPT, [b.photo]), phone, b.userCount);
  card.ai = card.src === "ai" ? "groq" : "trained";
  if (card.route === "notbeach") return { route: "notbeach", card };   // not a beach -> nothing is saved or sent
  if (card.route === "fine") { await fb(env, `users/${uid}/checks/${pushKey()}`, "PUT", { title: card.title, severity: 1, route: "fine", time: Date.now() }); return { route: "fine", card }; }
  const aid = pushKey();
  const takenAt = demo ? null : num(b.takenAt, 1.5e12, 4e12);
  await fbMulti(env, { [`pending/${aid}`]: { uid, card, lat, lng, acc, hash, time: Date.now(), takenAt, queued: !!b.queued, ...(demo || DU ? { demo: true } : {}), ...(DU ? { du: true } : {}) }, [`photos/p_${aid}`]: b.photo,
                       [`users/${uid}/checks/${aid}`]: { title: card.title, severity: card.severity, route: card.route, time: Date.now() } });
  let bins = [];
  if (card.route === "collect" && lat != null)
    bins = Object.entries(await fb(env, "bins") || {}).map(([id, x]) => ({ id, ...x, dist: Math.round(distM(lat, lng, x.lat, x.lng)) })).sort((a, b) => a.dist - b.dist).slice(0, 3);
  return { route: card.route, card, analysisId: aid, bins, points: card.route === "collect" && !demo ? collectPoints(Math.max(card.count, 1)) : 0, minutes: COLLECT_MIN, demo };
};

// STEP 2 - the person read the AI's analysis and pressed "Send" (or "Start clean-up")
A["submit"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  const aid = KEY(b.id), P = await fb(env, `pending/${aid}`);
  if (!P || P.uid !== uid) throw bad("noanalysis");
  if (Date.now() - P.time > 20 * 60000) { await fbMulti(env, { [`pending/${aid}`]: null, [`photos/p_${aid}`]: null }); throw bad("old"); }
  let lat = num(b.lat, -90, 90) ?? P.lat, lng = num(b.lng, -180, 180) ?? P.lng, acc = num(b.acc, 0, 100000) ?? P.acc;
  let approx = false;
  if (lat == null && !P.du) throw bad("location");
  if (lat == null) {                                        // demo account with location off: put it on the beach (approximate)
    const a = await fb(env, "settings/area"), c = a && a.lat != null ? a : DEMO_SPOT, j = () => (Math.random() - 0.5) * 0.003;
    lat = c.lat + j(); lng = c.lng + j(); approx = true;
  }
  if (P.hash && await fb(env, `hashes/${P.hash}`)) throw bad("reused");
  const photo = await fb(env, `photos/p_${aid}`), c = P.card;
  if (!["urgent", "high", "collect"].includes(c.route)) throw bad("notsure");   // only real high alerts go to a guard
  if (P.demo && !P.du && c.route === "collect") throw bad("demo");                         // gallery demo photos can't start a clean-up or earn points
  const up = { [`pending/${aid}`]: null, [`photos/p_${aid}`]: null };
  if (P.hash) up[`hashes/${P.hash}`] = { uid, time: Date.now() };
  if (c.route === "collect") {
    const cid = pushKey();
    if (!c.count && b.userCount) c.count = Math.max(1, Math.min(20, Math.round(num(b.userCount, 1, 20) || 1)));   // person's own count, max 20 without the AI
    // clean-ups done offline are sent later: the pickup time is the time the photo was taken on the phone (max 24 h ago)
    const pickupAt = b.queued && P.queued ? Math.min(Date.now(), Math.max(Date.now() - 864e5, num(b.pickupAt, 1.5e12, 4e12) || Date.now())) : Date.now();
    up[`collects/${cid}`] = { uid, count: Math.max(c.count, 1), items: c.items, lat, lng, acc, time: pickupAt, status: "open", hash: P.hash || "", day: day(), ...(pickupAt < Date.now() - 60e3 ? { offline: true } : {}) };
    up[`photos/c_${cid}_before`] = photo;
    up[`users/${uid}/cleanups/${cid}`] = Date.now();
    await fbMulti(env, up);
    const bins = Object.entries(await fb(env, "bins") || {}).map(([id, x]) => ({ id, ...x, dist: Math.round(distM(lat, lng, x.lat, x.lng)) })).sort((a, b) => a.dist - b.dist).slice(0, 3);
    return { route: "collect", collectId: cid, bins, points: collectPoints(Math.max(c.count, 1)), minutes: COLLECT_MIN, until: collectUntil(Date.now()) };
  }
  const rid = pushKey();
  const level = c.route === "review" ? "review" : c.route;          // urgent | high | review
  const r = { uid, category: c.category, level, severity: c.severity, reasons: c.reasons, title: c.title, summary: c.summary, bring: c.bring,
              animal: c.animal, items: c.items, nearWater: c.nearWater, peopleRisk: c.peopleRisk, area: c.area,
              lat, lng, acc, time: Date.now(), status: "new", src: c.src, conf: c.phone.conf, label: c.phone.label, hash: P.hash || "", note: str(b.note, 200),
              takenAt: P.takenAt || null, queued: !!P.queued, ...(P.demo ? { demo: true } : {}), ...(approx ? { approx: true } : {}) };
  const agent = level === "review" ? null : await agentCheck(env, r, photo, rid);
  if (agent) r.agent = agent;
  if (agent && agent.verdict === "reject") { r.status = "rejected"; r.rejectedBy = "AI agent"; r.rejectReason = agent.reason; }
  if (agent && agent.verdict === "merge") { r.status = "merged"; r.mergedInto = agent.mergeWith; }
  up[`reports/${rid}`] = r; up[`photos/r_${rid}`] = photo;
  up[`users/${uid}/mine/${rid}`] = Date.now();
  if (agent && agent.verdict === "merge") up[`reports/${agent.mergeWith}/witnesses`] = ((await fb(env, `reports/${agent.mergeWith}/witnesses`)) || 1) + 1;
  await fbMulti(env, up);
  let guard = null;
  if (r.status === "new" && (level === "urgent" || level === "high")) guard = await assign(env, rid, r);
  return { route: r.status === "rejected" ? "rejected" : r.status === "merged" ? "merged" : level, reportId: rid, guardAlerted: !!guard,
           reason: r.rejectReason || "", checks: agent ? agent.checks : [] };
};
A["discard"] = async (env, b, req) => {           // the person changed their mind
  const { id: uid } = await who(env, req, "u");
  const aid = KEY(b.id), P = await fb(env, `pending/${aid}`);
  if (P && P.uid === uid) await fbMulti(env, { [`pending/${aid}`]: null, [`photos/p_${aid}`]: null });
  return {};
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
  const all = Object.values(await fb(env, "bins") || {});
  const near = all.map(x => ({ name: x.name, lat: x.lat, lng: x.lng, d: distM(lat, lng, x.lat, x.lng) })).filter(x => x.d < 15000).sort((a, b) => a.d - b.d).slice(0, 300);
  return { bins: near.map(({ name, lat, lng }) => ({ name, lat, lng })), at: Date.now() };
};
// at the bin: photo of the trash going in -> AI compares -> points
A["collect.finish"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  const DU = uid === "udemo";              // demo account: no need to stand at a real bin (the AI still checks the two photos)
  const cid = KEY(b.cid);
  const c = await fb(env, `collects/${cid}`);
  if (!c || c.uid !== uid) throw bad("nocollect");
  if (c.status !== "open") throw bad("done");
  if (!photoOk(b.photo)) throw bad("photo");
  // dropped at the bin while offline -> the drop time is when the photo was taken (between the pickup and now)
  const dropAt = b.queued ? Math.min(Date.now(), Math.max(c.time, num(b.dropAt, 1.5e12, 4e12) || Date.now())) : Date.now();
  if (dropAt > collectUntil(c.time)) { await fb(env, `collects/${cid}/status`, "PUT", "expired"); throw bad("late"); }   // same day only
  const lat = num(b.lat, -90, 90), lng = num(b.lng, -180, 180), acc = num(b.acc, 0, 100000) || 0;
  if (lat == null && !DU) throw bad("location");                                 // location must be on at the bin
  if (acc > MAX_GPS_ERR && !DU) throw bad("gpsweak");
  // any registered bin counts (official Al Dhafra bins or tagged ones) - the closest one to where the person stands
  const B0 = await fb(env, "bins") || {};
  let bins = lat == null ? [] : Object.entries(B0).map(([id, x]) => [id, distM(lat, lng, x.lat, x.lng)]).sort((a, b) => a[1] - b[1]);
  if (DU && !bins.length) bins = [["demo", 0]];
  const qrOk = false;
  if (!DU && (!bins.length || (!qrOk && bins[0][1] > BIN_RADIUS_M + Math.min(acc, 40)))) throw bad("farbin");
  // travel check: nobody walks or drives faster than 130 km/h from the pickup spot to the bin
  const travel = !DU && c.lat != null ? distM(c.lat, c.lng, lat, lng) : 0, mins = Math.max(0.5, (dropAt - c.time) / 60000);
  const kmh = Math.round(travel / 1000 / (mins / 60));
  if (travel > 2000 && kmh > MAX_KMH) { await fbMulti(env, { [`collects/${cid}/status`]: "rejected", [`collects/${cid}/reason`]: "Impossible travel speed" }); return { result: "rejected", reason: "Your location jumped too fast between the pickup and the bin." }; }
  // the bin photo must be new (taken after the pickup, not an old gallery photo)
  const takenAt = num(b.takenAt, 1.5e12, 4e12);
  if (!DU && takenAt && (takenAt < c.time - 120e3 || dropAt - takenAt > 15 * 60e3)) throw bad("oldphoto");
  // the same bin can't be used again and again by one phone in a day
  const bkey = `daily/${day()}/${uid}/bins/${KEY(bins[0][0])}`, binUses = (await fb(env, bkey)) || 0;
  if (binUses >= BIN_DAY_LIMIT && !DU) throw bad("binlimit");
  const hash = DU ? "" : HASH(b.hash);
  if (hash && (hash === c.hash || hamming(hash, c.hash || "") <= 4 || await fb(env, `hashes/${hash}`))) throw bad("reused");

  const before = await fb(env, `photos/c_${cid}_before`);
  // trained model looks at the bin photo first (free); Groq compares the two photos only if needed
  // sim = how alike the two photos look to our trained model (computed on the phone, 0..1)
  // measured on real photos: same scene from another angle 0.64-0.89 (median 0.81); unrelated photos median 0.45
  const sim = num(b.sim, -1, 1);
  const trainedBin = () => {
    const lbl = str(b.label, 20), conf = num(b.conf, 0, 1) || 0;
    if (["clean_beach", "not_beach"].includes(lbl) && conf >= 0.8) return { inBin: false, sameTrash: false, reason: "Our trained model could not see any trash in the bin photo." };
    if (sim != null && sim < 0.25) return { inBin: true, sameTrash: false, reason: "The trash in the bin looks different from the trash you picked up." };
    if (lbl === "plastic_waste" && conf >= 0.5 && (sim == null || sim >= 0.70)) return { inBin: true, sameTrash: true, countInBin: c.count || 1 };
    return null;                                                    // not sure -> Groq compares the two photos (or a person)
  };
  let m = aiMode(env) === "groq" ? null : trainedBin();
  if ((!m || (m.sameTrash === false && !trainedOnly(env))) && !trainedOnly(env)) m = (await vision(env, MATCH_PROMPT, [before, b.photo])) || m;
  const up = { [`photos/c_${cid}_after`]: b.photo, [`collects/${cid}/bin`]: bins[0][0], [`collects/${cid}/endTime`]: dropAt,
              [`collects/${cid}/check`]: { binDist: Math.round(bins[0][1]), acc: Math.round(acc), travel: Math.round(travel), kmh, sim: sim == null ? null : Math.round(sim * 100) / 100, label: str(b.label, 20), conf: num(b.conf, 0, 1) || 0, qr: qrOk },
              [bkey]: binUses + 1 };
  if (hash) up[`hashes/${hash}`] = { uid, time: Date.now() };
  if (!m) {                                                         // AI not available -> a person checks it later
    up[`collects/${cid}/status`] = "held";
    await fbMulti(env, up);
    return { result: "held" };
  }
  if (!m.inBin || !m.sameTrash) {
    up[`collects/${cid}/status`] = "rejected"; up[`collects/${cid}/reason`] = str(m.reason, 120);
    await fbMulti(env, up);
    return { result: "rejected", reason: str(m.reason, 120) || (!m.inBin ? "We could not see the trash in the bin." : "This does not look like the same trash.") };
  }
  const n = Math.max(1, Math.min(c.count || 1, Number(m.countInBin) || c.count || 1));
  const today = day();
  const earned = (await fb(env, `daily/${today}/${uid}/points`)) || 0;
  const pts = Math.max(0, Math.min(collectPoints(n) + 0, DU ? 1e9 : DAILY_POINTS_CAP - earned));
  up[`collects/${cid}/status`] = "done"; up[`collects/${cid}/points`] = pts; up[`daily/${today}/${uid}/points`] = earned + pts;
  await fbMulti(env, up);
  const total = await addPoints(env, uid, pts, `Cleaned ${n} item${n > 1 ? "s" : ""}`, { cid });
  const trash = ((await fb(env, `users/${uid}/trash`)) || 0) + n; await fb(env, `users/${uid}/trash`, "PUT", trash);
  const unlocked = await unlockedOffers(env, total - pts, total);          // "You've unlocked a discount!"
  return { result: "done", points: pts, total, trash, items: n, capped: pts < collectPoints(n) + 0, unlocked, qr: qrOk };
};
A["collect.cancel"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  const cid = KEY(b.cid), c = await fb(env, `collects/${cid}`);
  if (c && c.uid === uid && c.status === "open") await fb(env, `collects/${cid}/status`, "PUT", "cancelled");
  return {};
};
A["reward.redeem"] = async (env, b, req) => {
  const { id: uid } = await who(env, req, "u");
  const isTrial = KEY(b.offer) === TRIAL_ID;
  const o = isTrial ? trialOffer(env) : await fb(env, `offers/${KEY(b.offer)}`);
  if (!o) throw bad("nooffer");
  if (uid === "udemo" && !isTrial && !demoShopOk(o)) throw new ApiError(403, "demouser");   // the demo account can't take real shops' discounts
  const u = await fb(env, `users/${uid}`) || {};
  if ((u.points || 0) < o.cost) throw bad("points");
  const need = LEVELS.find(l => l.id === (o.level || "bronze")) || LEVELS[0];
  if ((u.earned || u.points || 0) < need.min) throw bad("level");                 // higher vouchers unlock at higher levels
  let code = code6();
  for (let i = 0; i < 8 && await fb(env, `redeemed/${code}`); i++) code = code6();   // never the same code as another person
  if (await fb(env, `redeemed/${code}`)) throw new ApiError(503, "busy");
  const v = { code, shop: o.shop, title: o.title, time: Date.now(), until: Date.now() + 30 * 864e5 };
  await fbMulti(env, { [`users/${uid}/points`]: (u.points || 0) - o.cost, [`users/${uid}/codes/${code}`]: v,
    [`users/${uid}/history/${pushKey()}`]: { pts: -o.cost, why: `Discount: ${o.title} at ${o.shop}`, time: Date.now() },
    [`redeemed/${code}`]: { uid, offer: KEY(b.offer), shop: o.shop, time: Date.now(), used: false } });
  return { ...v, points: (u.points || 0) - o.cost };
};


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
  if (!code || !safeEq(String(b.code || ""), code)) { await failed(env, "gsignup", l); throw new ApiError(403, "passcode"); }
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
    alertsOpen: 0, urgentOpen: 0, solved: 0, solveMins: [], bins: 0, perDay: Object.fromEntries(days.map(d => [d, 0])) }));
  const byId = Object.fromEntries(out.map(x => [x.id, x]));
  for (const c of Object.values(C || {})) {                          // clean-ups: counted per beach, never located
    if (!c || c.status !== "done") continue;
    const bch = beachOf(c.lat, c.lng); if (!bch) continue;
    const o = byId[bch.id], n = Math.max(1, c.count || 1);
    o.cleanups++; o.items += n; o.litres += litresOf(c.items, n);
    const d = dayKey(c.endTime || c.time); if (d in o.perDay) o.perDay[d]++;
  }
  for (const bn of Object.values(B || {})) { const bch = bn && beachOf(bn.lat, bn.lng); if (bch) byId[bch.id].bins++; }
  const alerts = [];
  for (const [id, r] of Object.entries(R || {})) {                   // high-level alerts, with where they are
    if (!r || !["urgent", "high"].includes(r.level) || ["rejected", "merged"].includes(r.status)) continue;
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
  await fbMulti(env, { [`reports/${rid}/status`]: "accepted", [`reports/${rid}/guard`]: gid, [`reports/${rid}/acceptedAt`]: Date.now() });
  return {};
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
  if (r.uid) await addPoints(env, r.uid, pts, r.category === "trapped_animal" ? "Your report helped save an animal" : "Your report was cleaned up", { rid });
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
  return { token: await makeToken(env, "a", "admin", 1) };
};
// ---------------- SIMPLE BEACH GUARD: one pass code, four jobs ----------------
// GUARD_CODE (Cloudflare secret) is the guard's pass code. If it is not set, ADMIN_CODE works.
// DEMO_CODE (optional secret, default "2026") opens a VIEW-ONLY demo account: it can see everything but change nothing.
// Set DEMO_CODE to "off" to turn the demo account off.
const demoCode = env => (env.DEMO_CODE || "2026") === "off" ? "" : (env.DEMO_CODE || "2026");
A["s.login"] = async (env, b) => {
  const l = await getLock(env, "sguard"), code = env.GUARD_CODE || env.ADMIN_CODE, given = String(b.code || "");
  if (code && safeEq(given, code)) return { token: await makeToken(env, "a", "admin", 7) };   // the real guard: stays logged in 7 days
  const dc = demoCode(env);
  if (dc && safeEq(given, dc)) return { token: await makeToken(env, "a", "demo", 1), demo: true };   // demo: look only, 1 day
  await failed(env, "sguard", l); throw new ApiError(403, "login");
};
// everything a demo account may NOT do (it can still read alerts, the map, photos, bins and discounts)
const DEMO_BLOCKED = new Set(["a.area", "a.aiTest", "a.override", "a.guardAdd", "a.guardInvite", "a.guardRemove", "a.binAdd", "a.binImportGov", "a.binClearGov", "a.binRemove",
  "a.offerAdd", "a.offerEdit", "a.offerRemove", "a.review", "a.collectReview"]);   // demo can also use the discount assistant
// TRIAL MODE: the demo guard code can handle REAL alerts (on my way / solved / remove), so a trial can run with the demo code.
// After the trial, add the Cloudflare variable DEMO_GUARD_REAL = off to make the demo guard view-only again.
const demoActsReal = env => String(env.DEMO_GUARD_REAL || "on").toLowerCase() !== "off";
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
  const G = await fb(env, "guards") || {};
  const [R, B, A0, O, BB] = await Promise.all([fb(env, "reports", "GET", undefined, '&orderBy="time"&limitToLast=100'), fb(env, "bins"), fb(env, "settings/area"), fb(env, "offers"), fb(env, "beaches")]);
  placeReports(R, A0);
  const beaches = beachList(BB);
  const bins = Object.entries(B || {}).map(([id, x]) => ({ id, ...x }));
  const list = Object.entries(R || {}).map(([id, r]) => ({ id, ...r }))
    .filter(r => ["urgent", "high"].includes(r.level) && !["rejected", "merged"].includes(r.status))
    .map(r => {
      const nb = r.lat == null ? null : bins.map(x => ({ name: x.name, d: distM(r.lat, r.lng, x.lat, x.lng) })).sort((a, c) => a.d - c.d)[0];
      return { id: r.id, level: r.level, category: r.category, title: r.title, severity: r.severity, reasons: r.reasons || [], summary: r.summary || "",
               demo: !!r.demo, animal: r.animal || "", items: r.items || "", peopleRisk: !!r.peopleRisk, nearWater: !!r.nearWater, area: r.area || 0, bring: r.bring || "",
               lat: r.lat, lng: r.lng, approx: !!r.approx, acc: r.acc || 0, time: r.time, status: r.status, witnesses: r.witnesses || 1, src: r.src, conf: r.conf || 0,
               landmark: nb ? { name: nb.name, dist: Math.round(nb.d) } : null, ead: r.ead || null, note: r.note || "", beach: beachOf(beaches, r.lat, r.lng),
               guard: r.guard || "", guardName: r.guard && G[r.guard] ? G[r.guard].name : "", mine: !!(me.gid && r.guard === me.gid), assignedDist: r.assignedDist ?? null, escalated: !!r.escalated };
    }).sort((a, c) => (a.status === "done") - (c.status === "done") || (a.level === "urgent" ? 0 : 1) - (c.level === "urgent" ? 0 : 1) || c.time - a.time);
  const C0 = await fb(env, "collects", "GET", undefined, '&orderBy="time"&limitToLast=200');
  const onDuty = Object.values(G).filter(g => g && g.active && g.onDuty && Date.now() - (g.seen || 0) < 20 * 60000).length;
  return { alerts: list, beaches, beach: A0 || null, bins: bins.filter(x => x.src !== "tadweer").length, offers: Object.keys(O || {}).length,
           cleanups: Object.values(C0 || {}).filter(c => c && c.status === "done").length, guardsOnDuty: onDuty, me: me.gid ? { gid: me.gid, name: me.g.name } : null };
};
A["a.reportDelete"] = async (env, b, req) => {                // a guard removes a reported case (fake, duplicate, test or no longer needed)
  await adminOf(env, req);
  const rid = KEY(b.id), r = await fb(env, `reports/${rid}`); if (!r) throw bad("noreport");
  if (isDemoToken(req) && !r.demo && !demoActsReal(env)) throw new ApiError(403, "demo");       // the demo guard can remove demo reports only
  await fbMulti(env, { [`reports/${rid}`]: null, [`photos/r_${rid}`]: null, [`photos/r_${rid}_done`]: null, ...(r.uid ? { [`users/${r.uid}/mine/${rid}`]: null } : {}) });
  return {};
};
A["s.status"] = async (env, b, req) => {                      // on my way / solved / sent to the environment agency
  const me = await adminOf(env, req);
  const rid = KEY(b.id), r = await fb(env, `reports/${rid}`); if (!r) throw bad("noreport");
  if (isDemoToken(req) && !r.demo && !demoActsReal(env)) throw new ApiError(403, "demo");      // the demo guard can work on demo reports only
  // the reporter earns points when a guard confirms the report: +10 when a guard is on the way, the rest when it is solved
  const paidOk = r.uid && (!r.demo || r.uid === "udemo");                // gallery demo photos from normal accounts earn nothing
  const total = r.category === "trapped_animal" ? 50 : 30;
  if (b.status === "ead") { await fb(env, `reports/${rid}/ead`, "PUT", { time: Date.now(), how: str(b.how, 20) || "call" }); return {}; }
  if (b.status === "accepted") {
    if (r.status === "done") throw bad("done");
    await fbMulti(env, { [`reports/${rid}/status`]: "accepted", [`reports/${rid}/acceptedAt`]: Date.now(), ...(me.gid ? { [`reports/${rid}/guard`]: me.gid } : {}), ...(paidOk && !r.paid1 ? { [`reports/${rid}/paid1`]: true } : {}) });
    if (paidOk && !r.paid1) await addPoints(env, r.uid, 10, "A beach guard is on the way to your report", { rid });
    return { points: paidOk && !r.paid1 ? 10 : 0 };
  }
  if (b.status === "done") {
    if (r.status === "done") throw bad("done");
    const up = { [`reports/${rid}/status`]: "done", [`reports/${rid}/doneAt`]: Date.now(), [`reports/${rid}/note`]: str(b.note, 200), ...(me.gid ? { [`reports/${rid}/doneBy`]: me.gid } : {}) };
    if (photoOk(b.photo)) up[`photos/r_${rid}_after`] = b.photo;
    await fbMulti(env, up);
    const pts = paidOk ? total - (r.paid1 ? 10 : 0) : 0;
    if (pts > 0) { await fb(env, `reports/${rid}/paid2`, "PUT", true); await addPoints(env, r.uid, pts, r.category === "trapped_animal" ? "Your report helped save an animal" : "Your report was solved by the beach guard", { rid }); }
    return { points: pts };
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
    bins: Object.entries(B || {}).map(([id, x]) => noQr({ id, ...x })),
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
  if (!["rejected", "merged"].includes(r.status)) throw bad("notrejected");
  await fbMulti(env, { [`reports/${rid}/status`]: "new", [`reports/${rid}/overriddenAt`]: Date.now() });
  await assign(env, rid, { ...r, status: "new" });
  return {};
};
A["a.photo"] = async (env, b, req) => {
  await adminOf(env, req);
  const k = String(b.key || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 60);
  if (!/^(r|c|bin)_[A-Za-z0-9_-]+?(_before|_after)?$/.test(k)) throw bad("nophoto");
  const p = await fb(env, `photos/${k}`); return { photo: typeof p === "string" ? p : null };
};
A["a.guardAdd"] = async (env, b, req) => {
  await adminOf(env, req);
  const name = str(b.name, 40); if (!name) throw bad("name");
  const gid = "G" + code6().slice(0, 4);
  const invite = code6();
  await fbMulti(env, { [`guards/${gid}`]: { name, team: str(b.team, 60), zone: str(b.zone, 60), active: true, onDuty: false, ver: 0, added: Date.now() },
                       [`invites/${invite}`]: { gid, exp: Date.now() + 864e5 } });
  return { gid, invite };
};
A["a.guardInvite"] = async (env, b, req) => {          // new invite (lost phone, forgot PIN): the old login stops working when it is used
  await adminOf(env, req);
  const gid = KEY(b.gid), g = await fb(env, `guards/${gid}`);
  if (!g || !g.active) throw bad("noguard");
  const invite = code6();
  await fb(env, `invites/${invite}`, "PUT", { gid, exp: Date.now() + 864e5 });
  return { gid, invite };
};
A["a.guardRemove"] = async (env, b, req) => { await adminOf(env, req); const gid = KEY(b.gid); await fbMulti(env, { [`guards/${gid}/active`]: false, [`guards/${gid}/onDuty`]: false }); return {}; };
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
  await adminOf(env, req);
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
  await adminOf(env, req);
  const rid = KEY(b.id), r = await fb(env, `reports/${rid}`); if (!r) throw bad("noreport");
  if (b.decision === "reject") { await fb(env, `reports/${rid}/status`, "PUT", "rejected"); return {}; }
  const level = b.decision === "urgent" ? "urgent" : "high";
  await fb(env, `reports/${rid}/level`, "PUT", level);
  await assign(env, rid, { ...r, level });
  return {};
};
A["a.collectReview"] = async (env, b, req) => {          // clean-ups the AI could not check
  await adminOf(env, req);
  const cid = KEY(b.id), c = await fb(env, `collects/${cid}`); if (!c || c.status !== "held") throw bad("nocollect");
  if (!b.ok) { await fb(env, `collects/${cid}/status`, "PUT", "rejected"); return {}; }
  const pts = collectPoints(c.count || 1);
  await fbMulti(env, { [`collects/${cid}/status`]: "done", [`collects/${cid}/points`]: pts });
  await addPoints(env, c.uid, pts, `Cleaned ${c.count || 1} items`, { cid });
  return {};
};
A["a.redeemCheck"] = async (env, b, req) => {            // a shop asks: is this discount code real and unused?
  await adminOf(env, req);
  const code = String(b.code || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 6);
  if (code.length !== 6) throw bad("nocode");
  const r = await fb(env, `redeemed/${code}`); if (!r || !r.shop) throw bad("nocode");
  if (b.use && !r.used) await fb(env, `redeemed/${code}/used`, "PUT", Date.now());
  return { shop: r.shop, used: !!r.used, time: r.time };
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
  if (user === DEMO_SHOP.user && pass === DEMO_SHOP.pass) { await ensureDemoShop(env); return { sid: DEMO_SHOP.sid, name: "Demo Beach Café", demo: true, token: await makeToken(env, "s", DEMO_SHOP.sid, 7) }; }
  const l = await getLock(env, "ss_" + KEY(user));
  const sid = okName(user) ? await fb(env, `shopNames/${user}`) : null, s = sid ? await fb(env, `shops/${sid}`) : null;
  if (!s || !await checkHash(s.hash, pass)) { await failed(env, "ss_" + KEY(user), l); throw new ApiError(403, "login"); }
  return { sid, name: s.name, token: await makeToken(env, "s", sid, 60) };
};
A["sh.home"] = async (env, b, req) => {
  const { sid, s } = await shopOf(env, req);
  const [O, R] = await Promise.all([fb(env, "offers"), fb(env, `shopOrders/${sid}`)]);
  const ids = Object.entries(R || {}).sort((a, b) => b[1] - a[1]).slice(0, 40).map(x => x[0]);
  const orders = (await Promise.all(ids.map(id => fb(env, `orders/${id}`)))).map((o, i) => o && { id: ids[i], ...o, uid: undefined }).filter(Boolean);
  const done = orders.filter(o => o.status === "done"), month = new Date().toISOString().slice(0, 7);
  return { shop: { name: s.name, lat: s.lat ?? null, lng: s.lng ?? null, delivery: s.delivery !== false, demo: !!s.demo, whatsapp: s.wa || "", website: s.web || "" },
    offers: Object.entries(O || {}).filter(([, o]) => o && o.sid === sid).map(([id, o]) => ({ id, item: o.item, disc: o.disc, title: o.title, cost: o.cost, cat: o.cat, price: o.price ?? null })),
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
      cat: OFFER_CATS.includes(o.cat) ? o.cat : "other", level: "bronze", added: (O[id] && O[id].added) || Date.now(), ...(s.lat != null ? { lat: s.lat, lng: s.lng } : {}) };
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
async function refund(env, o, why) {
  const u = await fb(env, `users/${o.uid}`) || {};
  await fbMulti(env, { [`users/${o.uid}/points`]: (u.points || 0) + o.cost, [`users/${o.uid}/history/${pushKey()}`]: { pts: o.cost, why, time: Date.now() },
    [`redeemed/${o.code}/used`]: Date.now() });
}
A["sh.order"] = async (env, b, req) => {         // the shop moves an order on: accepted -> on the way / ready -> done (or rejected)
  const { sid } = await shopOf(env, req), id = KEY(b.id), o = await fb(env, `orders/${id}`), to = String(b.status || "");
  if (!o || o.sid !== sid) throw bad("noorder");
  if (!ORDER_NEXT[to] || !ORDER_NEXT[to].includes(o.status)) throw bad("bad");
  if (to === "done" && String(b.code || "").toUpperCase() !== o.code) throw bad("nocode");    // hand-over: the visitor shows the code
  await fbMulti(env, { [`orders/${id}/status`]: to, [`orders/${id}/at_${to}`]: Date.now(), ...(to === "done" ? { [`redeemed/${o.code}/used`]: Date.now(), [`shops/${sid}/fees/${id}`]: FEE_AED } : {}) });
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
  const code = code6(), id = pushKey(), t = Date.now();
  const order = { sid: o.sid, shop: s.name, offer: oid, title: o.title, cost: o.cost, uid, code, mode, status: "new", time: t,
    ...(mode === "deliver" ? { lat, lng, spot: str(b.spot, 80) } : {}) };
  await fbMulti(env, { [`orders/${id}`]: order, [`shopOrders/${o.sid}/${id}`]: t, [`users/${uid}/orders/${id}`]: t,
    [`users/${uid}/points`]: (u.points || 0) - o.cost, [`users/${uid}/history/${pushKey()}`]: { pts: -o.cost, why: `Order: ${o.title} at ${s.name}`, time: t },
    [`redeemed/${code}`]: { uid, offer: oid, shop: s.name, sid: o.sid, time: t, used: false } });
  return { id, code, status: "new", points: (u.points || 0) - o.cost };
};
A["order.cancel"] = async (env, b, req) => {      // the visitor can cancel until the shop accepts: points come back
  const { id: uid } = await who(env, req, "u"), id = KEY(b.id), o = await fb(env, `orders/${id}`);
  if (!o || o.uid !== uid) throw bad("noorder");
  if (o.status !== "new") throw bad("toolate");
  await fb(env, `orders/${id}/status`, "PUT", "cancelled"); await refund(env, o, `Refund: order cancelled`);
  return {};
};
async function myOrders(env, u) {
  const ids = Object.entries((u && u.orders) || {}).sort((a, b) => b[1] - a[1]).slice(0, 8).map(x => x[0]);
  return (await Promise.all(ids.map(id => fb(env, `orders/${id}`)))).map((o, i) => o && { id: ids[i], shop: o.shop, title: o.title, code: o.code, mode: o.mode, status: o.status, time: o.time, spot: o.spot || "" }).filter(Boolean);
}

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
      const raw = await request.text();
      if (raw.length > ((raw.startsWith('{"action":"a.offerScan"') || raw.startsWith('{"action":"a.shopBot"') || raw.startsWith('{"action":"sh.scan"')) ? 1500000 : 400000)) throw bad("big");   // brochure photos need more detail
      let b; try { b = JSON.parse(raw || "{}"); } catch { throw bad("bad"); }
      const fn = Object.hasOwn(A, b.action) ? A[b.action] : null;
      if (!fn) throw bad("bad");
      if ((DEMO_BLOCKED.has(b.action) || (b.action === "a.redeemCheck" && b.use)) && isDemoToken(request)) throw new ApiError(403, "demo");   // demo = view only
      // the person can pick the AI in the app: "trained" (our model) or "groq" (Groq vision AI)
      const E = (b.ai === "trained" || b.ai === "smart" || (b.ai === "groq" && env.GROQ_API_KEY)) ? { ...env, AI_MODE: b.ai } : env;
      const out = await fn(E, b, request);
      if (b.action === "u.home") { out.groqReady = !!env.GROQ_API_KEY; out.aiDefault = aiMode(env); }
      return json({ ok: true, ...out }, 200, cors);
    } catch (e) {
      const status = e instanceof ApiError ? e.status : 500;
      if (!(e instanceof ApiError)) console.log("error", e && e.stack);
      return json({ ok: false, error: e instanceof ApiError ? e.code : "server" }, status, cors);
    }
  },
  async scheduled(event, env, ctx) { ctx.waitUntil(escalate(env).catch(e => console.log("escalate", e && e.message))); },
};
function json(obj, status, headers) { return new Response(JSON.stringify(obj), { status, headers: { ...headers, "Content-Type": "application/json" } }); }
