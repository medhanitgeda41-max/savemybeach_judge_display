# Save My Beach – full system

> **Judges: start with [JUDGES.md](JUDGES.md)**. It has the video, the data flow, how the code works, what is new, and what is live vs sample data.

## Open our 3 apps

| App | Link | How to enter |
| --- | --- | --- |
| **1. Visitors** | **https://savemybeach.onrender.com** | Create an account (only a username and a password) |
| **2. Beach guards** | **https://savemybeach3.onrender.com** | Press **Try demo** (code `2026`, view only) |
| **3. Municipality** | **https://savemybeach-municipality.onrender.com** | Press **Try the demo** (`municipality-demo` / `mamzar2026`, view only) |

Save My Beach keeps beaches clean and protects marine life with **no sensors on the beach**: beach visitors are the
detectors and **Groq AI** looks at every photo they send. Fixed safety rules on the server decide what may be picked up.

- **Visitors** photograph trash, endangered marine animals, oil or other hazards. If it is safe, the app shows how to
  pick it up and leads them to the nearest geotagged bin. Clean-ups earn points; 50 points = 50% off a drink. The app
  suggests the best bin (close **and** not full) and gives 5 extra points there.
- **Beach guards** get the unsafe cases as alerts with photo and location, geotag the bins and set how full each
  bin is, about every 2 hours.
- **The municipality** sees danger alerts with their location and visitor clean-ups as totals.

University of Dubai · Tatweer Hackathon

## The problem

Visitors leave trash on beaches every day, and the sea brings in more.

| Fact | Source |
| --- | --- |
| About **11 million tonnes** of plastic enter the world's oceans every year | [UN Environment Programme](https://www.unep.org/zh-hans/node/31201) |
| About **6 tonnes** of waste were collected from **one Abu Dhabi beach in a single day** | [The National](https://www.thenationalnews.com/uae/environment/tonnes-of-rubbish-taken-off-beach-1.59127) |

Beaches face three problems:

1. **Clean-ups are rare.** Volunteers clean a few times a year, but trash arrives every day.
2. **Alerts come late.** Guards cannot watch the whole beach, so oil spills and endangered marine animals are found too late.
3. **No data.** Municipalities don't know how much trash each beach has or how much is collected.

## What is in this repository

| Folder | What it is | Where it runs |
| --- | --- | --- |
| `visitor-app/` | Visitor web app (phone) | Static site (Render) |
| `guard-app/` | Beach guard web app | Static site (Render) |
| `municipality-dashboard/` | Municipality dashboard | Static site (Render) |
| `cloudflare-worker/` | The server (`savemybeach-worker.js`), `wrangler.toml`, Firebase rules | Cloudflare Worker |
| `media/` | Three photos from our user tests at Al Mamzar Beach (shown in `JUDGES.md`). The user-test video is on [Google Drive](https://drive.google.com/file/d/1IU-MjiwfprnvSPV6YXKThoIY_5X0y8Le/view?usp=sharing) | — |

```
 Visitor app ─┐
 Guard app  ──┼──>  Cloudflare Worker (savemybeach-worker.js)  ──>  Firebase Realtime Database
 Municipality ┘                      └──────────────────────────>  Groq AI (photo analysis)
```

The three web apps contain **no keys or passwords**. Every secret lives only in the Cloudflare Worker settings.

## How to set it up, step by step (about 30 minutes)

You need free accounts on: **GitHub**, **Render.com**, **Cloudflare**, **Firebase (Google)** and **Groq**.

### Step 1 – Database (Firebase)
1. Go to console.firebase.google.com → **Add project** (any name, e.g. `savemybeach`).
2. **Build → Realtime Database → Create database** → pick a location → start in **locked mode**.
3. Open the **Rules** tab, paste the content of `cloudflare-worker/database.rules.json`, press **Publish**.
4. Copy the database address shown at the top (e.g. `https://savemybeach-default-rtdb.firebaseio.com`).
5. **Project settings (gear) → Service accounts → Generate new private key**. A `.json` file downloads. Keep it secret.

### Step 2 – AI key (Groq)
1. Go to console.groq.com → **API Keys → Create API key**. Copy it (starts with `gsk_`). Keep it secret.

### Step 3 – Server (Cloudflare Worker)
1. Go to dash.cloudflare.com → **Workers & Pages → Create → Create Worker**, name it `savemybeach`, press **Deploy**.
2. Press **Edit code**, delete everything, paste all of `cloudflare-worker/savemybeach-worker.js`, press **Deploy**.
3. **Settings → Variables and Secrets → Add**, and add these (type **Secret** for the secrets):

| Name | Type | Value |
| --- | --- | --- |
| `FIREBASE_SA` | Secret | the whole content of the Firebase `.json` file (open it in Notepad, copy all) |
| `FIREBASE_DB` | Text | the database address from Step 1.4 |
| `SESSION_SECRET` | Secret | a long random text (40+ letters and numbers) |
| `GROQ_API_KEY` | Secret | the Groq key from Step 2 |
| `ADMIN_CODE` | Secret | an admin password only you know |
| `GUARD_CODE` | Secret | the pass code guards type to create their account |
| `MUNI_CODE` | Secret | the code municipality officers type to create their account |
| `ALLOWED_ORIGIN` | Text | the three web app addresses, comma-separated (fill in after Step 4) |

4. **Settings → Triggers → Cron Triggers → Add**: `* * * * *` (every minute). This moves an urgent alert to the next
   guard if nobody accepts it within 5 minutes.
5. Open the Worker address (e.g. `https://savemybeach.<you>.workers.dev`). It should answer that the server is running.
   Copy this address.

Optional settings: `AI_MODE` (`smart` default, `trained`, `groq`), `VISION_MODEL`, `TEXT_MODEL`, `VERIFY_MODEL`
(Groq model names), `DEMO_CODE` (guard demo code, default `2026`, `off` to disable), `TRIAL_OFFER` (`off` hides the 50% poster offer), `MUNI_DEMO` (`off` closes the municipality demo),
`RETENTION_DAYS` (delete old photos; not set = keep everything). The public guard code `2026` is view only. Never use `2026` as `GUARD_CODE`.

### Step 4 – The three web apps (Render), same steps for each
1. Fork or copy this repository to your GitHub.
2. Open the app's main page in a text editor and set your Worker address from Step 3.5:
   `const API_URL = "https://savemybeach.<you>.workers.dev";`
   - Visitor app: `index.html` · Guard app: `guard.html` · Municipality: `index.html`
3. Commit the change.
4. render.com → **New → Static Site** → connect the repository → **Root Directory**: the app's folder (e.g. `visitor-app`)
   → Build command: *empty* → Publish directory: `.` → **Create Static Site**. Wait for **Live** and copy the address.
5. Repeat for the guard app and the municipality dashboard.
6. Back in Cloudflare, set `ALLOWED_ORIGIN` to the three addresses, e.g.
   `https://savemybeach.onrender.com,https://savemybeach-guard.onrender.com,https://savemybeach-municipality.onrender.com`
   and **Deploy** again.

### Step 5 – First use
1. **Guard:** open the guard app → sign up with `GUARD_CODE` → **Tag a bin**: stand next to each bin, take a photo,
   save. Do this for every bin on the beach.
2. **Poster:** make a QR code of the visitor app address and print it on the poster at a beach shop.
3. **Visitor test:** scan the QR → create an account → photograph a piece of trash → follow the steps → drop it in a
   tagged bin within 30 minutes → points are added. At 50 points the discount code appears.
4. **Municipality:** open the dashboard → **Try the demo** (`municipality-demo` / `mamzar2026`) or sign up with
   `MUNI_CODE` → see the beach's alerts and clean-up totals.
5. **Add a beach for the municipality:** in `cloudflare-worker/savemybeach-worker.js`, add a line to `MUNI_BEACHES` with its name, centre
   (lat, lng) and radius in metres, then **Deploy**.

## Quick check if something fails
- *"Server error" or "no connection":* the Worker is not deployed, or `API_URL` in the app is wrong.
- *"Server setup" messages:* `FIREBASE_SA` or `FIREBASE_DB` is missing or wrong (paste the whole JSON file again).
- *Blocked by the browser (CORS):* add the app's exact address to `ALLOWED_ORIGIN`.
- *Location does not work on iPhone:* open the visitor app in Safari and allow location.

## Privacy and safety
- Visitors give only a username and password. Guards never see who reported a case.
- The municipality sees clean-ups as totals only. No names.
- Firebase is locked: only the Worker, with the service-account key, can read or write data.
- Never put `FIREBASE_SA`, `GROQ_API_KEY` or any code in GitHub.

## Tested
Automatic tests with a fake database and scripted AI answers cover safety rules, repeated photos, points, vouchers, guard cases and permissions. The accuracy of the photo AI on beach photos has not been measured yet. Real field test: two clean-ups at Al Mamzar Beach.

## Future work
Accuracy test of the photo AI, an 8-week pilot that counts litter per 100 metres, and optional fill-level sensors in bins.
