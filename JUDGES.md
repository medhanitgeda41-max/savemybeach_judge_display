# Save My Beach: for the judges

Save My Beach keeps beaches clean and protects marine life with **no sensors on the beach**. Beach visitors are the detectors, **Groq AI** looks at every photo they send, and fixed safety rules on the server decide what may be picked up.

University of Dubai · Tatweer Hackathon Edition 2 · Track 1: Environment

## The three live views

| | Beach visitor view | Beach guard view | Municipality view |
|---|---|---|---|
| **Link** | **https://savemybeach.onrender.com** | **https://savemybeach3.onrender.com** | **https://savemybeach-municipality.onrender.com** |
| **How to enter** | Create an account (only a username and a password) | Press **Try demo** (view only) | Press **Try the demo** (view only) |
| **What you see** | Photograph trash; the AI says if it is safe to pick up, then leads you to a bin | Live map, danger alerts, geotagged bins | Alerts and clean-up totals per beach, no names |

<p>
<img src="media/photos/visitor_bottle_safe_to_pick_up.jpg" width="31%" alt="Visitor view: a plastic bottle, safe to pick up">
<img src="media/photos/guard_live_map.jpg" width="31%" alt="Beach guard view: live map">
<img src="media/photos/guard_tagged_bins.jpg" width="31%" alt="Beach guard view: geotagged bins">
</p>

<img src="media/photos/municipality_dashboard.jpg" width="95%" alt="Municipality view: the two clean-ups from our test at Al Mamzar Beach">

The demo logins are in the [README](README.md). The apps run on Render's free plan, so the first visit can take about 30 seconds to wake up.

## Contents

1. [Proof: real user tests](#1-proof-real-user-tests)
2. [How it works: data flow and structure](#2-how-it-works-data-flow-and-structure)
3. [Technical notes: how the code works and how to run it](#3-technical-notes-how-the-code-works-and-how-to-run-it)
4. [Novelty: what is new and where to see it](#4-novelty-what-is-new-and-where-to-see-it)
5. [What is real and what is sample data](#5-what-is-real-and-what-is-sample-data)
6. [Testing with real people](#6-testing-with-real-people)

---

## 1. Proof: real user tests

### ▶️ Video: our user tests at Al Mamzar Beach (2 min 40 s)

**[Watch the user-test video](https://github.com/medhanitgeda41-max/savemybeach_judge_display/blob/main/media/Save_My_Beach_User_Tests.mp4)** · [direct link to the .mp4](https://github.com/medhanitgeda41-max/savemybeach_judge_display/raw/main/media/Save_My_Beach_User_Tests.mp4)

What the video shows:

- **Use case 1:** a visitor spots a plastic bottle on the sand, photographs it, the AI says it is safe to pick up, and the app leads them to a geotagged bin. They send the proof photo and get **+5 points**.
- **Use case 2:** a new tester at the rocky end of the beach does the same with a paper cup.
- **Feedback** from one of our testers, sent to us on WhatsApp.
- **The guard's view** after the two clean-ups.

### Photos from the test

<p>
<img src="media/photos/test_tester_with_points.jpg" width="31%" alt="A tester showing his points after the clean-up">
<img src="media/photos/test_bottle_into_bin.jpg" width="31%" alt="The plastic bottle going into a geotagged bin">
<img src="media/photos/test_points_at_the_bin.jpg" width="31%" alt="+5 points shown at the bin">
</p>
<p>
<img src="media/photos/visitor_bottle_safe_to_pick_up.jpg" width="31%" alt="AI result: a single plastic bottle, safe to pick up">
<img src="media/photos/visitor_cup_safe_to_pick_up.jpg" width="31%" alt="AI result: a single cup, safe to pick up">
<img src="media/photos/visitor_allow_location.jpg" width="31%" alt="The visitor app asks for location">
</p>
<p>
<img src="media/photos/guard_tagged_bins.jpg" width="31%" alt="Guard app: the geotagged bins">
<img src="media/photos/guard_live_map.jpg" width="31%" alt="Guard app: live map">
<img src="media/photos/guard_alerts.jpg" width="31%" alt="Guard app: no dangerous alerts after the safe clean-ups">
</p>

Left to right, top to bottom:

- A tester with his points; the bottle going into a geotagged bin; +5 points at the bin.
- The AI's result for the bottle and the cup (safe to pick up, with how to do it); the location request.
- The guard app: the geotagged bins, the live map, and the alert list (empty, because both items were safe).

Save My Beach has no hardware. It is three phone web apps and one server, all live at the links above.

---

## 2. How it works: data flow and structure

```mermaid
flowchart LR
  V["Visitor app<br/>(phone, from the poster QR)"]
  G["Beach guard app"]
  M["Municipality dashboard"]
  W["Cloudflare Worker<br/>savemybeach-worker.js<br/>(holds every key)"]
  F[("Firebase<br/>Realtime Database<br/>(locked)")]
  AI["Groq vision AI"]
  V -- "photo of trash or a hazard" --> W
  W -- "what is in the photo?" --> AI
  W -- "safe: how to pick it up + nearest bin<br/>unsafe: alert" --> V
  W -- "alerts with photo and location" --> G
  G -- "geotag bins, set how full they are,<br/>accept and close alerts" --> W
  W -- "alerts on a map + clean-up totals (no names)" --> M
  W <--> F
```

**One clean-up, step by step:**

1. The visitor photographs a piece of trash. The Worker sends the photo to the Groq vision AI.
2. The Worker's **fixed safety rules** decide the result, not the AI on its own:
   - **Safe** (for example a bottle or a can): the app shows how to pick it up safely and leads the visitor to the best bin (close and not full).
   - **Unsafe** (for example oil, glass, needles or an endangered animal): the visitor must not touch it. It becomes an alert for the guards.
3. The visitor drops the trash in a geotagged bin and sends a second photo there as proof, within 30 minutes.
4. The Worker checks the proof:
   - Is the photo new, not one it has seen before?
   - Is the visitor really at a registered bin?
   - Was the move from pickup to bin physically possible?
5. If it passes, the visitor earns points: 5 extra at the suggested bin, and a 50% drink-discount code at 50 points. Unclear cases go to a guard for review.
6. An urgent alert that no guard accepts within 5 minutes moves to the next guard automatically (a Cloudflare cron job runs every minute).

**How the data is structured (Firebase, written only by the Worker):**

| Path | What it holds |
|---|---|
| `users`, `accounts` | Visitor accounts: username and hashed password only (no email, no phone number) |
| `photos`, `collects` | Each photo and each clean-up: AI result, items, location, time, status, points |
| `reports` | Alerts for the guards: hazard type, photo, location, which guard accepted it |
| `bins`, `readings` | Geotagged bins and how full each one is (set by the guards) |
| `guards` | Guard accounts |
| `reviews` | Cases held for a guard to check (for example a suspected repeated photo) |
| `offers`, `redeemed`, `shops` | Discount codes, and which ones were used |

---

## 3. Technical notes: how the code works and how to run it

| Folder | What it is | Where it runs |
|---|---|---|
| [`visitor-app/`](visitor-app/) | Visitor web app (`index.html`, offline support in `sw.js`) | Render static site |
| [`guard-app/`](guard-app/) | Beach guard web app (`guard.html`) | Render static site |
| [`municipality-dashboard/`](municipality-dashboard/) | Municipality dashboard (`index.html`) | Render static site |
| [`cloudflare-worker/`](cloudflare-worker/) | The server (`savemybeach-worker.js`), `wrangler.toml`, Firebase rules (`database.rules.json`) | Cloudflare Worker |

- **The three apps** are plain HTML and JavaScript, with no build step. They contain **no keys or passwords**. They only talk to the Worker.
- **The Worker** does everything that needs trust:
  - logins (hashed passwords and signed sessions)
  - calling Groq
  - the safety rules
  - checking for repeated photos
  - the 30-minute clean-up limit and the travel-speed check
  - points and discount codes
  - moving alerts on to the next guard
- **Firebase** is locked. Only the Worker, with its service-account key, can read or write.

**How to run it:** the [README](README.md) has the full step-by-step setup (about 30 minutes, all free accounts):

1. Create the Firebase database and publish `cloudflare-worker/database.rules.json`.
2. Create a Groq API key.
3. Deploy `cloudflare-worker/savemybeach-worker.js` as a Cloudflare Worker. Add the secrets **by name** in the Cloudflare settings (never in GitHub), and the every-minute cron trigger.
4. Deploy each app folder as a Render static site, with `API_URL` pointing to the Worker.

---

## 4. Novelty: what is new and where to see it

1. **No sensors on the beach: visitors are the detectors.** A poster QR code turns any visitor's phone into a beach monitor. There is no app to install and nothing to fit on the beach.
2. **The AI sees, the rules decide.** Groq describes the photo, but fixed rules in the Worker decide whether something is safe to pick up. The AI alone can never tell a visitor to touch oil, glass or an animal.
   - See: the safety rules and photo checks in `cloudflare-worker/savemybeach-worker.js`.
3. **Two-photo proof that is hard to cheat.** Points are only given after a second photo at a geotagged bin, within 30 minutes, with:
   - repeated-photo detection (`findDuplicate`, fingerprints of every photo),
   - a travel-speed check (pickup to bin faster than 130 km/h is rejected),
   - guard review for unclear cases.
4. **Alerts that cannot be missed.** An urgent alert moves to the next guard if nobody accepts it within 5 minutes (`ESCALATE_MIN`, cron trigger).
5. **The best bin, not just the nearest.** Guards set how full each bin is. The app sends visitors to a bin that is close **and** not full, with 5 extra points there.
6. **Privacy by design.** Visitors give only a username and password. Guards never see who reported a case. The municipality only sees totals, never names.

---

## 5. What is real and what is sample data

| Part | Live or sample |
|---|---|
| Visitor app, guard app, municipality dashboard (Render) | **Live** |
| Server (Cloudflare Worker), database (Firebase), photo AI (Groq) | **Live** |
| Field test at Al Mamzar Beach (two visitors, two clean-ups) | **Real** (see the video and photos in section 1, and the 2 clean-ups on the municipality view) |
| Geotagged bins at Al Mamzar | **Real**, but tagged by our team, because no beach guards were available |
| Guard and municipality **demo** logins | **Sample data**, view only |
| 50% drink discount | Codes are created, but **no shop honours them yet**: the beach team could not connect us with a shop |
| Photo AI accuracy on beach photos | **Not measured yet** |
| Automated tests | Use a **simulated** database and scripted AI answers. They cover safety rules, repeated photos, points, vouchers, guard cases and permissions |

---

## 6. Testing with real people

- **Who:** two visitors at Al Mamzar Beach used the visitor app. Our team played the beach guards and checked the guard app and the municipality dashboard.
- **What worked:**
  - The app led visitors to the closest bin.
  - The AI recognised trash even in strong sun.
  - Both clean-ups reached the guard app and the dashboard.
- **What we learned:**
  1. Testers need plastic bags to pick up trash safely.
  2. The drink discount needs a partner shop and an app for the shop to check codes.
  3. We only tested everyday safe trash, so the AI's hazard checks still need a real test.
  4. The next test needs real beach guards.
- **Next:** test with oil, endangered animals and unusual objects; measure the AI's accuracy; run an 8-week pilot that counts litter per 100 metres; add optional fill-level sensors in the bins.
