# 🛡️ Scam Slayer — UPI Safety Coach

A small web app that helps students and families in India check a suspicious UPI situation.
Describe what happened in your own words and get a clear card: a **verdict badge**
(SCAM / SUSPICIOUS / LIKELY SAFE / NOT SURE / INFO), the **reason**, the **red flags**,
**what to do**, and the **source**.

* 15 built-in scam patterns (collect requests, QR scams, fake KYC/OTP calls, "digital arrest", job and investment scams ...) answer instantly with no AI.
* Anything the library is not sure about goes to an AI (Groq). The server makes the AI answer in the same card format, with emojis, and a separate source line.
* A 10-question before/after safety quiz, a printable WhatsApp safety poster, and a team results page.

## Privacy and safety
* The server **refuses** any message that contains a PIN, OTP, password, card/account number or phone number — it never reaches the AI.
* **No chat text is stored.** Only anonymous counts are saved (which scenario matched) and quiz scores under a first name or "User 1".
* The AI key stays on the server. It is never sent to the browser.
* The app gives general awareness advice (based on RBI, NPCI and cyber-police material). It is not legal or banking advice. **If money is lost, call 1930 and report at cybercrime.gov.in.**

## Files
| File | What it is |
|---|---|
| `app.py` | Flask backend: serves the page, talks to the AI, safety guard, rate limits, quiz data, team results |
| `index.html` | The whole web app (one file, works on phones, tablets and computers) |
| `a.env.example` | Template for your settings. Copy it to `a.env` |
| `requirements.txt` | Python packages |
| `Procfile`, `render.yaml` | Ready-made settings for hosting (Render / Railway) |
| `.gitignore` | Keeps your secrets and test data out of GitHub |

## Run it on your computer
```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp a.env.example a.env            # Windows: copy a.env.example a.env
# open a.env and paste your Groq key and a long ADMIN_KEY
python app.py
```
Open http://127.0.0.1:5004 . To let phones on the same Wi-Fi open it, set `HOST=0.0.0.0` in `a.env` and use the address that the terminal prints.

## Put it on the internet (GitHub stores the code, Render runs it)
GitHub (and GitHub Pages) cannot run a Python backend, so use a free host such as Render:

1. Push this folder to a GitHub repository (steps below).
2. On https://render.com choose **New + → Blueprint**, connect your GitHub and pick the repo. Render reads `render.yaml`.
3. When asked, type your **`GROQ_API_KEY`** and a long random **`ADMIN_KEY`** into Render's form (never into GitHub).
4. Deploy. Your app gets a public `https://…onrender.com` link.

Notes for the free plan: the app sleeps after some idle time (the first visit takes ~30 seconds to wake it), and its disk is erased on each redeploy, so quiz data does not survive. Add a Render disk and set `DATA_DIR` to it, or download the results from `/api/export.csv` regularly (send the `X-Admin-Key` header).
Railway works too: it uses the `Procfile`; add the same variables in its Variables tab and set `TRUST_PROXY=true`.

## Publish to GitHub
```bash
git init
git add .
git status        # CHECK: a.env must NOT be in this list
git commit -m "Scam Slayer: UPI safety coach"
git branch -M main
git remote add origin https://github.com/<your-username>/scam-slayer.git
git push -u origin main
```
**Never commit `a.env`.** If a key was ever pushed or shared, delete it at https://console.groq.com/keys and create a new one — removing the file later does not remove it from git history.

## The poster link (admin only)
The website link on the poster is read from the server setting `POSTER_URL`. Set `POSTER_URL=https://your-app.onrender.com` in `a.env` (or Render's Environment tab). If you leave it unset, the site's own address is used. The Poster page only displays the configured link in the generated QR code; it no longer has a URL editing field.

## Team results (10-day test)
Set `ADMIN_KEY`, then call `/api/stats` (summary) or `/api/export.csv` (every quiz result for Excel/Sheets) with the header `X-Admin-Key: <your key>`. The web app has a Team results page that asks for the same key.

## Credits
Brand font: Oxanium ExtraBold (SIL Open Font License), embedded in `index.html`.

## What's new in this version

- **Screenshots in chat**: attach, paste or drop up to 3 pictures. Each is shrunk in the browser, can be covered with black boxes (the ▮ button) before sending, and is never saved. Needs `CHAT_PROVIDER=groq` and a vision model (`GROQ_VISION_MODEL`, see `a.env.example`).
- **30 languages**: 28 Indian languages + Hinglish + English (menu at the top). Hard words appear like `निर्णय/Decision`. Chat answers use the chosen language. Hindi and Hinglish are built in; the other languages are translated by the AI on first use and cached in `data/i18n/`. You can ship reviewed translations by placing `translations/<code>.json` (same format) next to `app.py`. Ask a native speaker to check them.
- **Posters** in all 30 languages (right-to-left for Urdu and Kashmiri) with three styles.
- **Friendlier AI prompt**: every answer now has what to do, "good to know" tips and three follow-up questions, even for off-topic questions.
- **New design**: caution-yellow look, QR-code shield that works with touch, rubber-stamp verdicts.

## Publish the page on Netlify (code on GitHub)
Netlify can only host the web page. The Python backend (`app.py`: AI chat, quiz scores, translations) must run on Render, and `netlify.toml` forwards the API calls to it.

1. **Backend first:** deploy this repo on Render using `render.yaml` (see above). Copy its address, for example `https://scam-slayer.onrender.com`.
2. Open `netlify.toml` and replace `https://YOUR-SERVICE.onrender.com` with that address (3 places). Commit and push to GitHub.
3. On Netlify: **Add new site > Import an existing project > GitHub**, pick this repo. The build settings are read from `netlify.toml` (build command copies `index.html`, publish folder is `dist`). Click **Deploy**.
4. Optional: in Render's Environment tab set `POSTER_URL` to your Netlify address so the poster QR code points to it.

Notes: the free Render service sleeps when idle, so the first chat after a break can be slow. Without the backend the page still opens, the dictionaries and the dashboard work, but the AI chat does not.

## Better translations with a Gemini key

Gemini can improve translations of the page, scenario cards . To enable it, add `GEMINI_API_KEY` in the server environment:

- **Render:** open your service → **Environment** → **Add Environment Variable**. Set the key to `GEMINI_API_KEY` and paste your Google AI Studio key as its value. The `render.yaml` Blueprint also declares this variable as a secret (`sync: false`).
- **Local development:** add `GEMINI_API_KEY=your_key` to your private `a.env` file.

Get a key at https://aistudio.google.com/apikey. Never put the key in `index.html`, commit it to GitHub, or share it publicly. `GEMINI_MODEL` is optional; set it in the server environment only if you need a specific supported model. If Gemini is unavailable, the app falls back to the normal AI translation path.

Check whether it is enabled at `/health`, which reports `"gemini_configured": true` without revealing the key.

## Moving shield border and livelier binary digits (new)
* The shield on the home page and the one in the middle of the chat page have a bright light that runs around the border (two lights, opposite each other). It speeds up while the AI is thinking.
* The binary digits now feel the cursor from further away (even from outside the logo) and take a few seconds to float back home. To tune it, open `index.html` and search for `pushRadius` (reach), `SPRING` and `DAMP` (return speed), `HOLD_MIN` (delay before returning) and `borderRun`.


## Translation behavior (offline dictionary)

The language switch now uses only the bundled `OFFLINE_DICT` in `index.html`. It does
not call `/api/translate`, Gemini, a browser/device `Translator`, or another translation
service to translate page text. Phrases present in the bundled dictionary are translated
locally; phrases not yet present remain in English. Therefore this build is an offline
dictionary foundation, not yet a complete translation of every page string in every
listed language. To complete coverage, each English UI phrase must be added to the
dictionary for each language.

Chat answers remain separate: `/ask` uses Groq, and the backend's language detection
and prompt instruct Groq to answer in the language and writing style of the user's
message, including supported Roman-script mixed-language input such as Hinglish.
