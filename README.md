# 🛡️ Num Scam Check (नम ठगी जाँच)

**A free scam message detector for Nepal.** Paste any SMS, WhatsApp, Facebook or email message and get a scam risk score (0–100), the warning signs it contains, a link check, and clear next steps, in **Nepali or English**.

🔗 **Live:** https://num.com.np/scam-check/

---

## Why I built it

Online fraud is one of the fastest-growing crimes in Nepal: fake eSewa/Khalti KYC links, OTP requests, lottery "prizes", parcel-customs fees, foreign-job and visa scams, crypto "double your money" groups. Many victims are first-time smartphone users. I wanted a simple tool anyone can use in Nepali, on any phone, without sending their private messages anywhere.

## Features

- **Risk score & verdict:** Low risk · Be careful · Likely scam · Scam
- **16 scam signal types**, detected in English, Nepali (Devanagari) and Romanized Nepali:
  OTP/PIN/password requests, fake KYC/login, lottery & gifts, urgency/threats, money/fee requests, job & foreign employment, investment & crypto, parcel & customs, fake police/court, remote-access apps (AnyDesk, .apk), instant loans, sextortion threats, "friend in trouble", free data/recharge, off-platform contact, foreign phone numbers
- **High-risk combinations** (e.g. *prize + fee*, *job + advance payment*) raise the score
- **Link analysis:** look-alike brand domains (e.g. `esewa-np-kyc.xyz`), URL shorteners, risky TLDs, free hosting, IP addresses, punycode, `@` tricks, no HTTPS; official domains (e.g. `esewa.com.np`) are recognised
- **Smart OTP handling:** genuine bank alerts that say "do not share this code" are not flagged
- **Highlights** suspicious words inside the message
- **What to do next** + verified **Nepal Police Cyber Bureau** contacts
- Copy result / share on WhatsApp, example messages, a guide to common Nepal scams, 5 golden rules
- **Privacy by design:** 100% client-side JavaScript; no server, no tracking, no message ever leaves the device

## How it works

`src/engine.js` is a rule-based detection engine:

1. Normalises the text (removes zero-width characters, collapses spaces).
2. Runs weighted regex rules per signal category (English + नेपाली + Romanized).
3. Extracts URLs and scores each domain (brand look-alikes use Levenshtein distance, plus shortener/TLD/hosting lists).
4. Detects phone numbers and foreign country codes.
5. Adds bonuses for scam combinations, caps the score at 100 and maps it to a risk level.

`src/app.html` is the bilingual UI; `build.js` inlines the engine into a single `index.html` that works offline and can be hosted anywhere.

## Run it

```bash
# open directly
open index.html

# rebuild after editing src/
node build.js

# run the detection tests (9 scam + 5 safe messages)
node tests/test.js
```

## Tech

Vanilla JavaScript (no frameworks), HTML, CSS · Regex-based NLP for Nepali & English · Levenshtein distance for look-alike domains · Responsive, accessible, supports `prefers-reduced-motion`

## Limitations

It uses rules, not AI, so a brand-new scam wording can score low. "Low risk" never means guaranteed safe. When in doubt, contact the organisation on its official number yourself.

## Report cyber crime in Nepal

Nepal Police Cyber Bureau: police 100 · toll-free 16600141516 · 01-5319044 · cyberbureau@nepalpolice.gov.np · https://cyberbureau.nepalpolice.gov.np/report-cyber-crime/

---

Made by **Num Kunwar**: [num.com.np](https://num.com.np) · [LinkedIn](https://www.linkedin.com/in/num-kunwar-4ba980266/)
