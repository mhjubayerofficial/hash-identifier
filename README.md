# Hash Identifier

A small, educational JavaScript tool that **recognises a hash format from
its shape** — length, alphabet and known prefixes — and explains in plain
English whether that format is safe to rely on today.

Built in public by [MH Jubayer](https://github.com/mhjubayerofficial) while
studying Computer Network and Protocol Technology and building a career in
cybersecurity.

## Why identify a hash?

You find a mystery string in a log, in a database you own, or in a lab:
`5d41402abc4b2a76b9719d911017c592`. Before anything else, an analyst asks
*what kind of hash is this?* The answer decides what it means:

- 32 hex characters → MD5 (broken) or NTLM (Windows passwords, broken)
- 64 hex characters → SHA-256 family (fine for file fingerprints)
- `$2b$12$...` → bcrypt (a proper, slow password hash)
- `$argon2id$...` → Argon2id (the current first choice for passwords)

## The hard limits

**Identification only.** This tool never cracks, reverses, looks up or
guesses the original input, and it never touches the network — everything
runs locally in your browser or in Node. Only analyse hashes from systems
you own or are authorised to test. Every example here is a hash of the
word "hello" or a made-up string in the right shape.

**A shape match is a candidate, not proof.** SHA-256, SHA3-256 and
BLAKE2s all produce 64 hex characters; length alone cannot tell them
apart. This tool lists the plausible candidates and says so, instead of
pretending to be certain. Context (where you found it) makes the final
call.

## What it recognises

- **Hex digests** by length: CRC32/Adler-32 (8), CRC64 + old MySQL (16),
  MD5/NTLM (32), SHA-1/RIPEMD-160 (40), SHA-224/SHA3-224 (56),
  SHA-256/SHA3-256/BLAKE2s (64), SHA-384/SHA3-384 (96),
  SHA-512/SHA3-512/BLAKE2b (128) — each labelled broken / legacy /
  OK-for-integrity / checksum-only, with why.
- **Password hashes** by prefix: Argon2id/i/d, bcrypt (with its cost),
  scrypt, PBKDF2 (including Flask/Werkzeug format), yescrypt,
  SHA-512crypt `$6$`, SHA-256crypt `$5$`, MD5crypt `$1$`, PostgreSQL
  `md5...`, MySQL `*...`.
- **Base64 digests** by decoded byte length (e.g. 44 chars → 32 bytes →
  consistent with SHA-256).
- **Lookalikes**: a UUID is called out as an ID, not a hash; odd hex
  lengths are reported as unknown with the common lengths explained.

Copy-paste mess is handled: stray spaces, surrounding quotes, uppercase
hex and a `0x` prefix are all accepted.

## The one lesson

Fast hashes (MD5, SHA-1, even SHA-256) are for **integrity** — proving a
file did not change. Passwords need the opposite: a **slow, salted**
hash (Argon2id, bcrypt, scrypt) so guessing is expensive. If you find
MD5 or SHA-1 storing passwords in a system you own, that is the finding —
plan a migration, do not just note it.

## Browser demo

Open `index.html` locally (or the GitHub Pages demo once published),
paste a hash, click Identify. Nothing is sent anywhere.

## Usage

```js
import { identifyHash } from "./src/hash-identifier.js";

identifyHash("5d41402abc4b2a76b9719d911017c592").summary;
// "32 hex characters (128 bits) — could be MD5 or NTLM. Length alone
//  cannot tell them apart; use context."

identifyHash("$2b$12$...").candidates[0].name;
// "bcrypt (password hash, cost 12)"
```

## Run the tests

```bash
npm test
```

## Roadmap

- [x] Hex + password-hash + base64 identification, tests, browser demo
- [ ] Browser demo on GitHub Pages
- [ ] More formats (Drupal, Joomla, Cisco, Kerberos) with the same honesty rules
- [ ] Bengali / Chinese explanations for students back home

## License

MIT
