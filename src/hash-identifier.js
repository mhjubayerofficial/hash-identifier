// Hash identifier — recognise a hash *format* from its shape.
//
// When you find a mystery string in a log, a database you own, or a CTF/lab
// you are authorised to work on, the first question is "what kind of hash
// is this?" This tool answers that from length, alphabet and known
// prefixes only — the same way an analyst eyeballs it.
//
// Hard limits, by design:
//   * Identification only. It never tries to crack, reverse, look up or
//     guess the original input, and it never touches the network.
//   * A shape match is a *candidate*, not proof. A 64-character hex string
//     could be SHA-256, SHA3-256 or BLAKE2s — length alone cannot tell
//     them apart, so this tool lists the plausible candidates honestly
//     instead of pretending to be certain.
//   * Only analyse hashes from systems you own or are authorised to test.
//     Every example in this repo is a hash of the word "hello" or a
//     made-up string in the right shape.

// Plain-hex digests, keyed by hex length. Each entry: [name, bits, status,
// note]. Status is about using it *today*, not about history:
//   "broken"   — collisions/practical attacks exist; do not rely on it
//   "legacy"   — not broken for integrity, but old / rarely the best choice
//   "ok"       — fine for integrity checks (files, fingerprints)
//   "checksum" — error detection only, never security
// Fast hashes (all of these) are the wrong tool for passwords — see the
// password-hash formats further down.
const HEX_FORMATS = {
  8: [
    ["CRC32 / Adler-32", 32, "checksum",
      "A checksum, not a security hash. Fine for spotting accidental file corruption, useless against tampering."],
  ],
  16: [
    ["CRC64", 64, "checksum",
      "A 64-bit checksum. Error detection only — anyone can forge a matching value."],
    ["MySQL pre-4.1 password hash (old)", 64, "broken",
      "Ancient MySQL password format. If you still see this in a system you own, that system needs an upgrade and a password reset."],
  ],
  32: [
    ["MD5", 128, "broken",
      "Collisions are practical since 2004. Never for passwords, signatures or integrity you rely on; still seen as a file fingerprint in old tooling."],
    ["NTLM", 128, "broken",
      "Windows password hash format (MD4-based, unsalted, fast). Same length as MD5, so context decides: in a Windows context, assume NTLM."],
  ],
  40: [
    ["SHA-1", 160, "broken",
      "Collision attacks are practical (SHAttered, 2017). Still common as a git object ID and in old fingerprints — not for security decisions."],
    ["RIPEMD-160", 160, "legacy",
      "Same length as SHA-1. Mostly seen in Bitcoin addresses and older PGP."],
  ],
  56: [
    ["SHA-224", 224, "legacy",
      "Truncated SHA-256-family output. Rarely chosen today; SHA-256 is the usual pick."],
    ["SHA3-224", 224, "ok",
      "SHA-3 family. Same length as SHA-224 — context decides which one it is."],
  ],
  64: [
    ["SHA-256", 256, "ok",
      "The workhorse: file integrity, certificates, Bitcoin. Great for fingerprints — but far too fast to store passwords with."],
    ["SHA3-256", 256, "ok",
      "SHA-3 family, same length as SHA-256. Length alone cannot tell them apart."],
    ["BLAKE2s-256", 256, "ok",
      "Fast modern hash, same length again. Common in newer tooling."],
  ],
  96: [
    ["SHA-384", 384, "ok",
      "SHA-2 family, common in TLS. Fine for integrity."],
    ["SHA3-384", 384, "ok",
      "SHA-3 family, same length as SHA-384."],
  ],
  128: [
    ["SHA-512", 512, "ok",
      "SHA-2 family. Fine for integrity; still too fast for passwords on its own."],
    ["SHA3-512", 512, "ok",
      "SHA-3 family, same length as SHA-512."],
    ["BLAKE2b-512", 512, "ok",
      "BLAKE2's 512-bit output, same length again."],
  ],
};

// Modular crypt / password-hash formats: the "$x$..." strings Unix and web
// frameworks store. These carry their own salt and cost, which is exactly
// what a password hash should do.
const PREFIX_FORMATS = [
  {
    re: /^\$argon2(id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/,
    name: (m) => `Argon2${m[1]} (password hash)`,
    status: "password-good",
    note: "Winner of the Password Hashing Competition and the current first choice for storing passwords. The m/t/p values are its memory, time and parallelism cost — they should only ever go up over time.",
  },
  {
    re: /^\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}$/,
    name: (m) => `bcrypt (password hash, cost ${m[1]})`,
    status: "password-good",
    note: "A deliberately slow, salted password hash. Cost 12 or higher is a sane modern setting; each +1 doubles the work. Still widely trusted.",
  },
  {
    re: /^\$scrypt\$/,
    name: () => "scrypt (password hash)",
    status: "password-good",
    note: "Memory-hard password hash. A solid choice, though Argon2id is usually preferred for new systems.",
  },
  {
    re: /^\$pbkdf2(-sha256|-sha512)?\$/,
    name: () => "PBKDF2 (password hash)",
    status: "password-ok",
    note: "The oldest of the modern password hashes. Acceptable with a high iteration count (OWASP suggests 600,000+ for PBKDF2-HMAC-SHA256); Argon2id is preferred for new systems.",
  },
  {
    re: /^pbkdf2:(sha1|sha256|sha512):\d+\$/,
    name: (m) => `PBKDF2-HMAC-${m[1].toUpperCase()} (Werkzeug/Flask format)`,
    status: "password-ok",
    note: "The format Flask/Werkzeug stores. Check the iteration count in the middle is high; Argon2id is preferred for new systems.",
  },
  {
    re: /^\$y\$/,
    name: () => "yescrypt (password hash)",
    status: "password-good",
    note: "Modern password hash, the default on recent Fedora/RHEL-family systems.",
  },
  {
    re: /^\$6\$/,
    name: () => "SHA-512crypt (Unix password hash)",
    status: "password-ok",
    note: "The classic Linux /etc/shadow format ($6$). Salted and iterated, but not memory-hard — Argon2id/yescrypt are stronger for new systems.",
  },
  {
    re: /^\$5\$/,
    name: () => "SHA-256crypt (Unix password hash)",
    status: "password-ok",
    note: "Linux /etc/shadow format ($5$). Salted and iterated, but SHA-512crypt or Argon2id would be stronger.",
  },
  {
    re: /^\$1\$/,
    name: () => "MD5crypt (Unix password hash, old)",
    status: "broken",
    note: "Old MD5-based Unix password format ($1$). If a system you own still stores these, plan a migration and password resets.",
  },
  {
    re: /^md5[0-9a-f]{32}$/i,
    name: () => "PostgreSQL MD5 password hash",
    status: "broken",
    note: "PostgreSQL's old md5 password format. Modern PostgreSQL defaults to SCRAM-SHA-256 — check your server's password_encryption setting.",
  },
  {
    re: /^\*[0-9a-f]{40}$/i,
    name: () => "MySQL 4.1+ password hash (double SHA-1)",
    status: "broken",
    note: "Unsalted double SHA-1 with a leading *. Fast and unsalted is exactly what a password hash must not be; modern MySQL uses caching_sha2_password.",
  },
];

const STATUS_LABEL = {
  "broken": "Broken / unsafe today",
  "legacy": "Legacy — rarely the best choice now",
  "ok": "OK for integrity checks",
  "checksum": "Checksum only — not security",
  "password-good": "Good password hash",
  "password-ok": "Acceptable password hash (check the cost)",
};

function candidate(name, bits, status, note) {
  return { name, bits, status, statusLabel: STATUS_LABEL[status], note };
}

export function identifyHash(raw) {
  if (typeof raw !== "string") {
    return { ok: false, error: "Paste a hash string first." };
  }
  // Analysts copy hashes with stray spaces, quotes or a 0x prefix — clean
  // those up, but never change the hash itself.
  let input = raw.trim().replace(/^["']|["']$/g, "").trim();
  if (input === "") {
    return { ok: false, error: "Paste a hash string first." };
  }
  const hadHexPrefix = /^0x[0-9a-f]+$/i.test(input);
  if (hadHexPrefix) input = input.slice(2);

  // A UUID is the classic lookalike: hex with dashes, but it is an ID,
  // not a hash of anything.
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(input)) {
    return {
      ok: true, input, kind: "not-a-hash",
      candidates: [candidate("UUID (not a hash)", 128, "checksum",
        "This is a UUID — a random or time-based ID. It is not a hash, so there is nothing to identify or reverse.")],
      summary: "That is a UUID, not a hash.",
    };
  }

  for (const fmt of PREFIX_FORMATS) {
    const m = input.match(fmt.re);
    if (m) {
      const c = candidate(fmt.name(m), null, fmt.status, fmt.note);
      return {
        ok: true, input, kind: "password-hash", candidates: [c],
        summary: `Looks like ${c.name}. The prefix makes this one fairly certain.`,
      };
    }
  }

  if (/^[0-9a-f]+$/i.test(input)) {
    const formats = HEX_FORMATS[input.length];
    if (formats) {
      const candidates = formats.map(([name, bits, status, note]) =>
        candidate(name, bits, status, note));
      const names = candidates.map((c) => c.name).join(" or ");
      return {
        ok: true, input, kind: "hex-digest",
        length: input.length, bits: input.length * 4,
        candidates,
        summary: candidates.length === 1
          ? `${input.length} hex characters (${input.length * 4} bits) — consistent with ${names}.`
          : `${input.length} hex characters (${input.length * 4} bits) — could be ${names}. Length alone cannot tell them apart; use context.`,
      };
    }
    return {
      ok: true, input, kind: "unknown-hex", length: input.length,
      candidates: [],
      summary: `${input.length} hex characters is not a standard digest length ` +
        `(common ones: 32, 40, 56, 64, 96, 128). It may be truncated, ` +
        `concatenated with a salt, or not a hash at all.`,
    };
  }

  // Base64 of a raw digest: 44 chars ending in "=" is the classic
  // SHA-256-in-base64 shape (32 bytes). Report the byte length honestly
  // instead of guessing one algorithm.
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(input) && input.length % 4 === 0 && input.length >= 24) {
    const padding = input.endsWith("==") ? 2 : input.endsWith("=") ? 1 : 0;
    const bytes = (input.length / 4) * 3 - padding;
    const byBytes = { 16: "MD5 (128-bit)", 20: "SHA-1 (160-bit)", 32: "SHA-256 (256-bit)", 64: "SHA-512 (512-bit)" }[bytes];
    return {
      ok: true, input, kind: "base64", length: input.length, bytes,
      candidates: byBytes
        ? [candidate(`${byBytes} digest, base64-encoded`, bytes * 8,
            bytes <= 20 ? "broken" : "ok",
            "Base64 is just an encoding — decode it and you get the raw digest bytes. The byte length points at this algorithm, but other hashes share lengths too.")]
        : [],
      summary: byBytes
        ? `Base64 that decodes to ${bytes} bytes — consistent with a ${byBytes} digest.`
        : `Base64 that decodes to ${bytes} bytes — not a standard digest size, so it may be encoded data rather than a hash.`,
    };
  }

  return {
    ok: true, input, kind: "unknown", candidates: [],
    summary: "No known hash format matches that shape. Check for missing " +
      "characters, extra text around it, or a salt concatenated onto it.",
  };
}
