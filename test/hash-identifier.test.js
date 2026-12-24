import { test } from "node:test";
import assert from "node:assert/strict";
import { identifyHash } from "../src/hash-identifier.js";

// Hashes of the word "hello" — public, harmless test vectors.
const MD5_HELLO = "5d41402abc4b2a76b9719d911017c592";
const SHA1_HELLO = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d";
const SHA256_HELLO =
  "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const SHA512_HELLO =
  "9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043";

test("32 hex chars: MD5 and NTLM both listed, honestly ambiguous", () => {
  const r = identifyHash(MD5_HELLO);
  assert.equal(r.ok, true);
  assert.equal(r.kind, "hex-digest");
  assert.deepEqual(r.candidates.map((c) => c.name), ["MD5", "NTLM"]);
  assert.equal(r.candidates[0].status, "broken");
  assert.match(r.summary, /cannot tell them apart/);
});

test("40 hex chars: SHA-1 first, RIPEMD-160 also possible", () => {
  const r = identifyHash(SHA1_HELLO);
  assert.deepEqual(r.candidates.map((c) => c.name), ["SHA-1", "RIPEMD-160"]);
  assert.equal(r.bits, 160);
});

test("64 hex chars: SHA-256 / SHA3-256 / BLAKE2s, all OK for integrity", () => {
  const r = identifyHash(SHA256_HELLO);
  assert.deepEqual(
    r.candidates.map((c) => c.name),
    ["SHA-256", "SHA3-256", "BLAKE2s-256"]);
  assert.ok(r.candidates.every((c) => c.status === "ok"));
});

test("128 hex chars: SHA-512 family", () => {
  const r = identifyHash(SHA512_HELLO);
  assert.equal(r.candidates[0].name, "SHA-512");
  assert.equal(r.bits, 512);
});

test("uppercase hex and a 0x prefix are accepted", () => {
  assert.equal(identifyHash(MD5_HELLO.toUpperCase()).candidates[0].name, "MD5");
  assert.equal(identifyHash("0x" + SHA256_HELLO).candidates[0].name, "SHA-256");
});

test("stray spaces and quotes from copy-paste are cleaned", () => {
  const r = identifyHash(`  "${MD5_HELLO}"  `);
  assert.equal(r.candidates[0].name, "MD5");
});

test("bcrypt is recognised with its cost", () => {
  // Made-up string in valid bcrypt shape: $2b$ + cost + 53 chars.
  const fake = "$2b$12$" + "abcdefghijklmnopqrstuu" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ01234";
  assert.equal(fake.length, 60);
  const r = identifyHash(fake);
  assert.equal(r.kind, "password-hash");
  assert.match(r.candidates[0].name, /bcrypt \(password hash, cost 12\)/);
  assert.equal(r.candidates[0].status, "password-good");
});

test("Argon2id is recognised", () => {
  const r = identifyHash(
    "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG");
  assert.match(r.candidates[0].name, /Argon2id/);
  assert.equal(r.candidates[0].status, "password-good");
});

test("Unix crypt formats: $6$ ok-ish, $1$ broken", () => {
  assert.equal(
    identifyHash("$6$rounds=5000$saltstring$st").candidates[0].status,
    "password-ok");
  assert.equal(
    identifyHash("$1$salt$qJH7.N4xYta3aEG/dfqoZ0").candidates[0].status,
    "broken");
});

test("Werkzeug PBKDF2 and MySQL/PostgreSQL legacy formats", () => {
  assert.match(
    identifyHash("pbkdf2:sha256:600000$salt$abc").candidates[0].name,
    /PBKDF2-HMAC-SHA256/);
  assert.match(
    identifyHash("*" + SHA1_HELLO.toUpperCase()).candidates[0].name, /MySQL/);
  assert.match(
    identifyHash("md5" + MD5_HELLO).candidates[0].name, /PostgreSQL/);
});

test("a UUID is called out as not a hash", () => {
  const r = identifyHash("550e8400-e29b-41d4-a716-446655440000");
  assert.equal(r.kind, "not-a-hash");
  assert.match(r.summary, /UUID, not a hash/);
});

test("base64 SHA-256 (44 chars, one '=') is recognised by byte length", () => {
  // base64 of the raw SHA-256("hello") bytes.
  const r = identifyHash("LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=");
  assert.equal(r.kind, "base64");
  assert.equal(r.bytes, 32);
  assert.match(r.candidates[0].name, /SHA-256/);
});

test("odd hex length: unknown, with the common lengths explained", () => {
  const r = identifyHash("abcd1234ef"); // 10 hex chars
  assert.equal(r.kind, "unknown-hex");
  assert.equal(r.candidates.length, 0);
  assert.match(r.summary, /not a standard digest length/);
});

test("8 hex chars is a checksum, not a security hash", () => {
  const r = identifyHash("3610a686");
  assert.equal(r.candidates[0].status, "checksum");
});

test("empty and non-string input are friendly errors", () => {
  assert.equal(identifyHash("").ok, false);
  assert.equal(identifyHash("   ").ok, false);
  assert.equal(identifyHash(null).ok, false);
  assert.equal(identifyHash(42).ok, false);
});

test("random prose matches nothing and says so", () => {
  const r = identifyHash("hello world, this is not a hash!");
  assert.equal(r.kind, "unknown");
  assert.equal(r.candidates.length, 0);
});

test("identification never claims certainty for plain hex", () => {
  for (const h of [MD5_HELLO, SHA1_HELLO, SHA256_HELLO]) {
    assert.match(identifyHash(h).summary, /could be|cannot tell/);
  }
});
