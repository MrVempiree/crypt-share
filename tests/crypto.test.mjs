import assert from "node:assert/strict";
import test from "node:test";

import {
  InvalidShareLinkError,
  base64UrlToBytes,
  bytesToBase64Url,
  decryptNote,
  decodePayload,
  encodePayload,
  encryptNote,
  isExpired,
  packFragment,
  parseExport,
  serializeExport,
  unpackFragment,
  validatePayload,
} from "../crypto.js";

const TEST_ITERATIONS = 100_000;

test("encrypts and decrypts a note with metadata", async () => {
  const payload = await encryptNote({
    text: "Meet at the old gate after dark.",
    passphrase: "correct horse battery staple",
    expiresAt: "2030-01-02T03:04:05.000Z",
    burnAfterReading: true,
    createdAt: "2026-11-26T00:00:00.000Z",
    iterations: TEST_ITERATIONS,
  });

  const decrypted = await decryptNote(payload, "correct horse battery staple");

  assert.deepEqual(decrypted, {
    text: "Meet at the old gate after dark.",
    createdAt: "2026-11-26T00:00:00.000Z",
    expiresAt: "2030-01-02T03:04:05.000Z",
    burnAfterReading: true,
  });
});

test("rejects an incorrect passphrase", async () => {
  const payload = await encryptNote({
    text: "Secret note",
    passphrase: "right passphrase",
    iterations: TEST_ITERATIONS,
  });

  await assert.rejects(
    () => decryptNote(payload, "wrong passphrase"),
    /Unable to decrypt/u,
  );
});

test("packs and unpacks a payload in a URL fragment", async () => {
  const payload = await encryptNote({
    text: "Fragment-safe secret",
    passphrase: "fragment passphrase",
    iterations: TEST_ITERATIONS,
  });

  const fragment = packFragment(payload);
  const fromFragment = unpackFragment(fragment);
  const fromUrl = unpackFragment(`https://example.invalid/crypt-share/${fragment}`);

  assert.match(fragment, /^#s=[A-Za-z0-9_-]+$/u);
  assert.deepEqual(fromFragment, payload);
  assert.deepEqual(fromUrl, payload);
  assert.equal(encodePayload(fromFragment), encodePayload(payload));
});

test("detects tampered ciphertext", async () => {
  const payload = await encryptNote({
    text: "Do not alter this note",
    passphrase: "tamper passphrase",
    iterations: TEST_ITERATIONS,
  });

  const ciphertext = base64UrlToBytes(payload.data);
  ciphertext[0] ^= 0xff;
  const tampered = { ...payload, data: bytesToBase64Url(ciphertext) };

  await assert.rejects(
    () => decryptNote(tampered, "tamper passphrase"),
    /Unable to decrypt/u,
  );
});

test("exports and imports an encrypted payload", async () => {
  const payload = await encryptNote({
    text: "Exported secret",
    passphrase: "export passphrase",
    iterations: TEST_ITERATIONS,
  });

  const imported = parseExport(serializeExport(payload));
  const decrypted = await decryptNote(imported, "export passphrase");

  assert.deepEqual(imported, payload);
  assert.equal(decrypted.text, "Exported secret");
});

/* --- Expiry handling --- */

test("expiry: future expiry round-trips and is not expired", async () => {
  const payload = await encryptNote({
    text: "Not yet expired",
    passphrase: "expiry pw",
    expiresAt: "2030-06-01T00:00:00.000Z",
    iterations: TEST_ITERATIONS,
  });
  const decrypted = await decryptNote(payload, "expiry pw");
  assert.equal(decrypted.expiresAt, "2030-06-01T00:00:00.000Z");
  assert.equal(isExpired(decrypted, new Date("2030-05-01T00:00:00.000Z")), false);
  assert.equal(isExpired(decrypted, new Date("2030-06-01T00:00:00.000Z")), true);
});

test("expiry: a past expiry is still returned by decrypt (enforcement is the caller's job)", async () => {
  const payload = await encryptNote({
    text: "Already expired",
    passphrase: "expiry pw",
    expiresAt: "2020-01-01T00:00:00.000Z",
    iterations: TEST_ITERATIONS,
  });
  const decrypted = await decryptNote(payload, "expiry pw");
  assert.equal(decrypted.expiresAt, "2020-01-01T00:00:00.000Z");
  // The ciphertext is intact, so decrypt succeeds — but the note is expired.
  assert.equal(isExpired(decrypted, new Date("2026-11-30T00:00:00.000Z")), true);
});

test("expiry: no expiry means never expired; invalid expiry is rejected", async () => {
  const payload = await encryptNote({
    text: "No expiry",
    passphrase: "expiry pw",
    iterations: TEST_ITERATIONS,
  });
  const decrypted = await decryptNote(payload, "expiry pw");
  assert.equal(decrypted.expiresAt, null);
  assert.equal(isExpired(decrypted), false);
  assert.equal(isExpired({ expiresAt: null }), false);
  await assert.rejects(
    () => encryptNote({ text: "x", passphrase: "pw", expiresAt: "not-a-date", iterations: TEST_ITERATIONS }),
    /Expiry must be a valid date/u,
  );
  assert.throws(() => isExpired({ expiresAt: "not-a-date" }), /Expiry must be a valid date/u);
});

/* --- Burn-after-reading --- */

test("burn-after-reading flag round-trips (true and false)", async () => {
  for (const burn of [true, false]) {
    const payload = await encryptNote({
      text: "Burn test",
      passphrase: "burn pw",
      burnAfterReading: burn,
      iterations: TEST_ITERATIONS,
    });
    const decrypted = await decryptNote(payload, "burn pw");
    assert.equal(decrypted.burnAfterReading, burn);
  }
});

test("burn-after-reading: the flag is inside the encrypted blob, not the payload", async () => {
  const payload = await encryptNote({
    text: "Burn test",
    passphrase: "burn pw",
    burnAfterReading: true,
    iterations: TEST_ITERATIONS,
  });
  // Nothing outside the ciphertext reveals the flag.
  assert.equal(JSON.stringify(payload).includes("burn"), false);
  assert.equal(JSON.stringify(payload).includes("Burn test"), false);
});

/* --- Payload validation --- */

test("validation rejects wrong version, kdf, and non-object payloads", async () => {
  const payload = await encryptNote({ text: "x", passphrase: "pw", iterations: TEST_ITERATIONS });
  assert.throws(() => validatePayload({ ...payload, v: 2 }), /Unsupported crypt-share payload version/u);
  assert.throws(() => validatePayload({ ...payload, v: 0 }), /Unsupported crypt-share payload version/u);
  assert.throws(() => validatePayload({ ...payload, kdf: "PBKDF2-SHA-512" }), /Unsupported key derivation/u);
  assert.throws(() => validatePayload(null), /Payload must be an object/u);
  assert.throws(() => validatePayload([payload]), /Payload must be an object/u);
  assert.throws(() => validatePayload("garbage"), /Payload must be an object/u);
});

test("validation rejects out-of-range and non-integer iteration counts", async () => {
  const payload = await encryptNote({ text: "x", passphrase: "pw", iterations: TEST_ITERATIONS });
  for (const bad of [1, 99_999, 2_000_001, 100_000.5, "100000", null]) {
    assert.throws(() => validatePayload({ ...payload, iterations: bad }), /iterations/u);
  }
  await assert.rejects(
    () => encryptNote({ text: "x", passphrase: "pw", iterations: 1 }),
    /iterations/u,
  );
});

test("validation rejects malformed base64url, short salt/iv, and short ciphertext", async () => {
  const payload = await encryptNote({ text: "x", passphrase: "pw", iterations: TEST_ITERATIONS });
  assert.throws(() => validatePayload({ ...payload, salt: "not base64!!!" }), /base64url/u);
  assert.throws(() => validatePayload({ ...payload, iv: "" }), /non-empty base64url/u);
  assert.throws(() => validatePayload({ ...payload, data: "AA" }), /ciphertext is too short/u);
  // Salt decodes to 1 byte instead of 16.
  assert.throws(() => validatePayload({ ...payload, salt: "AA" }), /salt has an invalid length/u);
  // IV decodes to 1 byte instead of 12.
  assert.throws(() => validatePayload({ ...payload, iv: "AA" }), /IV has an invalid length/u);
});

test("decodePayload and parseExport reject garbage, wrong versions, and bad JSON", async () => {
  assert.throws(() => decodePayload("!!!not-a-payload!!!"), /Invalid crypt-share payload|base64url/u);
  assert.throws(() => decodePayload(""), /Encoded payload is required/u);
  assert.throws(() => parseExport("this is not json"), /not valid JSON/u);
  assert.throws(() => parseExport(""), /Export file is empty/u);
  const payload = await encryptNote({ text: "x", passphrase: "pw", iterations: TEST_ITERATIONS });
  const wrongVersion = JSON.stringify({ format: "crypt-share", version: 99, payload });
  assert.throws(() => parseExport(wrongVersion), /Unsupported crypt-share export version/u);
  assert.throws(() => unpackFragment("#s="), /Encoded payload is required|Invalid crypt-share payload/u);
  assert.throws(() => unpackFragment("https://example.invalid/no-fragment"), /Invalid crypt-share payload|Encoded payload/u);
});

test("unpackFragment throws a typed InvalidShareLinkError, never a raw URIError", () => {
  // Malformed percent-encoding used to escape as a bare URIError from
  // decodeURIComponent, which callers could not distinguish from anything.
  for (const bad of ["#s=%E0%A4%A", "#s=%zz", "#s=abc%2", "https://example.invalid/x#s=%E0%A4%A"]) {
    assert.throws(
      () => unpackFragment(bad),
      (err) => {
        assert.ok(err instanceof InvalidShareLinkError, `expected InvalidShareLinkError, got ${err.constructor.name}`);
        assert.equal(err.name, "InvalidShareLinkError");
        assert.match(err.message, /malformed percent-encoding/u);
        assert.ok(!(err instanceof URIError), "must not be a URIError");
        return true;
      },
    );
  }
  // Garbage payloads are typed too, with the underlying reason preserved.
  assert.throws(
    () => unpackFragment("#s=!!!not-a-payload!!!"),
    (err) => {
      assert.ok(err instanceof InvalidShareLinkError);
      assert.match(err.message, /Invalid crypt-share payload/u);
      return true;
    },
  );
});

/* --- AAD binding --- */

test("AAD binding: tampering with salt, iv, or iterations breaks decryption", async () => {
  const payload = await encryptNote({ text: "AAD test", passphrase: "aad pw", iterations: TEST_ITERATIONS });

  const flipFirstChar = (value) => (value[0] === "A" ? "B" : "A") + value.slice(1);

  // Salt is part of the AAD: changing it changes both the key and the AAD.
  await assert.rejects(() => decryptNote({ ...payload, salt: flipFirstChar(payload.salt) }, "aad pw"), /Unable to decrypt/u);
  // IV is part of the AAD (and the GCM nonce).
  await assert.rejects(() => decryptNote({ ...payload, iv: flipFirstChar(payload.iv) }, "aad pw"), /Unable to decrypt/u);
  // Iterations are part of the AAD: a valid in-range value still fails.
  await assert.rejects(
    () => decryptNote({ ...payload, iterations: 200_000 }, "aad pw"),
    /Unable to decrypt/u,
  );
});

test("AAD binding: reusing one note's salt/iv with another note's ciphertext fails", async () => {
  const first = await encryptNote({ text: "first note", passphrase: "pw", iterations: TEST_ITERATIONS });
  const second = await encryptNote({ text: "second note", passphrase: "pw", iterations: TEST_ITERATIONS });
  const mixed = { ...second, salt: first.salt, iv: first.iv };
  await assert.rejects(() => decryptNote(mixed, "pw"), /Unable to decrypt/u);
});

/* --- Key derivation and encoding edges --- */

test("deriveKey rejects empty passphrase and wrong-length salt", async () => {
  const { deriveKey } = await import("../crypto.js");
  await assert.rejects(() => deriveKey("", new Uint8Array(16), TEST_ITERATIONS), /Passphrase is required/u);
  await assert.rejects(
    () => deriveKey("pw", new Uint8Array(8), TEST_ITERATIONS),
    /Salt must be 16 bytes/u,
  );
  await assert.rejects(
    () => deriveKey("pw", new Uint8Array(16), 500),
    /iterations/u,
  );
});

test("empty and unicode notes round-trip", async () => {
  for (const text of ["", "🦇 crimson — café\nsecond line", "a".repeat(1000)]) {
    const payload = await encryptNote({ text, passphrase: "pw", iterations: TEST_ITERATIONS });
    assert.equal((await decryptNote(payload, "pw")).text, text);
  }
});

test("two encryptions of the same note differ (fresh salt and IV)", async () => {
  const a = await encryptNote({ text: "same", passphrase: "pw", iterations: TEST_ITERATIONS });
  const b = await encryptNote({ text: "same", passphrase: "pw", iterations: TEST_ITERATIONS });
  assert.notEqual(a.salt, b.salt);
  assert.notEqual(a.iv, b.iv);
  assert.notEqual(a.data, b.data);
});
