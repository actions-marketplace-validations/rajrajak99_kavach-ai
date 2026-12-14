import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  MissingMasterSecretError,
  getMasterSecret,
  parseEd25519Token,
  verifyEd25519License,
  verifyHmacLicense,
  processLicenseAction,
} from "../lib/license.ts";

test("production fails closed when KAVACH_MASTER_SECRET is unset", () => {
  const prodEnvNoSecret = { NODE_ENV: "production" };
  assert.throws(() => getMasterSecret(prodEnvNoSecret), MissingMasterSecretError);
  assert.throws(
    () => processLicenseAction({ action: "claim_pilot", email: "dev@example.com" }, prodEnvNoSecret),
    MissingMasterSecretError
  );
  assert.throws(
    () =>
      processLicenseAction(
        { action: "activate", key: "KAVACH-PRO-ZGV2QGV4YW1wbGUuY29t-20300101-0123456789ABCDEF" },
        prodEnvNoSecret
      ),
    MissingMasterSecretError
  );

  const prodEnvWithSecret = { NODE_ENV: "production", KAVACH_MASTER_SECRET: "prod-top-secret-key" };
  assert.equal(getMasterSecret(prodEnvWithSecret), "prod-top-secret-key");

  // Local non-production fallback must never accept the legacy leaked string
  const devSecret = getMasterSecret({ NODE_ENV: "development" });
  assert.ok(devSecret.length >= 32);
  assert.notEqual(devSecret, "kavach_master_hmac_secret_2026");
});

test("Ed25519 token parser preserves hyphens inside Base64URL payloads", () => {
  // Craft JSON whose UTF-8 bytes produce 0x3E/0x3F six-bit patterns -> '-' in base64url
  const payloadObj = { sub: "?>?>user-?>@acme.io", tier: "TEAM_ENTERPRISE", exp: 4102444800 };
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), "utf-8").toString("base64url");
  assert.ok(payloadB64.includes("-"), `Expected '-' inside Base64URL payload: ${payloadB64}`);

  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const prefixAndPayload = `KAVACH-TEAM-${payloadB64}`;
  const sigB64 = crypto.sign(null, Buffer.from(prefixAndPayload, "utf-8"), privateKey).toString("base64url");
  const fullToken = `${prefixAndPayload}.${sigB64}`;

  const parsed = parseEd25519Token(fullToken);
  assert.ok(parsed);
  assert.equal(parsed.tierHint, "TEAM");
  assert.equal(parsed.payloadB64, payloadB64);

  const verified = verifyEd25519License(fullToken, publicKey);
  assert.equal(verified.valid, true);
  assert.equal(verified.tier, "TEAM");
  assert.equal(verified.sub, payloadObj.sub);

  const apiRes = processLicenseAction(
    { action: "activate", key: fullToken },
    { NODE_ENV: "production" },
    publicKey
  );
  assert.equal(apiRes.status, 200);
  assert.equal(apiRes.body.valid, true);
  assert.equal(apiRes.body.tier, "TEAM");
});

test("rejects fake keys, old hardcoded secret keys, and expired licenses", () => {
  const prodEnv = { NODE_ENV: "production", KAVACH_MASTER_SECRET: "real-prod-hmac-secret" };

  // Forged using legacy public fallback secret must fail with 400
  const b64Email = Buffer.from("attacker@evil.com", "utf-8").toString("base64url");
  const forgedBody = `KAVACH-TEAM-${b64Email}-20990101`;
  const forgedSig = crypto
    .createHmac("sha256", "kavach_master_hmac_secret_2026")
    .update(forgedBody)
    .digest("hex")
    .slice(0, 32)
    .toUpperCase();
  const forgedKey = `${forgedBody}-${forgedSig}`;

  const forgedRes = processLicenseAction({ action: "activate", key: forgedKey }, prodEnv);
  assert.equal(forgedRes.status, 400);
  assert.equal(forgedRes.body.valid, false);

  // Tampered Ed25519 signature must fail
  const { publicKey } = crypto.generateKeyPairSync("ed25519");
  const fakeEd = processLicenseAction(
    { action: "activate", key: `KAVACH-PRO-${Buffer.from('{"tier":"PRO"}').toString("base64url")}.ZmFrZQ` },
    prodEnv,
    publicKey
  );
  assert.equal(fakeEd.status, 400);
  assert.equal(fakeEd.body.valid, false);

  // Non-prefix & blank checks
  assert.equal(processLicenseAction({ action: "activate", key: "" }, prodEnv).status, 400);
  assert.equal(processLicenseAction({ action: "activate", key: "NOTKAVACH-123" }, prodEnv).status, 400);

  // Expired valid HMAC license check
  const pastPayload = `KAVACH-PRO-${b64Email}-20200101`;
  const pastSig = crypto
    .createHmac("sha256", prodEnv.KAVACH_MASTER_SECRET)
    .update(pastPayload)
    .digest("hex")
    .slice(0, 32)
    .toUpperCase();
  const expiredRes = verifyHmacLicense(`${pastPayload}-${pastSig}`, prodEnv.KAVACH_MASTER_SECRET);
  assert.equal(expiredRes.valid, false);
  assert.match(expiredRes.error || "", /expired/i);

  // Valid claim_pilot + activate roundtrip with production env secret
  const claimRes = processLicenseAction({ action: "claim_pilot", email: "founder@acme.dev" }, prodEnv);
  assert.equal(claimRes.status, 200);
  assert.equal(claimRes.body.valid, true);
  assert.ok(typeof claimRes.body.key === "string" && claimRes.body.key.startsWith("KAVACH-PRO-"));

  const actRes = processLicenseAction({ action: "activate", key: claimRes.body.key }, prodEnv);
  assert.equal(actRes.status, 200);
  assert.equal(actRes.body.valid, true);
  assert.equal(actRes.body.tier, "PRO");
});
