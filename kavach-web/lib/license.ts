import crypto from "node:crypto";

const DEFAULT_PUBLIC_KEY_HEX = "9f0e7c0c42e8f281f5223d08381f9718c900f7e1cacb9733a3b429dbbe03761b";
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

let devEphemeralSecret: string | null = null;

export class MissingMasterSecretError extends Error {
  constructor() {
    super("KAVACH_MASTER_SECRET must be configured in production.");
    this.name = "MissingMasterSecretError";
  }
}

export function getMasterSecret(env: NodeJS.ProcessEnv = process.env): string {
  const envSecret = env.KAVACH_MASTER_SECRET || env.KAVACH_MASTER_SIGNING_KEY;
  if (envSecret && envSecret.trim()) {
    return envSecret.trim();
  }
  if (env.NODE_ENV === "production") {
    throw new MissingMasterSecretError();
  }
  if (!devEphemeralSecret) {
    devEphemeralSecret = crypto.randomBytes(32).toString("hex");
  }
  return devEphemeralSecret;
}

export function getEd25519PublicKey(env: NodeJS.ProcessEnv = process.env): crypto.KeyObject | null {
  try {
    const pubHex = (env.KAVACH_MASTER_PUBLIC_KEY || env.KAVACH_PUBLIC_KEY || DEFAULT_PUBLIC_KEY_HEX).trim();
    if (pubHex.length !== 64) return null;
    const der = Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(pubHex, "hex")]);
    return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  } catch {
    return null;
  }
}

export function verifyHmacLicense(
  keyCandidate: string,
  secret: string
): { valid: boolean; tier?: string; email?: string; error?: string } {
  const cleanKey = keyCandidate.trim();
  if (!cleanKey.startsWith("KAVACH-")) {
    return { valid: false, error: "Invalid cryptographic signature" };
  }
  const tokens = cleanKey.split("-");
  if (tokens.length < 5) {
    return { valid: false, error: "Invalid cryptographic signature" };
  }

  const prefix = tokens[0];
  const tier = tokens[1].toUpperCase();
  const sig = tokens[tokens.length - 1].toUpperCase();
  const expDate = tokens[tokens.length - 2];
  const b64Email = tokens.slice(2, tokens.length - 2).join("-");

  if (prefix !== "KAVACH" || !b64Email) {
    return { valid: false, error: "Invalid cryptographic signature" };
  }

  let email = "";
  try {
    email = Buffer.from(b64Email, "base64url").toString("utf-8");
  } catch {
    return { valid: false, error: "Invalid cryptographic signature" };
  }

  const payload = `KAVACH-${tokens[1]}-${b64Email}-${expDate}`;
  const fullSig = crypto.createHmac("sha256", secret).update(payload).digest("hex").toUpperCase();
  const expectedSig32 = fullSig.slice(0, 32);
  const expectedSig12 = fullSig.slice(0, 12);

  const sigBuf = Buffer.from(sig);
  const exp32Buf = Buffer.from(expectedSig32);
  const exp12Buf = Buffer.from(expectedSig12);

  const match32 = sigBuf.length === exp32Buf.length && crypto.timingSafeEqual(sigBuf, exp32Buf);
  const match12 = sigBuf.length === exp12Buf.length && crypto.timingSafeEqual(sigBuf, exp12Buf);

  if (!match32 && !match12) {
    return { valid: false, error: "Invalid cryptographic signature" };
  }

  const todayStr = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  if (expDate < todayStr) {
    return { valid: false, error: `License expired on ${expDate}` };
  }

  const normalizedTier = tier === "TEAM" || tier === "LTD" || tier === "ENTERPRISE" ? "TEAM" : "PRO";
  return { valid: true, tier: normalizedTier, email };
}

export function parseEd25519Token(
  token: string
): { prefixAndPayload: string; tierHint: string; payloadB64: string; sigB64: string } | null {
  const cleanToken = token.trim();
  if (!cleanToken.startsWith("KAVACH-")) {
    return null;
  }

  const dotIdx = cleanToken.indexOf(".");
  if (dotIdx <= 0 || dotIdx === cleanToken.length - 1) {
    return null;
  }

  const prefixAndPayload = cleanToken.slice(0, dotIdx);
  const sigB64 = cleanToken.slice(dotIdx + 1);

  const firstHyphen = prefixAndPayload.indexOf("-");
  if (firstHyphen === -1) return null;
  const prefix = prefixAndPayload.slice(0, firstHyphen);
  if (prefix !== "KAVACH") return null;

  const secondHyphen = prefixAndPayload.indexOf("-", firstHyphen + 1);
  if (secondHyphen === -1) return null;

  const tierHint = prefixAndPayload.slice(firstHyphen + 1, secondHyphen).toUpperCase();
  const payloadB64 = prefixAndPayload.slice(secondHyphen + 1);
  if (!tierHint || !payloadB64) return null;

  return { prefixAndPayload, tierHint, payloadB64, sigB64 };
}

export function verifyEd25519License(
  token: string,
  overridePubKey?: crypto.KeyObject | null
): { valid: boolean; tier?: string; sub?: string; error?: string } {
  const parsed = parseEd25519Token(token);
  if (!parsed) {
    return { valid: false, error: "Invalid cryptographic signature" };
  }

  const { prefixAndPayload, tierHint, payloadB64, sigB64 } = parsed;
  const pubKey = overridePubKey === undefined ? getEd25519PublicKey() : overridePubKey;
  if (!pubKey) {
    return { valid: false, error: "Invalid cryptographic signature" };
  }

  let verified = false;
  try {
    const sigBuf = Buffer.from(sigB64, "base64url");
    verified = crypto.verify(null, Buffer.from(prefixAndPayload, "utf-8"), pubKey, sigBuf);
    if (!verified) {
      verified = crypto.verify(null, Buffer.from(payloadB64, "utf-8"), pubKey, sigBuf);
    }
  } catch {
    return { valid: false, error: "Invalid cryptographic signature" };
  }

  if (!verified) {
    return { valid: false, error: "Invalid cryptographic signature" };
  }

  try {
    const payloadStr = Buffer.from(payloadB64, "base64url").toString("utf-8");
    const payload = JSON.parse(payloadStr);

    if (payload.exp !== null && payload.exp !== undefined) {
      const nowSec = Math.floor(Date.now() / 1000);
      if (nowSec > Number(payload.exp)) {
        return { valid: false, error: "License expired" };
      }
    }

    const payloadTier = (payload.tier || "").toString().toUpperCase();
    if (tierHint === "PRO" && (payloadTier === "DEVELOPER_PRO" || payloadTier === "PRO")) {
      return { valid: true, tier: "PRO", sub: payload.sub };
    }
    if (tierHint === "TEAM" && (payloadTier === "TEAM_ENTERPRISE" || payloadTier === "TEAM")) {
      return { valid: true, tier: "TEAM", sub: payload.sub };
    }

    return { valid: false, error: "Invalid cryptographic signature" };
  } catch {
    return { valid: false, error: "Invalid cryptographic signature" };
  }
}

export function processLicenseAction(
  body: Record<string, unknown>,
  env: NodeJS.ProcessEnv = process.env,
  overridePubKey?: crypto.KeyObject | null
): { status: number; body: Record<string, unknown> } {
  const action = typeof body?.action === "string" ? body.action : "activate";

  if (action === "claim_pilot") {
    const email = (typeof body?.email === "string" ? body.email : "").trim().toLowerCase();
    const emailRegex =
      /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
    if (!email || !emailRegex.test(email)) {
      return {
        status: 400,
        body: { valid: false, error: "Please provide a valid enterprise or developer email address." },
      };
    }

    const b64Email = Buffer.from(email, "utf-8").toString("base64url");
    const exp = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
    const expDate = exp.toISOString().slice(0, 10).replace(/-/g, "");
    const payload = `KAVACH-PRO-${b64Email}-${expDate}`;
    const secret = getMasterSecret(env);
    const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex").slice(0, 32).toUpperCase();
    const key = `${payload}-${sig}`;

    return {
      status: 200,
      body: {
        valid: true,
        key,
        tier: "DEVELOPER_PRO",
        email,
        message: "VIP pilot license generated and cryptographically signed.",
      },
    };
  }

  if (action === "activate") {
    const keyCandidate = (typeof body?.key === "string" ? body.key : "").trim();
    if (!keyCandidate) {
      return {
        status: 400,
        body: { valid: false, error: "License key cannot be blank.", message: "License key cannot be blank." },
      };
    }

    if (!keyCandidate.startsWith("KAVACH-")) {
      return {
        status: 400,
        body: { valid: false, error: "Invalid cryptographic signature", message: "Invalid cryptographic signature" },
      };
    }

    if (keyCandidate.includes(".")) {
      const edResult = verifyEd25519License(keyCandidate, overridePubKey);
      if (!edResult.valid) {
        return {
          status: 400,
          body: {
            valid: false,
            error: edResult.error || "Invalid cryptographic signature",
            message: edResult.error || "Invalid cryptographic signature",
          },
        };
      }
      return {
        status: 200,
        body: {
          valid: true,
          tier: edResult.tier,
          message: "Cryptographically verified",
        },
      };
    }

    const hmacResult = verifyHmacLicense(keyCandidate, getMasterSecret(env));
    if (!hmacResult.valid) {
      return {
        status: 400,
        body: {
          valid: false,
          error: hmacResult.error || "Invalid cryptographic signature",
          message: hmacResult.error || "Invalid cryptographic signature",
        },
      };
    }

    return {
      status: 200,
      body: {
        valid: true,
        tier: hmacResult.tier,
        message: "Cryptographically verified",
      },
    };
  }

  return { status: 400, body: { valid: false, error: "Unknown action" } };
}
