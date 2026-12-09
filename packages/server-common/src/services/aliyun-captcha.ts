import { createCipheriv, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type { ConfigData } from "../ports/database";
import { sha256 } from "../utils/crypto";
import { httpPost } from "../utils/http";

/** 阿里云验证码 2.0 的验签响应。 */
interface AliyunCaptchaResponse {
  Success?: boolean;
  Result?: { VerifyResult?: boolean };
}

/** 票据与加密场景 ID 共用的有效期，单位为秒。 */
const CHALLENGE_TTL_SECONDS = 300;

/** 同一浏览器通过验签后，评论通行凭证可复用的时长。 */
const PASS_TTL_MS = 30 * 60_000;

/** 同一 TkServer 进程内的验证码申请计数与待验签票据。 */
let windowMinute = -1;
let totalAttempts = 0;
const attemptsByIp = new Map<string, number>();
const challengeTickets = new Map<string, { ip: string; expiresAt: number }>();
let passKey: Buffer | undefined;

/** 将通行凭证签名绑定到当前验证码场景和请求 IP。 */
function signPass(key: Buffer, config: ConfigData, ip: string, value: string): Buffer {
  return createHmac("sha256", key)
    .update(
      JSON.stringify([
        ip,
        config.ALIYUN_CAPTCHA_SCENE_ID,
        config.ALIYUN_CAPTCHA_PREFIX,
        config.ALIYUN_CAPTCHA_REGION || "cn",
        value,
      ]),
    )
    .digest();
}

/** 检查服务端签发的通行凭证是否仍可用于当前请求。 */
export function isAliyunCaptchaPassValid(config: ConfigData, ip: string, token: unknown): boolean {
  if (!passKey || typeof token !== "string") return false;
  const match = /^(\d{1,16}\.[a-f0-9]{32})\.([A-Za-z0-9_-]{43})$/.exec(token);
  if (!match || Number(match[1].split(".", 1)[0]) <= Date.now()) return false;
  return timingSafeEqual(
    signPass(passKey, config, ip, match[1]),
    Buffer.from(match[2], "base64url"),
  );
}

/** 解析每分钟验证码申请次数。空值使用默认值，非法值返回 undefined。 */
export function parseAliyunCaptchaLimit(value: unknown, fallback: number): number | undefined {
  if (typeof value === "string") value = value.trim();
  if (value === undefined || value === "") return fallback;
  if (typeof value !== "number" && (typeof value !== "string" || !/^\d+$/.test(value))) {
    return undefined;
  }
  const limit = Number(value);
  return Number.isSafeInteger(limit) && limit >= 0 ? limit : undefined;
}

/** 读取场景与 RAM 凭证，缺项时在发起验证码前报错。 */
function getAliyunCaptchaSettings(config: ConfigData) {
  const { ALIYUN_CAPTCHA_SCENE_ID: sceneId, ALIYUN_CAPTCHA_PREFIX: prefix } = config;
  const region = config.ALIYUN_CAPTCHA_REGION || "cn";
  const accessKeyId = process.env.TWIKOO_ALIYUN_CAPTCHA_ACCESS_KEY_ID?.trim();
  const accessKeySecret = process.env.TWIKOO_ALIYUN_CAPTCHA_ACCESS_KEY_SECRET?.trim();
  if (
    typeof sceneId !== "string" ||
    !sceneId.trim() ||
    typeof prefix !== "string" ||
    !prefix.trim() ||
    (region !== "cn" && region !== "sgp") ||
    !accessKeyId ||
    !accessKeySecret
  ) {
    throw new Error("阿里云验证码配置不完整，请检查场景 ID、身份标、地域和服务端 AccessKey");
  }
  return { sceneId: sceneId.trim(), region, accessKeyId, accessKeySecret };
}

/** 按阿里云 V3 加密模式生成有时效性的场景 ID。 */
function encryptSceneId(sceneId: string, now: number): string | undefined {
  const ekey = process.env.TWIKOO_ALIYUN_CAPTCHA_EKEY?.trim();
  if (!ekey) return undefined;

  const key = Buffer.from(ekey, "base64");
  if (key.length !== 32 || key.toString("base64").replace(/=$/, "") !== ekey.replace(/=$/, "")) {
    throw new Error("阿里云验证码加密密钥格式无效，请检查 TWIKOO_ALIYUN_CAPTCHA_EKEY");
  }
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key, iv);
  const plaintext = `${sceneId}&${Math.floor(now / 1000)}&${CHALLENGE_TTL_SECONDS}`;
  return Buffer.concat([iv, cipher.update(plaintext, "utf8"), cipher.final()]).toString("base64");
}

/** 预留一次验证码额度，签发与 IP 绑定的票据及可选的加密场景 ID。 */
export function issueAliyunCaptchaChallenge(
  config: ConfigData,
  ip: string,
): { ticket: string; encryptedSceneId?: string } {
  const { sceneId } = getAliyunCaptchaSettings(config);
  const ipLimit = parseAliyunCaptchaLimit(config.ALIYUN_CAPTCHA_LIMIT_PER_IP, 5) ?? 5;
  const totalLimit = parseAliyunCaptchaLimit(config.ALIYUN_CAPTCHA_LIMIT_TOTAL, 30) ?? 30;
  const now = Date.now();
  const minute = Math.floor(now / 60_000);
  if (minute !== windowMinute) {
    windowMinute = minute;
    attemptsByIp.clear();
    totalAttempts = 0;
  }
  const ipAttempts = attemptsByIp.get(ip) ?? 0;
  if ((ipLimit > 0 && ipAttempts >= ipLimit) || (totalLimit > 0 && totalAttempts >= totalLimit)) {
    throw new Error("阿里云验证码请求过于频繁，请稍后再试");
  }
  const encryptedSceneId = encryptSceneId(sceneId, now);
  for (const [ticket, attempt] of challengeTickets) {
    if (attempt.expiresAt > now) break;
    challengeTickets.delete(ticket);
  }
  const ticket = randomUUID();
  challengeTickets.set(ticket, { ip, expiresAt: now + CHALLENGE_TTL_SECONDS * 1000 });
  attemptsByIp.set(ip, ipAttempts + 1);
  totalAttempts += 1;
  return encryptedSceneId ? { ticket, encryptedSceneId } : { ticket };
}

/** 消费一次性票据，阿里云验签通过后签发通行凭证。 */
export async function checkAliyunCaptcha(
  config: ConfigData,
  ip: string,
  ticket: unknown,
  verifyParam: unknown,
): Promise<string> {
  const { sceneId, region, accessKeyId, accessKeySecret } = getAliyunCaptchaSettings(config);
  if (typeof verifyParam !== "string" || !verifyParam.trim()) {
    throw new Error("缺少阿里云验证码凭证，请重新验证");
  }
  const challenge = typeof ticket === "string" ? challengeTickets.get(ticket) : undefined;
  if (
    typeof ticket !== "string" ||
    !challenge ||
    challenge.ip !== ip ||
    challenge.expiresAt <= Date.now()
  ) {
    throw new Error("阿里云验证码请求无效或已过期，请重新验证");
  }
  // 在发起网络请求前同步消费，确保重复提交只触发一次验签。
  challengeTickets.delete(ticket);

  const host =
    region === "sgp" ? "captcha.ap-southeast-1.aliyuncs.com" : "captcha.cn-shanghai.aliyuncs.com";
  const body = new URLSearchParams({ CaptchaVerifyParam: verifyParam, SceneId: sceneId });
  const payload = body.toString();
  const payloadHash = sha256(payload);
  const headers: Record<string, string> = {
    "content-type": "application/x-www-form-urlencoded",
    host,
    "x-acs-action": "VerifyIntelligentCaptcha",
    "x-acs-content-sha256": payloadHash,
    "x-acs-date": new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    "x-acs-signature-nonce": randomUUID(),
    "x-acs-version": "2023-03-05",
  };
  // OpenAPI V3 的 RPC 请求固定使用根路径，业务参数全部在表单请求体中。
  // https://help.aliyun.com/zh/sdk/product-overview/v3-request-structure-and-signature
  const signedHeaderNames = Object.keys(headers).sort();
  const signedHeaders = signedHeaderNames.join(";");
  const canonicalHeaders = signedHeaderNames.map((name) => `${name}:${headers[name]}\n`).join("");
  const canonicalRequest = ["POST", "/", "", canonicalHeaders, signedHeaders, payloadHash].join(
    "\n",
  );
  const algorithm = "ACS3-HMAC-SHA256";
  const signature = createHmac("sha256", accessKeySecret)
    .update(`${algorithm}\n${sha256(canonicalRequest)}`)
    .digest("hex");
  headers.authorization = `${algorithm} Credential=${accessKeyId},SignedHeaders=${signedHeaders},Signature=${signature}`;
  headers.accept = "application/json";

  const { data } = await httpPost<AliyunCaptchaResponse>(`https://${host}/`, payload, {
    headers,
    timeout: 5_000,
    redirect: "manual",
  }).catch(() => {
    throw new Error("阿里云验证码验签请求失败，请稍后重试");
  });
  if (data?.Success !== true || data.Result?.VerifyResult !== true) {
    throw new Error("阿里云验证码未通过，请重新验证");
  }
  passKey ??= randomBytes(32);
  const expiresAt = Date.now() + PASS_TTL_MS;
  const value = `${expiresAt}.${randomBytes(16).toString("hex")}`;
  const passSignature = signPass(passKey, config, ip, value).toString("base64url");
  return `${value}.${passSignature}`;
}
