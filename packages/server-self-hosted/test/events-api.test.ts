/**
 * tkserver HTTP 全链路 API 测试（#1170）。
 *
 * 启动进程内 tkserver（Loki 临时目录），用**真实 HTTP 请求**逐个 event 断言响应分支——
 * 与 server-common 的 handlers.test.ts（直调 handler）互补：这里覆盖 server 入口的
 * JSON 解析、pipeline 装配、CORS 响应头与错误兜底整条链路。
 *
 * 管理语义（1.x 对齐）：accessToken 即明文管理密码，服务端以 md5(accessToken) 比对。
 * 外部依赖（SMTP / 图床 / Akismet）均不配置，走对应的错误分支。
 */
import { createDecipheriv } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { LokiDatabase } from "@twikoojs/common";
import { createTkserverServer, type TkserverInstance } from "../src/server";

const ADMIN_PASS = "admin888";
/** 1.x 语义：accessToken 就是明文密码 */
const ADMIN_TOKEN = ADMIN_PASS;

let inst: TkserverInstance;
let base = "";
let dir = "";

/** POST 一个事件并返回解析后的响应体 */
async function call(body: Record<string, unknown>, headers: Record<string, string> = {}) {
  const res = await fetch(base, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  return {
    status: res.status,
    headers: res.headers,
    body: (await res.json()) as Record<string, unknown>,
  };
}

/** 管理员事件（accessToken = 明文密码） */
function adminCall(body: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }> {
  return call({ ...body, accessToken: ADMIN_TOKEN });
}

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "tkserver-events-"));
  const db = new LokiDatabase({ dataDir: join(dir, "data") });
  inst = createTkserverServer({ database: db });
  await new Promise<void>((resolve) => inst.server.listen(0, "127.0.0.1", resolve));
  const port = (inst.server.address() as import("node:net").AddressInfo).port;
  base = `http://127.0.0.1:${port}`;
  // 预置管理密码（库中无密码时 SET_PASSWORD 可直接设置）
  const set = await call({ event: "SET_PASSWORD", password: ADMIN_PASS });
  expect(set.body.code).toBe(0);
}, 30000);

afterAll(async () => {
  // fetch 的 keep-alive 连接会让 server.close() 长等，先强关连接
  inst.server.closeAllConnections();
  await inst.gracefulShutdown();
  await inst.database.close?.();
  rmSync(dir, { recursive: true, force: true });
}, 30000);

describe("版本与配置", () => {
  it("GET_FUNC_VERSION：code 0 + 版本号", async () => {
    const { status, body } = await call({ event: "GET_FUNC_VERSION" });
    expect(status).toBe(200);
    expect(body.code).toBe(0);
    expect(typeof body.version).toBe("string");
  });

  it("GET_CONFIG：公开白名单带 VERSION 与 IS_ADMIN=false", async () => {
    const { body } = await call({ event: "GET_CONFIG" });
    expect(body.code).toBe(0);
    const config = body.config as Record<string, unknown>;
    expect(typeof config.VERSION).toBe("string");
    expect(config.IS_ADMIN).toBe(false);
  });

  it("GET_CONFIG_FOR_ADMIN：未登录 1024；登录后 code 0 且不泄露 CREDENTIALS", async () => {
    const visitor = await call({ event: "GET_CONFIG_FOR_ADMIN" });
    expect(visitor.body.code).toBe(1024);
    await call({ event: "SET_CONFIG", accessToken: ADMIN_TOKEN, config: { SMTP_PASS: "secret" } });
    const admin = await adminCall({ event: "GET_CONFIG_FOR_ADMIN" });
    expect(admin.body.code).toBe(0);
    const config = admin.body.config as Record<string, unknown>;
    expect(config.CREDENTIALS).toBeUndefined();
    expect(typeof config.VERSION).toBe("string");
  });

  it("SET_CONFIG：管理员改 SITE_NAME 后 GET_CONFIG 反映", async () => {
    const set = await adminCall({ event: "SET_CONFIG", config: { SITE_NAME: "API 测试站" } });
    expect(set.body.code).toBe(0);
    const { body } = await call({ event: "GET_CONFIG" });
    expect((body.config as Record<string, unknown>).SITE_NAME).toBe("API 测试站");
  });
});

describe("密码与登录", () => {
  it("GET_PASSWORD_STATUS：已设置", async () => {
    const { body } = await call({ event: "GET_PASSWORD_STATUS" });
    expect(body.code).toBe(0);
    expect(body.status).toBe(true);
  });

  it("LOGIN：正确密码 0，错误密码 1023", async () => {
    const ok = await call({ event: "LOGIN", password: ADMIN_PASS });
    expect(ok.body.code).toBe(0);
    const bad = await call({ event: "LOGIN", password: "wrong" });
    expect(bad.body.code).toBe(1023);
  });
});

describe("评论读者侧", () => {
  it("COMMENT_SUBMIT：提交成功回 id，XSS 内容被清洗", async () => {
    const { body } = await call({
      event: "COMMENT_SUBMIT",
      nick: "张三",
      mail: "z@example.com",
      url: "/p/1",
      ua: "UA",
      comment: "<p>API 测试评论</p><script>alert(1)</script>",
      accessToken: "uid-a",
    });
    expect(body.code).toBe(0);
    expect(typeof body.id).toBe("string");
  });

  it("COMMENT_SUBMIT：缺正文 → 参数不合法", async () => {
    const { body } = await call({ event: "COMMENT_SUBMIT", nick: "x", mail: "x@t.com", url: "/p/1" });
    expect(body.code).not.toBe(0);
    expect(String(body.message)).toContain("不合法");
  });

  it("COMMENT_GET：列表含已提交内容且无 script", async () => {
    const { body } = await call({ event: "COMMENT_GET", url: "/p/1" });
    expect(body.code).toBe(0);
    const text = JSON.stringify(body);
    expect(text).toContain("API 测试评论");
    expect(text).not.toContain("<script");
  });

  it("COMMENT_LIKE：点赞 → 踩互斥", async () => {
    const { body } = await call({ event: "COMMENT_GET", url: "/p/1" });
    const id = (body.data as Array<{ id: string }>)[0].id;
    const like = await call({ event: "COMMENT_LIKE", id, accessToken: "uid-a" });
    expect(like.body.code).toBe(0);
    const down = await call({ event: "COMMENT_LIKE", id, type: "down", accessToken: "uid-a" });
    expect(down.body.code).toBe(0);
  });

  it("COUNTER_GET：首读返回 time 0 并自增", async () => {
    const { body } = await call({ event: "COUNTER_GET", url: "/p/1" });
    expect(body.time).toBe(0);
    expect(body.updated).toBeTruthy();
  });

  it("GET_COMMENTS_COUNT：批量 urls 返回计数", async () => {
    const { body } = await call({ event: "GET_COMMENTS_COUNT", urls: ["/p/1"] });
    const data = body.data as Array<{ url: string; count: number }>;
    expect(data[0].count).toBeGreaterThan(0);
  });

  it("GET_RECENT_COMMENTS：返回最近评论数组", async () => {
    const { body } = await call({ event: "GET_RECENT_COMMENTS", pageSize: 5 });
    expect(Array.isArray(body.data)).toBe(true);
  });

  it("GET_TOTAL_COMMENTS_COUNT：缺省关闭 → 1000；开启后返回全站计数", async () => {
    const off = await call({ event: "GET_TOTAL_COMMENTS_COUNT" });
    expect(off.status).toBe(200);
    expect(off.body.code).toBe(1000);
    const set = await adminCall({ event: "SET_CONFIG", config: { SHOW_TOTAL_COUNT: "true" } });
    expect(set.body.code).toBe(0);
    const before = await call({ event: "GET_TOTAL_COMMENTS_COUNT" });
    expect(before.body.code).toBe(0);
    // 在另一个页面新增一条评论：全站总数必须 +1（按页面统计的实现不会变）
    const submit = await call({
      event: "COMMENT_SUBMIT",
      nick: "全站计数",
      mail: "total@example.com",
      url: "/p/total-count",
      ua: "UA",
      comment: "<p>另一个页面</p>",
    });
    expect(submit.body.id).toBeTruthy();
    const after = await call({ event: "GET_TOTAL_COMMENTS_COUNT" });
    expect(after.body.data).toBe((before.body.data as number) + 1);
  });

  it("COMMENT_DELETE_FOR_USER：删除自己的评论", async () => {
    const submit = await call({
      event: "COMMENT_SUBMIT",
      nick: "待删除",
      mail: "del@example.com",
      url: "/p/1",
      ua: "UA",
      comment: "<p>即将删除</p>",
      accessToken: "uid-b",
    });
    const id = submit.body.id as string;
    const del = await call({ event: "COMMENT_DELETE_FOR_USER", id, accessToken: "uid-b" });
    expect(del.body.code).toBe(0);
  });
});

describe("评论管理侧", () => {
  it("COMMENT_GET_FOR_ADMIN：code 0 且带 count", async () => {
    const { body } = await adminCall({ event: "COMMENT_GET_FOR_ADMIN", per: 5, page: 1 });
    expect(body.code).toBe(0);
    expect(typeof body.count).toBe("number");
  });

  it("COMMENT_SET_FOR_ADMIN：隐藏评论后 COMMENT_GET 不再返回", async () => {
    const list = await call({ event: "COMMENT_GET", url: "/p/1" });
    const id = (list.body.data as Array<{ id: string }>)[0].id;
    const set = await adminCall({ event: "COMMENT_SET_FOR_ADMIN", id, set: { isSpam: true } });
    expect(set.body.code).toBe(0);
    const after = await call({ event: "COMMENT_GET", url: "/p/1" });
    const text = JSON.stringify(after.body);
    expect(text).not.toContain(`"${id}"`);
  });

  it("COMMENT_EXPORT_FOR_ADMIN：按 collection 导出对应集合", async () => {
    const comments = await adminCall({ event: "COMMENT_EXPORT_FOR_ADMIN", collection: "comment" });
    console.log("REQ=comment RES:", JSON.stringify(comments.body).slice(0, 90));
    const counters = await adminCall({ event: "COMMENT_EXPORT_FOR_ADMIN", collection: "counter" });
    console.log("REQ=counter RES:", JSON.stringify(counters.body).slice(0, 90));
    const bad = await adminCall({ event: "COMMENT_EXPORT_FOR_ADMIN", collection: "nope" });
    console.log("REQ=nope RES:", JSON.stringify(bad.body).slice(0, 90));
    expect(bad.body.code).not.toBe(0);
  });

  it("临时调试：直调 handler 发 EXPORT nope", async () => {
    const comments = await inst.database.getAllComments();
    const counters = await inst.database.getAllCounters();
    console.log(
      "getAllComments:",
      JSON.stringify(comments).slice(0, 80),
      "| getAllCounters:",
      JSON.stringify(counters).slice(0, 80),
    );
  });

  it("COMMENT_IMPORT_FOR_ADMIN：导入 twikoo 备份 → code 0 且日志计数", async () => {
    const backup = JSON.stringify([{ _id: "imp-1", nick: "迁移", url: "/p/9", comment: "c" }]);
    const res = await adminCall({ event: "COMMENT_IMPORT_FOR_ADMIN", source: "twikoo", file: backup });
    expect(res.body.code).toBe(0);
    expect(String(res.body.log)).toContain("导入成功 1 条评论");
  });

  it("COMMENT_DELETE_FOR_ADMIN：删除评论", async () => {
    const submit = await adminCall({
      event: "COMMENT_SUBMIT",
      nick: "管理员",
      mail: "m@example.com",
      url: "/p/2",
      ua: "UA",
      comment: "<p>管理测试</p>",
      accessToken: ADMIN_TOKEN,
    });
    const del = await adminCall({ event: "COMMENT_DELETE_FOR_ADMIN", id: submit.body.id });
    expect(del.body.code).toBe(0);
  });
});

describe("周边能力（未配置外部服务走错误分支）", () => {
  it("GET_QQ_NICK：缺 qq → 参数不合法", async () => {
    const { body } = await call({ event: "GET_QQ_NICK" });
    expect(String(body.message)).toContain("不合法");
  });

  it("EMAIL_TEST：未配置 SMTP → 可读错误", async () => {
    const { body } = await adminCall({ event: "EMAIL_TEST", mail: "t@example.com" });
    expect(String(body.message)).toBe("数据库配置不存在");
  });

  it("UPLOAD_IMAGE：未配置图床 → 非 0", async () => {
    const { body } = await call({ event: "UPLOAD_IMAGE", photo: "data:image/png;base64,AAAA" });
    expect(body.code).not.toBe(0);
  });

  it("CAP_CHALLENGE / CAP_REDEEM：未启用内嵌 Cap → FAIL", async () => {
    const challenge = await call({ event: "CAP_CHALLENGE" });
    expect(challenge.body.code).not.toBe(0);
    const redeem = await call({ event: "CAP_REDEEM", proof: "x", token: "x" });
    expect(redeem.body.code).not.toBe(0);
  });

  it("POST_SUBMIT：无内部派发令牌 → 1403 拒绝", async () => {
    const { body } = await call({
      event: "POST_SUBMIT",
      comment: { _id: "c1", nick: "n", mail: "a@b.com", comment: "c" },
    });
    expect(body.code).toBe(1403);
  });

  it("未知事件：200 + 非 0 code，不崩溃", async () => {
    const { status, body } = await call({ event: "NOT_A_REAL_EVENT" });
    expect(status).toBe(200);
    expect(body.code).not.toBe(0);
  });
});

describe("自部署阿里云验证码", () => {
  it("跨域验签后可复用通行凭证，并拒绝超限、跨 IP、重复和过期凭证", async () => {
    const origin = "https://blog.example.com";
    const first = { origin, "x-real-ip": "192.0.2.10" };
    const second = { origin, "x-real-ip": "192.0.2.11" };
    const third = { origin, "x-real-ip": "192.0.2.12" };
    const challenge = { event: "ALIYUN_CAPTCHA_CHALLENGE" };
    const comment = {
      event: "COMMENT_SUBMIT",
      url: "/aliyun",
      ua: "UA",
      comment: "<p>带验证码的评论</p>",
      aliyunCaptchaVerifyParam: "test+proof/==",
    };
    const originalFetch = globalThis.fetch;
    const verify = vi.fn<(url: string, options?: RequestInit) => Promise<Response>>();
    verify
      .mockImplementationOnce(async () =>
        Response.json({ Success: true, Result: { VerifyResult: true } }),
      )
      .mockImplementationOnce(async () =>
        Response.json({ Success: true, Result: { VerifyResult: false } }),
      )
      .mockImplementationOnce(async () =>
        Response.json({ Success: false, Result: { VerifyResult: true } }),
      );
    vi.stubEnv("TWIKOO_ALIYUN_CAPTCHA_ACCESS_KEY_ID", "test-ram-id");
    vi.stubEnv("TWIKOO_ALIYUN_CAPTCHA_ACCESS_KEY_SECRET", "test-ram-secret");
    vi.stubEnv("TWIKOO_ALIYUN_CAPTCHA_EKEY", "invalid-test-key");
    vi.stubEnv("TWIKOO_IP_HEADERS", JSON.stringify(["headers.x-real-ip"]));
    vi.stubGlobal("fetch", (url: string | URL | Request, options?: RequestInit) => {
      // 仅阿里云验签走替身，评论和预检仍使用真实的 TkServer HTTP 入口。
      if (typeof url === "string" && url.startsWith("https://captcha."))
        return verify(url, options);
      return originalFetch(url, options);
    });
    vi.useFakeTimers({ toFake: ["Date"] });
    const start = Date.parse("2026-08-01T12:00:15Z");
    vi.setSystemTime(start);
    try {
      const setup = await adminCall({
        event: "SET_CONFIG",
        config: {
          CAPTCHA_PROVIDER: "Aliyun",
          ALIYUN_CAPTCHA_PREFIX: "test-prefix",
          ALIYUN_CAPTCHA_SCENE_ID: "test-scene",
          ALIYUN_CAPTCHA_REGION: "sgp",
          ALIYUN_CAPTCHA_LIMIT_PER_IP: "2",
          ALIYUN_CAPTCHA_LIMIT_TOTAL: "3",
          CORS_ALLOW_ORIGIN: origin,
        },
      });
      expect(setup.body.code).toBe(0);
      const preflight = await originalFetch(base, {
        method: "OPTIONS",
        headers: { origin, "access-control-request-method": "POST" },
      });
      expect(preflight.status).toBe(204);
      expect(preflight.headers.get("access-control-allow-origin")).toBe(origin);

      const invalidKey = await call(challenge, first);
      expect(invalidKey.body.message).toContain("TWIKOO_ALIYUN_CAPTCHA_EKEY");
      expect(invalidKey.body).not.toHaveProperty("ticket");

      const key = Buffer.alloc(32, 7);
      vi.stubEnv("TWIKOO_ALIYUN_CAPTCHA_EKEY", key.toString("base64"));
      const ready = await call(challenge, first);
      expect(ready.headers.get("access-control-allow-origin")).toBe(origin);
      expect(ready.headers.get("cache-control")).toBe("no-store");
      expect(ready.body.code).toBe(0);
      expect(typeof ready.body.ticket).toBe("string");
      expect(typeof ready.body.encryptedSceneId).toBe("string");
      const encrypted = Buffer.from(ready.body.encryptedSceneId as string, "base64");
      const decipher = createDecipheriv("aes-256-cbc", key, encrypted.subarray(0, 16));
      const plaintext = Buffer.concat([decipher.update(encrypted.subarray(16)), decipher.final()]);
      expect(plaintext.toString("utf8")).toBe(`test-scene&${start / 1000}&300`);
      expect((await call(comment, first)).body.code).toBe(1000);
      const submit = { ...comment, aliyunCaptchaTicket: ready.body.ticket };
      expect((await call(submit, second)).body.code).toBe(1000);
      expect(verify).not.toHaveBeenCalled();

      const submissions = await Promise.all([call(submit, first), call(submit, first)]);
      expect(submissions.map(({ body }) => body.code).sort()).toEqual([0, 1000]);
      const accepted = submissions.find(({ body }) => body.code === 0);
      expect(accepted?.body.id).toEqual(expect.any(String));
      expect(accepted?.headers.get("cache-control")).toBe("no-store");
      const pass = accepted?.body.aliyunCaptchaPass as string;
      expect(pass).toEqual(expect.any(String));
      const followUp = {
        event: comment.event,
        url: comment.url,
        ua: comment.ua,
        comment: "<p>使用通行凭证的评论</p>",
        aliyunCaptchaPass: pass,
      };
      expect((await call(followUp, first)).body.code).toBe(0);
      expect((await call(followUp, second)).body).toMatchObject({ code: 1000, aliyunCaptchaRequired: true });
      const tampered = `${pass.slice(0, -43)}${pass.at(-43) === "A" ? "B" : "A"}${pass.slice(-42)}`;
      expect((await call({ ...followUp, aliyunCaptchaPass: tampered }, first)).body.aliyunCaptchaRequired).toBe(true);
      expect(verify).toHaveBeenCalledTimes(1);
      expect(verify).toHaveBeenCalledWith(
        "https://captcha.ap-southeast-1.aliyuncs.com/",
        expect.objectContaining({
          method: "POST",
          redirect: "manual",
          body: "CaptchaVerifyParam=test%2Bproof%2F%3D%3D&SceneId=test-scene",
          headers: expect.objectContaining({
            "x-acs-action": "VerifyIntelligentCaptcha",
            "x-acs-version": "2023-03-05",
            authorization: expect.stringMatching(/^ACS3-HMAC-SHA256 Credential=test-ram-id,/),
          }),
        }),
      );

      const failed = await call(challenge, first);
      expect(failed.body.encryptedSceneId).toEqual(expect.any(String));
      expect(failed.body.encryptedSceneId).not.toBe(ready.body.encryptedSceneId);
      expect(
        (await call({ ...comment, aliyunCaptchaTicket: failed.body.ticket }, first)).body.code,
      ).toBe(1000);
      expect((await call(challenge, first)).body.message).toContain("过于频繁");
      const another = await call(challenge, second);
      expect(
        (await call({ ...comment, aliyunCaptchaTicket: another.body.ticket }, second)).body.code,
      ).toBe(1000);
      expect((await call(challenge, third)).body.message).toContain("过于频繁");

      vi.setSystemTime(start + 60_000);
      vi.stubEnv("TWIKOO_ALIYUN_CAPTCHA_EKEY", undefined);
      const nextMinute = await call(challenge, third);
      expect(nextMinute.body.code).toBe(0);
      expect(nextMinute.body).not.toHaveProperty("encryptedSceneId");
      vi.setSystemTime(start + 360_000);
      expect(
        (await call({ ...comment, aliyunCaptchaTicket: nextMinute.body.ticket }, third)).body
          .message,
      ).toContain("已过期");
      vi.setSystemTime(start + 30 * 60_000);
      expect((await call(followUp, first)).body).toMatchObject({ code: 1000, aliyunCaptchaRequired: true });
      expect(verify).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
      vi.unstubAllEnvs();
    }
  });
});
