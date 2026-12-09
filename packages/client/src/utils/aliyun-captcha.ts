import { getLanguage, t } from "../i18n";
import type { ServerConfig } from "../types";
import { logger } from "./logger";
import { loadScript } from "./script";

/** 阿里云验证码 2.0 实例的验证与弹窗接口。 */
interface AliyunCaptcha {
  /** 打开交互式验证码弹窗。 */
  show: () => void;
  /** 当场景返回无痕验证时发起验证。 */
  startTracelessVerification?: () => void | Promise<void>;
  /** 关闭弹窗。 */
  hide?: () => void;
  /** 销毁实例及其元素。 */
  destroyCaptcha?: () => void;
}

/** Web/H5 V3 弹出模式使用的初始化参数。 */
type InitAliyunCaptcha = (options: {
  SceneId: string;
  EncryptedSceneId?: string;
  mode: "popup";
  element: string;
  button: string;
  language: string;
  rem: number;
  success: (verifyParam: unknown) => void;
  fail: (result: unknown) => void;
  getInstance: (captcha: AliyunCaptcha) => void;
  onError: (error: unknown) => void;
  onClose: (reason: string) => void;
}) => void | Promise<void>;

/** 阿里云 CDN 脚本读写的页面全局接口。 */
type AliyunCaptchaWindow = Window & {
  AliyunCaptchaConfig?: { region: "cn" | "sgp"; prefix: string };
  initAliyunCaptcha?: InitAliyunCaptcha;
};

/** 页面共用同一 SDK 和弹窗，主楼与回复表单可以依次使用。 */
let sdkLoad: Promise<InitAliyunCaptcha> | undefined;
let active = false;
let nextId = 0;

/** 从 SDK 回调提取错误码，避免记录完整的验证结果。 */
function getCaptchaCode(details: unknown): string | undefined {
  if (details && typeof details === "object") {
    const result = details as {
      VerifyCode?: unknown;
      verifyCode?: unknown;
      code?: unknown;
      Code?: unknown;
    };
    details = result.VerifyCode ?? result.verifyCode ?? result.code ?? result.Code;
  }
  return typeof details === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(details)
    ? details
    : undefined;
}

/** 构造本地化的验证码错误信息，并附上可用的 SDK 错误码。 */
function captchaError(code?: string): Error {
  const message = t("ALIYUN_CAPTCHA_FAILED");
  return new Error(code ? `${message} (${code})` : message);
}

/** 避免同一页面接入的不同评论服务共用通行凭证。 */
function passStorageKey(envId: unknown): string {
  return `twikoo-aliyun-captcha-pass:${typeof envId === "string" ? envId : ""}`;
}

/** 读取仍在有效期内的通行凭证，供主楼和回复表单共同使用。 */
export function getAliyunCaptchaPass(envId: unknown): string | undefined {
  try {
    const key = passStorageKey(envId);
    const token = localStorage.getItem(key);
    if (token && Number(token.split(".", 1)[0]) > Date.now()) return token;
    if (token) localStorage.removeItem(key);
  } catch {
    // 浏览器禁用存储时，每次发评论可继续通过验证码。
  }
  return undefined;
}

/** 保存服务端在评论提交成功后签发的通行凭证。 */
export function saveAliyunCaptchaPass(envId: unknown, token: string): void {
  try {
    localStorage.setItem(passStorageKey(envId), token);
  } catch {
    // 存储失败不影响已经成功提交的评论。
  }
}

/** 清理被拒绝的凭证，保留其他标签页刚签发的新凭证。 */
export function clearAliyunCaptchaPass(envId: unknown, rejected: string): void {
  try {
    const key = passStorageKey(envId);
    if (localStorage.getItem(key) === rejected) localStorage.removeItem(key);
  } catch {
    // 存储不可用时仍可提交新验证码。
  }
}

/** 按阿里云要求先写入公开配置，再为当前页面加载一次 SDK。 */
export async function loadAliyunCaptcha(config: ServerConfig): Promise<InitAliyunCaptcha> {
  const prefix = config.ALIYUN_CAPTCHA_PREFIX;
  const region = config.ALIYUN_CAPTCHA_REGION || "cn";
  if (typeof prefix !== "string" || !prefix.trim() || (region !== "cn" && region !== "sgp")) {
    throw captchaError();
  }
  const win = window as AliyunCaptchaWindow;
  const current = win.AliyunCaptchaConfig;
  if (sdkLoad || win.initAliyunCaptcha) {
    if (current?.prefix !== prefix.trim() || current.region !== region) {
      throw new Error(t("ALIYUN_CAPTCHA_RELOAD"));
    }
  } else {
    win.AliyunCaptchaConfig = { region, prefix: prefix.trim() };
    sdkLoad = loadScript(
      "https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js",
      document,
      10_000,
    )
      .then(() => {
        if (typeof win.initAliyunCaptcha !== "function") throw captchaError();
        return win.initAliyunCaptcha;
      })
      .catch(() => {
        sdkLoad = undefined;
        throw captchaError();
      });
  }
  const init = await sdkLoad;
  if (init) return init;
  if (typeof win.initAliyunCaptcha === "function") return win.initAliyunCaptcha;
  throw captchaError();
}

/** 为当前评论获取一次性验签凭证。用户关闭弹窗时取消发送。 */
export async function getAliyunCaptchaToken(
  config: ServerConfig,
  signal: AbortSignal,
  encryptedSceneId?: string,
): Promise<string | undefined> {
  if (signal.aborted) return undefined;
  const sceneId = config.ALIYUN_CAPTCHA_SCENE_ID;
  if (typeof sceneId !== "string" || !sceneId.trim()) throw captchaError();
  const init = await loadAliyunCaptcha(config);
  if (signal.aborted) return undefined;
  if (active) throw new Error(t("ALIYUN_CAPTCHA_BUSY"));
  active = true;

  const host = document.createElement("div");
  const element = document.createElement("div");
  const button = document.createElement("button");
  element.id = `tk-aliyun-captcha-${++nextId}`;
  button.id = `${element.id}-button`;
  button.type = "button";
  button.hidden = true;
  host.append(element, button);
  document.body.append(host);
  document.body.classList.add("tk-aliyun-captcha-active");

  let captcha: AliyunCaptcha | undefined;
  let timer: number | undefined;
  let openTimer: number | undefined;
  let cancel: (() => void) | undefined;
  try {
    return await new Promise<string | undefined>((resolve, reject) => {
      /** 关闭弹窗或卸载评论表单时结束本次请求。 */
      cancel = () => resolve(undefined);
      signal.addEventListener("abort", cancel, { once: true });
      timer = window.setTimeout(() => reject(captchaError()), 15_000);
      const lang = getLanguage();
      // 缩放 SDK 的默认弹窗，为窄屏保留左右各 12px 的空隙。
      const viewport = document.documentElement.clientWidth || window.innerWidth || 416;
      const rem = Math.min(1, Math.max(0.5, (viewport - 24) / 392));
      const initializing = init({
        SceneId: sceneId.trim(),
        ...(encryptedSceneId ? { EncryptedSceneId: encryptedSceneId } : {}),
        mode: "popup",
        element: `#${element.id}`,
        button: `#${button.id}`,
        language: lang === "zh-CN" ? "cn" : lang.startsWith("zh-") ? "tw" : "en",
        rem,
        /** 将 SDK 返回的凭证原样交给后端。 */
        success: (verifyParam) => {
          if (typeof verifyParam === "string" && verifyParam.trim()) resolve(verifyParam);
          else reject(captchaError());
        },
        /** 让 SDK 继续处理交互重试，并保留用于排查的错误码。 */
        fail: (result) => {
          logger.warn("阿里云验证码未通过", getCaptchaCode(result) ?? "未知错误码");
        },
        /** 初始化后按官方要求留出超过两秒，再使用实例接口发起验证。 */
        getInstance: (instance) => {
          if (captcha || !host.isConnected || signal.aborted) return;
          captcha = instance;
          window.clearTimeout(timer);
          openTimer = window.setTimeout(() => {
            timer = window.setTimeout(() => reject(captchaError()), 180_000);
            try {
              instance.show();
              void Promise.resolve(instance.startTracelessVerification?.()).catch(() => {
                reject(captchaError());
              });
            } catch {
              reject(captchaError());
            }
          }, 2_100);
        },
        /** SDK 初始化或网络错误。 */
        onError: (error) => reject(captchaError(getCaptchaCode(error))),
        /** 用户主动关闭与 SDK 验证结束后的关闭有不同语义。 */
        onClose: (reason) => {
          if (reason === "userDismiss") cancel?.();
        },
      });
      void Promise.resolve(initializing).catch(() => reject(captchaError()));
    });
  } finally {
    window.clearTimeout(timer);
    window.clearTimeout(openTimer);
    if (cancel) signal.removeEventListener("abort", cancel);
    try {
      if (captcha?.destroyCaptcha) captcha.destroyCaptcha();
      else captcha?.hide?.();
    } catch {
      // 弹窗可能已经由 SDK 关闭，仍需释放表单占用的 DOM 和锁。
    } finally {
      host.remove();
      document.body.classList.remove("tk-aliyun-captcha-active");
      active = false;
    }
  }
}
