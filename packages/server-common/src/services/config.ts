/**
 * 配置服务（1.x getConfig/getConfigForAdmin/setConfig 语义对齐）。
 *
 * 安全要点（1.x 注释原样保留）：对外配置按白名单构建，避免在启用某一
 * 验证码供应商时泄露另一个供应商的 key；管理员配置删除 CREDENTIALS 后返回。
 */
import type { ConfigData } from "../ports/database";
import type { TkResponseBody } from "../ports/response";
import { RES_CODE } from "../utils/constants";
import { VERSION } from "@twikoojs/shared";
import { parseAliyunCaptchaLimit } from "./aliyun-captcha";

/** 识别仅保存了旧极验场景 ID 的配置，以便引导站长迁移。 */
export function getCaptchaProvider(config: ConfigData): ConfigData[string] | undefined {
  if (config.CAPTCHA_PROVIDER !== undefined) return config.CAPTCHA_PROVIDER;
  if (config.GEETEST_CAPTCHA_ID && !config.TURNSTILE_SITE_KEY) return "Geetest";
  return undefined;
}

/**
 * 构建对外公开配置（1.x getConfig 逐字段对齐）。
 * @param config 全量配置
 * @param isAdminUser 是否管理员
 * @returns 公开配置响应
 */
export function getPublicConfig(config: ConfigData, isAdminUser: boolean): TkResponseBody {
  const provider = getCaptchaProvider(config);
  /** 对外白名单配置 */
  const baseConfig: ConfigData = {
    VERSION,
    IS_ADMIN: isAdminUser,
    SITE_NAME: config.SITE_NAME,
    SITE_URL: config.SITE_URL,
    MASTER_TAG: config.MASTER_TAG,
    COMMENT_BG_IMG: config.COMMENT_BG_IMG,
    GRAVATAR_CDN: config.GRAVATAR_CDN,
    DEFAULT_GRAVATAR: config.DEFAULT_GRAVATAR,
    SHOW_IMAGE: config.SHOW_IMAGE || "true",
    IMAGE_CDN: config.IMAGE_CDN,
    LIGHTBOX: config.LIGHTBOX || "false",
    SHOW_EMOTION: config.SHOW_EMOTION || "true",
    EMOTION_CDN: config.EMOTION_CDN,
    COMMENT_PLACEHOLDER: config.COMMENT_PLACEHOLDER,
    SHOW_ORDER: config.SHOW_ORDER || "true",
    SHOW_DISLIKE: config.SHOW_DISLIKE || "true",
    DISPLAYED_FIELDS: config.DISPLAYED_FIELDS,
    REQUIRED_FIELDS: config.REQUIRED_FIELDS,
    HIDE_ADMIN_CRYPT: config.HIDE_ADMIN_CRYPT,
    HIGHLIGHT: config.HIGHLIGHT || "true",
    HIGHLIGHT_THEME: config.HIGHLIGHT_THEME,
    HIGHLIGHT_PLUGIN: config.HIGHLIGHT_PLUGIN,
    LIMIT_LENGTH: config.LIMIT_LENGTH,
  };
  if (provider !== undefined) baseConfig.CAPTCHA_PROVIDER = provider;

  // 仅在明确指定使用 Turnstile 时下发 Turnstile 的 site key
  if (provider === "Turnstile") {
    baseConfig.TURNSTILE_SITE_KEY = config.TURNSTILE_SITE_KEY;
  }

  // 阿里云客户端仅需要地域、身份标和场景 ID。
  if (provider === "Aliyun") {
    baseConfig.ALIYUN_CAPTCHA_REGION = config.ALIYUN_CAPTCHA_REGION || "cn";
    baseConfig.ALIYUN_CAPTCHA_PREFIX = config.ALIYUN_CAPTCHA_PREFIX;
    baseConfig.ALIYUN_CAPTCHA_SCENE_ID = config.ALIYUN_CAPTCHA_SCENE_ID;
  }

  // Cap：有外部 endpoint 则下发；否则标记 builtin，前端走 twikoo 事件代理
  if (provider === "Cap") {
    if (config.CAP_WASM_URL) baseConfig.CAP_WASM_URL = config.CAP_WASM_URL;
    if (config.CAP_API_ENDPOINT) {
      baseConfig.CAP_API_ENDPOINT = config.CAP_API_ENDPOINT;
    } else {
      baseConfig.CAP_BUILTIN = true;
    }
  }

  return {
    code: RES_CODE.SUCCESS,
    config: baseConfig,
  };
}

/**
 * 管理员读取全量配置（1.x getConfigForAdmin 对齐：删除 CREDENTIALS 后返回）。
 * @param config 全量配置
 * @param isAdminUser 是否管理员
 * @returns 配置响应
 */
export function getConfigForAdmin(config: ConfigData, isAdminUser: boolean): TkResponseBody {
  if (isAdminUser) {
    /** 摘除凭证后的副本（不改动内存态原配置） */
    const safeConfig = { ...config };
    delete safeConfig.CREDENTIALS;
    // 管理面板用 config.VERSION 显示「云函数版本」并比对是否需要升级；
    // 1.x 部署壳把数据库配置整体挂在模块级 config 上顺带带出，2.0 需显式下发
    safeConfig.VERSION = VERSION;
    return {
      code: RES_CODE.SUCCESS,
      config: safeConfig,
    };
  }
  return {
    code: RES_CODE.NEED_LOGIN,
    message: "请先登录",
  };
}

/**
 * 修改配置（1.x setConfig 对齐：管理员写入库；键集合由管理面板约束）。
 * @param options 配置写入载荷
 * @returns 响应体
 */
export async function setConfig(options: {
  /** 待写入的配置增量 */
  newConfig: ConfigData;
  /** 是否管理员 */
  isAdminUser: boolean;
  /** 落库函数（saveConfig 合并语义） */
  saveConfig: (config: ConfigData) => Promise<void>;
}): Promise<TkResponseBody> {
  const { newConfig, isAdminUser, saveConfig } = options;
  if (!isAdminUser) {
    return { code: RES_CODE.NEED_LOGIN, message: "请先登录" };
  }
  if (newConfig.CAPTCHA_PROVIDER === "Geetest") {
    return { code: RES_CODE.FAIL, message: "极验验证码已停用，请在管理面板切换验证码提供商" };
  }
  const region = newConfig.ALIYUN_CAPTCHA_REGION;
  if (region !== undefined && region !== "" && region !== "cn" && region !== "sgp") {
    return { code: RES_CODE.FAIL, message: "ALIYUN_CAPTCHA_REGION 请填写 cn 或 sgp" };
  }
  for (const key of ["ALIYUN_CAPTCHA_LIMIT_PER_IP", "ALIYUN_CAPTCHA_LIMIT_TOTAL"]) {
    if (parseAliyunCaptchaLimit(newConfig[key], 0) === undefined) {
      return { code: RES_CODE.FAIL, message: `${key} 请填写非负整数或留空` };
    }
  }
  if (newConfig.CAP_WASM_URL !== undefined) {
    const value = newConfig.CAP_WASM_URL;
    const url = typeof value === "string" ? value.trim() : null;
    if (url === null || (url && (!/^https?:\/\//i.test(url) || !URL.canParse(url)))) {
      return { code: RES_CODE.FAIL, message: "CAP_WASM_URL 请填写完整的 HTTP(S) 地址或留空" };
    }
    newConfig.CAP_WASM_URL = url;
  }
  await saveConfig(newConfig);
  return { code: RES_CODE.SUCCESS };
}
