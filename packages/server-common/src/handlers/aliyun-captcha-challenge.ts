import type { EventHandler } from "../core/types";
import { issueAliyunCaptchaChallenge } from "../services/aliyun-captcha";
import { limitFilter } from "../services/spam";
import { RES_CODE } from "../utils/constants";

/** 打开阿里云验证码之前检查评论与验证码频率限制。 */
export const aliyunCaptchaChallenge: EventHandler = async ({ config, request, adapters }) => {
  if (config.CAPTCHA_PROVIDER !== "Aliyun") {
    return { code: RES_CODE.FAIL, message: "阿里云验证码未启用" };
  }
  await limitFilter({ db: adapters.database, config, ip: request.ip });
  return { code: RES_CODE.SUCCESS, ...issueAliyunCaptchaChallenge(config, request.ip) };
};
