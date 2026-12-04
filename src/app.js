// 浏览器端独立恢复：只使用上游Typage的age标准实现（不是自创加密）。
// 这份源码经esbuild打包成docs/decrypt.js，部署后无需Node.js运行时或外部CDN。
// 恢复密钥仅存在当前浏览器内存中，绝不保存localStorage/cookie、POST或打日志。
// GitHub Pages/Cloudflare都只保存公开可下载的age密文和本工具静态资源。
import { Decrypter } from "age-encryption";

const keyInput = document.querySelector("#identity");
const recoverButton = document.querySelector("#recover");
const status = document.querySelector("#status");
const filePicker = document.querySelector("#encryptedFile");
const sourceLabel = document.querySelector("#sourceLabel");
const remoteArchive = document.querySelector("#remoteArchive");

function setStatus(message, error = false) {
  status.textContent = message;
  status.dataset.level = error ? "error" : "info";
}

// 若用户选择了本地密文，就根本不访问云端；
// 否则只从当前站点同源读取用户明确选择的两种静态age密文，不使用跨域CDN。
// 固定的枚举名单禁止把可控输入拼成任意fetch URL。
async function readEncryptedFile() {
  if (filePicker.files?.length) {
    sourceLabel.textContent = "选择的本地加密文件";
    return new Uint8Array(await filePicker.files[0].arrayBuffer());
  }
  const allowed = new Set(["vault.age", "restic-main-20261205.age"]);
  if (!allowed.has(remoteArchive.value)) {
    throw new Error("恢复材料未列在允许的公开密文列表");
  }
  sourceLabel.textContent = "当前站点提供的加密文件：" + remoteArchive.value;
  const response = await fetch(new URL("./" + remoteArchive.value, location.href), {
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
  });
  if (!response.ok) {
    throw new Error("无法读取密文文件，请选择已另行保存的 .age 文件");
  }
  return new Uint8Array(await response.arrayBuffer());
}

async function recover() {
  if (recoverButton.disabled) return;
  const identity = keyInput.value.trim();
  if (!identity) {
    setStatus("请输入从独立安全渠道取回的 age 身份密钥", true);
    return;
  }
  recoverButton.disabled = true;
  setStatus("正在本机浏览器内存中验证和解密……");
  try {
    const encrypted = await readEncryptedFile();
    if (!encrypted.length || encrypted.length > 150 * 1024 * 1024) {
      throw new Error("密文为空或超出浏览器安全大小限制（150 MiB）");
    }
    const decoder = new Decrypter();
    decoder.addIdentity(identity);
    const output = await decoder.decrypt(encrypted);
    const bytes = typeof output === "string"
      ? new TextEncoder().encode(output)
      : output;
    if (!(bytes instanceof Uint8Array) || bytes.length < 4) {
      throw new Error("解密得到的恢复档案过短");
    }
    // 原有vault.age解出ZIP；新restic-main密文单独解出JSON。
    // 类型来自解密后的内容校验，而不是相信用户选项或HTTP响应头。
    // 不将JSON/密码写入Console、Storage、Cookie或POST请求。
    const isZip = bytes[0] === 0x50 && bytes[1] === 0x4b;
    let filename = "recovery-vault.zip";
    let mime = "application/zip";
    if (!isZip) {
      // TextDecoder fatal要求内容是有效UTF8；严格校验新仓格式与密码形态。
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const data = JSON.parse(decoded);
      if (data?.format !== "ppdvault-formal-restic-main-v1" ||
          data?.repository_name !== "restic-main" ||
          typeof data.password !== "string" ||
          !data.password.startsWith("rvmain26-") ||
          data.password.length < 60) {
        throw new Error("不是可信格式的正式restic-main恢复档案");
      }
      filename = "restic-main-recovery.json";
      mime = "application/json";
    }
    const objectUrl = URL.createObjectURL(
      new Blob([bytes], { type: mime })
    );
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    // 浏览器下载已触发后立即撤销临时对象链接。
    setTimeout(() => URL.revokeObjectURL(objectUrl), 3000);
    keyInput.value = "";
    setStatus(isZip
      ? "已在当前设备生成恢复ZIP；请在可信设备查看并妥善保存。"
      : "已生成正式restic-main的恢复JSON，其中包含仓库密码明文；仅保存在可信设备，完成恢复后妥善清理下载副本。");
  } catch {
    // 不回显age库原始异常对象，防止浏览器控制台和界面泄露意外密钥内容。
    setStatus("解密失败：请核对身份密钥是否属于此金库，或密文是否完整。", true);
  } finally {
    recoverButton.disabled = false;
  }
}

recoverButton.addEventListener("click", recover);
keyInput.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") recover();
});
setStatus("等待恢复密钥；无需登录当前云端站点");

