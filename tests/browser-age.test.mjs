import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Encrypter, Decrypter, generateIdentity, identityToRecipient } from "age-encryption";

test("上游Typage年龄文件X25519客户端加密与恢复完整性", async () => {
  const identity = await generateIdentity();
  const recipient = await identityToRecipient(identity);
  const input = new TextEncoder().encode("仅用于合成测试，不包含任何用户恢复码");
  const e = new Encrypter();
  e.addRecipient(recipient);
  const ciphertext = await e.encrypt(input);
  assert.ok(ciphertext instanceof Uint8Array);
  const d = new Decrypter();
  d.addIdentity(identity);
  const recovered = await d.decrypt(ciphertext);
  assert.deepEqual(Buffer.from(recovered), Buffer.from(input));
  assert.ok(!Buffer.from(ciphertext).includes(Buffer.from(input)));
});

test("公开静态HTML严格限制第三方请求且不嵌入密钥", () => {
  const html = readFileSync(new URL("../docs/index.html", import.meta.url), "utf8");
  assert.match(html, /default-src 'none'/);
  assert.match(html, /form-action https:\/\/vault-recovery\.zjhstudio\.com/);
  assert.match(html, /查看恢复密码/);
  assert.match(html, /离线恢复/);
  assert.doesNotMatch(html, /http-equiv=["']refresh/);
  assert.doesNotMatch(html, /<script[^>]*https?:\/\//);
  assert.doesNotMatch(html, /AGE-SECRET-KEY/);
  assert.doesNotMatch(html, /<textarea|type="file"|vault\.age|restic-main-20261205\.age/);
  // 旧版完整age离线恢复工具保存在高级页面，不影响默认极简页面。
  const offline = readFileSync(new URL("../docs/offline.html", import.meta.url), "utf8");
  assert.match(offline, /connect-src 'self'/);
  assert.match(offline, /script-src 'self'/);
  assert.match(offline, /restic-main-20261205\.age/);
  const app = readFileSync(new URL("../src/app.js", import.meta.url), "utf8");
  assert.doesNotMatch(app, /\blocalStorage\b\s*\./);
  assert.doesNotMatch(app, /\bconsole\.log\s*\(/);
  assert.doesNotMatch(app, /\bmethod:\s*["']POST/);
  assert.match(app, /ppdvault-formal-restic-main-v1/);
  assert.match(app, /new Set\(\["vault\.age", "restic-main-20261205\.age"\]\)/);
});

