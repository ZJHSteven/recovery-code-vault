# RecoveryCode Vault：仅发布密文的恢复入口

## 2026-12-05：全新正式restic-main已投入小规模双云试用

### 正式仓六槽与极简Passkey登录（当晚验收补充）

当前PikPak+iCloud上的正式restic-main**已实际补齐六个独立Key**：
local、apple-passwords、cloudflare-access、github-vault、offline-usb、
emergency-print；原版Go restic分别从两朵云用六个不同密码逐一解锁成功，
并以新的github-vault密码从iCloud独立恢复真实项目README文件且SHA256一致。
这些不是以前仅用于本地候选仓restic-unified的旧六份密码。

极简入口现在是：https://vault-recovery.zjhstudio.com/
通过Cloudflare Access的本人GitHub或Passkeys登录后，由受保护Worker
从Cloudflare Secrets Store读取cloudflare-access独立Key并直接显示，
无需手工输入age身份、选择文件或解密JSON。静态站只是一个简洁的跳转入口，
**不存储也不会显示明文**；原age离线解密器仍在offline.html。
匿名HTTP访问会被Access重定向；尚需用户在iPhone实际注册和验证Passkey。

GitHub Vault槽的独立密文位于docs/restic-main-github-vault-20261205.age，
GitHub Raw与Cloudflare Static内容SHA256一致，两份age身份在本机
分别成功解密。但age身份尚未真正独立离机保存，所以“GitHub可存密文”
不等于“手机丢了电脑坏了也能独立从GitHub恢复”。

Apple Passwords临时导入文件保存在Windows Downloads并缩紧ACL，
同步留存到DevSpace Secrets；用户手动录入iPhone的「密码」App并确认后，
必须清理Downloads中的临时明文副本。offline-usb与emergency-print
暂时仅有DPAPI加密的本机副本，待离机存储和打印验收。

旧本地候选restic-unified经确认没有任何Data/Snapshots后已删除；
真实旧v1默认仓仍有历史快照/数据Pack，不能在尚未覆盖前删除。

本仓库现在还额外发布一份**独立的标准age密文**：
docs/restic-main-20261205.age。它只封装全新官方Go restic v2
正式云仓restic-main的随机密码及非敏感用途信息，并非旧vault.age的ZIP，
也不复用早期本地候选restic六槽密码或旧PikPak v1恢复码。

恢复网页现在允许在“历史ZIP金库”和“正式restic-main密码JSON”之间选择。
网页不会主动上传私钥或解密内容；只有在用户主动选择解密并下载时，
才会在当前设备得到包含**明文仓库密码**的JSON文件，必须安全保管，
不可通过聊天、普通云盘明文分享或公开Issue传播。

实际验收：新正式仓只在PikPak执行一次原版Go restic init，
iCloud复制相同仓的加密对象。PikPak首次真实项目README备份与
iCloud副本独立check --read-data及restore --verify通过，
其后同一文件第二次增量的主仓Data Blob没有重新上传；
一次副本同步暂时失败已经通过安全补镜像恢复，再次独立恢复SHA256一致。
因此可以在**保留原件**的前提下开始小规模正式试用，
但还没有备份全部真实P30/P40目录，不能删除唯一原件。

新age密文在Cloudflare Static与GitHub Raw已分别验证HTTP200和
SHA256与本地一致。GitHub Pages部署暂时失败/网页404，已单列故障事项，
但GitHub Raw中密文本身仍可访问。重要安全边界：现有两把age身份都在
**当前Windows机器上**测试解密通过，尚未在iPhone或另一台独立设备
完成Cloudflare Access身份领取和实际恢复，所以不能声称异机灾备验收完成。

本仓库不是任何人的私密恢复码仓库；公开仓只包含静态前端程序、标准 age 密文和安全部署文件，不包含私钥、恢复码明文或明文文件名。

## 为什么单独新建？

旧的 `RecoveryCode` 私有 Git 仓库可能具有历史明文提交，不能直接把它设置为 GitHub Pages 来源；GitHub Pages 站点默认公开可访问，即使仓库本身为私有。迁移全验收前旧仓库保留不变。

## 解密原理

客户端使用 age X25519 加密；网站使用维护者上游 `FiloSottile/typage`（npm `age-encryption`）在浏览器内部解密并提供 ZIP 文件；没有自研加密容器。

私钥保存在使用者**自行选择的独立恢复渠道**，网站从不获得私钥；浏览器不保存其输入。对于没有在新设备预先存储私钥的情况，不能仅凭打开网站恢复数据。

## 本机部署

1. 对照 `scripts/recovery_provision.py`，确认公开目录没有恢复明文。
2. 从原RecoveryCode目录内存打包并加密（不会覆盖或删除原始仓库）。
3. `npm ci && npm run build` 将上游加密库打包进 `docs/decrypt.js`，正式静态站点不依赖Node运行时。
4. `docs/` 同时可以发布到GitHub Pages和Cloudflare Workers Static Assets。
5. 正式撤销旧Git仓库中的明文历史前，必须先在新设备独立解密密文并核验文件SHA256，并完成全部凭据轮换。

不要把 GitHub Pages 当作身份验证系统。后续 Cloudflare Access 可提供独立的身份认证渠道，但它不是 age 解密密钥。

## 恢复渠道与实际部署

- GitHub Pages: https://zjhsteven.github.io/recovery-code-vault/
- Cloudflare Static Assets: https://recovery-codes.zjhstudio.com/
- 独立 Cloudflare Access + Secrets Store 身份领取（仅本人）: https://vault-recovery.zjhstudio.com/v1/recovery-vault-identity

恢复入口不做跨域密钥拉取；用户通过独立受保护渠道领取身份，再在同源页面进行本地解密。GitHub和Cloudflare两处密文已做远端SHA-256一致性核对。

新 restic-v2 仓库通过官方Rustic生成六个独立密码槽：`local`、`apple-passwords`、`cloudflare-access`、`github-vault`、`offline-usb`、`emergency-print`，并由原版Go restic分别独立验证它们都能解锁同一个新Master Key。六份密码通过内存ZIP加入age密文金库。

**强制限制**：新restic仓库当前只是本地候选，尚未经过真实PikPak云端冷备恢复验收。Apple密码和物理离机渠道仍须用户逐项独立保存，切勿因为网站上线就撤销旧格式的恢复码。
