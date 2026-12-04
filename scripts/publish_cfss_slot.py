#!/usr/bin/env python3
"""用Wrangler交互式stdin将正式Cloudflare独立Key槽注册到帐号级Secrets Store。

不使用--value命令行参数，不将密码发送到模型、stdout、日志或临时文件。
只有在官方Go restic独立确认该Key已解锁当前正式仓后才能尝试。
Wrangler会通过已登录的本机账户上传到CFSS，源码里只有固定的secret名称。

若当前CLI在非交互式环境拒绝stdin，则安全失败并保留现有仓库/Secret不动。
绝不切换成在命令行明文参数里注入秘密的降级方案。
"""
from __future__ import annotations

from pathlib import Path
import subprocess

from formal_slots import assert_primary_repo_matches, can_open, fetch_slot

SECRET_NAME = "PIKPAK_RESTIC_MAIN_CLOUDFLARE_ACCESS_2026"
STORE_ID = "b467c96447d446f393f9f4dfe5527d3f"
WRANGLER_JS = Path("D:/App/npm-global/node_modules/wrangler/bin/wrangler.js")
BROKER_DIR = Path("D:/Workspace/PikPak-Direct/recovery-broker")


def main() -> None:
    if not WRANGLER_JS.is_file():
        raise RuntimeError("缺少本机官方Wrangler命令")
    config = assert_primary_repo_matches()
    if not can_open("cloudflare-access", "rest:" + config["primaryRest"]):
        raise RuntimeError("cloudflare-access独立Key尚不能解锁正式仓，拒绝上传")
    secret = fetch_slot("cloudflare-access")
    # 官方Wrangler的interactive secret prompt通常会从stdin读取；
    # 敏感值不出现在argv的--value中，也不写入用户命令历史。
    command = [
        "node", str(WRANGLER_JS), "secrets-store", "secret", "create",
        STORE_ID, "--name", SECRET_NAME, "--scopes", "workers", "--remote",
    ]
    result = subprocess.run(command, input=(secret + "\n").encode("ascii"),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            cwd=BROKER_DIR, timeout=95, check=False)
    if result.returncode != 0:
        raise RuntimeError("Wrangler无法安全通过交互标准输入创建CFSS秘密；"
                           "未降级为明文--value。请核对现有配置后继续")
    # Secret Store只会返回创建结果metadata，绝不再读取明文。
    print("FORMAL_CFSS_SLOT_UPLOAD_CLI_COMPLETED=true")
    print("FORMAL_CFSS_SECRET_NAME=" + SECRET_NAME)
    print("FORMAL_CFSS_SECRET_VALUE_PRINTED=false")
    print("FORMAL_CFSS_NEEDS_REMOTE_METADATA_AND_WORKER_AUTH_VERIFICATION=true")


if __name__ == "__main__":
    main()
