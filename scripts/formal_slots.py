#!/usr/bin/env python3
"""正式云仓 restic-main 的六个互相独立的密码槽。

这是*已经存在的*正式云仓，不是旧候选仓restic-unified。
本程序只在Windows当前用户DPAPI中签发和保存五个附加密码；第六个
local就是之前正式init所用的原有DPAPI密码，**绝不更换它**。

六槽是restic六个相互独立的Key对象：不是Shamir 6选N门限共享，
不是age的两个X25519接收者，更不是Cloudflare Access六种登录方式。
任何一个有效槽都能独立解锁相同的Master Key。

敏感值从不回显/写日志/进入CLI参数；只有 --emit-for-restic 在由原版
Go restic的password-command捕获标准输出时才输出一行明文。
在当前Windows上的官方Go restic v0.20.0，--new-password-file -
并不受支持；隔离合成仓实测证实 key add 的两次交互密码提示可以从
标准输入非TTY管道取得，并且能使用新Key重新打开仓库，不必写明文文件。

所有远端Key操作前要求已经存在的仓库Config、完整仓库ID和加密Config
字节指纹与固定的config/formal-repo.json吻合。不对旧仓进行任何写入。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from typing import Any

from recovery_provision import dpapi_protect, dpapi_unprotect
from formal_restic_main import STORE, read_password

SLOTS = (
    "local",
    "apple-passwords",
    "cloudflare-access",
    "github-vault",
    "offline-usb",
    "emergency-print",
)
SLOT_DIR = STORE / "slots"
SOURCE_DIR = Path("D:/Workspace/PikPak-Direct")
FIXED_CONFIG = SOURCE_DIR / "config" / "formal-repo.json"


def fetch_slot(name: str, *, create: bool = False) -> str:
    if name not in SLOTS:
        raise RuntimeError("非预定义的正式仓Key槽")
    if name == "local":
        return read_password(STORE, create=False)
    path = SLOT_DIR / f"{name}.password.dpapi"
    if not path.is_file():
        if not create:
            raise RuntimeError("正式仓附加槽位尚未签发：" + name)
        SLOT_DIR.mkdir(parents=True, exist_ok=True)
        value = "rvslot26-" + secrets.token_urlsafe(48)
        contents = dpapi_protect((value + "\n").encode("ascii"))
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_BINARY, 0o600)
        try:
            os.write(fd, contents)
            os.fsync(fd)
        finally:
            os.close(fd)
    decrypted = dpapi_unprotect(path.read_bytes()).decode("ascii").strip()
    if not decrypted.startswith("rvslot26-") or len(decrypted) < 60:
        raise RuntimeError("正式仓Key槽DPAPI内容异常：" + name)
    return decrypted


def fresh_slots() -> None:
    values = [fetch_slot(name, create=True) for name in SLOTS]
    if len(set(values)) != len(SLOTS):
        raise RuntimeError("独立Key槽密码重复，拒绝继续")
    print("FORMAL_DPAPI_SLOTS_ISSUED=6")
    print("FORMAL_LOCAL_KEY_UNCHANGED=true")
    print("FORMAL_SLOT_PASSWORDS_PRINTED=false")
    print("FORMAL_CLOUD_KEYS_NOT_ADDED_BY_THIS_COMMAND=true")


def original_restic_command(name: str) -> str:
    # 这个命令文本仅包括可信脚本路径和无秘密槽位名。
    # 具体秘密只在Go restic派生的子进程stdout中存在。
    path = Path(__file__).resolve()
    return f'python "{path}" --emit-for-restic --slot {name}'


def run_restic(args: list[str], *, slot: str = "local", data: bytes | None = None,
               timeout: int = 210) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    env.pop("RESTIC_PASSWORD", None)
    env.pop("RESTIC_PASSWORD_FILE", None)
    env["RESTIC_PASSWORD_COMMAND"] = original_restic_command(slot)
    return subprocess.run(["restic", *args], input=data, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, check=False)


def fixed_config() -> dict[str, Any]:
    c = json.loads(FIXED_CONFIG.read_text(encoding="utf-8"))
    if (c["repositoryName"] != "restic-main"
            or c["primaryRest"] != "http://127.0.0.1:18797/repo/"
            or c["repositoryId"] !=
            "db32cccbc13b66b0e8d818ed83df8c54a639236376da6ae871382122c292ef9c"
            or c.get("dataGcAllowed") is not False):
        raise RuntimeError("正式仓配置已变更，拒绝向未知云仓添加Key")
    return c


def assert_primary_repo_matches() -> dict[str, Any]:
    c = fixed_config()
    from urllib.request import urlopen
    from urllib.error import HTTPError, URLError
    # 只读取不可变的加密Config正文，确认是同一仓。不会尝试创建新云目录。
    # PikPak控制面偶发502，只有GET才允许有限重查；
    # 禁止将此逻辑用于Key add、上传或删除等具有副作用的请求。
    data = None
    for attempt in range(5):
        try:
            with urlopen(c["primaryRest"] + "config", timeout=40) as response:
                candidate = response.read(65537)
                if response.status != 200 or not 64 <= len(candidate) <= 65536:
                    raise RuntimeError("主云加密Config不完整")
                data = candidate
                break
        except (HTTPError, URLError, TimeoutError) as exc:
            if isinstance(exc, HTTPError) and exc.code not in (429, 500, 502, 503, 504):
                raise RuntimeError("主云加密Config返回非暂时性HTTP错误") from None
            if attempt == 4:
                raise RuntimeError("主云加密Config只读重试耗尽") from None
            time.sleep(min(2 ** attempt, 8))
    if data is None:
        raise RuntimeError("无法读取正式加密Config")
    if hashlib.sha256(data).hexdigest() != c["encryptedConfigSha256"]:
        raise RuntimeError("主云加密Config指纹不符，禁止向其他仓写Key")
    r = run_restic(["-r", "rest:" + c["primaryRest"], "cat", "config"], timeout=80)
    if r.returncode != 0:
        raise RuntimeError("正式Local Key无法读取主云Config")
    config = json.loads(r.stdout)
    if config.get("id") != c["repositoryId"] or config.get("version") != 2:
        raise RuntimeError("Go restic解密的正式仓ID或格式与固定配置不符")
    return c


def can_open(slot: str, repo: str) -> bool:
    # 只读检查每个密码能否真正从原版Go restic中解开正式仓。
    r = run_restic(["-r", repo, "cat", "config"], slot=slot, timeout=70)
    if r.returncode != 0:
        return False
    try:
        c = json.loads(r.stdout)
        return c.get("id") == fixed_config()["repositoryId"]
    except (ValueError, KeyError):
        return False


def verify_icloud_six() -> None:
    """只读证明iCloud副本有六个可用槽，不依赖主PikPak上的私钥路径。"""
    from urllib.request import urlopen
    config = fixed_config()
    repo = config["replicaRest"]
    # 镜像器可能回报成功但其中一个Key对象还处于云目录最终一致性窗口。
    # 先核对密文Config指纹与本地已固定的正式仓完全一致。
    with urlopen(repo + "config", timeout=50) as response:
        cipher = response.read(65537)
    if hashlib.sha256(cipher).hexdigest() != config["encryptedConfigSha256"]:
        raise RuntimeError("iCloud的加密Config指纹不等于正式仓，禁止称镜像成功")
    with urlopen(repo + "keys/", timeout=50) as response:
        key_listing = json.loads(response.read())
    if not isinstance(key_listing, list) or len(key_listing) != 6:
        raise RuntimeError("iCloud正式仓还没有完整的六个Key文件")
    statuses = {name: can_open(name, "rest:" + repo) for name in SLOTS}
    for name, valid in statuses.items():
        print(f"FORMAL_ICLOUD_KEY_{name}={'PASS' if valid else 'FAILED'}", flush=True)
    if not all(statuses.values()):
        raise RuntimeError("iCloud尚不能用全部六个独立密码打开正式仓")
    print("FORMAL_ICLOUD_SIX_KEY_RECOVERY_VERIFIED=true")


def enroll_primary() -> None:
    c = assert_primary_repo_matches()
    repo = "rest:" + c["primaryRest"]
    if not can_open("local", repo):
        raise RuntimeError("原正式Local Key不能解锁，拒绝给仓库增加Key")
    all_slots = [fetch_slot(name) for name in SLOTS]
    if len(set(all_slots)) != len(SLOTS):
        raise RuntimeError("有重复的Key槽明文，拒绝云端注册")
    for name in SLOTS[1:]:
        # 可能上次进程中断时云Key已提交，但客户端没收到确认；
        # 在这种情况下只读检查是否能解锁，绝不盲目再添加一个Key。
        if can_open(name, repo):
            print(f"FORMAL_KEY_SLOT_{name}=ALREADY_PRESENT_AND_VERIFIED")
            continue
        value = fetch_slot(name)
        # 当前Windows上的官方restic不支持--new-password-file -，
        # 已先在独立合成仓证明非TTY的两次口令输入能成功key add和重新解锁。
        # 不使用明文临时文件，也不从命令参数或环境字符串传递新密码。
        r = run_restic(["-r", repo, "key", "add",
                        "--user", "formal-" + name, "--host", "ppdvault"],
                       data=((value + "\n") * 2).encode("ascii"), timeout=240)
        # 绝不回显restic内部错误原文，某些错误会打印敏感环境上下文。
        if r.returncode != 0:
            if can_open(name, repo):
                print(f"FORMAL_KEY_SLOT_{name}=COMMITTED_AFTER_UNKNOWN_RESPONSE")
                continue
            raise RuntimeError("Go restic新增Key失败，保持既有云仓并停止于：" + name)
        if not can_open(name, repo):
            raise RuntimeError("Key add返回成功但新密码不能打开正式主仓：" + name)
        print(f"FORMAL_KEY_SLOT_{name}=COMMITTED_VERIFIED")
    print("FORMAL_PRIMARY_ALL_SIX_KEYS_VERIFIED=true")


def test_stdin_contract() -> None:
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(prefix="ppd-restic-key-contract-") as temp:
        repo = str(Path(temp) / "repo")
        env = {**os.environ, "RESTIC_PASSWORD": "synthetic-test-original"}
        env.pop("RESTIC_PASSWORD_COMMAND", None)
        env.pop("RESTIC_PASSWORD_FILE", None)
        init = subprocess.run(["restic", "-r", repo, "init", "--repository-version", "2"],
                              capture_output=True, env=env, timeout=60)
        if init.returncode:
            raise RuntimeError("合成新仓初始化失败")
        add = subprocess.run(["restic", "-r", repo, "key", "add",
                              "--new-password-file", "-"],
                             input=b"synthetic-test-additional\n",
                             capture_output=True, env=env, timeout=50)
        if add.returncode:
            # 有些Go restic版本的--new-password-file不支持'-'，
            # 再核对非TTY标准输入的双次交互路径是否能工作。仍不落盘。
            prompt = subprocess.run(
                ["restic", "-r", repo, "key", "add"],
                input=b"synthetic-test-additional\nsynthetic-test-additional\n",
                capture_output=True, env=env, timeout=35)
            if prompt.returncode:
                raise RuntimeError("Go restic既不接受stdin密码文件也不接受非TTY交互，正式操作停止")
        env["RESTIC_PASSWORD"] = "synthetic-test-additional"
        read = subprocess.run(["restic", "-r", repo, "cat", "config"],
                              capture_output=True, env=env, timeout=40)
        if read.returncode or json.loads(read.stdout).get("version") != 2:
            raise RuntimeError("标准输入添加Key后合成仓无法解锁")
    print("RESTIC_KEY_ADD_STDIN_NO_PLAINTEXT_FILE=PASS")


def write_apple_downloads() -> None:
    # 仅给用户明确指定的Apple Passwords槽创建一份临时明文文件。
    # 用户确认保存到iPhone的「密码」App后必须主动销毁此份下载副本。
    dest = Path.home() / "Downloads" / "restic-main-apple-passwords-import.txt"
    if dest.exists():
        raise RuntimeError("Downloads文件已经存在，为避免覆盖拒绝再次生成")
    value = fetch_slot("apple-passwords")
    fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_BINARY, 0o600)
    try:
        os.write(fd, (value + "\n").encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    # Downloads通常继承用户目录ACL，明文密码是用户明确要求的临时导入文件。
    # 主动移除继承权限，仅向当前Windows用户SID追加文件读写许可；
    # 一旦权限加固失败，就立刻清除导入文件并报错，避免继续留明文。
    try:
        identity = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True, check=True, timeout=15)
        import csv
        sid = next(csv.reader(identity.stdout.decode("utf-8-sig").splitlines()))[1]
        if not sid.startswith("S-1-"):
            raise RuntimeError("无法确认当前Windows用户SID")
        first = subprocess.run(["icacls", str(dest), "/inheritance:r"],
                               capture_output=True, timeout=15)
        second = subprocess.run(["icacls", str(dest), "/grant:r", "*" + sid + ":(R,W)"],
                                capture_output=True, timeout=15)
        if first.returncode != 0 or second.returncode != 0:
            raise RuntimeError("明文导入文件访问控制权限加固失败")
    except Exception:
        dest.unlink(missing_ok=True)
        raise
    print("APPLE_PASSWORDS_IMPORT_FILE_CREATED=true")
    print("APPLE_PASSWORDS_IMPORT_FILE_PATH=" + str(dest))
    print("APPLE_PASSWORDS_IMPORT_FILE_ONLY_CURRENT_USER_ACL=true")
    print("APPLE_PASSWORDS_IMPORT_FILE_IS_TEMPORARY_PLAINTEXT=true")
    print("APPLE_PASSWORDS_KEY_NOT_PRINTED=true")


def main() -> None:
    parser = argparse.ArgumentParser(description="官方restic新正式云仓六独立Key槽安全签发、注册与验证")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--provision", action="store_true", help="签发5个附加DPAPI密码，不动旧仓")
    mode.add_argument("--test-stdin", action="store_true", help="只在合成临时仓检测Go restic安全stdin添加Key")
    mode.add_argument("--enroll-primary", action="store_true", help="主云正式仓依次key add，并逐一验证；不自动删除")
    mode.add_argument("--verify-primary", action="store_true", help="只读验证六槽是否能打开正式主云")
    mode.add_argument("--verify-icloud", action="store_true", help="从iCloud镜像独立验证六槽")
    mode.add_argument("--write-apple-downloads", action="store_true", help="生成一份明文供手动贴入Apple Passwords")
    mode.add_argument("--emit-for-restic", action="store_true", help="仅供原版Go restic捕获stdout")
    parser.add_argument("--slot", choices=SLOTS, help="在emit-for-restic时指定槽名")
    args = parser.parse_args()
    if args.emit_for_restic:
        if sys.stdout.isatty() or args.slot is None:
            raise SystemExit("禁止向交互终端显示任何正式密码")
        sys.stdout.write(fetch_slot(args.slot) + "\n")
    elif args.provision:
        fresh_slots()
    elif args.test_stdin:
        test_stdin_contract()
    elif args.enroll_primary:
        enroll_primary()
    elif args.verify_primary:
        c = assert_primary_repo_matches()
        statuses = {n: can_open(n, "rest:" + c["primaryRest"]) for n in SLOTS}
        for n, ok in statuses.items():
            print(f"FORMAL_PRIMARY_KEY_{n}={'PASS' if ok else 'NOT_YET'}")
        if not all(statuses.values()):
            raise SystemExit("正式云仓六槽未完全可解锁")
    elif args.verify_icloud:
        verify_icloud_six()
    elif args.write_apple_downloads:
        write_apple_downloads()


if __name__ == "__main__":
    main()
