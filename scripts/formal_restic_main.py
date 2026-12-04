#!/usr/bin/env python3
"""首版新restic-main仓密码：DPAPI本地封存＋双接收者age密文离机恢复材料。

新仓密码与旧v1、旧六槽、旧测试仓完全不同，由安全随机源生成384位以上。
明文永远不会写入磁盘或Git，restic通过password-command单独捕获stdout。
正式age密文可公开同步GitHub Pages和Cloudflare静态站；对应的age私钥
必须另行保存在离机渠道。两把本机DPAPI age身份测试成功不等于异机验收。
重复执行不会轮换或覆盖已经签发的密码和age密文。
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
import tempfile

from recovery_provision import dpapi_protect, dpapi_unprotect

LOCAL = Path(os.environ.get("LOCALAPPDATA", "")) / "RecoveryCodeVault"
STORE = LOCAL / "formal-restic-main"
IDENTITIES = LOCAL / "age"
RECIPIENTS = ("apple-passwords", "cloudflare-access")
PASSWORD_FILE = "restic-main.password.dpapi"
AGE_FILE = "restic-main-20261205.age"
RECORD_FORMAT = "ppdvault-formal-restic-main-v1"


def read_password(store: Path, create: bool) -> str:
    """只允许在签发命令中生成；Windows DPAPI绑定当前用户和本机。

    使用独占创建避免并发覆盖；读取解密只发生在本进程内存。
    """
    path = store / PASSWORD_FILE
    if not path.exists():
        if not create:
            raise RuntimeError("正式仓密码未签发，不能从旧仓借用")
        store.mkdir(parents=True, exist_ok=True)
        password = "rvmain26-" + secrets.token_urlsafe(48)
        blob = dpapi_protect((password + "\n").encode("ascii"))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY, 0o600)
        try:
            os.write(fd, blob)
            os.fsync(fd)
        finally:
            os.close(fd)
    password = dpapi_unprotect(path.read_bytes()).decode("ascii").strip()
    if not password.startswith("rvmain26-") or len(password) < 60:
        raise RuntimeError("DPAPI中正式密码结构损坏")
    return password


def identities(root: Path) -> list[tuple[str, str]]:
    """不创造新的age私钥，仅复用已建好独立远端恢复渠道的X25519身份。"""
    result = []
    for label in RECIPIENTS:
        recipient_path = root / (label + ".recipient")
        identity_path = root / (label + ".agekey.dpapi")
        if not recipient_path.is_file() or not identity_path.is_file():
            raise RuntimeError("缺少既有age身份：" + label)
        public = recipient_path.read_text(encoding="ascii").strip()
        private = dpapi_unprotect(identity_path.read_bytes()).decode("ascii").strip()
        if not public.startswith("age1") or not private.startswith("AGE-SECRET-KEY-"):
            raise RuntimeError("既有age身份格式不正确：" + label)
        result.append((public, private))
    if result[0][0] == result[1][0]:
        raise RuntimeError("两个恢复身份使用相同的接收公钥，失去独立性")
    return result


def record_bytes(password: str) -> bytes:
    """明文恢复记录只在内存存在，附带跨设备恢复所需的用途标识。"""
    data = {
        "format": RECORD_FORMAT,
        "repository_name": "restic-main",
        "repository_platforms": ["PikPak", "iCloud Drive"],
        "password": password,
        "note": "官方Go restic-v2新仓密码，不能用于旧v1/旧测试仓",
    }
    return (json.dumps(data, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def verify_one(age: Path, ciphertext: Path, private: str, expected: bytes) -> None:
    """官方age CLI解密，私钥经stdin传递，解密正文仅存在于子进程内存。"""
    result = subprocess.run(
        [str(age), "-d", "-i", "-", str(ciphertext)],
        input=(private + "\n").encode("ascii"),
        capture_output=True,
        check=False,
        timeout=90,
    )
    if result.returncode != 0 or result.stdout != expected:
        raise RuntimeError("独立age身份解密验证失败，不得初始化仓库")


def verify(age: Path, publish: Path, store: Path, identity_store: Path) -> None:
    expected = record_bytes(read_password(store, create=False))
    if not publish.is_file():
        raise RuntimeError("已发布age恢复密文不存在")
    for _, private in identities(identity_store):
        verify_one(age, publish, private, expected)
    print("FORMAL_AGE_LOCAL_IDENTITIES_VERIFIED=2")
    print("FORMAL_RECOVERY_CIPHERTEXT_SHA256=" + hashlib.sha256(publish.read_bytes()).hexdigest())
    print("FORMAL_PASSWORD_PRINTED=false")
    print("REMINDER=独立设备CloudflareAccess身份领取尚须真实验收")


def provision(age: Path, publish: Path, store: Path, identity_store: Path) -> None:
    """既有密文绝不覆盖，先全部验证后才原子发布age加密文件。"""
    if publish.exists():
        verify(age, publish, store, identity_store)
        return
    recipients = identities(identity_store)
    plain = record_bytes(read_password(store, create=True))
    argv = [str(age)]
    for public, _ in recipients:
        argv.extend(["-r", public])
    encrypted = subprocess.run(argv, input=plain, capture_output=True, check=True, timeout=90).stdout
    if not encrypted.startswith(b"age-encryption.org/v1\n"):
        raise RuntimeError("官方age没有产生标准加密容器")
    publish.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".restic-main-age-", suffix=".tmp", dir=publish.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(encrypted)
            out.flush()
            os.fsync(out.fileno())
        for _, private in recipients:
            verify_one(age, Path(temp), private, plain)
        if publish.exists():
            raise RuntimeError("加密恢复材料被其他进程同时发布，拒绝覆盖")
        os.rename(temp, publish)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    verify(age, publish, store, identity_store)
    print("FORMAL_NEW_PASSWORD_CREATED_OR_REUSED=true")
    print("PLAINTEXT_PASSWORD_WRITTEN_TO_DISK=false")


def main() -> None:
    p = argparse.ArgumentParser(description="正式restic-main独立DPAPI密码与双身份age加密封存")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--provision", action="store_true", help="签发不重复的新密码和加密恢复材料")
    mode.add_argument("--emit-for-restic", action="store_true", help="只供restic password-command捕获")
    mode.add_argument("--verify-published", action="store_true", help="用两把age身份分别验证加密档案")
    p.add_argument("--store", type=Path, default=STORE, help="专用DPAPI密文存放目录")
    p.add_argument("--identity-store", type=Path, default=IDENTITIES, help="已有两份X25519身份位置")
    p.add_argument("--publish", type=Path, default=Path(__file__).resolve().parents[1] / "docs" / AGE_FILE)
    p.add_argument("--age-bin", type=Path, help="官方age.exe位置")
    args = p.parse_args()
    if args.emit_for_restic:
        if sys.stdout.isatty():
            raise SystemExit("拒绝向交互终端打印正式恢复密码")
        sys.stdout.write(read_password(args.store, create=False) + "\n")
        return
    if args.age_bin is None or not args.age_bin.is_file():
        p.error("加密或验收必须提供 --age-bin 以使用官方age")
    if args.provision:
        provision(args.age_bin, args.publish, args.store, args.identity_store)
    else:
        verify(args.age_bin, args.publish, args.store, args.identity_store)


if __name__ == "__main__":
    main()
