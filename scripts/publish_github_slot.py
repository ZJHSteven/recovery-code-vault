#!/usr/bin/env python3
"""仅发布正式仓github-vault专属Key槽的age密文到GitHub静态文件。

不是用GitHub公开页面存明文；GitHub不负责提供解密私钥。
读取正式restic-main的github-vault槽之前，必须以官方Go restic在主云
独立验收该槽确实能解锁仓ID；然后使用已有的两把age X25519接收者
加密独立恢复记录，仅把标准age v1密文写入Git工作区。
加密私钥只由DPAPI读取到本进程内存，明文恢复密码绝不落盘。

注意：若两把age私钥都只存在当前Windows DPAPI，本文件还不足以证明
GitHub是一个真正独立可用的灾备路线。必须另在Apple/离线渠道保存身份。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from formal_slots import assert_primary_repo_matches, can_open, fetch_slot
from formal_restic_main import IDENTITIES, identities, verify_one

DEST = Path(__file__).resolve().parents[1] / "docs" / "restic-main-github-vault-20261205.age"


def publish(age_bin: Path, dest: Path) -> None:
    if dest.exists():
        raise RuntimeError("GitHub恢复密文已经存在，禁止静默覆盖或改变密码")
    config = assert_primary_repo_matches()
    if not can_open("github-vault", "rest:" + config["primaryRest"]):
        raise RuntimeError("正式主云尚未确认github-vault槽能解锁，禁止发布")
    value = fetch_slot("github-vault")
    record = json.dumps(
        {
            "format": "ppdvault-github-vault-v1",
            "repository_name": "restic-main",
            "repository_id": config["repositoryId"],
            "key_slot": "github-vault",
            "password": value,
        }, sort_keys=True, ensure_ascii=False
    ).encode("utf-8") + b"\n"
    recipients = identities(IDENTITIES)
    argv = [str(age_bin)]
    for public, _private in recipients:
        argv.extend(["-r", public])
    cipher = subprocess.run(argv, input=record, capture_output=True, check=True, timeout=60).stdout
    if not cipher.startswith(b"age-encryption.org/v1\n"):
        raise RuntimeError("官方age密文版本不是标准v1")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".restic-github-cipher-", dir=dest.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(cipher)
            f.flush()
            os.fsync(f.fileno())
        for _public, private in recipients:
            verify_one(age_bin, Path(temp), private, record)
        if dest.exists():
            raise RuntimeError("已存在同名密文，拒绝覆盖")
        os.rename(temp, dest)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    print("GITHUB_VAULT_ENCRYPTED_ASSET_CREATED=true")
    print("GITHUB_VAULT_AGE_RECIPIENTS_VERIFIED=2")
    print("GITHUB_VAULT_CIPHERTEXT_SHA256=" + hashlib.sha256(dest.read_bytes()).hexdigest())
    print("GITHUB_VAULT_PASSWORD_WRITTEN_AS_PLAINTEXT=false")
    print("GITHUB_VAULT_OFF_DEVICE_AGE_IDENTITY_VERIFIED=false")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="向GitHub发布仅含新正式仓独立Key的标准age密文")
    p.add_argument("--age-bin", type=Path, required=True)
    p.add_argument("--dest", type=Path, default=DEST)
    a = p.parse_args()
    publish(a.age_bin, a.dest)
