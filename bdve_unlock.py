#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""BDVE Type 1 缓存解析器 —— 把剪映/CapCut 的加密预合成缓存还原成普通 MP4。

背景：剪映在生成"复合片段 / 预合成"时，会把预览缓存做一层字节级混淆后写盘，
表现为文件在外部播放器里花屏、撕裂或干脆打不开。本工具按公开的 BDVE Type 1
格式把混淆层去掉，并重新封装成可播放文件（不重编码，画质零损失）。

文件结构
    [ MP4 主体（周期 XOR 混淆） ][ 68 字节尾部：bdve > crpt > size ]

混淆规则
    offset % step < length   ->  该字节 ^ key
    其余字节原样保留
尾部 crpt 内 32 字节摘要用于自校验：
    digest = SHA-256( BE32(step) || BE32(length) || key )

用法
    python bdve_unlock.py <加密mp4 | 目录> [...]
    python bdve_unlock.py --params 313050 252983 0x82 <文件>    # 已知参数，跳过拟合
    python bdve_unlock.py --key-store <草稿目录> <文件>          # 从 crypto_key_store.dat 取候选 key

输出：与源文件同目录的 <名字>_decrypted.mp4；无 bdve 尾部的文件直接原样重封装。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from shutil import which

TRAILER_BOXES = (b'bdve', b'crpt', b'size')


# --------------------------------------------------------------------------- ffmpeg

def find_ffmpeg(ffmpeg: str | None = None, ffprobe: str | None = None) -> tuple[str, str]:
    """定位 ffmpeg/ffprobe：显式参数 > PATH > 常见安装位置。"""
    if ffmpeg and ffprobe:
        return ffmpeg, ffprobe
    if which('ffmpeg') and which('ffprobe'):
        return 'ffmpeg', 'ffprobe'
    patterns = [
        'AppData/Local/Microsoft/WinGet/Packages/Gyan.FFmpeg*/ffmpeg-*/bin',
        'scoop/apps/ffmpeg/current/bin',
        'ProgramData/chocolatey/bin',
    ]
    for pat in patterns:
        for d in Path.home().glob(pat):
            exe = d / 'ffmpeg.exe'
            if exe.exists():
                return str(exe), str(d / 'ffprobe.exe')
    for d in (Path('C:/ffmpeg/bin'), Path('/usr/local/bin'), Path('/usr/bin')):
        if (d / 'ffmpeg').exists():
            return str(d / 'ffmpeg'), str(d / 'ffprobe')
    raise SystemExit('找不到 ffmpeg/ffprobe，请安装后加入 PATH，或用 --ffmpeg/--ffprobe 指定')


# --------------------------------------------------------------------------- 格式解析

def trailer_start(data: bytes) -> int:
    """返回 68 字节 BDVE 尾部的起始偏移；没有尾部返回 -1。"""
    tail = data.rfind(b'bdve', max(0, len(data) - 4096))
    return -1 if tail < 0 else tail - 4


def trailer_digest(data: bytes, end: int) -> bytes | None:
    """从 bdve>crpt 尾部里取出校验摘要（跳过 version/flags 与 algo 两个 uint32）。"""
    crpt = data.find(b'crpt', end, end + 64)
    if crpt < 0:
        return None
    start = crpt + 4 + 8  # 'crpt' 之后：header 4 字节已是 box size，再跳 2 个 uint32
    digest = data[start:start + 32]
    return digest if len(digest) == 32 else None


def detect_key(data: bytes) -> int:
    """利用 MP4 第 4..8 字节必为 'ftyp' 反推单字节 XOR key。"""
    if data[4:8] == b'ftyp':
        return 0
    for k in range(1, 256):
        if bytes(b ^ k for b in data[4:8]) == b'ftyp':
            return k
    raise SystemExit("ftyp 探测失败：该文件可能不是 BDVE 加密文件")


def parse_crypto_key_store(draft_dir: Path) -> dict[str, bytes]:
    """解析草稿根目录的 crypto_key_store.dat（zlib 压缩的 TLV），取每个缓存文件的 cipher_key。

    返回 {文件名: 16 字节 key}。仅用于提供候选，不影响正常流程。
    """
    dat = draft_dir / 'crypto_key_store.dat'
    if not dat.exists():
        return {}
    raw = dat.read_bytes()
    for off in (4, 0):
        try:
            blob = zlib.decompress(raw[off:])
            break
        except zlib.error:
            continue
    else:
        return {}

    out: dict[str, bytes] = {}
    for chunk in blob.split(b'\x02uri\x00')[1:]:
        try:
            ln = struct.unpack('>I', chunk[:4])[0]
            uri = chunk[4:4 + ln].decode('utf-8', 'ignore').rstrip('\x00')
            out[Path(uri).name] = b''
        except Exception:
            continue
    # 反向再扫一遍，把每个 uri 前面最近的 16 字节 cipher_key 绑定上去
    import re
    for m in re.finditer(rb'cipher_key\x00\x10\x00\x00\x00(.{16})', blob, re.S):
        key = m.group(1)
        tail = blob[m.end():m.end() + 200]
        u = re.search(rb'\x02uri\x00(.)(.{0,255})', tail, re.S)
        if not u:
            continue
        ln = u.group(1)[0]
        uri = u.group(2)[:ln].decode('utf-8', 'ignore').rstrip('\x00')
        if uri:
            out[Path(uri).name] = key
    return {k: v for k, v in out.items() if v}


# --------------------------------------------------------------------------- 拟合

def probe_video_packets(path: Path, ffprobe: str) -> list[tuple[int, int]]:
    r = subprocess.run(
        [ffprobe, '-v', 'error', '-select_streams', 'v:0',
         '-show_entries', 'packet=pos,size', '-of', 'json', str(path)],
        capture_output=True, text=True, encoding='utf-8', errors='ignore')
    try:
        packets = json.loads(r.stdout or '{}').get('packets', [])
    except json.JSONDecodeError:
        packets = []
    rows = []
    for p in packets:
        pos, size = p.get('pos'), p.get('size')
        if pos in (None, 'N/A') or size in (None, 'N/A'):
            continue
        rows.append((int(pos), int(size)))
    return sorted(rows)


def _xor(data: bytes, key: int) -> bytes:
    if not key:
        return data
    return data.translate(bytes(b ^ key for b in range(256)))


def fit_params(body: bytes, key: int, digest: bytes, ffprobe: str,
               max_step: int = 4_000_000) -> tuple[int, int]:
    """暴力拟合 (step, length)：先解一遍，用视频包起点在周期内的分布收窄范围，
    再用尾部摘要做唯一确认。视频包首字节是最可靠的探针（明文必为 0x00 开头的
    NAL 长度前缀，密文则是 key|0x80），音频包首字节随机，不能参与。"""
    import tempfile
    with tempfile.NamedTemporaryFile(suffix='.mp4', delete=False) as fh:
        tmp = Path(fh.name)
    try:
        tmp.write_bytes(_xor(body, key))
        rows = probe_video_packets(tmp, ffprobe)
    finally:
        tmp.unlink(missing_ok=True)
    if not rows:
        raise SystemExit('解密后仍解析不出视频包：可能不是 Type 1，或 key 不对')

    cipher = [p for p, _ in rows if body[p] & 0x80]
    plain = [p for p, _ in rows if not body[p] & 0x80]
    if not cipher or not plain:
        raise SystemExit('视频包全部同态，无法定位周期边界')

    print('  视频包 %d 个（密文 %d / 明文 %d），拟合 step/length …'
          % (len(rows), len(cipher), len(plain)))
    limit = min(max_step, max(cipher) + 1)
    for step in range(1024, limit):
        mx = max(p % step for p in cipher)
        mn = min(p % step for p in plain)
        if mx >= mn or mn - mx > 65536:
            continue
        for length in range(mx + 1, mn + 1):
            if hashlib.sha256(struct.pack('>II', step, length) + bytes([key])).digest() == digest:
                return step, length
    raise SystemExit('拟合失败：摘要不匹配（该文件的参数可能与 BDVE Type 1 不同）')


# --------------------------------------------------------------------------- 解密 / 封装

def decrypt(data: bytes, step: int, length: int, key: int) -> bytes:
    table = bytes(b ^ key for b in range(256))
    buf = bytearray(data)
    for blk in range(0, len(data), step):
        end = min(blk + length, len(data))
        buf[blk:end] = data[blk:end].translate(table)
    return bytes(buf)


def remux(ffmpeg: str, src: Path, dst: Path) -> None:
    subprocess.run(
        [ffmpeg, '-y', '-v', 'error', '-err_detect', 'ignore_err', '-i', str(src),
         '-c', 'copy', '-movflags', '+faststart', str(dst)],
        check=False)


def decode_errors(ffmpeg: str, path: Path) -> int:
    """整片解码一遍，统计报错行数；0 表示码流干净。"""
    r = subprocess.run([ffmpeg, '-v', 'error', '-i', str(path), '-f', 'null', '-'],
                       capture_output=True, text=True, encoding='utf-8', errors='ignore')
    return len([ln for ln in r.stderr.splitlines() if ln.strip()])


# --------------------------------------------------------------------------- 主流程

def handle(src: Path, args, ffmpeg: str, ffprobe: str, keystore: dict[str, bytes]) -> None:
    print('==', src.name)
    data = src.read_bytes()
    end = trailer_start(data)
    dst = src.with_name(src.name.replace('.alpha', '').rsplit('.', 1)[0] + '_decrypted.mp4')

    if end < 0:
        print('  无 BDVE 尾部 → 本来就是明文，直接重封装')
        remux(ffmpeg, src, dst)
        print('  ->', dst.name, '| 解码报错行数', decode_errors(ffmpeg, dst))
        return

    body = data[:end]
    digest = trailer_digest(data, end) or data[end + 24:end + 56]

    if args.params:
        step, length, key = args.params[0], args.params[1], args.params[2]
        print('  使用指定参数 step=%d length=%d key=0x%02x' % (step, length, key))
    else:
        key = detect_key(data)
        extra = keystore.get(src.name)
        print('  key=0x%02x | 混淆区 %d B | 尾部 %d B%s'
              % (key, len(body), len(data) - end,
                 ' | key-store 记录 %s' % extra.hex()[:16] + '…' if extra else ''))
        step, length = fit_params(body, key, digest, ffprobe, args.max_step)
        print('  ✔ step=%d length=%d（尾部摘要校验通过）' % (step, length))

    tmp = src.with_name('_decrypt_tmp.mp4')
    try:
        tmp.write_bytes(decrypt(body, step, length, key))
        remux(ffmpeg, tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)
    print('  ->', dst.name, '| 解码报错行数', decode_errors(ffmpeg, dst), '（0 = 完全干净）')


def main() -> None:
    ap = argparse.ArgumentParser(
        description='BDVE Type 1 缓存解析器：还原剪映/CapCut 加密的预合成缓存')
    ap.add_argument('targets', nargs='+', help='加密 mp4 文件或目录')
    ap.add_argument('--params', nargs=3, metavar=('STEP', 'LENGTH', 'KEY'),
                    type=lambda s: int(s, 0), help='已知参数，跳过拟合')
    ap.add_argument('--key-store', metavar='DRAFT_DIR',
                    help='从草稿目录的 crypto_key_store.dat 读取候选 key')
    ap.add_argument('--max-step', type=int, default=4_000_000, help='拟合上限（默认 4e6）')
    ap.add_argument('--ffmpeg', help='ffmpeg 路径')
    ap.add_argument('--ffprobe', help='ffprobe 路径')
    args = ap.parse_args()

    ffmpeg, ffprobe = find_ffmpeg(args.ffmpeg, args.ffprobe)
    keystore: dict[str, bytes] = {}
    if args.key_store:
        keystore = parse_crypto_key_store(Path(args.key_store))
        print('key-store: %d 条记录' % len(keystore))

    files: list[Path] = []
    for t in args.targets:
        p = Path(t)
        files += sorted(p.rglob('*.mp4')) if p.is_dir() else [p]

    for f in files:
        if f.name.endswith('_decrypted.mp4') or f.name.startswith('_decrypt_tmp'):
            continue
        handle(f, args, ffmpeg, ffprobe, keystore)


if __name__ == '__main__':
    main()
