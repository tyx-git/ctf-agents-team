"""把 exp 技术链拆成步骤，并映射为受控的分面标签。

标签 ID 形如 ``facet.key``，facet 只允许 vuln/tech/prim/target/tool/env。
这里不做模糊推断：当前语料用精确表保证零未命中，新记录才走 fallback
规则；仍无法识别的步骤只进入 ``unmatched``，不会退化成自由文本标签。
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

TAG_TAXONOMY_VERSION = "1.0.0"

# 分面含义：
# vuln   漏洞/弱点类
# tech   具名技术、算法或编码
# prim   动作/原语
# target 被操作的对象或产物
# tool   工具/库
# env    语言、平台、架构或版本约束
FACETS = ("vuln", "tech", "prim", "target", "tool", "env")

# 当前 34 条 exp 记录实际出现的 121 个技术步骤。
# 精确表优先于通用规则；新增记录命中不了时再走 _FALLBACK_RULES。
_STEP_TAGS: dict[str, tuple[str, ...]] = {
    "APK unpack": ("env.android", "target.apk", "prim.unpack"),
    "栈溢出": ("vuln.stack_overflow",),
    "APK 解包": ("env.android", "target.apk", "prim.unpack"),
    "JNI native analysis": ("env.android", "target.jni", "prim.analyze"),
    "JNI 分析": ("env.android", "target.jni", "prim.analyze"),
    "Java bytecode analysis": ("env.android", "target.java_bytecode", "prim.analyze"),
    "RC4": ("tech.rc4",),
    "custom Base64": ("tech.custom_base64",),
    "ret2win": ("tech.ret2win",),
    "格式化字符串泄露 canary": ("vuln.format_string", "target.canary", "prim.leak"),
    ".git 目录泄露": ("target.git", "prim.leak"),
    ".lm.auth 段分析": ("env.mips", "target.elf_section", "prim.analyze"),
    "AES-256-CBC": ("tech.aes_256_cbc",),
    "Atbash": ("tech.atbash",),
    "Atbash 字母镜像": ("tech.atbash",),
    "BMP 尾部附加 ZIP": ("target.bmp", "target.zip", "prim.extract"),
    "Byte+1": ("tech.byte_increment",),
    "Code128 条码解码": ("tech.code128", "prim.decode"),
    "ELF64 符号提取": ("target.elf64", "prim.extract"),
    "ELF64 解析": ("target.elf64", "prim.analyze"),
    "Echo Hiding 解码": ("tech.echo_hiding", "prim.decode"),
    "FNV 折叠": ("tech.fnv", "prim.fold"),
    "Fibonacci XOR": ("tech.fibonacci", "tech.xor"),
    "GF(2^8) matrix inverse": ("tech.gf2_matrix_inverse",),
    "GOT overwrite": ("target.got", "prim.overwrite"),
    "Git 对象提取": ("target.git", "prim.extract"),
    "GraphQL 字段探测": ("target.graphql", "prim.enumerate"),
    "JNI native": ("env.android", "target.jni"),
    "JPEG 尾部附加数据": ("target.jpeg", "prim.extract"),
    "JWT 伪造": ("target.jwt", "tech.jwt_forgery"),
    "LCG XOR": ("tech.lcg", "tech.xor"),
    "LCG/SHA challenge": ("tech.lcg", "tech.sha256"),
    "LFSR XOR": ("tech.lfsr", "tech.xor"),
    "LFSR/Feistel": ("tech.lfsr", "tech.feistel"),
    "LSB 覆盖": ("tech.lsb", "prim.overwrite"),
    "MD5 弱比较碰撞": ("tech.md5", "vuln.md5_weak_compare"),
    "MIPS ELF 重定位驱动编码": (
        "env.mips",
        "target.elf",
        "tech.custom_relocation_encoding",
        "prim.decode",
    ),
    "MongoDB 对象注入": ("target.mongodb", "vuln.nosql_injection"),
    "PBKDF2-HMAC-SHA256": ("tech.pbkdf2_hmac_sha256",),
    "PCAP 单播/组播分离": ("target.pcap", "prim.separate", "tech.multicast"),
    "PDF 隐藏文本": ("target.pdf", "prim.extract"),
    "PHP eval 退出标签": ("env.php", "tech.php_eval"),
    "PHP serialize string escape (str_replace shrink)": (
        "env.php",
        "vuln.deserialization",
        "tech.php_serialize_escape",
    ),
    "PHP 字符串过滤绕过": ("env.php", "prim.bypass"),
    "PKCS#7 去填充": ("tech.pkcs7_unpad",),
    "PNG IEND 后附加 7z": ("target.png", "target.7z", "prim.extract"),
    "PNG RGB LSB 隐写": ("target.png", "tech.lsb"),
    "PNG 顶行近白像素 QR 重建": ("target.png", "tech.qr", "prim.reconstruct"),
    "POP chain file read": ("tech.pop_chain", "prim.file_read"),
    "PTY 栈残留认证绕过": ("vuln.auth_bypass", "target.pty", "prim.bypass"),
    "PoW": ("tech.proof_of_work",),
    "RAR 密码": ("target.rar", "prim.recover_key"),
    "RAR 密码破解": ("target.rar", "prim.brute_force"),
    "RC4 验证": ("tech.rc4", "prim.verify"),
    "RGB 色彩空间分析": ("target.image", "prim.analyze"),
    "ROP (pop rdi; ret)": ("tech.rop", "tech.ret_gadget"),
    "TEA 解密链还原": ("tech.tea", "prim.decrypt", "prim.reconstruct"),
    "TEA-like decrypt": ("tech.tea_like", "prim.decrypt"),
    "TrueCrypt / VeraCrypt 头部解密验证": (
        "tech.truecrypt",
        "tech.veracrypt",
        "prim.decrypt",
        "prim.verify",
    ),
    "UAF tcache poison": ("vuln.uaf", "vuln.heap", "tech.tcache_poison"),
    "Unicorn emulation": ("tool.unicorn", "prim.emulate"),
    "XOR": ("tech.xor",),
    "ZIP 伪加密修复": ("target.zip", "tech.zip_pseudo_encryption", "prim.repair"),
    "ZipCrypto bkcrack 已知明文攻击": ("target.zip", "tech.zipcrypto", "tool.bkcrack"),
    "base64 AES-ZIP 提取": ("tech.base64", "tech.aes_zip", "prim.extract"),
    "bin.data AES-CBC 解密": ("tech.aes_cbc", "prim.decrypt"),
    "cacheline 控制表": ("tech.cacheline_encoding", "prim.decode"),
    "data URI 注入": ("tech.data_uri", "prim.bypass"),
    "data.bin AES 解密": ("tech.aes", "prim.decrypt"),
    "exit handler 覆写": ("tech.exit_handler_hijack", "prim.overwrite"),
    "ffmpeg 音频提取": ("tool.ffmpeg", "target.audio", "prim.extract"),
    "format string GOT overwrite": ("vuln.format_string", "target.got", "prim.overwrite"),
    "format string leak": ("vuln.format_string", "prim.leak"),
    "format string stack leak": ("vuln.format_string", "target.stack", "prim.leak"),
    "free@GOT->system": ("target.got", "prim.overwrite", "tech.got_hijack"),
    "glibc 2.23 unsafe unlink": ("env.glibc_2_23", "vuln.heap", "tech.unsafe_unlink"),
    "libc leak": ("target.libc", "prim.leak"),
    "libc 泄露": ("target.libc", "prim.leak"),
    "n 开十次方恢复参数": ("tech.rsa_parameter_recovery", "prim.recover_key"),
    "php://filter": ("env.php", "tech.php_filter"),
    "printf@GOT->system": ("target.got", "prim.overwrite", "tech.got_hijack"),
    "puts@GOT 覆写为 system": ("target.got", "prim.overwrite", "tech.got_hijack"),
    "ret gadget 对齐": ("tech.ret_gadget", "tech.stack_alignment"),
    "ret2libc": ("tech.ret2libc",),
    "ret2libc / ret2dlresolve": ("tech.ret2libc", "tech.ret2dlresolve"),
    "stack saved RIP fmt overwrite to hidden backdoor": (
        "vuln.format_string",
        "target.stack",
        "prim.overwrite",
        "tech.hidden_backdoor",
    ),
    'system("/bin/sh")': ("prim.exec", "target.shell"),
    "telemetry.bin parsing": ("prim.parse",),
    "wakeup leak": (
        "env.php",
        "vuln.deserialization",
        "target.wakeup",
        "tech.php_wakeup_leak",
    ),
    "zlib 解压": ("tech.zlib", "prim.decode"),
    "乐谱指法数字密钥": ("tech.music_note_key", "prim.recover_key"),
    "全模式全 PRF 穷举": ("tech.prf_bruteforce", "target.prf", "prim.brute_force"),
    "共享短随机数构造 RSA 素数": ("tech.rsa_shared_prime",),
    "列主序采样": ("tech.column_major_sampling", "prim.decode"),
    "堆布局操控": ("vuln.heap", "prim.heap_layout"),
    "多 band 符号流解码": ("tech.multi_band_decode", "prim.decode"),
    "多层解压": ("prim.decode",),
    "字符串异或变量变量": ("env.php", "tech.php_obfuscation"),
    "字节减法修正": ("tech.byte_subtraction", "prim.decode"),
    "字节覆写": ("prim.overwrite",),
    "密钥选择规则定位": ("prim.recover_key",),
    "对象注入": ("vuln.deserialization",),
    "岛屿探索游戏导航": ("tech.game_navigation",),
    "摩斯解码": ("tech.morse", "prim.decode"),
    "文件碎片重排": ("target.file_fragments", "prim.reorder"),
    "时序侧信道": ("tech.timing_side_channel",),
    "栈对齐": ("tech.stack_alignment",),
    "栈溢出泄露 libc": ("vuln.stack_overflow", "target.libc", "prim.leak"),
    "格式化字符串泄露 GOT": ("vuln.format_string", "target.got", "prim.leak"),
    "洛书/八卦/易经主题推理": ("tech.iching_reasoning",),
    "白名单绕过": ("prim.bypass",),
    "短 echo 标签": ("env.php", "tech.php_eval"),
    "第九位提取": ("tech.bit_plane_extract", "prim.extract"),
    "组播重复报文恢复密码": ("target.pcap", "tech.multicast", "prim.recover_key"),
    "聚类分段": ("tech.clustering", "prim.decode"),
    "自定义 Base64": ("tech.custom_base64",),
    "角色提权": ("prim.escalate",),
    "负下标越界读写 GOT": ("vuln.out_of_bounds", "target.got", "prim.overwrite"),
    "路径遍历": ("vuln.path_traversal",),
    "零宽字符四进制隐写": ("tech.zero_width", "prim.decode"),
    "音频频谱图隐写": ("target.audio", "tech.audio_spectrogram", "prim.extract"),
}

# 新记录或同义写法走这些规则；只做保守匹配，未命中不自动造词。
_FALLBACK_RULES: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (re.compile(r"ret2dlresolve"), ("tech.ret2dlresolve",)),
    (re.compile(r"ret2libc"), ("tech.ret2libc",)),
    (re.compile(r"ret2win"), ("tech.ret2win",)),
    (re.compile(r"stack pivot"), ("tech.stack_pivot",)),
    (re.compile(r"\brop\b"), ("tech.rop",)),
    (re.compile(r"格式化字符串|format string"), ("vuln.format_string",)),
    (re.compile(r"栈溢出|stack overflow"), ("vuln.stack_overflow",)),
    (re.compile(r"uaf|use-after-free"), ("vuln.uaf",)),
    (re.compile(r"unsafe unlink"), ("tech.unsafe_unlink",)),
    (re.compile(r"tcache poison"), ("tech.tcache_poison",)),
    (re.compile(r"got"), ("target.got",)),
    (re.compile(r"libc"), ("target.libc",)),
    (re.compile(r"泄露|leak"), ("prim.leak",)),
    (re.compile(r"覆写|overwrite"), ("prim.overwrite",)),
    (re.compile(r"\bapk\b"), ("env.android", "target.apk")),
    (re.compile(r"\bjni\b"), ("target.jni",)),
    (re.compile(r"elf64"), ("target.elf64",)),
    (re.compile(r"\bzip\b"), ("target.zip",)),
    (re.compile(r"\bpng\b"), ("target.png",)),
    (re.compile(r"base64"), ("tech.base64",)),
    (re.compile(r"\baes\b"), ("tech.aes",)),
    (re.compile(r"\bxor\b"), ("tech.xor",)),
    (re.compile(r"解码|decode"), ("prim.decode",)),
    (re.compile(r"解包|unpack"), ("prim.unpack",)),
)


def _step_key(value: str) -> str:
    """用于精确匹配的规范化键；不改写回填给调用方的原始步骤。"""

    normalized = unicodedata.normalize("NFKC", value).casefold()
    return re.sub(r"\s+", " ", normalized).strip()


def _clean_step(value: str) -> str:
    """保留可读大小写与中文，只折叠多余空白。"""

    return re.sub(r"\s+", " ", value.strip())


_NORMALIZED_STEP_TAGS = {
    _step_key(step): tags for step, tags in _STEP_TAGS.items()
}


@dataclass(frozen=True)
class TagExtraction:
    """一次技术链提取的结果；unmatched 用于构建报告，不静默吞掉。"""

    steps: list[str]
    tags: list[str]
    unmatched: list[str]


def _fallback_tags(step: str) -> tuple[str, ...]:
    """按规则收集标签；多个规则可同时命中同一个步骤。"""

    matched: list[str] = []
    for pattern, tags in _FALLBACK_RULES:
        if pattern.search(step):
            matched.extend(tags)
    return tuple(matched)


def extract_technique(technique: str) -> TagExtraction:
    """把技术链拆成有序步骤，并返回受控标签与未命中列表。

    切分只认 ``" + "``：斜杠通常表示二选一或某个 token 的一部分
    （``ret2libc / ret2dlresolve``、``php://filter``），不能当作步骤分隔。
    """

    steps = [_clean_step(part) for part in technique.split(" + ")]
    steps = [step for step in steps if step]

    tags: list[str] = []
    unmatched: list[str] = []

    for step in steps:
        exact = _NORMALIZED_STEP_TAGS.get(_step_key(step))
        matched = exact if exact is not None else _fallback_tags(_step_key(step))
        if not matched:
            unmatched.append(step)
            continue
        for tag in matched:
            if tag not in tags:
                tags.append(tag)

    return TagExtraction(steps=steps, tags=tags, unmatched=unmatched)


def technique_tags(technique: str) -> list[str]:
    """只返回标签列表，兼容现有切块调用方。"""

    return extract_technique(technique).tags
