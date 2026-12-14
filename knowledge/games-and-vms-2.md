---
title: "CTF Misc - Games, VMs & Constraint Solving Part 2"
categories:
  - misc
  - web
topics:
  - "cookie brute"
  - "WebSocket"
  - "De Bruijn"
  - "brainfuck"
signals:
  - "cookie"
  - "websocket"
  - "de bruijn"
  - "BF"
  - "bruteforce"
load_when: "题目涉及 Cookie 爆破、WebSocket 交互、De Bruijn 或 BF 类逻辑。"
---
# CTF Misc - Games, VMs & Constraint Solving (Part 2)

> **适用版本**: Python 3.8+
> **最后更新**: 2026-05-19

## Table of Contents
- [Cookie Checkpoint Game Brute-Forcing (BYPASS CTF 2025)](#cookie-checkpoint-game-brute-forcing-bypass-ctf-2025)
- [Flask Session Cookie Game State Leakage (BYPASS CTF 2025)](#flask-session-cookie-game-state-leakage-bypass-ctf-2025)
- [WebSocket Game Manipulation + Cryptic Hint Decoding (BYPASS CTF 2025)](#websocket-game-manipulation--cryptic-hint-decoding-bypass-ctf-2025)
- [Server Time-Only Validation Bypass (BYPASS CTF 2025)](#server-time-only-validation-bypass-bypass-ctf-2025)
- [De Bruijn Sequence for Substring Coverage (BearCatCTF 2026)](#de-bruijn-sequence-for-substring-coverage-bearcatctf-2026)
- [Brainfuck Interpreter Instrumentation (BearCatCTF 2026)](#brainfuck-interpreter-instrumentation-bearcatctf-2026)
- [WASM Linear Memory Manipulation (BearCatCTF 2026)](#wasm-linear-memory-manipulation-bearcatctf-2026)
- [References](#references)

---

## Cookie Checkpoint Game Brute-Forcing (BYPASS CTF 2025)

**Pattern (Signal from the Deck):** Server-side game where selecting tiles increases score. Incorrect choice resets the game. Score tracked via session cookies.

**Technique:** Save cookies before each guess, restore on failure to avoid resetting progress.

```python
import requests

URL = "https://target.example.com"

def solve():
    s = requests.Session()
    s.post(f"{URL}/api/new")

    while True:
        data = s.get(f"{URL}/api/signal").json()
        if data.get('done'):
            break

        checkpoint = s.cookies.get_dict()

        for tile_id in range(1, 10):
            r = s.post(f"{URL}/api/click", json={'clicked': tile_id})
            res = r.json()

            if res.get('correct'):
                if res.get('done'):
                    print(f"FLAG: {res.get('flag')}")
                    return
                break
            else:
                s.cookies.clear()
                s.cookies.update(checkpoint)
```

**Key insight:** Session cookies act as save states. Preserving and restoring cookies on failure enables deterministic brute-forcing without game reset penalties.

---

## Flask Session Cookie Game State Leakage (BYPASS CTF 2025)

**Pattern (Hungry, Not Stupid):** Flask game stores correct answers in signed session cookies. Use `flask-unsign -d` to decode the cookie and reveal server-side game state without playing.

```bash
# Decode Flask session cookie (no secret needed for reading)
flask-unsign -d -c '<cookie_value>'
```

**Example decoded state:**
```json
{
  "all_food_pos": [{"x": 16, "y": 12}, {"x": 16, "y": 28}, {"x": 9, "y": 24}],
  "correct_food_pos": {"x": 16, "y": 28},
  "level": 0
}
```

**Key insight:** Flask session cookies are signed but not encrypted by default. `flask-unsign -d` decodes them without the secret key, exposing server-side game state including correct answers.

**Detection:** Base64-looking session cookies with periods (`.`) separating segments. Flask uses `itsdangerous` signing format.

---

## WebSocket Game Manipulation + Cryptic Hint Decoding (BYPASS CTF 2025)

**Pattern (Maze of the Unseen):** Browser-based maze game with invisible walls. Checkpoints verified server-side via WebSocket. Cryptic hint encodes target coordinates.

**Technique:**
1. Open browser console, inspect WebSocket messages and `player` object
2. Decode cryptic hints (e.g., "mosquito were not available" → MQTT → port 1883)
3. Teleport directly to target coordinates via console

```javascript
function teleport(x, y) {
    player.x = x;
    player.y = y;
    verifyProgress(Math.round(player.x), Math.round(player.y));
    console.log(`Teleported to x:${player.x}, y:${player.y}`);
}

// "mosquito" → MQTT (port 1883), "not available" → 404
teleport(1883, 404);
```

**Common cryptic hint mappings:**
- "mosquito" → MQTT (Mosquitto broker, port 1883)
- "not found" / "not available" → HTTP 404
- Port numbers, protocol defaults, or ASCII values as coordinates

**Key insight:** Browser-based games expose their state in the JS console. Modify `player.x`/`player.y` or equivalent properties directly, then call the progress verification function.

---

## Server Time-Only Validation Bypass (BYPASS CTF 2025)

**Pattern (Level Devil):** Side-scrolling game requiring traversal of a map. Server validates that enough time has elapsed (map_length / speed) but doesn't verify actual movement.

```python
import requests
import time

TARGET = "https://target.example.com"

s = requests.Session()
r = s.post(f"{TARGET}/api/start")
session_id = r.json().get('session_id')

# Wait for required traversal time (e.g., 4800px / 240px/s = 20s + margin)
time.sleep(25)

s.post(f"{TARGET}/api/collect_flag", json={'session_id': session_id})
r = s.post(f"{TARGET}/api/win", json={'session_id': session_id})
print(r.json().get('flag'))
```

**Key insight:** When servers validate only elapsed time (not player position, inputs, or movement), start a session, sleep for the required duration, then submit the win request. Always check if the game API has start/win endpoints that can be called directly.

---

## De Bruijn Sequence for Substring Coverage (BearCatCTF 2026)

**Pattern (Brown's Revenge):** Server generates random n-bit binary code each round. Input must contain the code as a substring. Pass 20+ rounds with a single fixed input under a character limit.

```python
def de_bruijn(k, n):
    """Generate de Bruijn sequence B(k, n): cyclic sequence containing
    every k-ary string of length n exactly once as a substring."""
    a = [0] * k * n
    sequence = []
    def db(t, p):
        if t > n:
            if n % p == 0:
                sequence.extend(a[1:p+1])
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                db(t + 1, t)
    db(1, 1)
    return sequence

# For 12-bit binary codes: B(2, 12) has length 4096
seq = ''.join(map(str, de_bruijn(2, 12)))
payload = seq + seq[:11]  # Linearize: 4096 + 11 = 4107 chars
# Every possible 12-bit code appears as a substring
```

**Key insight:** De Bruijn sequence B(k, n) contains all k^n possible n-length strings over alphabet k as substrings, with cyclic length k^n. To linearize (non-cyclic), append the first n-1 characters. Total length = k^n + n - 1. Send the same string every round — it contains every possible code.

**Detection:** Must find arbitrary n-bit pattern as substring of limited-length input. Character budget matches de Bruijn length (k^n + n - 1).

---

## Brainfuck Interpreter Instrumentation (BearCatCTF 2026)

**Pattern (Ghost Ship):** Large Brainfuck program (10K+ instructions) validates a flag character-by-character. Full reverse engineering is impractical.

**Per-character brute-force via instrumentation:**
1. Instrument a Brainfuck interpreter to track tape cell values
2. Identify a "wrong count" cell that increments per incorrect character
3. For each position, try all printable ASCII — pick the character that doesn't increment the wrong counter

```python
def run_bf_instrumented(code, input_bytes, max_steps=500000):
    tape = [0] * 30000
    dp, ip, inp_idx = 0, 0, 0
    for _ in range(max_steps):
        if ip >= len(code): break
        c = code[ip]
        if c == '+': tape[dp] = (tape[dp] + 1) % 256
        elif c == '-': tape[dp] = (tape[dp] - 1) % 256
        elif c == '>': dp += 1
        elif c == '<': dp -= 1
        elif c == '.': pass  # output
        elif c == ',':
            tape[dp] = input_bytes[inp_idx] if inp_idx < len(input_bytes) else 0
            inp_idx += 1
        elif c == '[' and tape[dp] == 0:
            # skip to matching ]
            ...
        elif c == ']' and tape[dp] != 0:
            # jump back to matching [
            ...
        ip += 1
    return tape

# Brute-force: ~40 positions × 95 chars = 3800 runs
flag = []
for pos in range(40):
    for c in range(32, 127):
        candidate = flag + [c] + [ord('A')] * (39 - pos)
        tape = run_bf_instrumented(code, candidate)
        if tape[WRONG_COUNT_CELL] == 0:  # No errors up to this position
            flag.append(c)
            break
```

**Key insight:** Brainfuck programs that validate input character-by-character can be brute-forced without understanding the program logic. Instrument the interpreter to observe tape state, find the cell that tracks validation progress, and optimize per-character search. ~3800 runs completes in minutes.

---

## WASM Linear Memory Manipulation (BearCatCTF 2026)

**Pattern (Dubious Doubloon):** Browser game compiled to WebAssembly with win conditions requiring luck (e.g., 15 consecutive coin flips). WASM linear memory is flat and unprotected.

**Direct memory patching in Node.js:**
```javascript
const { readFileSync } = require('fs');
const wasmBuffer = readFileSync('game.wasm');
const { instance } = await WebAssembly.instantiate(wasmBuffer, imports);
const mem = new DataView(instance.exports.memory.buffer);

// Patch game variables at known offsets
mem.setInt32(0x102918, 14, true);   // streak counter = 14 (need 15)
mem.setInt32(0x102898, 100, true);  // win chance = 100%

// One more flip → guaranteed win → flag decoded
const result = instance.exports.flipCoin();
```

**Key insight:** Unlike WAT patching (modifying the binary), memory manipulation patches runtime state after loading. All WASM variables live in flat linear memory at fixed offsets. Use `wasm-objdump -x game.wasm` or search for known constants to find variable offsets. No need to understand the full game logic — just set the state to "about to win".

**Detection:** WASM game requiring statistically impossible sequences (streaks, perfect scores). Game logic is in `.wasm` file loadable in Node.js.

---

## References
- BYPASS CTF 2025 "Signal from the Deck": Cookie checkpoint game brute-forcing
- BYPASS CTF 2025 "Hungry, Not Stupid": Flask cookie game state leakage
- BYPASS CTF 2025 "Maze of the Unseen": WebSocket teleportation + cryptic hints
- BYPASS CTF 2025 "Level Devil": Server time-only validation bypass
- BearCatCTF 2026 "Brown's Revenge": De Bruijn sequence substring coverage
- BearCatCTF 2026 "Ghost Ship": Brainfuck instrumentation brute-force
- BearCatCTF 2026 "Dubious Doubloon": WASM linear memory state patching

---

See also: [games-and-vms.md](games-and-vms.md) for WASM patching, Roblox reversing, PyInstaller, Z3, K8s RBAC, floating-point exploitation, custom assembly sandbox escape, and multi-phase crypto games.

## 时效性与失效分层

- **分层口径**：L1 规范/算法层（De Bruijn 构造、Brainfuck 语义、WASM 线性内存模型）｜L2 实现/库层（flask-unsign 与 itsdangerous、WABT 工具版本、Node 运行时）｜L3 工具/环境层（浏览器 DevTools 能否挂上全局对象、WebSocket 帧格式、靶机限速）｜L4 题型/出题层（游戏逻辑放在前端还是服务端）；越靠数学越稳，越靠浏览器/框架版本越容易被一次升级带走。
- **L1｜De Bruijn 序列覆盖**：仍然成立。k 进制 n 阶序列长度 k^n、每个 n-gram 恰好出现一次，这条性质与实现无关；BearCatCTF 2026 那种"最短串覆盖所有密码组合"的题仍按 `de Bruijn(k, n)` 生成，判据是长度等于 k^n 且去重后 n-gram 数相同。
- **L1｜Brainfuck 解释器插桩**：仍然成立。BF 只有八个指令、磁带单元按惯例是 8 bit，插桩记录 `>`/`<` 的移动轨迹与输出不依赖具体解释器；用 angr 做符号执行在循环多的程序上会状态爆炸，手写插桩反而更快。
- **L1｜WASM 线性内存平坦**：仍然成立。WASM 规范没变，`new Uint8Array(instance.exports.memory.buffer)` 拿到的仍是同一块平坦地址空间，Node 22（2024-04 起的 LTS）与浏览器都能直接改；这类"改内存让状态变成必胜"的路径不依赖游戏逻辑本身。
- **L2｜flask-unsign 与 Flask 3.x**：条件可用。工具最后版本是 0.6（2021），在 Flask 3.0（2023-09）与 3.1（2024-11）上 `-d` 解签名 cookie 仍可用，因为默认还是 HMAC-SHA1 加 itsdangerous 的 `URLSafeTimedSerializer`；但 `--unsign` 爆破模式对新版 itsdangerous 的参数变化敏感，爆破建议直接用 Python 调 itsdangerous。
- **L2｜Flask session 只签名不加密**：仍然成立。默认 `salt='cookie-session'`、序列化用 TaggedJSON，所以 `flask-unsign -d` 不需要密钥就能读到 `correct_food_pos` 之类服务端状态；Flask 3.x 没有改成加密 cookie，判据仍是 cookie 呈三段点分隔的 base64。
- **L3｜DevTools 直接改全局对象**：条件可用。游戏把 `player` 挂在 window 上时 `player.x = 1883` 立刻生效，正文的 teleport 就是这条；改用 ES module 或 IIFE 包起来后全局不可达，要在 Sources 里下断点改局部变量，或 hook WebSocket 的 `onmessage` 再改帧。
- **L3｜WebSocket 帧检查**：仍然成立。RFC 6455 未变，DevTools 的 Network → WS → Messages 仍能逐帧看；但很多题目用 socket.io，帧是 `42["event",{...}]` 的 JSON 包裹，要先剥掉前缀再改坐标，直接改裸 JSON 会被服务端丢掉。
- **L3｜WASM 工具链**：窗口收窄。`wasm-objdump` 属 WABT（1.0.34 与 1.0.36，2023–2024），`-x` 看导出表与内存段仍是最快入口；Node 22 上多数 `--experimental-wasm-*` 标志已默认开启，老脚本里再传这些 flag 可能直接报 unknown option。
- **L4｜题型**：仍然成立。2025–2026 的 BYPASS CTF 与 BearCatCTF 把游戏状态搬进 WebSocket 加 WASM，纯改 `localStorage` 已经不够；cookie 存盘/回滚这类爆破依赖服务端不做限速，公开靶机一旦加频控就得改用"一次性拿全部 cookie 再离线回放"。
- **验证**：`node -e "console.log(process.versions.node)"` 确认 Node 版本，`flask-unsign --version` 确认工具在，`wasm-objdump --version` 确认 WABT 可用，再在浏览器里对目标页开一次 DevTools 看 WS 帧与 Sources 里能否读到游戏对象，四项决定本文的哪条路径还走得通。

