# CTF Agents Team

A unified CTF challenge-solving orchestration system for [Claude Code](https://docs.anthropic.com/en/docs/claude-code). Provides reconnaissance, classification, specialist dispatch, flag verification, and detailed writeup generation — all driven by a single slash command.

## Features

- **7-Phase Workflow**: Session Recovery → Competition Intake → Challenge Triage → Environment Check → Solve → Verification → Writeup
- **7 Specialist Agents**: Pwn, Web, Reverse, Mobile, Crypto, Misc, Forensics — each with technique cheatsheets and copy-paste templates
- **1378 Deep Knowledge Files**: 栈/堆/内核/QEMU/V8/eBPF pwn、2.42 heap/FSOP、kernel cross-cache、Segment Heap/IoT/CET、C++/VM/竞态/解析器、.NET/Python/JVM/Go/Rust/WASM/Android 脱壳/Lua/Mach-O/UEFI/小程序/protobuf/microcode 逆向、XSS/LFI/Java/Node/GraphQL/ViewState/Rails/Next.js/WebSocket/CI-CD/FastCGI/内存马/缓存欺骗、DH/签名/流密码/格/后量子/ZKP/配对/纠错码/混沌图像/ASN.1/Schnorr/Paillier、iOS XNU/PAC/MTE/RPC/SGX、Swift/Kotlin/iOS dyld/VMP/Triton、WebAuthn/OIDC/HTTP3、后量子签名/白盒/SM9/PAKE/X3DH、SCADA/汽车 CAN/BLE/RFID/GPS、OSINT/邮件/浏览器取证/恶意样本/量子/磁盘取证/Git/数据库/条码/音视频、io_uring/WASM/Zend UAF、PostScript/Delphi/CRX、MQTT/HPP/子域接管、FPE/门限签名/IBE、POCSAG/ADS-B、容器镜像/SIP、CLFS/Binder/nftables/MBR/core_pattern、着色器/UEFI capsule/EVM/JS 字节码/JavaCard、CSP/mXSS/Cookie tossing/COOP-COEP/设备授权、ASCON/Circom/BIP39/Gröbner/ZK 哈希、Wi-Fi/Zigbee-LoRa/序列化/Git 子模块-LFS/PKI 证书、ELF 手工构造/页表漫游/盲打 fmtstr/LKM ioctl、NES/GB/WASM/Fortran-COBOL/结构体布局恢复、WebRTC-SDP/Nacos/客户端路径遍历/Struts2/Angular CSTI、VDF/环签名/混淆电路/DPA-CPA/STARK-FRI、区块链取证/LLM 提示注入/EVTX/ONVIF 摄像头/log2timeline、SQLite/PG/MSSQL 注入、gopher SSRF、XXE/SAML-XSW/JWT-jku、CSS 注入外带、缓存投毒/CORS/CRLF/LFI 链/CSRF/XS-Leak/Host 头注入、Actuator/Tomcat/Jenkins/Fastjson/Log4Shell、Shiro/WebLogic/OA/上传/Zip Slip、WordPress/Laravel/IIS/走私/邮件伪造、PE/ELF/DWARF/PDB/RISC-V、MIPS/ARM/Thumb/AArch64/AVR/STM32、ESP32/8051/Godot/Ren'Py/RPG Maker、Frida/x64dbg/Unicorn/Z3/OLLVM、.NET/Go/Rust/UPX/恶意 PE、固件提取/驱动 IOCTL/DEX/ELF 构造器/rr、SQLi-WAF/二次注入/OOB、Redis/ES/Docker/K8s 未授权、JNDI/CC 链、Ghostcat/Solr/Druid、会话固定/2FA/IDOR、JSONP/URL 解析/Unicode、Profiler/Joomla/Drupal/php-cgi/Spring4Shell/OFBiz、.git/.svn 泄露、SourceMap/Swagger/phpinfo、Citrix/Forti/Pulse/Exchange/Zabbix/Grafana、SpringBoot Actuator/env 注入/heapdump 取证/logfile 写 shell、EndpointRequest 绕过与 2024-2026 CVE、Config Server/Eureka/Function/Data Flow/Bus/Feign、WebMvc.fn 穿越/Security 路径绕过/OAuth2/JWT/Thymeleaf 注入/Multipart/OXM-XXE、H2/JDBC URL/devtools/Boot Admin/STOMP/Batch、Boot3-Jakarta/WebFlux/GraphQL/Kafka-Rabbit/Jasypt、FastAPI-Starlette/Django-Orm-Admin/DRF/Flask 应用面/ThinkPHP/CodeIgniter-Yii-Slim/ASP.NET Core/Nuxt-Remix-SvelteKit/vm2、Spring Data Repository 注入/Forwarded 重定向/RememberMe/Tomcat PUT 分块上传/Quarkus-Micronaut、ZooKeeper-Dubbo/gRPC-Reflection/过滤器绕过/RMI-JMX/ActiveMQ-Artemis、单包竞态/客户端去同步/H2 流层/TLS-mTLS-SNI/CDN 源站、WAF 指纹绕过/JSON 解析混淆/ReDoS/SSE 注入/XSLT、Jupyter-Ray-Gradio/Airflow-Superset-Metabase/GitLab-Gitea/Confluence-Jira/MOVEit-Ivanti、F5 BIG-IP/vCenter-ESXi/Prometheus-Consul-Etcd/Harbor-Nexus/RabbitMQ-Kafka-Connect、Istio-Envoy/浏览器 Bot XSS 链/安全边界/CDP-Electron/Kerberos-NTLM、Padding Oracle/哈希长度扩展/业务逻辑/验证码/前端加密逆向、上下文排序注入/MySQL 花式技巧/Oracle-DB2/MongoDB 深挖/写文件 RCE、pipe_buffer-Dirty Pipe/WoW64-Heaven's Gate/CPython 对象劫持/多线程 TLS-arena/GPU 驱动、BEAM/OPcache/JavaAgent-JVMTI/内核反作弊/SIMD 向量化、SS7-Diameter-GTP/EMV 银行卡/DMA 植入/Secure Boot 信任链/对象存储取证、RSC-Server Actions/Service Worker 劫持/MCP 服务器/浏览器扩展/WebTransport-QUIC、SIDH 同源/多元 Coppersmith/UOV/Nova folding/MILP 差分、GLIBC tunables/SLUB 硬化/CET-影子栈/ARM64-PAC-MTE/Rowhammer/内核 TCP 栈/TLS-OpenSSL/媒体编解码/UEFI-DXE/Cortex-M/Chrome 沙箱 IPC/JVM-Ruby-MRI/.NET-Rust-Go 运行时/容器逃逸/AI 模型 RCE/D-Bus、BEAM/OPcache/JavaAgent-JVMTI/内核反作弊/SIMD 向量化、SS7-EMV/DMA 植入/Secure Boot/对象存储取证、RSC/Service Worker/MCP/浏览器扩展/WebTransport、3DS-PS 固件/主机 ROM/SWF-DRM/OAT-VDEX/Mach-O kext/TrustZone/eBPF/CUDA-ML weights/Pak-VPK/PowerBuilder/EBCDIC-COMP-3/LuaJIT-CLR-SpiderMonkey-WebKit/C++ 异常-ObjC runtime/P-Code/游戏修改器/Solana-Move/Qt-QML/Tauri-Hermes/固件 OTA/PLC-CODESYS/ARINC-429-CCSDS/FPGA bitstream 、编译器指纹/调用约定/字符串解密/常量表/自校验 CRC/多层编码/FLIRT/junk code/反编译修复/gdb-python/lldb/rizin、PowerPC-SPARC/s390x/MSP430-PIC/68000/Z80/GameCube-NDS-3DS、UBIFS/SoC bootrom/BMC-IPMI/路由器/TEE-OPTEE/车机/摄像头/BLE/SDR/智能电视/PLC 梯形图、APK 签名/iOS 重签名/AAB 拆分/游戏资源与存档/Mach-O 代码签名/公证、字体/OOXML/私有协议/授权码/哈希识别/内嵌库/Node addon/PHP 扩展、dump 修复/hook-detour/模拟脱壳/YARA-capa/DBI-DynamoRIO/Android native SO/重定位修复、scudo/内核 dirty pagetable-AF_PACKET/epoll-vmalloc/kprobe-ftrace/netlink-route/vhost-vdpa/LSM-USB gadget-TTY-ldisc/process_vm-pipe-vmsplice/THP-zram/POSIX mq/FUSE、Windows BYOVD-CFG-SEH-令牌窃取/option ROM-PXE-ACPI/TDX 机密计算/V8 heap sandbox/QuickJS/gconv-iovec-ptrace/LD_AUDIT-FSOP wide vtable、二进制差分/Frida Stalker/map 文件/valgrind/gdb stub/eMMC-NAND/OpenWrt-coreboot/类型恢复/device tree-docker layer、PSVita-DOS MZ-Dreamcast-Saturn/GameMaker-Squirrel/Xamarin-Mono/Box64-FEX/initramfs-cpio/movfuscator-nanomites/Tigress-opaque predicate/entropy-Wine-Proton/反虚拟机/go buildinfo-build-id、HarmonyOS ArkTS/UE Blueprint/Magisk boot/JNI native/trace diff/Tizen-KaiOS、H2C 走私/JumpServer-Weaver OA/打印机 IPP/SIEM-低代码/对象存储 presign/Firebase-Supabase/CAS-Roundcube/SkyWalking/window.name/Cognito-OpenResty/JSF-ColdFusion/Domino-Openfire/Squid-ESI/payment webhook/LLM tool abuse/模型服务、XFRM-IPsec/CAN-BCM/BLE-HCI/SCTP-TIPC/NFS/SCSI-sg/V4L2-ALSA/fanotify-futex/net_sched/usermodehelper、命名管道-DCOM-MSI/IOKit/FreeBSD 内核/setjmp-FORTIFY/resolver/MDA/字体-PDF-libarchive-Expat-llhttp-SQLite、Perl-Tcl-AWK/timerfd-signalfd-eventfd、CEF-GTK-LÖVE2D-MonoGame-SCUMM/BACnet-EC-无人机/3D 打印机-NAS/VBIOS-SSD/QMK/R、minidump-内存取证-内核 rootkit、HTA-WSF-Java applet-Shockwave/Silverlight-AIR-Flex/LNK/Ada、NTFS-MFT/UsrClass/EXT4 journal/Btrfs-ZFS-APFS/RAID-LVM/E01-VHDX/LUKS/内存镜像/Win-Dump、Android bugreport/iOS sysdiagnose/容器 overlay/k8s-云审计/TLS 解密-SMB Kerberos/文件雕复、Android manifest-Intent-deeplink-Provider-Keystore 固定/native hook/task 劫持/无障碍/备份/WebView/iOS scheme-keychain-jailbreak-Frida-XPC-IPA、HNP-ECDSA/GCM 伪造/AEAD 误用/ML-KEM-ML-DSA/PLONK-Halo2/Bulletproofs/Sumcheck-GKR/承诺/OT-VRF/时间锁/McEliece-NTRU-RLWE/SM4-Enigma-Hill-OTP/Keccak/RSA-OAEP/双变量 Coppersmith/p-adic/singular/MOV/小群子群/BLS/KZG/Fiat-Shamir/Sigma/DKG-VSS/TFHE-CKKS、journald/shell history/unifiedlog/Volatility3/SleuthKit/YARA-capa/Sigma/MITRE/S7comm/AIS/WASM-Lua-Java-Node 沙箱/Z3/PPC/棋牌/扑克/DNA/jsfuck/emoji/表格/SQLite-WAL/DNSSEC/TOTP/NTP/赔率/控制系统/MIDI/零宽、house-of-classic/fork 爆破/static-PIE ret2syscall/uClibc heap/largebin/one-gadget/ARM64-MIPS ROP/shared_ptr UAF/Lua C API/regreSSHion/Samba/runc/cgroup v2/polkit/sudo/DirtyCred/overlayfs/userfaultfd/skbuff/AppContainer/Pool Party/iOS 沙箱/GPU/KVM/Firefox IPC/Hermes JIT/Node addon/macOS kext/TLS DTV、Postgres COPY PROGRAM/Oracle PL-SQL/MSSQL CLR/Painless/upload_progress/Adminer/Kibana/Jenkins/GitHub Actions/GitLab Runner/Lambda/Workers/Vercel/无头浏览器/Magento/CakePHP/Zimbra/Nextcloud/Trusted Types/WebDAV-ViewState/ysoserial/Envoy/Traefik/HAProxy/Deno-Bun/ImageMagick/Django session/JDWP、angr/Nuitka/PyInstaller/GraalVM/NativeAOT/IL2CPP/Cocos/Wails/Rust async/coroutine/Kotlin Native/plugin-cshared/universal/ipa/hap/MSI/ClickOnce/NSIS/Inno/VSCode-JetBrains 插件/Blender/UDS-SOMEIP-DDS-OPC UA/UE asset/Zephyr/VxWorks/LLVM IR、免杀/AMSI-ETW-unhooking-间接系统调用/调用栈伪造-sleep 混淆/注入族-DLL 侧加载-COM 劫持/LOLBins/BYOVD/PPID 伪造/PE 静态改造/MOTW/沙箱指纹/LD_PRELOAD-eBPF、webshell 静态规避/编码-解析差异/WAF 语义-JA4 指纹、syscall-only/加密 loader/回调执行 shellcode、Authenticode 滥用/crypter 工程/.NET 混淆/macOS codesign 、免杀工程/Windows 执行原语（NtCreateUserProcess-节映射-ALPC-RPC 注入-AppInit-IFEO-事务镂空-纤程-线程上下文 ROP）/内存规避（UUID-MAC-IPv6 shellcode-Donut-sRDI-COFF-栈加密-幻影 DLL-模块重载）/反沙箱（WMI-显示-设备栈-用户画像-域加入-地域键控）/签名驱动（BYOI-EDR 降级-PPL-SSDT-IDT-HVCI-PatchGuard）/C2（CDN-Domain Fronting-Malleable-DoH-DNS 隧道-SaaS-P2P-Dead Drop）/投递（HTML-SVG-OneNote-search-ms-library-ms-XLL-CHM-MSIX）/macOS-Linux（launchd-XPC-SIP-ptrace-userfaultfd-io_uring-K8s 审计）/运行时供应链（Rust-Go-Nim-Zig loader-CLR Hosting-Runspace-ASAR-云日志规避）、pwn 免杀（坏字符编码-自解码多态/双视图 section-module stomping-可执行堆-线程池/调用栈伪造-unwind 篡改/ETW-TI-硬件断点-XFG-ACG/PE-sieve-Moneta-YARA 对抗/sleep 混淆-threadless-PoolParty-Ghosting/memfd-fexecve-seccomp 白名单-ABI 绕过/ARM64 PAC-BTI-MIPS-RISC-V-MAP_JIT-WASM JIT）、forensics 反取证（DKOM-VAD-PEB/ETHREAD 断链-内存残片/Hollowing-Ghosting 残留-内存采集阻断/USN-$LogFile-时间戳-ADS-Prefetch-VSS-雕复-TRIM-HPA/DCO、EVTX 删改-ETW/ETW-TI-Sysmon 致盲-AMSI-PowerShell 日志-EDR-Freeze-WER PPL、journald-auditd-wtmp-history-ext4-eBPF/LKM、unified log-FSEvents-TCC-launchd-ES-移动端 sysdiagnose/TRIM-EXIF、JA3-ECH-DoH-QUIC-DNS 隧道-域前置-时间戳伪造-隐蔽信道-NetFlow 采样、CloudTrail-Firehose-GuardDuty-Azure/GCP-K8s 审计-Falco/IAM、SSD 固件-UEFI SPI-TPM-快照合并-hypervisor-DMA-供应链签名-勒索删备份-擦除工具痕迹）、web 免杀（opcache.preload-JSP 预编译-ASPX App_Code-执行原语替换-vendor 供应链伪装、Next.js 原型污染-Node 路由-ASP.NET Core DI-Java WebSocket-WebFlux-隐藏类-Tomcat 资源层内存马、Content-Encoding-Trailer-慢速分块-Cookie/Authorization 解析差异-Expect 100-continue-WAF 规则变异、自定义二进制-业务同构-WebSocket-SSE-合法托管-应用层信道、ClickFix-AiTM-SEO 投毒-QR 钓鱼-云文档-假更新站、LLM 检测-RASP-蜜罐-内存扫描-扫描器指纹、访问日志定向清理-WAF/CDN 盲区-框架日志-跨源时间线伪造）、misc 免杀（WDAC 关 EDR-KDP 数据型 DSE-回调 Routine 覆盖-签名信任链投毒-驱动枚举隐藏-Sysmon 句柄复制-ETW Autologger 降级-WSL2 vhdx 暂存、RtlCreateProcessReflection-AtomBombing-PROPagate-conhost-TextInputHost-UIAccess-AppExecutionAlias-NtUserSendInput、TaskCache 直写-ServiceDll-WMI 订阅-BITS-AppCertDlls-Userinit-BootExecute-Print Processor-COM+-Network Provider、PSS 快照读 LSASS-DPAPI/DPAPI-NG-Kerberos S4U-ADCS ESC-NTLM 中继-LSA Secrets-LSAISO-NGC、Publisher/Access/Visio/MHTML/.url/DDE/RTF objupdate/INCLUDEPICTURE/Office URI/.cpl、macOS osascript-hdiutil-XProtect-TCC AppleEvents-AEWP-SecurityAgentPlugins-DS 插件-Safari 扩展、iOS WebClip/MDM、LSM 摘链-BPF token-binfmt_misc-initramfs-ld.so.cache-Android hiddenapi/APK Signing Block/Play Integrity/Zygisk、SubmitSamplesConsent-PE 元数据污染-LLM 多态-云沙箱指纹-假 AV 注册-SmartScreen 信誉-多层遥测缺口） (~31.2MB)
- **Structured Tracking**: `wp.process` with Stage numbering, `flag.log` index, competition-level planning files
- **Planning Discipline**: 2-Action Rule, 3-Strike Protocol, 5-Question Reboot Test (from planning-with-files / Manus patterns)
- **Auto-Solve Quick Check**: robots.txt, .git leak, default credentials, known CVE — fast-path before deep analysis
- **CTFd Integration**: API-based challenge listing, attachment download, flag submission

## Installation

### As a project-level skill (recommended)

```bash
cd your-ctf-workspace
mkdir -p .skills
git clone https://github.com/YOUR_USERNAME/ctf-agents-team .skills/ctf-agents-team
```

### As a global skill (available in all projects)

```bash
mkdir -p ~/.claude/skills
git clone https://github.com/YOUR_USERNAME/ctf-agents-team ~/.claude/skills/ctf-agents-team
```

## Usage

In Claude Code, invoke with the slash command. Two primary modes are supported:

### Solo Mode — Solve all challenges in parallel

```
/ctf-agents-team BugKu
/ctf-agents-team BugKu/          # trailing slash OK
```

Scans the competition directory, discovers all challenges grouped by category (Web, Pwn, Re, Misc, ...), then launches one agent per category in parallel. Each category agent works through its challenges sequentially. Ideal for competitions where you want maximum throughput.

### Single-Challenge Mode — Focus on one challenge

```
/ctf-agents-team BugKu/Web/one things
```

Jumps directly into a specific challenge and runs the full solve pipeline (triage → environment check → solve → verify → writeup).

### Other invocations

```
# New challenge from description
/ctf-agents-team ISCC 新题 Web 叫 A bridge so far，地址 http://x.x.x.x:8080

# Resume previous session (no arguments)
/ctf-agents-team
```


> **Competition root**: The first path component of the input is the competition root (`ISCC` → `ISCC/`, `BugKu/pwn/above` → `BugKu/`). All competition-level files (`limit.md`, `task_plan.md`, `findings.md`, `progress.md`, `flag.log`) are written to this root directory.

### What happens

**Single-Challenge Mode:**
1. **Challenge Triage** — Identifies file types, searches experience library, classifies into one of 7 categories
2. **Environment Check** — Verifies required tools are available, installs missing pip packages
3. **Solve** — Loads the relevant specialist reference, applies techniques, tracks progress in `wp.process`
4. **Verification** — Confirms flag with confidence levels (guess → evidence → verified)
5. **Writeup** — Generates detailed `题目名称.md` with reproducible steps + standalone `exploit.py`

**Solo Mode:**
1. **Competition Intake** — Scans the competition directory, creates `task_plan.md`, `findings.md`, `progress.md`
2. **Solo Dispatch** — Groups challenges by category, prioritizes, launches parallel agents
3. **Parallel Solve** — Each category agent runs the full triage→solve→writeup pipeline per challenge
4. **Collection** — Lead agent collects all flags into `flag.log`, updates progress

### Directory structure created

```
ISCC/                           ← Competition root
├── limit.md                    ← Competition constraints (rate limits, timeouts)
├── task_plan.md                ← All challenges overview + progress
├── findings.md                 ← Cross-challenge discoveries
├── progress.md                 ← Session timeline
├── flag.log                    ← Verified flags index (Lead Agent only)
├── web/
│   └── Oracle's Whisper/
│       ├── (challenge files)
│       ├── wp.process          ← Stage-by-stage solving log
│       ├── flag.found          ← Flag intermediate file
│       └── Oracle's Whisper.md ← Final detailed writeup
├── pwn/
├── re/
├── mobile/
├── misc/
├── crypto/
└── forensics/
```

## Project Structure

```
ctf-agents-team/
├── SKILL.md                    ← Main orchestrator (auto-loaded by Claude Code)
├── references/                 ← Specialist technique cheatsheets
│   ├── pwn-agent.md            ← ROP, heap, fmt string, SROP, one_gadget, pwndbg
│   ├── web-agent.md            ← SQLi, SSTI, XXE, GraphQL, race condition, file upload
│   ├── reverse-agent.md        ← r2, Ghidra headless, angr, rizin, pycdc, UPX
│   ├── mobile-agent.md         ← APK, smali, Frida, Flutter/RN, root detection
│   ├── crypto-agent.md         ← RSA, AES, ECC, DSA nonce, padding oracle, LLL
│   ├── misc-agent.md           ← Stego, encodings, jails, PDF, Office, QR
│   ├── forensics-agent.md      ← PCAP, memory, disk, USB, registry, timeline
│   ├── orchestrator-playbook.md ← Dispatch rules, auto-solve patterns, CTFd integration
│   ├── environment-baseline.md  ← Tool requirements + installation guide
│   ├── classification-matrix.md ← Challenge classification signals
│   └── wp-format.md            ← wp.process + final WP format specification
├── knowledge/                  ← Deep technical references (1378 files, loaded on demand)
│   ├── index.json              ← Sole catalog: categories/topics/signals/load_when
│   ├── pwn-stack-rop.md        ← Stack overflow, ROP/ret2*, SROP, pivot, BROP
│   ├── pwn-heap-glibc.md       ← glibc heap, tcache, House of*, FSOP/IO_FILE
│   ├── pwn-format-string.md    ← Format string, arbitrary read/write
│   ├── pwn-seccomp-orw.md ← Shellcode, seccomp, ORW, self-modifying code
│   ├── pwn-arch-platform.md    ← AArch64, MIPS, RISC-V, PE, Go/Rust binaries
│   ├── kernel-pwn.md           ← LKM, UAF, tty_struct, BPF JIT
│   ├── pwn-cpp-vtable.md       ← C++ vtable, type confusion, UAF, SSO
│   ├── pwn-race-condition.md   ← TOCTOU, thread fd reuse, double fetch
│   ├── pwn-parser-pwn.md       ← File/protocol parsers, integer overflow, heap feng shui
│   ├── pwn-nonglibc-heap.md    ← musl mallocng, uclibc, jemalloc/tcmalloc, Go heap
│   ├── pwn-windows-userland.md ← PE, x64 ABI, LFH, SEH, CFG
│   ├── pwn-vm-jit.md           ← Bytecode VM, JIT, RWX, ISA recovery
│   ├── pwn-browser-v8.md       ← V8 JIT, type confusion, addrof/fakeobj, sandbox
│   ├── pwn-hypervisor-qemu.md  ← QEMU devices, MMIO/PCI, virtio, VM escape
│   ├── pwn-windows-kernel.md   ← Windows pool, IOCTL, token stealing, KASLR
│   ├── pwn-ebpf-verifier.md    ← eBPF verifier, BPF maps, ringbuf, kernel helpers
│   ├── pwn-side-channel.md     ← Blind pwn, cache/timing, BROP, crash oracle
│   ├── pwn-fuzzing-harness.md  ← AFL++/libFuzzer harness, corpus, crash triage
│   ├── pwn-io-file-fsop.md     ← FSOP, _IO_FILE, House of Apple 2, vtables
│   ├── pwn-glibc-heap-advanced.md ← tcache stashing, largebin, House of Botcake
│   ├── pwn-android-kernel.md   ← Android LKM, Binder UAF, msg_msg, modprobe_path
│   ├── pwn-browser-jsc.md      ← JSC NaN-boxing, addrof/fakeobj, DFG UAF
│   ├── pwn-tooling-debug.md    ← checksec, libc matching, pwndbg, qemu, seccomp
│   ├── pwn-glibc-242-heap-fsop.md ← 2.35–2.42 heap/FSOP, safe-linking, Apple 2, exit chain
│   ├── pwn-kernel-heap-cross-cache.md ← SLUB, msg_msg, pipe_buffer, cross-cache, Dirty Pagetable
│   ├── pwn-windows-segment-heap.md ← Segment Heap, VS/LFH, WinDbg, RtlAllocateHeap
│   ├── pwn-iot-firmware-emulation.md ← firmware extraction, QEMU MIPS/ARM, ret2libc, cmd injection
│   ├── pwn-cet-jop-cop.md      ← CET/IBT/shadow stack, JOP/COP, BROP, ret2dlresolve
│   ├── pwn-ios-xnu-kernel.md  ← XNU/Mach port UAF, IOKit, kernelcache, PAC/SPTM
│   ├── pwn-arm64-pac-mte.md   ← PAC signing gadgets, MTE tags, BTI, bypasses
│   ├── pwn-windows-rpc-alpc.md ← RPC/NDR interfaces, ALPC, named pipes, impersonation
│   ├── pwn-embedded-rtos-automotive.md ← FreeRTOS/Zephyr, CAN/UDS/ISO-TP, ECU
│   ├── pwn-sgx-trustzone.md   ← SGX ECALL/OCALL, attestation, TEE/TPM side channels
│   ├── pwn-io-uring.md        ← SQ/CQ ring layout, io_kiocb UAF, registered buffers
│   ├── pwn-wasm-runtime.md    ← wasm module format, LEB128, bounds-check bugs, CVE-2023-26489
│   ├── pwn-php-zend-uaf.md    ← zval masks, zend_string/Bucket forgery, unserialize UAF
│   ├── pwn-windows-clfs.md    ← CLFS logs/BLF, container context, pool overflow
│   ├── pwn-android-binder.md  ← Binder ioctl, binder_node/transaction UAF
│   ├── pwn-netfilter-nftables.md ← nftables sets/exprs, nft_do_chain UAF, chain heap
│   ├── pwn-x86-real-mode-mbr.md ← 16-bit MBR, int 10h/13h, GDT/protected mode
│   ├── pwn-coredump-exploitation.md ← core_pattern pipe injection, ELF NT_FILE/coredump
│   ├── pwn-elf-handcrafted.md        ← 手工构造 ELF64 header/Phdr, PT_LOAD 注入, entry patch
│   ├── pwn-shellcode-rolling-xor.md ← 编码器 + 解密 stub, 空字节消除, objdump 验证
│   ├── pwn-page-table-walker.md      ← CR3/PML4/PD/PT 位域, pagemap, Dirty Pagetable
│   ├── pwn-fmtstr-blind-write.md     ← %hhn 链, 偏移爆破, 无泄漏盲写
│   ├── pwn-lkm-ioctl-uaf.md          ← LKM ioctl UAF, msg_msg, modprobe_path
│   ├── pwn-partial-overwrite-aslr.md                   ← 部分覆盖与 ASLR 爆破
│   ├── pwn-heap-grooming-deep.md                       ← 堆风水与分配器行为
│   ├── pwn-vdso-sigreturn-orw.md                       ← vDSO 与 SROP/ORW 组合利用
│   ├── pwn-realworld-cve-repro.md                      ← 真实 CVE 复现与内核提权链
│   ├── pwn-script-engine-forge.md                      ← JavaScript 引擎对象伪造与利用
│   ├── pwn-arm32-thumb-rop.md                          ← ARM32 / Thumb ROP 与 ret2dlresolve
│   ├── web-sqli.md             ← SQL injection, blind, stacked, WAF bypass
│   ├── web-ssti.md             ← SSTI: Jinja2, Twig, Freemarker, Smarty
│   ├── web-deserialization.md  ← PHP/Java/Python deserialization gadgets
│   ├── web-php-tricks.md       ← PHP weak comparison, variable overwrite, wrappers
│   ├── web-auth-jwt.md         ← JWT/OAuth/SSO, kid/jku injection, key confusion
│   ├── web-server-side-injection.md ← SSRF, XXE, request smuggling, template injection
│   ├── web-client-side-xss.md  ← XSS, CSP bypass, DOM clobbering, prototype pollution
│   ├── web-file-inclusion-rce.md ← LFI/RFI, php://filter chain, log poisoning, phar
│   ├── web-java-spring.md      ← 表达式/反序列化选型, Spring4Shell, Shiro, log4j2, fastjson
│   ├── web-node-python-rce.md  ← Prototype pollution, EJS/Pug, Flask session, pickle
│   ├── web-single-packet-race.md ← 单包竞态, last-byte sync, h2 单包并发
│   ├── web-cache-poisoning.md  ← 缓存键, 未键化 header, 缓存欺骗, Vary 缺失
│   ├── web-host-header-injection.md ← vhost, 绝对 URI, 链接投毒
│   ├── web-api-graphql.md      ← GraphQL 内省/字段恢复, alias 批量, APQ, graphql-ws
│   ├── web-dotnet.md           ← ASP.NET ViewState, machineKey, ysoserial.net
│   ├── web-ruby-rails.md       ← Rails secret_key_base, Marshal, ERB/Slim
│   ├── web-golang.md           ← Gin/Echo, text/template, GORM, gob, pprof
│   ├── web-cms.md              ← WordPress/Drupal/Joomla, plugin chains
│   ├── web-cloud-metadata.md   ← SSRF, IMDSv2, K8s SA token, cloud creds
│   ├── web-nextjs.md           ← Next.js middleware bypass, RSC, image SSRF
│   ├── web-file-upload.md      ← Upload bypass, .user.ini, .htaccess, PHAR, polyglot
│   ├── web-nosql-ldap-injection.md ← MongoDB $where/盲注, LDAP RFC 4515, XPath 谓词
│   ├── web-csrf.md             ← SameSite, token, Origin 校验, JSON CSRF
│   ├── web-xs-leak.md          ← 跨站侧信道, 逐字符读取, CORB/COEP
│   ├── web-http2-desync.md     ← H2→H1 desync, CRLF, CL/TE, h2c smuggling
│   ├── web-thinkphp.md         ← ThinkPHP 5.0/5.1/6.x RCE/SQLi 版本矩阵
│   ├── web-laravel.md          ← APP_KEY decrypt() gadget, Ignition, phpggc 链
│   ├── web-php-fileless-rce.md ← filter chain, pearcmd, CVE-2024-4577, upload_progress
│   ├── web-websocket.md        ← RFC 6455, CSWSH, socket.io, Upgrade smuggling
│   ├── web-cicd-supply-chain.md ← pull_request_target, pwn request, cache poisoning, OIDC
│   ├── web-php-fpm-fastcgi.md  ← FastCGI, CVE-2019-11043, session.upload_progress
│   ├── web-java-memory-shell.md ← Tomcat Filter/Servlet/Listener, Spring, Agent, Behinder
│   ├── web-cache-deception.md  ← cache key, path normalization, WCD/WCP
│   ├── web-webauthn-passkey.md ← WebAuthn/FIDO2 CBOR, RP ID/origin, passkey flaws
│   ├── web-oauth-oidc.md       ← OIDC id_token, PKCE/state, mix-up, redirect_uri
│   ├── web-clickjacking-postmessage.md ← frame-ancestors, UI redress, postMessage
│   ├── web-http3-quic.md       ← QUIC 0-RTT, HTTP/3 QPACK, Alt-Svc, desync
│   ├── web-nginx-apache-misconfig.md ← alias traversal, CVE-2021-41773, mod_proxy
│   ├── web-iot-mqtt-coap.md    ← MQTT fixed header, topic wildcards, CoAP options
│   ├── web-http-parameter-pollution.md ← HPP, parser differentials, auth bypass
│   ├── web-subdomain-takeover.md ← dangling CNAME, SaaS fingerprints, OAuth redirect
│   ├── web-csp-bypass-deep.md  ← nonce/hash, strict-dynamic, JSONP gadgets, report-uri
│   ├── web-mxss-sanitizer-bypass.md ← DOMPurify CVEs, parse→serialize round trip
│   ├── web-cookie-scope-tossing.md ← Domain/Path scope, __Host-, SameSite bypass
│   ├── web-browser-isolation-coop-coep.md ← COOP/COEP/CORP, SAB, XS-Leaks
│   ├── web-oauth-device-flow.md ← RFC 8628 device_code/user_code, consent phishing
│   ├── web-webrtc-sdp.md             ← SDP/ICE/TURN, DTLS 指纹, SDP 注入
│   ├── web-nacos-config.md           ← 默认 JWT 密钥, 配置导出, CVE-2021-29441/29442
│   ├── web-client-side-path-traversal.md ← URL 规范化差异, SW scope, Electron file://
│   ├── web-struts2-ognl.md           ← S2-045/061 OGNL, Content-Type payload, 回显/DNSLog
│   ├── web-csti-angular.md           ← AngularJS {{}}/$eval 沙箱, Vue template 编译
│   ├── web-sqlite-injection.md                  ← SQLite 注入, sqlite_master, ATTACH 写文件
│   ├── web-postgres-injection.md                ← PostgreSQL 注入, COPY PROGRAM, lo_import
│   ├── web-mssql-injection.md                   ← MSSQL 注入, xp_cmdshell, OPENROWSET
│   ├── web-ssrf-protocol-smuggling.md           ← SSRF 协议走私, gopher 打 Redis/MySQL/FastCGI
│   ├── web-ssrf-dns-rebinding.md                ← DNS rebinding 绕 SSRF, TTL/TOCTOU, 云元数据
│   ├── web-xxe-deep.md                          ← 盲 XXE/OOB, 参数实体, DTD 嵌套, 文档载体
│   ├── web-saml-xsw.md                          ← SAML 签名包裹 XSW1-8, 断言篡改
│   ├── web-jwt-advanced.md                      ← JWT jku/kid 注入, 算法混淆, JWKS 污染
│   ├── web-prototype-pollution-server.md        ← 服务端原型链污染, merge/qs, gadget 链
│   ├── web-dom-clobbering.md                    ← DOM clobbering, 命名表单覆盖全局, sanitizer 绕过
│   ├── web-css-injection-exfil.md               ← CSS 注入外带, 属性选择器逐字符, @import/:has
│   ├── web-cache-poisoning.md                   ← 缓存投毒, 未键化头, 参数 cloaking, fat GET
│   ├── web-cors-misconfig.md                    ← CORS 配置错误, Origin 反射/null/后缀正则
│   ├── web-crlf-injection.md                    ← CRLF 注入, 响应头拆分, Set-Cookie 注入
│   ├── web-lfi-filter-chain.md                  ← LFI 过滤器链, php://filter, pearcmd, 日志投毒
│   ├── web-spring-boot-actuator.md              ← Actuator 暴露, heapdump 凭据, jolokia RCE
│   ├── web-tomcat-manager.md                    ← Tomcat Manager, WAR 部署, AJP Ghostcat
│   ├── web-jenkins-rce.md                       ← Jenkins Groovy 控制台, CLI, 凭据窃取
│   ├── web-fastjson-jackson.md                  ← Fastjson autoType, Jackson 多态 gadget, JNDI
│   ├── web-log4shell.md                         ← Log4Shell 触发点枚举, LDAP 回连, 绕过
│   ├── web-shiro-deserialization.md             ← Shiro rememberMe 反序列化, 密钥爆破
│   ├── web-weblogic-t3.md                       ← WebLogic T3/IIOP 反序列化
│   ├── web-oa-seeyon.md                         ← 致远 OA 未授权/上传/反序列化
│   ├── web-file-upload-deep.md                  ← 文件上传深挖, 解析差异, .htaccess, 竞争
│   ├── web-zip-slip.md                          ← Zip Slip, 路径穿越写文件, 符号链接
│   ├── web-wordpress.md                         ← WordPress 插件/主题, xmlrpc, 用户枚举
│   ├── web-laravel.md                           ← Laravel APP_KEY 反序列化, debug, .env
│   ├── web-iis-misconfig.md                     ← IIS 短文件名, WebDAV, 解析差异
│   ├── web-request-smuggling-classic.md         ← HTTP 请求走私 CL.TE/TE.CL/TE.TE
│   ├── web-email-spoofing.md                    ← 邮件伪造 SPF/DKIM/DMARC, 头注入
│   ├── web-sqli-waf-bypass.md                         ← SQL 注入 WAF 绕过: 拆词/编码/chunked/tamper
│   ├── web-sqli-second-order.md                       ← 二次注入: 写入转义与读取拼接错配
│   ├── web-sqli-oob-exfil.md                          ← OOB 外带: UNC/xp_dirtree/UTL_HTTP/COPY PROGRAM
│   ├── web-orm-injection.md                           ← ORM 注入: MyBatis ${}/Django extra/Sequelize
│   ├── web-ssti-jinja-sandbox.md                      ← Jinja2 沙箱逃逸: 属性链/子类/无回显
│   ├── web-ssti-twig-freemarker-sandbox.md            ← Twig/Freemarker 沙箱逃逸与 SSTI 链
│   ├── web-redis-unauthed.md                          ← Redis 未授权: 写文件/主从复制/计划任务
│   ├── web-elasticsearch-unauthed.md                  ← Elasticsearch 未授权: 脚本 RCE/快照
│   ├── web-docker-api-unauthed.md                     ← Docker API 未授权: 容器逃逸/挂载
│   ├── web-kubernetes-api-unauthed.md                 ← K8s API 未授权: 匿名/kubelet/SA token
│   ├── web-jolokia-mbean.md                           ← Jolokia MBean: createMBean 回显 RCE
│   ├── web-hadoop-yarn-unauthed.md                    ← Hadoop/YARN 未授权: WebHDFS/应用提交
│   ├── web-jndi-injection-deep.md                     ← JNDI 注入: RemoteReference/BeanFactory
│   ├── web-xstream-deserialization.md                 ← XStream 反序列化: 事件处理器链
│   ├── web-snakeyaml-deserialization.md               ← SnakeYAML 反序列化: 类实例化链
│   ├── web-hessian-deserialization.md                 ← Hessian 反序列化: 原生/Spring 协议
│   ├── web-java-gadget-chains.md                      ← Java 反序列化链 CC1-CC7/链选择
│   ├── web-spring-cloud-gateway.md                    ← Spring Cloud Gateway SpEL RCE
│   ├── web-tomcat-ajp-ghostcat.md                     ← Tomcat AJP Ghostcat 文件包含
│   ├── web-jboss-jmxinvoker.md                        ← JBoss JMXInvoker 反序列化
│   ├── web-solr-velocity-rce.md                       ← Solr Velocity/Log4j RCE
│   ├── web-apache-druid-rce.md                        ← Druid JavaScript RCE (CVE-2021-25646)
│   ├── web-flask-werkzeug-debug.md                    ← Flask/Werkzeug 调试台 PIN 与 RCE
│   ├── web-django-debug-config.md                     ← Django DEBUG/SECRET_KEY 利用
│   ├── web-session-fixation.md                        ← 会话固定与注销不失效
│   ├── web-password-reset-poisoning.md                ← 密码重置 Host 投毒/令牌爆破
│   ├── web-2fa-bypass.md                              ← 2FA 绕过: 响应篡改/暴力/备用码
│   ├── web-idor-mass-assignment.md                    ← IDOR 与批量赋值提权
│   ├── web-api-rate-limit-bypass.md                   ← 限流绕过: 头伪造/并发/分片
│   ├── web-open-redirect-chains.md                    ← 开放重定向链到 SSRF/OAuth 窃取
│   ├── web-jsonp-hijacking.md                         ← JSONP 劫持与回调注入
│   ├── web-http-method-override.md                    ← HTTP 方法覆盖/动词篡改
│   ├── web-url-parser-confusion.md                    ← URL 解析差异: WHATWG vs RFC
│   ├── web-unicode-normalization-bypass.md            ← Unicode 规范化/同形字绕过
│   ├── web-cookie-bombing.md                          ← Cookie 炸弹与头体积极限
│   ├── web-svg-pdf-xss.md                             ← SVG/PDF 文件 XSS 与 polyglot
│   ├── web-symfony-profiler.md                        ← Symfony Profiler 泄露到 RCE
│   ├── web-joomla-cve-chains.md                       ← Joomla CVE 链: 未授权/反序列化
│   ├── web-drupal-cve-chains.md                       ← Drupal CVE 链: Drupalgeddon/SQLi
│   ├── web-php-cgi-cve-2024-4577.md                   ← php-cgi Best-Fit 参数注入 RCE
│   ├── web-spring4shell.md                            ← Spring4Shell classLoader 写日志 shell
│   ├── web-ofbiz-rce.md                               ← Apache OFBiz 认证绕过/Groovy RCE
│   ├── web-git-exposure.md                            ← .git 泄露: 松散对象/packfile 还原
│   ├── web-svn-exposure.md                            ← .svn 泄露: pristine 还原/entries
│   ├── web-backup-files-exposure.md                   ← 备份与编辑器残留: .swp/~/.bak
│   ├── web-source-map-exposure.md                     ← Source Map 泄露还原前端源码
│   ├── web-swagger-openapi-exposure.md                ← Swagger/OpenAPI 未授权接口枚举
│   ├── web-phpinfo-disclosure.md                      ← phpinfo 信息泄露与 LFI 组合
│   ├── web-citrix-adc.md                              ← Citrix ADC: CVE-2019-19781/2023-4966
│   ├── web-fortinet-fortios.md                        ← FortiOS: CVE-2018-13379/2022-40684
│   ├── web-pulse-secure.md                            ← Pulse Secure/Ivanti: 文件读取与 RCE
│   ├── web-exchange-proxyshell.md                     ← Exchange ProxyLogon/ProxyShell
│   ├── web-zabbix-session-forgery.md                  ← Zabbix 会话伪造/SQL 注入
│   ├── web-grafana-lfi.md                             ← Grafana 插件路径遍历/LFI
│   ├── web-springboot-actuator-env-property-rce.md    ← /env+PropertySource 注入到 RCE
│   ├── web-springboot-actuator-heapdump-forensics.md  ← heapdump 离线取凭据/会话/JWT
│   ├── web-springboot-actuator-logfile-write.md       ← /logfile 穿越与 logback 注入写 shell
│   ├── web-springboot-actuator-mappings-recon.md      ← mappings/beans 端点测绘隐藏路由
│   ├── web-springboot-actuator-configprops-secrets.md ← configprops 凭据收割与 Jasypt 密文
│   ├── web-springboot-actuator-shutdown-sessions.md   ← shutdown/threaddump/sessions 的 DoS 与劫持
│   ├── web-springboot-actuator-security-bypass.md     ← EndpointRequest 匹配器绕过 CVE-2025-22235
│   ├── web-springboot-actuator-cve-2025-2026.md       ← 2024-2026 Spring CVE 速查与打法索引
│   ├── web-springboot-cloud-config-server.md          ← Config Server 目录穿越与后端 SSRF
│   ├── web-springboot-cloud-eureka.md                 ← Eureka 未授权注册与服务投毒
│   ├── web-springboot-cloud-function.md               ← Cloud Function SpEL CVE-2022-22963 深挖
│   ├── web-springboot-cloud-dataflow.md               ← Data Flow Skipper RCE CVE-2024-37084
│   ├── web-springboot-cloud-bus-amqp.md               ← Cloud Bus 消息注入触发批量 refresh
│   ├── web-springboot-openfeign-ssrf.md               ← Feign URL 注入与重定向 SSRF
│   ├── web-springboot-path-traversal-2024.md          ← 函数式 Web 框架路径穿越 CVE-2024-38816
│   ├── web-springboot-security-path-bypass.md         ← Spring Security 路径匹配绕过矩阵
│   ├── web-springboot-security-oauth2.md              ← OAuth2 授权码缺陷与 jku 注入
│   ├── web-springboot-jwt-resource-server.md          ← Resource Server JWT 校验缺陷
│   ├── web-springboot-thymeleaf-ssti.md               ← Thymeleaf 视图名注入到 SpEL RCE
│   ├── web-springboot-multipart-upload.md             ← Multipart 临时文件与解析差异
│   ├── web-springboot-oxm-xxe.md                      ← Spring OXM/JAXB XXE 与 Jackson XML
│   ├── web-springboot-h2-console-rce.md               ← H2 console JNDI 与 INIT=RUNSCRIPT
│   ├── web-springboot-jdbc-url-injection.md           ← JDBC URL 参数注入到反序列化
│   ├── web-springboot-devtools-restart.md             ← devtools 远程重启与 LiveReload
│   ├── web-springboot-admin-console.md                ← Spring Boot Admin 未授权与实例投毒
│   ├── web-springboot-stomp-websocket.md              ← STOMP/SockJS 端点未授权与订阅越权
│   ├── web-springboot-batch-quartz.md                 ← Batch jobParameters 与 Quartz 调度 RCE
│   ├── web-springboot3-jakarta-migration.md           ← Boot 3/Jakarta 迁移的安全差异
│   ├── web-springboot-webflux-netty.md                ← WebFlux/Netty 走私与 DoS
│   ├── web-springboot-graphql.md                      ← Spring GraphQL 内省与字段级鉴权
│   ├── web-springboot-kafka-rabbit-deser.md           ← Kafka/Rabbit 反序列化面
│   ├── web-springboot-jasypt-config.md                ← Jasypt 配置加密破解
│   ├── web-fastapi-starlette.md                       ← FastAPI 与 Starlette 攻击面
│   ├── web-django-orm-admin.md                        ← Django ORM 与 admin 注入面
│   ├── web-django-drf.md                              ← Django REST Framework 缺陷面
│   ├── web-flask-app-surface.md                       ← Flask 应用层攻击面
│   ├── web-python-deploy-proxy.md                     ← Python 部署层与代理路由绕过
│   ├── web-spring-data-repository-injection.md        ← Spring Data 查询层注入
│   ├── web-spring-url-forwarded-redirect.md           ← Spring URI 构造、转发头与错误页
│   ├── web-spring-security-rememberme-session.md      ← Spring Security 记住我与会话
│   ├── web-tomcat-put-partial-put.md                  ← Tomcat 写文件 RCE
│   ├── web-quarkus-micronaut.md                       ← Quarkus / Micronaut / Helidon 攻击面
│   ├── web-zookeeper-dubbo.md                         ← ZooKeeper 未授权与 Dubbo 服务面
│   ├── web-grpc-web-reflection.md                     ← gRPC 服务面与 gRPC-Web 反射
│   ├── web-servlet-container-filter-bypass.md         ← Servlet 容器路由与 Filter 绕过
│   ├── web-java-rmi-jmx-attack.md                     ← 裸 RMI 与 JMX 远程攻击面
│   ├── web-activemq-artemis.md                        ← ActiveMQ 与 Artemis 攻击面
│   ├── web-thinkphp.md                                ← ThinkPHP 5.0/5.1/6.x RCE 与 SQL 注入
│   ├── web-codeigniter-yii-slim.md                    ← CodeIgniter 4 / Yii2 / Slim 路由与注入
│   ├── web-aspnet-core.md                             ← ASP.NET Core 密钥环与配置泄露
│   ├── web-nuxt-remix-sveltekit.md                    ← Nuxt 3 / Remix / SvelteKit 服务端数据流
│   ├── web-node-vm2-sandbox-cve.md                    ← Node 沙箱逃逸
│   ├── web-single-packet-race.md                      ← 单包竞态（limit overrun）：last-byte sync 与 HTTP/2 …
│   ├── web-client-side-desync.md                      ← 客户端侧去同步：CL.0、TE.0 与 pause-based desync
│   ├── web-http2-stream-layer.md                      ← HTTP/2 流层与帧层攻击
│   ├── web-tls-mtls-sni.md                            ← TLS 终止层与信任边界
│   ├── web-cdn-origin-bypass.md                       ← CDN 源站发现与回源绕过
│   ├── web-waf-fingerprint-bypass.md                  ← 通用 WAF 指纹识别与跨注入类型绕过
│   ├── web-json-parser-confusion.md                   ← JSON 解析器差异与重复键/类型混淆
│   ├── web-redos-parser-dos.md                        ← 解析层 DoS（ReDoS / 边界解析 / 深度放大）
│   ├── web-sse-stream-injection.md                    ← 流式响应注入（SSE 事件伪造与 chunked 拆分）
│   ├── web-xslt-injection.md                          ← XSLT/XPath 注入（样式表 RCE 与盲注枚举）
│   ├── web-jupyter-ray-gradio.md                      ← Jupyter、Ray、Gradio 与 MLflow 等 AI 数据服务的未授权访问与…
│   ├── web-airflow-superset-metabase.md               ← Airflow、Superset 与 Metabase 数据编排与 BI 平台的认证伪造…
│   ├── web-gitlab-gitea-attack.md                     ← GitLab 与 Gitea 代码托管服务端的未授权面、账号接管与 RCE
│   ├── web-confluence-jira-atlassian.md               ← Confluence 与 Jira 全家桶的未授权 RCE、提权链与版本判定
│   ├── web-sharepoint-moveit-ivanti.md                ← SharePoint、MOVEit 与 Ivanti 网关的未授权链、反序列化与版本判定
│   ├── web-f5-bigip-networks.md                       ← F5 BIG-IP 与 NGINX Plus 设备面
│   ├── web-vcenter-vmware-esxi.md                     ← vCenter 与 ESXi 虚拟化面
│   ├── web-prometheus-consul-etcd-agent.md            ← Prometheus/Consul/etcd 运维面
│   ├── web-registry-harbor-nexus.md                   ← Harbor / Nexus / Registry v2 镜像仓库
│   ├── web-rabbitmq-kafka-connect.md                  ← RabbitMQ 与 Kafka Connect 管理面
│   ├── web-istio-envoy-mesh.md                        ← Istio/Envoy 数据面攻防
│   ├── web-browser-bot-xss-chain.md                   ← 浏览器 bot 攻击链
│   ├── web-browser-security-boundaries.md             ← 浏览器安全边界：地址空间、PNA/LNA、Trusted Types 与 sandbox…
│   ├── web-devtools-cdp-electron.md                   ← Chrome DevTools 协议与 Electron
│   ├── web-kerberos-ntlm-web.md                       ← Web 上的 Windows 认证
│   ├── web-padding-oracle.md                          ← Web 侧填充预言与 CBC 位翻转
│   ├── web-hash-length-extension.md                   ← Web 侧哈希长度扩展与 MAC 误用
│   ├── web-business-logic-abuse.md                    ← Web 业务逻辑漏洞滥用
│   ├── web-captcha-bypass.md                          ← 验证码绕过：前端校验、答案泄露、图片识别与滑块行为验证
│   ├── web-frontend-js-crypto-reverse.md              ← 前端加密与签名逆向
│   ├── web-sqli-context-orderby-limit.md              ← 注入上下文纵深：ORDER BY、LIMIT、GROUP BY 与 INSERT/UPD…
│   ├── web-mysql-specific-tricks.md                   ← MySQL 专有手法
│   ├── web-oracle-db2-injection.md                    ← Oracle 与 DB2 注入
│   ├── web-mongodb-injection-deep.md                  ← MongoDB 注入深入
│   ├── web-sql-writefile-rce.md                       ← SQL 注入到系统权限
│   ├── web-saas-servicenow-salesforce.md               ← ServiceNow / Salesforce 攻击面
│   ├── web-sap-netweaver.md                            ← SAP NetWeaver / ABAP 攻击面
│   ├── web-clickhouse-olap.md                          ← ClickHouse / OLAP 引擎攻击面
│   ├── web-scim-idp-keycloak.md                        ← SCIM 供应与 IdP
│   ├── web-serverless-edge.md                          ← Serverless 与边缘函数攻击面
│   ├── web-api-gateway-kong-apisix.md                  ← API 网关攻击面
│   ├── crypto-rsa.md           ← RSA: small e, common modulus, Wiener, Coppersmith
│   ├── crypto-block-ciphers.md ← AES/DES modes, ECB oracle, padding oracle, GCM
│   ├── crypto-ecc.md           ← ECC/ECDSA, invalid curve, nonce reuse
│   ├── crypto-prng.md          ← MT19937, LCG, PRNG state recovery
│   ├── crypto-classic-hash.md  ← Classical ciphers, hash length extension
│   ├── lattice-crypto.md       ← Lattice, LLL, Coppersmith, HNP
│   ├── crypto-dh-dlp.md        ← DH/DLP, Pohlig-Hellman, small subgroup, MOV
│   ├── crypto-signatures.md    ← RSA/DSA/ECDSA forgery, Bleichenbacher, CRT fault
│   ├── crypto-stream-ciphers.md ← Keystream reuse, LFSR/BM, RC4 bias, ChaCha20/CTR
│   ├── crypto-finite-fields.md ← CRT, quadratic residues, GF(2^n), GF(2) linear algebra
│   ├── crypto-secret-sharing-mpc.md ← Shamir, Paillier, commitments, MPC
│   ├── crypto-pq-advanced.md   ← LLL/BKZ, NTRU, LWE, Kyber, SIDH
│   ├── crypto-zkp.md           ← Circom/R1CS, Groth16/PLONK, under-constrained
│   ├── crypto-coding-theory.md ← RS/BCH/LDPC, McEliece, syndrome decoding
│   ├── crypto-pairing.md       ← Bilinear maps, BLS, rogue key, BN254
│   ├── crypto-fault-injection.md ← RSA-CRT Bellcore, AES DFA, timing/cache
│   ├── crypto-protocol-attacks.md ← TLS/SSH/WPA2/Kerberos, Bleichenbacher
│   ├── crypto-sage-toolbox.md  ← SageMath, LLL, small_roots, discrete_log
│   ├── crypto-symmetric-cryptanalysis.md ← ECB/CBC oracles, GCM nonce reuse, Square
│   ├── crypto-hash-collision.md ← MD5/SHA1 collisions, length extension, 0e
│   ├── crypto-cipher-identification.md ← IOC, Kasiski, classic/encoding identification
│   ├── crypto-elliptic-curve-advanced.md ← Smart attack, singular curves, MOV, HNP
│   ├── crypto-image-chaotic-encryption.md ← permutation-diffusion, Arnold/logistic, CPA
│   ├── crypto-asn1-der-parsing.md ← BER/DER, TLV ambiguity, BERserk, X.509
│   ├── crypto-custom-construction.md ← Feistel/ARX/SPN, differential/linear, Z3
│   ├── crypto-schnorr-eddsa.md ← Schnorr, nonce reuse/HNP, Ed25519, rogue key
│   ├── crypto-fhe-paillier-advanced.md ← Paillier, homomorphic oracles, BFV/CKKS noise
│   ├── crypto-pq-signatures.md ← Dilithium/Falcon/SPHINCS+, rejection sampling
│   ├── crypto-whitebox.md      ← CHOW/Xiao-Lai, BGE, DCA/DFA key extraction
│   ├── crypto-sm9-zuc.md       ← SM9 pairing/IBE, ZUC, SM2/3/4 interop
│   ├── crypto-pake-oprf.md     ← SPEKE/EKE/OPAQUE, DH/RSA-OPRF, dictionary
│   ├── crypto-signal-x3dh.md   ← X3DH prekeys, Double Ratchet, MITM
│   ├── crypto-format-preserving-encryption.md ← FF1/FF3 tweakable ciphers, radix attacks
│   ├── crypto-threshold-signatures.md ← Shamir/FROST, Lagrange forgery, nonce reuse
│   ├── crypto-ibe-abe.md       ← Boneh-Franklin IBE, CP-ABE policies, pairing attacks
│   ├── crypto-ascon-lightweight-aead.md ← 320-bit sponge, S-box/linear layer, variants
│   ├── crypto-zk-snark-circom.md ← R1CS, Groth16, under-constrained circuits
│   ├── crypto-hd-wallet-bip39.md ← BIP39/32/44, seed derivation, brute force
│   ├── crypto-groebner-resultant.md ← Gröbner bases, resultants, polynomial systems
│   ├── crypto-zk-friendly-hash.md ← Poseidon/Pedersen/Rescue/MiMC, preimage
│   ├── crypto-vdf.md                 ← 重复平方, Wesolowski/Pietrzak 证明与验证
│   ├── crypto-ring-signatures.md     ← LSAG/CLSAG key image, 可链接性, secp256k1
│   ├── crypto-garbled-circuits.md    ← Yao 混淆表, point-and-permute, free-XOR
│   ├── crypto-dpa-cpa-aes.md         ← HW/HD 功耗模型, SubBytes CPA, 掩码判据
│   ├── crypto-stark-fri.md           ← FRI 折叠, Merkle 承诺, 低度测试
│   ├── crypto-sat-preimage-hash.md                     ← SMT/SAT 约束求解破哈希原像
│   ├── crypto-integer-factorization.md                 ← 大整数分解工具链
│   ├── crypto-mac-forgery.md                           ← MAC 伪造族
│   ├── crypto-merkle-proof.md                          ← Merkle 树证明与验证器缺陷
│   ├── crypto-knapsack-subset.md                       ← 背包与子集和问题
│   ├── crypto-schwartz-zippel.md                       ← Schwartz–Zippel 引理与多项式恒等检测
│   ├── reverse-static-analysis.md ← IDA/Ghidra, decompilation, anti-disassembly
│   ├── reverse-dynamic-analysis.md ← gdb, Frida, Unicorn, tracing
│   ├── reverse-obfuscation-vm.md ← OLLVM, control-flow flattening, VM protect, unpacking
│   ├── reverse-crypto-formats.md ← Custom crypto, signature checks, file formats
│   ├── reverse-dotnet-unity.md ← CLR/IL, dnSpy, de4dot, ConfuserEx, IL2CPP
│   ├── reverse-python-bytecode.md ← .pyc/marshal, PyInstaller, Nuitka, pyarmor
│   ├── reverse-jvm-bytecode.md ← JAR/WAR, javap, CFR/jadx, ProGuard, JNI
│   ├── reverse-go-rust.md      ← Go pclntab, itab, Rust mangling, panic
│   ├── reverse-wasm-js.md      ← WASM, wabt, bytenode, obfuscator.io
│   ├── reverse-patching-keygen.md ← Patching, CRC repair, keygen, angr, z3
│   ├── reverse-macos-macho.md  ← Mach-O, dyld, Swift/ObjC runtime, arm64e
│   ├── reverse-lua-bytecode.md ← Lua/LuaJIT/Luau bytecode, luac, decompiler
│   ├── reverse-android-native.md ← JNI, .so, RegisterNatives, unidbg, Frida
│   ├── reverse-anti-analysis.md ← Anti-debug/VM/DBI, packers, bypasses
│   ├── reverse-binary-diffing.md ← BinDiff/Diaphora, patch diff, one-day
│   ├── reverse-electron-js.md  ← asar, Electron fuses, --inspect, V8
│   ├── reverse-game-engines.md ← Unity/IL2CPP, Unreal pak, Godot, Cocos
│   ├── reverse-ida-ghidra-automation.md ← IDAPython, idalib, Ghidra headless, PyGhidra
│   ├── reverse-dart-flutter.md ← Dart AOT, libapp.so, blutter, reFlutter
│   ├── reverse-cpp-templates.md ← Itanium mangling, vtables, std::string SSO
│   ├── reverse-android-packer-unpacking.md ← packers, FART/youpk/frida-dexdump, VMP
│   ├── reverse-wechat-miniprogram.md ← wxapkg, V1MMWX, WXML/JS restore, cloud
│   ├── reverse-uefi-bios-firmware.md ← FV/FFS, Secure Boot, SMM, OVMF
│   ├── reverse-protobuf-grpc.md ← protobuf wire format, blackboxprotobuf, gRPC
│   ├── reverse-decompiler-microcode.md ← Hex-Rays microcode, ctree, D810/gooMBA
│   ├── reverse-swift-kotlin.md ← Swift mangling/metadata, Kotlin bytecode/coroutines
│   ├── reverse-ios-macho-dyld.md ← IPA, dyld cache, chained fixups, entitlements
│   ├── reverse-binary-ninja-qiling.md ← BN API/MLIL, Qiling syscall emulation
│   ├── reverse-symbolic-triton-miasm.md ← Triton exprs, Miasm IR, Z3 concolic
│   ├── reverse-vmp-themida.md  ← VM entry/handlers, NoVmp/VTIL, devirtualization
│   ├── reverse-postscript-pjl.md ← PostScript stack ops, Type1 eexec, PJL FSDOWNLOAD
│   ├── reverse-delphi-vb6.md   ← Delphi VMT/RTTI, DFM TPF0, VB6 p-code/BSTR
│   ├── reverse-chrome-extension-crx.md ← CRX3 protobuf header, MV2→MV3, LevelDB
│   ├── reverse-shader-dxbc-spirv.md ← DXBC chunks/tokens, DXIL, SPIR-V opcodes
│   ├── reverse-uefi-capsule-update.md ← EFI_CAPSULE_HEADER, FMP payload, FV
│   ├── reverse-solidity-evm-bytecode.md ← CBOR metadata, CODECOPY, storage slots
│   ├── reverse-js-engine-bytecode.md ← V8 Ignition, Hermes HBC, QuickJS atoms
│   ├── reverse-smart-card-applet.md ← APDU, ATR, CAP components, SCP02
│   ├── reverse-nes-6502.md           ← iNES 头, 6502 寻址/opcode, CHR tile 解码
│   ├── reverse-gameboy-lr35902.md    ← 卡带头, header/global checksum 修复, MBC1
│   ├── reverse-wasm-decompile.md     ← LEB128 段解析, wasm2c/wasm-decompile
│   ├── reverse-fortran-cobol.md      ← gfortran 运行时, COMMON, EBCDIC/COMP-3
│   ├── reverse-struct-layout-recovery.md ← 对齐/padding 求解, 位域, 数组步长
│   ├── reverse-pe-loader.md                     ← PE 节表/导入表/TLS/重定位/手工映射
│   ├── reverse-elf-relocations.md               ← ELF PLT/GOT, 延迟绑定, RELRO, ifunc
│   ├── reverse-dwarf-debug-info.md              ← DWARF DIE 树, .debug_line, 类型恢复
│   ├── reverse-pdb-symbols.md                   ← PDB MSF 流, 符号/类型记录, 符号恢复
│   ├── reverse-riscv.md                         ← RISC-V RV32/64 指令, 压缩指令, ABI
│   ├── reverse-mips.md                          ← MIPS 延迟槽, HI/LO, gp, 大小端
│   ├── reverse-arm32-thumb.md                   ← ARM32/Thumb 字面池, AAPCS, Thumb2
│   ├── reverse-arm64-aarch64.md                 ← AArch64 adrp, SIMD, PAC/BTI
│   ├── reverse-avr-firmware.md                  ← AVR/ATmega 指令, ISP, 熔丝位
│   ├── reverse-stm32-cortexm.md                 ← STM32 向量表, 0x08000000, 外设寄存器
│   ├── reverse-esp32-xtensa.md                  ← ESP32/Xtensa, flash 布局, NVS
│   ├── reverse-8051.md                          ← 8051 SFR/Keil HEX/反汇编
│   ├── reverse-godot-pck.md                     ← Godot PCK 包, GDPC, 资源提取
│   ├── reverse-renpy-rpa.md                     ← Ren'Py RPA-3.0 索引, rpyc 反编译
│   ├── reverse-rpgmaker-rgss.md                 ← RPG Maker RGSSAD, Marshal 数据
│   ├── reverse-frida-hooking.md                 ← Frida Interceptor/Stalker, 反调试绕过
│   ├── reverse-x64dbg-scripting.md              ← x64dbg 条件断点, 内存断点, Trace
│   ├── reverse-unicorn-emulation.md             ← Unicorn 内存映射, Hook, 脱壳
│   ├── reverse-z3-crackme.md                    ← Z3 路径约束建模, 位运算求解
│   ├── reverse-ollvm-deobfuscation.md           ← OLLVM 平坦化 dispatcher, 虚假控制流
│   ├── reverse-dotnet-confuserex.md             ← .NET ConfuserEx 脱壳/反混淆
│   ├── reverse-golang-pclntab.md                ← Go pclntab 函数表, 类型恢复
│   ├── reverse-rust-binary.md                   ← Rust 符号/泛型/panic 识别
│   ├── reverse-upx-packers.md                   ← UPX 与常见加壳, 脱壳, 内存 dump
│   ├── reverse-malware-pe-tricks.md             ← 恶意 PE 技巧, 注入, API 哈希
│   ├── reverse-firmware-extraction.md           ← 固件提取 binwalk, squashfs, uboot
│   ├── reverse-windows-driver-ioctl.md          ← 驱动 IOCTL 逆向, DeviceIoControl
│   ├── reverse-android-dex-multidex.md          ← DEX 头, MultiDex 合并, 提取
│   ├── reverse-linux-elf-constructors.md        ← ELF init_array 构造器, 反调试
│   ├── reverse-time-travel-rr.md                ← rr 时间旅行调试, 反向执行
│   ├── reverse-ai-model-onnx.md                        ← AI 模型文件逆向
│   ├── reverse-ruby-mruby.md                           ← Ruby / mruby 字节码逆向
│   ├── reverse-java-obfuscator.md                      ← Java 混淆器逆向
│   ├── reverse-powershell-obfuscation.md               ← PowerShell 混淆与反混淆
│   ├── reverse-vba-macro.md                            ← VBA 宏与 Office 文档逆向
│   ├── reverse-nim-zig.md                              ← Nim 与 Zig 二进制逆向
│   ├── forensics-windows.md    ← Registry, EVTX, VSS, Windows memory
│   ├── forensics-linux-memory.md ← LiME, AVML, process dumps
│   ├── forensics-network.md    ← PCAP, protocol reconstruction, TLS decryption
│   ├── forensics-macos.md      ← APFS, unified logs, keychain, Quarantine
│   ├── forensics-android-forensics.md ← adb backup, msgstore.db/wa.db, usagestats, tombstone
│   ├── forensics-ios-forensics.md     ← Manifest.db/keybag, DataUsage, sms.db, epoch 换算
│   ├── forensics-cloud.md      ← CloudTrail, S3 logs, VPC flow, jq timelines
│   ├── misc-stego-media-documents.md ← Stego, media/documents, metadata
│   ├── mobile-android-ios.md   ← APK, smali, Frida, iOS IPA
│   ├── hardware-embedded.md    ← Firmware, UART/SPI/I2C, logic analysis
│   ├── pyjails.md              ← Python jail escapes
│   ├── bashjails.md            ← Bash jail escapes
│   ├── misc-osint.md           ← EXIF, reverse image, geolocation, Google dorks
│   ├── misc-jails-multilang.md ← Node/Perl/Ruby/Lua/PHP/awk/jq jails
│   ├── misc-archives-compression.md ← ZIP/RAR/7z, bkcrack, CRC brute, pseudo-encryption
│   ├── misc-corrupted-formats.md ← Magic/header/CRC repair, carving, polyglots
│   ├── misc-game-protocol.md   ← Game protocol reverse, replay, bots, anti-cheat
│   ├── misc-side-channel.md    ← Power/EM traces, CPA/DPA, glitching, ChipWhisperer
│   ├── misc-email.md           ← SMTP/IMAP, SPF/DKIM/DMARC, .eml forensics
│   ├── misc-browser-forensics.md ← Chrome/Firefox profiles, History, cookies, DPAPI
│   ├── misc-malware-analysis.md ← PE/ELF, unpacking, C2 extraction, shellcode
│   ├── misc-quantum.md         ← Qiskit, OpenQASM, BB84, Shor/Grover, statevector
│   ├── misc-disk-forensics.md  ← dd/E01, NTFS/ext4, carving, RAID, timeline
│   ├── windows-privesc.md      ← Windows tokens, unquoted paths, potato, UAC
│   ├── active-directory.md     ← Kerberoast, ACL abuse, DCSync, ADCS, relay
│   ├── kubernetes-security.md  ← SA tokens, hostPath, kubelet, etcd escapes
│   ├── misc-password-cracking.md ← hashcat modes, rules, masks, 2john
│   ├── misc-network-pentest.md ← pivoting, tunnels, AD/network recon, tools
│   ├── misc-git-forensics.md   ← loose objects, reflog, packfile, deleted commits
│   ├── misc-esolang-deep.md    ← BF/Befunge/Malbolge/Piet, interpreters, decoders
│   ├── misc-database-forensics.md ← SQLite WAL, InnoDB/binlog, LevelDB, Redis RDB
│   ├── misc-barcode-qr-deep.md ← QR RS repair, Aztec/DataMatrix/PDF417
│   ├── misc-audio-video-forensics.md ← spectrogram, SSTV, DTMF, video frames
│   ├── misc-scada-ics.md       ← Modbus/DNP3/S7comm, PLC/HMI, ICS CTF
│   ├── misc-automotive-can.md  ← CAN arbitration, OBD-II/UDS/ISO-TP, socketcan
│   ├── misc-bluetooth-ble.md   ← BLE advertising/GATT, pairing, Ubertooth/nRF
│   ├── misc-rfid-nfc.md        ← Mifare Classic/Desfire, Proxmark3, cloning
│   ├── misc-drone-gps.md       ← MAVLink telemetry, NMEA, GPS spoofing
│   ├── misc-radio-pager-adsb.md ← POCSAG/BCH, ADS-B CPR, AIS/ACARS/APT
│   ├── misc-docker-image-forensics.md ← OCI layout, layer diff_id, overlay2 whiteouts
│   ├── misc-voip-sip.md        ← SIP dialog, Digest auth crack, RTP/DTMF
│   ├── misc-wifi-80211.md      ← 802.11 frames, WPA2 handshake/PMKID, decryption
│   ├── misc-zigbee-lora.md     ← 802.15.4, Zigbee NWK/APS, LoRa PHY payloads
│   ├── misc-serialization-formats.md ← MessagePack/CBOR/BSON/Avro wire formats
│   ├── misc-git-submodule-lfs.md ← gitlinks, .git/modules, LFS pointer/objects
│   ├── misc-pki-certificate-forensics.md ← X.509 OIDs, crt.sh, SCT/OCSP
│   ├── misc-blockchain-forensics.md  ← RLP 编解码, tx/receipt, CREATE 地址, selector
│   ├── misc-prompt-injection-llm.md  ← 间接注入, 工具调用劫持, exfil 通道
│   ├── misc-evtx-forensics.md        ← EVTX chunk/record 头, BinXML, FILETIME
│   ├── misc-rtsp-onvif-camera.md     ← RTSP 方法/Digest, RTP FU-A, ONVIF SOAP
│   ├── misc-log2timeline.md          ← 多源日志归一化, 时区/时钟漂移, supertimeline
│   ├── misc-registry-hive-deep.md                      ← Windows 注册表 hive 深度解析
│   ├── misc-usb-hid-traffic.md                         ← USB HID 流量深度解析
│   ├── misc-anti-forensics-techniques.md               ← 反取证与痕迹对抗
│   ├── misc-satellite-geo.md                           ← 卫星遥感与地理空间数据
│   ├── misc-3d-model-gcode.md                          ← 3D 模型与 G-code 数据
│   ├── misc-supply-chain-package.md                    ← 软件包供应链攻击面
│   ├── misc-ocr-document-reconstruction.md             ← OCR 与文档图像重建
│   ├── encodings.md            ← Encodings, QR, esoteric languages
│   ├── encodings-advanced.md   ← Verilog, Gray code, SMS PDU, MaxiCode
│   ├── games-and-vms.md        ← WASM, VM, Z3, K8s (4 parts)
│   ├── games-and-vms-2.md
│   ├── games-and-vms-3.md
│   ├── games-and-vms-4.md
│   ├── linux-privesc.md        ← sudo, cron, SUID, NFS, kernel exploits
│   ├── docker-escape.md        ← Container escape, capabilities, CVEs
│   ├── ctfd-navigation.md      ← CTFd API navigation
│   ├── rf-sdr.md               ← RF/SDR/IQ signal processing
│   ├── dns.md                  ← DNS exploitation
│   ├── blockchain.md           ← Solidity/EVM
│   └── ai-security.md          ← AI/ML security, prompt injection
└── scripts/
    ├── bootstrap-linux.sh      ← Tool installation script (pyenv + full baseline)
    ├── AddExp.py               ← Unified exp append — syncs ~/.claude and ~/.codex stores
    ├── ClearExp.py             ← Clean exp_candidate.jsonl + credential scan
    ├── CheckFiles.py           ← Strong file existence check + engineering validation
    └── CheckKnowledgeRag.py    ← RAG parse check for knowledge frontmatter (check_failed/update_failed 先看这里)
```

## Prerequisites

- **Claude Code** CLI or IDE extension
- **Linux** environment (Kali / Ubuntu / Debian / WSL2)
- **Python 3.8+** with pip
- Common CTF tools (the skill will check and help install missing ones)

### Recommended tools

The bootstrap script installs the full baseline toolset defined in [references/environment-baseline.md](references/environment-baseline.md):

```bash
bash "$SKILL_DIR/scripts/bootstrap-linux.sh"
```

Or install manually — see [references/environment-baseline.md](references/environment-baseline.md) for the full list.

## Experience Library

The skill integrates with an `exp/` directory for cross-competition knowledge reuse:

```
exp/
├── web/web.jsonl
├── pwn/pwn.jsonl
├── re/re.jsonl          ← includes Mobile (distinguished by field)
├── misc/misc.jsonl
├── crypto/crypto.jsonl
└── forensics/forensics.jsonl
```

Each line is a JSON record (schema defined in [exp/README.md](exp/README.md)):
```json
{"challenge":"Web","name":"SSTI Bypass","technique":"Jinja2 SSTI + config.__class__ chain","status":"solved","experience":["SSTI 检测先用 {{7*7}} 确认模板引擎类型","Jinja2 用 __class__.__mro__[1].__subclasses__() 遍历可用类","WAF 过滤双花括号时尝试 {% print %} 替代"]}
```

The skill searches this library during reconnaissance and appends new entries after solving.

## Customization

### Adding new knowledge

1. Drop a `.md` file into `knowledge/` with YAML frontmatter containing `title`, `categories`, `topics`, `signals`, `load_when`.
2. Append a matching entry to `knowledge/index.json` — the sole catalog the orchestrator reads:
   ```json
   {"file": "pwn-stack-rop.md", "title": "CTF Pwn - Stack ROP 与 Ret2* 攻击", "categories": ["pwn"], "topics": ["...", "..."], "signals": ["...", "..."], "load_when": "遇到栈溢出/ROP 时"}
   ```
3. Optionally add a row to `references/orchestrator-playbook.md` (知识加载指南) for human navigation.

Before indexing, run `python scripts/CheckKnowledgeRag.py --all`（或 `--commits N` 只看最近提交新增）。它直接调用 RAG 的解析器：`title`/`load_when` 必须是非空字符串，`categories`/`topics`/`signals` 必须是非空字符串数组——YAML 里未加引号的 `- 文本: 文本` 会被解析成 mapping，索引时报 `items must be non-empty strings`。

CI checks that every `knowledge/*.md` is indexed, that all six frontmatter keys exist, and that all relative links resolve.

### Adding new categories

1. Create `references/new-agent.md` following the existing pattern
2. Add the category to the classification matrix in `SKILL.md`
3. Add to the specialist selection matrix in `references/orchestrator-playbook.md`

## License

MIT
