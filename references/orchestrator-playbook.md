# Orchestrator Playbook

## Lead Agent 职责

Lead Agent（主对话）拥有：
- 比赛目录扫描与题目分类
- 环境 bootstrap
- Specialist reference 加载决策
- 并行 Agent 调度（如需）
- 结果集成与矛盾解决
- 置信度判定
- wp.process 与最终 WP 管理
- **比赛级文件唯一写者/读者**：`limit.md`、`task_plan.md`、`findings.md`、`progress.md`、`flag.log` 只允许 Lead Agent 读写；子 Agent 只接收 Lead 注入的必要摘要
- **flag.log 唯一写者**（子 Agent 仅产出 flag.found 中间文件）
- 经验库最终合并（子 Agent 仅产出 exp_candidate.jsonl）

**不要把初始分类委托出去。** 先本地分类，再决定是否需要并行。

---

## Specialist 选择矩阵

| 题目特征 | Primary | Secondary 触发条件 | 需加载的 Knowledge |
|---------|---------|-------------------|-------------------|
| ELF/PE + remote service + crash/leak | pwn-agent | 函数恢复、去混淆阻塞 exploit → reverse | linux-privesc |
| APK/IPA/smali/JNI | mobile-agent | native so 逻辑主导 → reverse | — |
| image/audio/archive/Forensics 提取出的编码文本/图片/压缩包 | misc-agent | 出现 native 逻辑或 web 层 | pyjails, bashjails, encodings, games-and-vms, rf-sdr, dns |
| smart contract/.sol/EVM/Solidity | misc-agent | 需要 crypto 分析 → crypto | blockchain |
| ML model/.pt/.pkl/adversarial/LLM | misc-agent | 含 pickle RCE → forensics 视角 | ai-security |
| URL/source audit/auth/injection/SSTI | web-agent | 原始 PCAP/pcapng → forensics；Forensics 提取出的 blob/编码层 → misc | — |
| stripped binary/algorithm/packer | reverse-agent | 逻辑恢复后需 exploit → pwn; 或 mobile 上下文 | — |
| RSA/AES/cipher/lattice/PRNG | crypto-agent | 需要实现侧信道 → misc; 需要 web 交互 → web | — |
| disk/memory/traffic/side-channel | forensics-agent | 发现 exploit 需 replay → pwn; 编码层 → misc | — |

---

## 知识加载指南

### 何时读取 Knowledge 文件

Knowledge 文件是深度技术参考（数百行），**不要一次全部加载**。按需读取：

| 遇到的情况 | 读取 |
|-----------|------|
| Python jail/sandbox | knowledge/pyjails.md |
| Bash jail/restricted shell | knowledge/bashjails.md |
| QR/编码/esolang/多层解码 | knowledge/encodings.md |
| Verilog/Gray code/SMS PDU/MaxiCode | knowledge/encodings-advanced.md |
| RF/IQ/SDR/QAM | knowledge/rf-sdr.md |
| DNS zone/rebinding/ECS/tunnel | knowledge/dns.md |
| WASM/VM/Z3/K8s/game | knowledge/games-and-vms.md |
| Cookie brute/WebSocket/De Bruijn/BF | knowledge/games-and-vms-2.md |
| Docker escape/taint bypass/memfd/shred | knowledge/games-and-vms-3.md |
| XSLT/JS tricks/OEIS/bytebeat | knowledge/games-and-vms-4.md |
| Linux privesc/sudo/cron/NFS/PG | knowledge/linux-privesc.md |
| CTFd API 交互 | knowledge/ctfd-navigation.md |
| Blockchain/Solidity/EVM | knowledge/blockchain.md |
| AI/ML 模型/对抗样本/Prompt Injection | knowledge/ai-security.md |
| Lattice/LLL/Coppersmith/HNP/格密码 | knowledge/lattice-crypto.md |
| Docker/container escape/CVE逃逸/Capability | knowledge/docker-escape.md |
| Kernel pwn/LKM/UAF/tty_struct/BPF JIT | knowledge/kernel-pwn.md |
| 栈溢出/ROP/ret2*/SROP/栈迁移 | knowledge/pwn-stack-rop.md |
| glibc 堆/tcache/House of*/FSOP/IO_FILE | knowledge/pwn-heap-glibc.md |
| 格式化字符串/任意读写/__free_hook 覆写 | knowledge/pwn-format-string.md |
| AArch64/MIPS/RISC-V/PE/Go/Rust binary | knowledge/pwn-arch-platform.md |
| SQL 注入/盲注/堆叠/WAF 绕过 | knowledge/web-sqli.md |
| SSTI 模板注入/Jinja2/Twig/Freemarker | knowledge/web-ssti.md |
| 反序列化/PHP/Java/Python pickle/ysoserial | knowledge/web-deserialization.md |
| PHP 特性/弱比较/变量覆盖/伪协议 | knowledge/web-php-tricks.md |
| JWT/OAuth/SSO/kid/jku 注入 | knowledge/web-auth-jwt.md |
| SSRF/XXE/请求走私/模板注入 | knowledge/web-server-side-injection.md |
| RSA/Coppersmith/Wiener/共模/gcd | knowledge/crypto-rsa.md |
| 分组密码/ECB/CBC/GCM/padding oracle | knowledge/crypto-block-ciphers.md |
| ECC/ECDSA/椭圆曲线/无效曲线 | knowledge/crypto-ecc.md |
| PRNG/MT19937/LCG/状态恢复 | knowledge/crypto-prng.md |
| 古典密码/哈希长度扩展/维吉尼亚 | knowledge/crypto-classic-hash.md |
| 静态分析/IDA/Ghidra/反编译/花指令 | knowledge/reverse-static-analysis.md |
| 动态分析/gdb/Frida/Unicorn/追踪 | knowledge/reverse-dynamic-analysis.md |
| 混淆/控制流平坦化/OLLVM/VM保护/脱壳 | knowledge/reverse-obfuscation-vm.md |
| 自定义加密/魔改算法/签名校验/文件格式 | knowledge/reverse-crypto-formats.md |
| Windows 取证/注册表/EVTX/卷影/内存 | knowledge/forensics-windows.md |
| Linux 内存/LiME/Avmlinux/进程转储 | knowledge/forensics-linux-memory.md |
| pcap/流量分析/协议还原/TLS 解密 | knowledge/forensics-network.md |
| 隐写/图片音频文档/元数据/容器取证 | knowledge/misc-stego-media-documents.md |
| Android APK/iOS IPA/移动端逆向 | knowledge/mobile-android-ios.md |
| 嵌入式/固件/串口/SPI/I2C/逻辑分析 | knowledge/hardware-embedded.md |
| C++ 对象/vtable/type confusion/UAF/SSO | knowledge/pwn-cpp-vtable.md |
| 竞态/TOCTOU/多线程/fd 复用 | knowledge/pwn-race-condition.md |
| 解析器漏洞/文件格式/协议/整数溢出 | knowledge/pwn-parser-pwn.md |
| musl/mallocng/uclibc/jemalloc/Go heap | knowledge/pwn-nonglibc-heap.md |
| Windows PE/x64 ABI/LFH/SEH/CFG | knowledge/pwn-windows-userland.md |
| 自定义 VM/字节码/JIT/RWX | knowledge/pwn-vm-jit.md |
| .NET/Unity/IL2CPP/dnSpy/ConfuserEx | knowledge/reverse-dotnet-unity.md |
| .pyc/PyInstaller/Nuitka/pyarmor | knowledge/reverse-python-bytecode.md |
| JVM/JAR/Spring Boot/ProGuard/JNI | knowledge/reverse-jvm-bytecode.md |
| Go/Rust 二进制/pclntab/符号 | knowledge/reverse-go-rust.md |
| WASM/bytenode/JS 混淆 | knowledge/reverse-wasm-js.md |
| patch/CRC 修复/keygen/angr/z3 | knowledge/reverse-patching-keygen.md |
| XSS/CSP/DOM clobbering/原型污染 | knowledge/web-client-side-xss.md |
| LFI/RFI/php://filter/日志注入/phar | knowledge/web-file-inclusion-rce.md |
| Android 取证：数据获取、SQLite 恢复与时间线 | knowledge/forensics-android-forensics.md |
| iOS 取证：备份解密、Manifest 与时间线 | knowledge/forensics-ios-forensics.md |
| ThinkPHP 版本矩阵与 RCE/SQLi 利用链 | knowledge/web-thinkphp.md |
| Laravel 利用链：APP_KEY、Ignition 与反序列化 | knowledge/web-laravel.md |
| PHP 无文件落地原语：filter chain / pearcmd / CGI / session | knowledge/web-php-fileless-rce.md |
| NoSQL / LDAP / XPath 注入 | knowledge/web-nosql-ldap-injection.md |
| GraphQL 攻击面：内省、字段恢复与批量 | knowledge/web-api-graphql.md |
| REST API 攻击面与授权绕过 | knowledge/web-api-authz.md |
| Java/Spring 表达式、反序列化与利用链选型 | knowledge/web-java-spring.md |
| Node/Flask/Django/EJS/pickle | knowledge/web-node-python-rce.md |
| 单包竞态/limit overrun/幂等键 | knowledge/web-single-packet-race.md |
| 缓存投毒/缓存键/未键化 header | knowledge/web-cache-poisoning.md |
| CORS 配置错误/反射 Origin/预检绕过 | knowledge/web-cors-misconfig.md |
| Host 头注入/vhost/绝对 URI/链接投毒 | knowledge/web-host-header-injection.md |
| DH/DLP/Pohlig-Hellman/小子群 | knowledge/crypto-dh-dlp.md |
| RSA/DSA/ECDSA 签名伪造/Bleichenbacher | knowledge/crypto-signatures.md |
| 流密码/密钥流复用/LFSR/RC4/ChaCha20 | knowledge/crypto-stream-ciphers.md |
| CRT/二次剩余/GF(2^n)/GF(2) 线性 | knowledge/crypto-finite-fields.md |
| Shamir/秘密共享/Paillier/MPC | knowledge/crypto-secret-sharing-mpc.md |
| 格/NTRU/LWE/Kyber/SIDH | knowledge/crypto-pq-advanced.md |
| OSINT/EXIF/反向搜图/地理位置 | knowledge/misc-osint.md |
| Node/Perl/Ruby/Lua/PHP/awk/jq jail | knowledge/misc-jails-multilang.md |
| ZIP/RAR/7z/bkcrack/伪加密 | knowledge/misc-archives-compression.md |
| 损坏文件/魔数/修复/carving | knowledge/misc-corrupted-formats.md |
| 游戏协议/抓包/重放/bot | knowledge/misc-game-protocol.md |
| V8/Chrome/d8/JIT/类型混淆/addrof/fakeobj | knowledge/pwn-browser-v8.md |
| QEMU/PCI/MMIO/virtio/VM escape | knowledge/pwn-hypervisor-qemu.md |
| Windows 驱动/.sys/IOCTL/池风水/令牌窃取 | knowledge/pwn-windows-kernel.md |
| eBPF/verifier/BPF map/ringbuf | knowledge/pwn-ebpf-verifier.md |
| 无回显/缓存/时序/BROP/崩溃 oracle | knowledge/pwn-side-channel.md |
| AFL++/libFuzzer/harness/崩溃复现 | knowledge/pwn-fuzzing-harness.md |
| .aspx/__VIEWSTATE/machineKey/ysoserial.net | knowledge/web-dotnet.md |
| Rails/secret_key_base/Marshal/ERB | knowledge/web-ruby-rails.md |
| Go/Gin/Echo/GORM/gob/pprof | knowledge/web-golang.md |
| WordPress/Drupal/Joomla/插件链 | knowledge/web-cms.md |
| 169.254.169.254/IMDS/SA token/云凭证 | knowledge/web-cloud-metadata.md |
| Next.js/middleware/CVE-2025-29927/RSC | knowledge/web-nextjs.md |
| 纠错码/RS/BCH/LDPC/McEliece | knowledge/crypto-coding-theory.md |
| 配对/BLS/BN254/BLS12-381/rogue key | knowledge/crypto-pairing.md |
| RSA-CRT/Bellcore/DFA/时序/功耗 | knowledge/crypto-fault-injection.md |
| TLS/SSH/WPA2/Kerberos/NTLM relay | knowledge/crypto-protocol-attacks.md |
| Circom/R1CS/Groth16/PLONK/欠约束 | knowledge/crypto-zkp.md |
| Mach-O/dyld/Swift/ObjC/arm64e | knowledge/reverse-macos-macho.md |
| Lua/LuaJIT/Luau/.luac 字节码 | knowledge/reverse-lua-bytecode.md |
| Android .so/JNI/RegisterNatives/unidbg | knowledge/reverse-android-native.md |
| 反调试/反 VM/反 DBI/壳/绕过 | knowledge/reverse-anti-analysis.md |
| BinDiff/Diaphora/补丁 diff/one-day | knowledge/reverse-binary-diffing.md |
| 功耗/EM 轨迹/CPA/DPA/毛刺注入 | knowledge/misc-side-channel.md |
| .eml/SMTP/SPF/DKIM/DMARC/邮件取证 | knowledge/misc-email.md |
| Chrome/Firefox profile/History/Cookies | knowledge/misc-browser-forensics.md |
| 恶意样本/PE/脱壳/C2/shellcode | knowledge/misc-malware-analysis.md |
| qiskit/.qasm/BB84/Shor/Grover | knowledge/misc-quantum.md |
| dd/E01/NTFS/ext4/carving/RAID | knowledge/misc-disk-forensics.md |
| FSOP/IO_FILE/House of Apple 2 | knowledge/pwn-io-file-fsop.md |
| tcache stashing/largebin/unsorted/Botcake | knowledge/pwn-glibc-heap-advanced.md |
| Android 内核/Binder/msg_msg/LKM | knowledge/pwn-android-kernel.md |
| JSC/WebKit/DFG/Butterfly/addrof | knowledge/pwn-browser-jsc.md |
| checksec/libc 匹配/pwndbg/qemu-user | knowledge/pwn-tooling-debug.md |
| Electron/asar/fuses/--inspect | knowledge/reverse-electron-js.md |
| Unity/IL2CPP/Unreal pak/Godot/Cocos | knowledge/reverse-game-engines.md |
| IDAPython/idalib/Ghidra headless/PyGhidra | knowledge/reverse-ida-ghidra-automation.md |
| Dart/Flutter/libapp.so/blutter | knowledge/reverse-dart-flutter.md |
| C++ mangling/vtable/SSO/std::string | knowledge/reverse-cpp-templates.md |
| 文件上传/解析漏洞/.user.ini/PHAR | knowledge/web-file-upload.md |
| CSRF/SameSite/token/Origin 校验 | knowledge/web-csrf.md |
| XS-Leak/跨站侧信道/逐字符读取 | knowledge/web-xs-leak.md |
| HTTP/2 走私/CL.TE/h2c/HPACK | knowledge/web-http2-desync.md |
| SageMath/LLL/small_roots/discrete_log | knowledge/crypto-sage-toolbox.md |
| 对称密码分析/ECB/CBC/GCM/Square | knowledge/crypto-symmetric-cryptanalysis.md |
| 哈希碰撞/长度扩展/生日/截断 | knowledge/crypto-hash-collision.md |
| 密码识别/IOC/Kasiski/古典密码 | knowledge/crypto-cipher-identification.md |
| 椭圆曲线进阶/Smart/奇异曲线/MOV/HNP | knowledge/crypto-elliptic-curve-advanced.md |
| Windows 提权/令牌/未加引号服务/UAC | knowledge/windows-privesc.md |
| Active Directory/Kerberoast/ACL/DCSync/ADCS | knowledge/active-directory.md |
| Kubernetes/SA token/hostPath/kubelet/etcd | knowledge/kubernetes-security.md |
| 密码破解/hashcat/规则/掩码/*2john | knowledge/misc-password-cracking.md |
| 网络渗透/隧道/横向/AD 侦察 | knowledge/misc-network-pentest.md |
| macOS/APFS/统一日志/keychain | knowledge/forensics-macos.md |
| 云日志/CloudTrail/S3/VPC Flow | knowledge/forensics-cloud.md |
| 2.35–2.42 堆/FSOP/无 hook | knowledge/pwn-glibc-242-heap-fsop.md |
| 内核 SLUB/cross-cache/msg_msg | knowledge/pwn-kernel-heap-cross-cache.md |
| Windows Segment Heap/VS/LFH | knowledge/pwn-windows-segment-heap.md |
| IoT 固件/QEMU/MIPS 溢出 | knowledge/pwn-iot-firmware-emulation.md |
| CET/JOP/COP/BROP | knowledge/pwn-cet-jop-cop.md |
| WebSocket/CSWSH/socket.io | knowledge/web-websocket.md |
| CI/CD/GitHub Actions/供应链 | knowledge/web-cicd-supply-chain.md |
| PHP-FPM/FastCGI/CVE-2019-11043 | knowledge/web-php-fpm-fastcgi.md |
| Tomcat/Java 内存马/Agent | knowledge/web-java-memory-shell.md |
| 缓存欺骗/WCD/WCP | knowledge/web-cache-deception.md |
| 图像加密/混沌/置乱扩散 | knowledge/crypto-image-chaotic-encryption.md |
| ASN.1/BER/DER/签名歧义 | knowledge/crypto-asn1-der-parsing.md |
| 自定义分组密码/Feistel/ARX | knowledge/crypto-custom-construction.md |
| Schnorr/EdDSA/nonce/HNP | knowledge/crypto-schnorr-eddsa.md |
| Paillier/同态/FHE | knowledge/crypto-fhe-paillier-advanced.md |
| 安卓加固/脱壳/FART/VMP | knowledge/reverse-android-packer-unpacking.md |
| 微信小程序/wxapkg/V1MMWX | knowledge/reverse-wechat-miniprogram.md |
| UEFI/BIOS/固件/Secure Boot | knowledge/reverse-uefi-bios-firmware.md |
| protobuf/gRPC/接口逆向 | knowledge/reverse-protobuf-grpc.md |
| Hex-Rays microcode/P-code/反混淆 | knowledge/reverse-decompiler-microcode.md |
| Git 取证/松散对象/reflog | knowledge/misc-git-forensics.md |
| esolang/BF/Befunge/Malbolge | knowledge/misc-esolang-deep.md |
| 数据库取证/SQLite WAL/InnoDB | knowledge/misc-database-forensics.md |
| 二维码/条码/纠错修复 | knowledge/misc-barcode-qr-deep.md |
| 音频/视频取证/频谱/SSTV | knowledge/misc-audio-video-forensics.md |
| iOS 内核/XNU/Mach/IOKit | knowledge/pwn-ios-xnu-kernel.md |
| ARM64 PAC/MTE/BTI | knowledge/pwn-arm64-pac-mte.md |
| Windows RPC/ALPC/命名管道 | knowledge/pwn-windows-rpc-alpc.md |
| 嵌入式 RTOS/汽车 CAN/UDS | knowledge/pwn-embedded-rtos-automotive.md |
| SGX/TrustZone/TEE/TPM | knowledge/pwn-sgx-trustzone.md |
| Swift/Kotlin 逆向 | knowledge/reverse-swift-kotlin.md |
| iOS/Mach-O/dyld 缓存 | knowledge/reverse-ios-macho-dyld.md |
| Binary Ninja/Qiling 模拟 | knowledge/reverse-binary-ninja-qiling.md |
| Triton/Miasm 符号执行 | knowledge/reverse-symbolic-triton-miasm.md |
| VMProtect/Themida 脱壳 | knowledge/reverse-vmp-themida.md |
| WebAuthn/Passkey/FIDO2 | knowledge/web-webauthn-passkey.md |
| OAuth/OIDC/id_token | knowledge/web-oauth-oidc.md |
| 点击劫持/postMessage | knowledge/web-clickjacking-postmessage.md |
| HTTP/3/QUIC/QPACK | knowledge/web-http3-quic.md |
| Nginx/Apache 配置漏洞 | knowledge/web-nginx-apache-misconfig.md |
| 后量子签名/Dilithium/Falcon | knowledge/crypto-pq-signatures.md |
| 白盒密码/BGE/DCA | knowledge/crypto-whitebox.md |
| SM9/ZUC/国密 | knowledge/crypto-sm9-zuc.md |
| PAKE/OPRF/OPAQUE | knowledge/crypto-pake-oprf.md |
| Signal/X3DH/Double Ratchet | knowledge/crypto-signal-x3dh.md |
| SCADA/ICS/Modbus/DNP3 | knowledge/misc-scada-ics.md |
| 汽车 CAN/OBD-II/UDS | knowledge/misc-automotive-can.md |
| BLE/蓝牙 GATT | knowledge/misc-bluetooth-ble.md |
| RFID/NFC/Mifare | knowledge/misc-rfid-nfc.md |
| 无人机/MAVLink/GPS 欺骗 | knowledge/misc-drone-gps.md |
| io_uring/SQ-CQ ring/注册缓冲 | knowledge/pwn-io-uring.md |
| WASM 模块/LEB128/边界检查 | knowledge/pwn-wasm-runtime.md |
| PHP Zend/zval/UAF/unserialize | knowledge/pwn-php-zend-uaf.md |
| PostScript/PJL/Type1 eexec | knowledge/reverse-postscript-pjl.md |
| Delphi/VB6/VMT/DFM | knowledge/reverse-delphi-vb6.md |
| 浏览器扩展/CRX3/MV3 | knowledge/reverse-chrome-extension-crx.md |
| MQTT/CoAP/IoT 消息协议 | knowledge/web-iot-mqtt-coap.md |
| HTTP 参数污染/HPP | knowledge/web-http-parameter-pollution.md |
| 子域接管/CNAME 悬垂 | knowledge/web-subdomain-takeover.md |
| 保格式加密/FF1/FF3 | knowledge/crypto-format-preserving-encryption.md |
| 门限签名/FROST/Shamir | knowledge/crypto-threshold-signatures.md |
| IBE/ABE/双线性配对 | knowledge/crypto-ibe-abe.md |
| POCSAG/ADS-B/AIS 无线电 | knowledge/misc-radio-pager-adsb.md |
| 容器镜像取证/OCI/overlay2 | knowledge/misc-docker-image-forensics.md |
| VoIP/SIP/RTP/DTMF | knowledge/misc-voip-sip.md |
| Windows CLFS 日志/内核池溢出 | knowledge/pwn-windows-clfs.md |
| Android Binder/ioctl/UAF | knowledge/pwn-android-binder.md |
| netfilter/nftables 内核 UAF | knowledge/pwn-netfilter-nftables.md |
| x86 实模式/MBR/引导扇区 | knowledge/pwn-x86-real-mode-mbr.md |
| core dump/core_pattern 提权 | knowledge/pwn-coredump-exploitation.md |
| 着色器逆向/DXBC/SPIR-V | knowledge/reverse-shader-dxbc-spirv.md |
| UEFI Capsule/FMP 固件更新 | knowledge/reverse-uefi-capsule-update.md |
| EVM 字节码/智能合约逆向 | knowledge/reverse-solidity-evm-bytecode.md |
| JS 引擎字节码/V8/Hermes | knowledge/reverse-js-engine-bytecode.md |
| 智能卡/JavaCard/CAP/APDU | knowledge/reverse-smart-card-applet.md |
| CSP 深度绕过/strict-dynamic | knowledge/web-csp-bypass-deep.md |
| mXSS/Sanitizer 绕过/DOMPurify | knowledge/web-mxss-sanitizer-bypass.md |
| Cookie 作用域/Cookie Tossing | knowledge/web-cookie-scope-tossing.md |
| COOP/COEP/CORP/跨源隔离 | knowledge/web-browser-isolation-coop-coep.md |
| OAuth 设备码/RFC 8628 | knowledge/web-oauth-device-flow.md |
| ASCON/轻量级 AEAD | knowledge/crypto-ascon-lightweight-aead.md |
| ZK-SNARK/Circom/R1CS | knowledge/crypto-zk-snark-circom.md |
| BIP39/HD 钱包/助记词 | knowledge/crypto-hd-wallet-bip39.md |
| Gröbner 基/结式消元 | knowledge/crypto-groebner-resultant.md |
| ZK 友好哈希/Poseidon | knowledge/crypto-zk-friendly-hash.md |
| Wi-Fi/802.11/WPA2 握手 | knowledge/misc-wifi-80211.md |
| Zigbee/LoRa/802.15.4 | knowledge/misc-zigbee-lora.md |
| MessagePack/CBOR/BSON/Avro | knowledge/misc-serialization-formats.md |
| Git 子模块/LFS/大文件恢复 | knowledge/misc-git-submodule-lfs.md |
| PKI 证书/CT 日志/OCSP | knowledge/misc-pki-certificate-forensics.md |
| pwn 手工生成 ELF / 无 gcc 环境 | knowledge/pwn-elf-handcrafted.md |
| 页表遍历 / CR3 / Dirty Pagetable | knowledge/pwn-page-table-walker.md |
| 格式化字符串盲写 / 偏移爆破 | knowledge/pwn-fmtstr-blind-write.md |
| 内核模块 IOCTL UAF 提权 | knowledge/pwn-lkm-ioctl-uaf.md |
| 部分覆盖与 ASLR 爆破 | knowledge/pwn-partial-overwrite-aslr.md |
| 堆风水与分配器行为 | knowledge/pwn-heap-grooming-deep.md |
| vDSO 与 SROP/ORW 组合利用 | knowledge/pwn-vdso-sigreturn-orw.md |
| 真实 CVE 复现与内核提权链 | knowledge/pwn-realworld-cve-repro.md |
| JavaScript 引擎对象伪造与利用 | knowledge/pwn-script-engine-forge.md |
| ARM32 / Thumb ROP 与 ret2dlresolve | knowledge/pwn-arm32-thumb-rop.md |
| NES/6502 ROM 逆向 | knowledge/reverse-nes-6502.md |
| Game Boy 卡带 / LR35902 | knowledge/reverse-gameboy-lr35902.md |
| WebAssembly 解析 / 反编译 | knowledge/reverse-wasm-decompile.md |
| Fortran / COBOL 遗留二进制 | knowledge/reverse-fortran-cobol.md |
| 结构体布局恢复 / padding | knowledge/reverse-struct-layout-recovery.md |
| PE 节表/导入表/TLS/重定位/手工映射 | knowledge/reverse-pe-loader.md |
| ELF PLT/GOT | knowledge/reverse-elf-relocations.md |
| DWARF DIE 树 | knowledge/reverse-dwarf-debug-info.md |
| PDB MSF 流 | knowledge/reverse-pdb-symbols.md |
| RISC-V RV32/64 指令 | knowledge/reverse-riscv.md |
| MIPS 延迟槽 | knowledge/reverse-mips.md |
| ARM32/Thumb 字面池 | knowledge/reverse-arm32-thumb.md |
| AArch64 adrp | knowledge/reverse-arm64-aarch64.md |
| AVR/ATmega 指令 | knowledge/reverse-avr-firmware.md |
| STM32 向量表 | knowledge/reverse-stm32-cortexm.md |
| ESP32/Xtensa | knowledge/reverse-esp32-xtensa.md |
| 8051 SFR/Keil HEX/反汇编 | knowledge/reverse-8051.md |
| Godot PCK 包 | knowledge/reverse-godot-pck.md |
| Ren'Py RPA-3.0 索引 | knowledge/reverse-renpy-rpa.md |
| RPG Maker RGSSAD | knowledge/reverse-rpgmaker-rgss.md |
| Frida Interceptor/Stalker | knowledge/reverse-frida-hooking.md |
| x64dbg 条件断点 | knowledge/reverse-x64dbg-scripting.md |
| Unicorn 内存映射 | knowledge/reverse-unicorn-emulation.md |
| Z3 路径约束建模 | knowledge/reverse-z3-crackme.md |
| OLLVM 平坦化 dispatcher | knowledge/reverse-ollvm-deobfuscation.md |
| .NET ConfuserEx 脱壳/反混淆 | knowledge/reverse-dotnet-confuserex.md |
| Go pclntab 函数表 | knowledge/reverse-golang-pclntab.md |
| Rust 符号/泛型/panic 识别 | knowledge/reverse-rust-binary.md |
| UPX 与常见加壳 | knowledge/reverse-upx-packers.md |
| 恶意 PE 技巧 | knowledge/reverse-malware-pe-tricks.md |
| 固件提取 binwalk | knowledge/reverse-firmware-extraction.md |
| 驱动 IOCTL 逆向 | knowledge/reverse-windows-driver-ioctl.md |
| DEX 头 | knowledge/reverse-android-dex-multidex.md |
| ELF init_array 构造器 | knowledge/reverse-linux-elf-constructors.md |
| rr 时间旅行调试 | knowledge/reverse-time-travel-rr.md |
| AI 模型文件逆向 | knowledge/reverse-ai-model-onnx.md |
| Ruby / mruby 字节码逆向 | knowledge/reverse-ruby-mruby.md |
| Java 混淆器逆向 | knowledge/reverse-java-obfuscator.md |
| PowerShell 混淆与反混淆 | knowledge/reverse-powershell-obfuscation.md |
| VBA 宏与 Office 文档逆向 | knowledge/reverse-vba-macro.md |
| Nim 与 Zig 二进制逆向 | knowledge/reverse-nim-zig.md |
| WebRTC / SDP / TURN | knowledge/web-webrtc-sdp.md |
| Nacos 未授权 / 配置导出 | knowledge/web-nacos-config.md |
| 客户端路径穿越 / SW scope | knowledge/web-client-side-path-traversal.md |
| Struts2 OGNL 注入 | knowledge/web-struts2-ognl.md |
| 客户端模板注入 CSTI | knowledge/web-csti-angular.md |
| SQLite 注入 | knowledge/web-sqlite-injection.md |
| PostgreSQL 注入 | knowledge/web-postgres-injection.md |
| MSSQL 注入 | knowledge/web-mssql-injection.md |
| SSRF 协议走私 | knowledge/web-ssrf-protocol-smuggling.md |
| DNS rebinding 绕 SSRF | knowledge/web-ssrf-dns-rebinding.md |
| 盲 XXE/OOB | knowledge/web-xxe-deep.md |
| SAML 签名包裹 XSW1-8 | knowledge/web-saml-xsw.md |
| JWT jku/kid 注入 | knowledge/web-jwt-advanced.md |
| 服务端原型链污染 | knowledge/web-prototype-pollution-server.md |
| DOM clobbering | knowledge/web-dom-clobbering.md |
| CSS 注入外带 | knowledge/web-css-injection-exfil.md |
| 缓存投毒 | knowledge/web-cache-poisoning.md |
| CORS 配置错误 | knowledge/web-cors-misconfig.md |
| CRLF 注入 | knowledge/web-crlf-injection.md |
| LFI 过滤器链 | knowledge/web-lfi-filter-chain.md |
| Actuator 暴露 | knowledge/web-spring-boot-actuator.md |
| Tomcat Manager | knowledge/web-tomcat-manager.md |
| Jenkins Groovy 控制台 | knowledge/web-jenkins-rce.md |
| Fastjson autoType | knowledge/web-fastjson-jackson.md |
| Log4Shell 触发点枚举 | knowledge/web-log4shell.md |
| Shiro rememberMe 反序列化 | knowledge/web-shiro-deserialization.md |
| WebLogic T3/IIOP 反序列化 | knowledge/web-weblogic-t3.md |
| 致远 OA 未授权/上传/反序列化 | knowledge/web-oa-seeyon.md |
| 文件上传深挖 | knowledge/web-file-upload-deep.md |
| Zip Slip | knowledge/web-zip-slip.md |
| WordPress 插件/主题 | knowledge/web-wordpress.md |
| IIS 短文件名 | knowledge/web-iis-misconfig.md |
| HTTP 请求走私 CL.TE/TE.CL/TE.TE | knowledge/web-request-smuggling-classic.md |
| 邮件伪造 SPF/DKIM/DMARC | knowledge/web-email-spoofing.md |
| SQL 注入 WAF 绕过: 拆词/编码/chunked/tamper | knowledge/web-sqli-waf-bypass.md |
| 二次注入: 写入转义与读取拼接错配 | knowledge/web-sqli-second-order.md |
| OOB 外带: UNC/xp_dirtree/UTL_HTTP/COPY PROGRAM | knowledge/web-sqli-oob-exfil.md |
| ORM 注入: MyBatis ${}/Django extra/Sequelize | knowledge/web-orm-injection.md |
| Jinja2 沙箱逃逸: 属性链/子类/无回显 | knowledge/web-ssti-jinja-sandbox.md |
| Twig/Freemarker 沙箱逃逸与 SSTI 链 | knowledge/web-ssti-twig-freemarker-sandbox.md |
| Redis 未授权: 写文件/主从复制/计划任务 | knowledge/web-redis-unauthed.md |
| Elasticsearch 未授权: 脚本 RCE/快照 | knowledge/web-elasticsearch-unauthed.md |
| Docker API 未授权: 容器逃逸/挂载 | knowledge/web-docker-api-unauthed.md |
| K8s API 未授权: 匿名/kubelet/SA token | knowledge/web-kubernetes-api-unauthed.md |
| Jolokia MBean: createMBean 回显 RCE | knowledge/web-jolokia-mbean.md |
| Hadoop/YARN 未授权: WebHDFS/应用提交 | knowledge/web-hadoop-yarn-unauthed.md |
| JNDI 注入: RemoteReference/BeanFactory | knowledge/web-jndi-injection-deep.md |
| XStream 反序列化: 事件处理器链 | knowledge/web-xstream-deserialization.md |
| SnakeYAML 反序列化: 类实例化链 | knowledge/web-snakeyaml-deserialization.md |
| Hessian 反序列化: 原生/Spring 协议 | knowledge/web-hessian-deserialization.md |
| Java 反序列化链 CC1-CC7/链选择 | knowledge/web-java-gadget-chains.md |
| Spring Cloud Gateway SpEL RCE | knowledge/web-spring-cloud-gateway.md |
| Tomcat AJP Ghostcat 文件包含 | knowledge/web-tomcat-ajp-ghostcat.md |
| JBoss JMXInvoker 反序列化 | knowledge/web-jboss-jmxinvoker.md |
| Solr Velocity/Log4j RCE | knowledge/web-solr-velocity-rce.md |
| Druid JavaScript RCE (CVE-2021-25646) | knowledge/web-apache-druid-rce.md |
| Flask/Werkzeug 调试台 PIN 与 RCE | knowledge/web-flask-werkzeug-debug.md |
| Django DEBUG/SECRET_KEY 利用 | knowledge/web-django-debug-config.md |
| 会话固定与注销不失效 | knowledge/web-session-fixation.md |
| 密码重置 Host 投毒/令牌爆破 | knowledge/web-password-reset-poisoning.md |
| 2FA 绕过: 响应篡改/暴力/备用码 | knowledge/web-2fa-bypass.md |
| IDOR 与批量赋值提权 | knowledge/web-idor-mass-assignment.md |
| 限流绕过: 头伪造/并发/分片 | knowledge/web-api-rate-limit-bypass.md |
| 开放重定向链到 SSRF/OAuth 窃取 | knowledge/web-open-redirect-chains.md |
| JSONP 劫持与回调注入 | knowledge/web-jsonp-hijacking.md |
| HTTP 方法覆盖/动词篡改 | knowledge/web-http-method-override.md |
| URL 解析差异: WHATWG vs RFC | knowledge/web-url-parser-confusion.md |
| Unicode 规范化/同形字绕过 | knowledge/web-unicode-normalization-bypass.md |
| Cookie 炸弹与头体积极限 | knowledge/web-cookie-bombing.md |
| SVG/PDF 文件 XSS 与 polyglot | knowledge/web-svg-pdf-xss.md |
| Symfony Profiler 泄露到 RCE | knowledge/web-symfony-profiler.md |
| Joomla CVE 链: 未授权/反序列化 | knowledge/web-joomla-cve-chains.md |
| Drupal CVE 链: Drupalgeddon/SQLi | knowledge/web-drupal-cve-chains.md |
| php-cgi Best-Fit 参数注入 RCE | knowledge/web-php-cgi-cve-2024-4577.md |
| Spring4Shell classLoader 写日志 shell | knowledge/web-spring4shell.md |
| Apache OFBiz 认证绕过/Groovy RCE | knowledge/web-ofbiz-rce.md |
| .git 泄露: 松散对象/packfile 还原 | knowledge/web-git-exposure.md |
| .svn 泄露: pristine 还原/entries | knowledge/web-svn-exposure.md |
| 备份与编辑器残留: .swp/~/.bak | knowledge/web-backup-files-exposure.md |
| Source Map 泄露还原前端源码 | knowledge/web-source-map-exposure.md |
| Swagger/OpenAPI 未授权接口枚举 | knowledge/web-swagger-openapi-exposure.md |
| phpinfo 信息泄露与 LFI 组合 | knowledge/web-phpinfo-disclosure.md |
| Citrix ADC: CVE-2019-19781/2023-4966 | knowledge/web-citrix-adc.md |
| FortiOS: CVE-2018-13379/2022-40684 | knowledge/web-fortinet-fortios.md |
| Pulse Secure/Ivanti: 文件读取与 RCE | knowledge/web-pulse-secure.md |
| Exchange ProxyLogon/ProxyShell | knowledge/web-exchange-proxyshell.md |
| Zabbix 会话伪造/SQL 注入 | knowledge/web-zabbix-session-forgery.md |
| Grafana 插件路径遍历/LFI | knowledge/web-grafana-lfi.md |
| /env+PropertySource 注入到 RCE | knowledge/web-springboot-actuator-env-property-rce.md |
| heapdump 离线取凭据/会话/JWT | knowledge/web-springboot-actuator-heapdump-forensics.md |
| /logfile 穿越与 logback 注入写 shell | knowledge/web-springboot-actuator-logfile-write.md |
| mappings/beans 端点测绘隐藏路由 | knowledge/web-springboot-actuator-mappings-recon.md |
| configprops 凭据收割与 Jasypt 密文 | knowledge/web-springboot-actuator-configprops-secrets.md |
| shutdown/threaddump/sessions 的 DoS 与劫持 | knowledge/web-springboot-actuator-shutdown-sessions.md |
| EndpointRequest 匹配器绕过 CVE-2025-22235 | knowledge/web-springboot-actuator-security-bypass.md |
| 2024-2026 Spring CVE 速查与打法索引 | knowledge/web-springboot-actuator-cve-2025-2026.md |
| Config Server 目录穿越与后端 SSRF | knowledge/web-springboot-cloud-config-server.md |
| Eureka 未授权注册与服务投毒 | knowledge/web-springboot-cloud-eureka.md |
| Cloud Function SpEL CVE-2022-22963 深挖 | knowledge/web-springboot-cloud-function.md |
| Data Flow Skipper RCE CVE-2024-37084 | knowledge/web-springboot-cloud-dataflow.md |
| Cloud Bus 消息注入触发批量 refresh | knowledge/web-springboot-cloud-bus-amqp.md |
| Feign URL 注入与重定向 SSRF | knowledge/web-springboot-openfeign-ssrf.md |
| 函数式 Web 框架路径穿越 CVE-2024-38816 | knowledge/web-springboot-path-traversal-2024.md |
| Spring Security 路径匹配绕过矩阵 | knowledge/web-springboot-security-path-bypass.md |
| OAuth2 授权码缺陷与 jku 注入 | knowledge/web-springboot-security-oauth2.md |
| Resource Server JWT 校验缺陷 | knowledge/web-springboot-jwt-resource-server.md |
| Thymeleaf 视图名注入到 SpEL RCE | knowledge/web-springboot-thymeleaf-ssti.md |
| Multipart 临时文件与解析差异 | knowledge/web-springboot-multipart-upload.md |
| Spring OXM/JAXB XXE 与 Jackson XML | knowledge/web-springboot-oxm-xxe.md |
| H2 console JNDI 与 INIT=RUNSCRIPT | knowledge/web-springboot-h2-console-rce.md |
| JDBC URL 参数注入到反序列化 | knowledge/web-springboot-jdbc-url-injection.md |
| devtools 远程重启与 LiveReload | knowledge/web-springboot-devtools-restart.md |
| Spring Boot Admin 未授权与实例投毒 | knowledge/web-springboot-admin-console.md |
| STOMP/SockJS 端点未授权与订阅越权 | knowledge/web-springboot-stomp-websocket.md |
| Batch jobParameters 与 Quartz 调度 RCE | knowledge/web-springboot-batch-quartz.md |
| Boot 3/Jakarta 迁移的安全差异 | knowledge/web-springboot3-jakarta-migration.md |
| WebFlux/Netty 走私与 DoS | knowledge/web-springboot-webflux-netty.md |
| Spring GraphQL 内省与字段级鉴权 | knowledge/web-springboot-graphql.md |
| Kafka/Rabbit 反序列化面 | knowledge/web-springboot-kafka-rabbit-deser.md |
| Jasypt 配置加密破解 | knowledge/web-springboot-jasypt-config.md |
| FastAPI 与 Starlette 攻击面 | knowledge/web-fastapi-starlette.md |
| Django ORM 与 admin 注入面 | knowledge/web-django-orm-admin.md |
| Django REST Framework 缺陷面 | knowledge/web-django-drf.md |
| Flask 应用层攻击面 | knowledge/web-flask-app-surface.md |
| Python 部署层与代理路由绕过 | knowledge/web-python-deploy-proxy.md |
| Spring Data 查询层注入 | knowledge/web-spring-data-repository-injection.md |
| Spring URI 构造、转发头与错误页 | knowledge/web-spring-url-forwarded-redirect.md |
| Spring Security 记住我与会话 | knowledge/web-spring-security-rememberme-session.md |
| Tomcat 写文件 RCE | knowledge/web-tomcat-put-partial-put.md |
| Quarkus / Micronaut / Helidon 攻击面 | knowledge/web-quarkus-micronaut.md |
| ZooKeeper 未授权与 Dubbo 服务面 | knowledge/web-zookeeper-dubbo.md |
| gRPC 服务面与 gRPC-Web 反射 | knowledge/web-grpc-web-reflection.md |
| Servlet 容器路由与 Filter 绕过 | knowledge/web-servlet-container-filter-bypass.md |
| 裸 RMI 与 JMX 远程攻击面 | knowledge/web-java-rmi-jmx-attack.md |
| ActiveMQ 与 Artemis 攻击面 | knowledge/web-activemq-artemis.md |
| CodeIgniter 4 / Yii2 / Slim 路由与注入 | knowledge/web-codeigniter-yii-slim.md |
| ASP.NET Core 密钥环与配置泄露 | knowledge/web-aspnet-core.md |
| Nuxt 3 / Remix / SvelteKit 服务端数据流 | knowledge/web-nuxt-remix-sveltekit.md |
| Node 沙箱逃逸 | knowledge/web-node-vm2-sandbox-cve.md |
| 单包竞态（limit overrun）：last-byte sync 与 HTTP/2 … | knowledge/web-single-packet-race.md |
| 客户端侧去同步：CL.0、TE.0 与 pause-based desync | knowledge/web-client-side-desync.md |
| HTTP/2 流层与帧层攻击 | knowledge/web-http2-stream-layer.md |
| TLS 终止层与信任边界 | knowledge/web-tls-mtls-sni.md |
| CDN 源站发现与回源绕过 | knowledge/web-cdn-origin-bypass.md |
| 通用 WAF 指纹识别与跨注入类型绕过 | knowledge/web-waf-fingerprint-bypass.md |
| JSON 解析器差异与重复键/类型混淆 | knowledge/web-json-parser-confusion.md |
| 解析层 DoS（ReDoS / 边界解析 / 深度放大） | knowledge/web-redos-parser-dos.md |
| 流式响应注入（SSE 事件伪造与 chunked 拆分） | knowledge/web-sse-stream-injection.md |
| XSLT/XPath 注入（样式表 RCE 与盲注枚举） | knowledge/web-xslt-injection.md |
| Jupyter、Ray、Gradio 与 MLflow 等 AI 数据服务的未授权访问与… | knowledge/web-jupyter-ray-gradio.md |
| Airflow、Superset 与 Metabase 数据编排与 BI 平台的认证伪造… | knowledge/web-airflow-superset-metabase.md |
| GitLab 与 Gitea 代码托管服务端的未授权面、账号接管与 RCE | knowledge/web-gitlab-gitea-attack.md |
| Confluence 与 Jira 全家桶的未授权 RCE、提权链与版本判定 | knowledge/web-confluence-jira-atlassian.md |
| SharePoint、MOVEit 与 Ivanti 网关的未授权链、反序列化与版本判定 | knowledge/web-sharepoint-moveit-ivanti.md |
| F5 BIG-IP 与 NGINX Plus 设备面 | knowledge/web-f5-bigip-networks.md |
| vCenter 与 ESXi 虚拟化面 | knowledge/web-vcenter-vmware-esxi.md |
| Prometheus/Consul/etcd 运维面 | knowledge/web-prometheus-consul-etcd-agent.md |
| Harbor / Nexus / Registry v2 镜像仓库 | knowledge/web-registry-harbor-nexus.md |
| RabbitMQ 与 Kafka Connect 管理面 | knowledge/web-rabbitmq-kafka-connect.md |
| Istio/Envoy 数据面攻防 | knowledge/web-istio-envoy-mesh.md |
| 浏览器 bot 攻击链 | knowledge/web-browser-bot-xss-chain.md |
| 浏览器安全边界：地址空间、PNA/LNA、Trusted Types 与 sandbox… | knowledge/web-browser-security-boundaries.md |
| Chrome DevTools 协议与 Electron | knowledge/web-devtools-cdp-electron.md |
| Web 上的 Windows 认证 | knowledge/web-kerberos-ntlm-web.md |
| Web 侧填充预言与 CBC 位翻转 | knowledge/web-padding-oracle.md |
| Web 侧哈希长度扩展与 MAC 误用 | knowledge/web-hash-length-extension.md |
| Web 业务逻辑漏洞滥用 | knowledge/web-business-logic-abuse.md |
| 验证码绕过：前端校验、答案泄露、图片识别与滑块行为验证 | knowledge/web-captcha-bypass.md |
| 前端加密与签名逆向 | knowledge/web-frontend-js-crypto-reverse.md |
| 注入上下文纵深：ORDER BY、LIMIT、GROUP BY 与 INSERT/UPD… | knowledge/web-sqli-context-orderby-limit.md |
| MySQL 专有手法 | knowledge/web-mysql-specific-tricks.md |
| Oracle 与 DB2 注入 | knowledge/web-oracle-db2-injection.md |
| MongoDB 注入深入 | knowledge/web-mongodb-injection-deep.md |
| SQL 注入到系统权限 | knowledge/web-sql-writefile-rce.md |
| ServiceNow / Salesforce 攻击面 | knowledge/web-saas-servicenow-salesforce.md |
| SAP NetWeaver / ABAP 攻击面 | knowledge/web-sap-netweaver.md |
| ClickHouse / OLAP 引擎攻击面 | knowledge/web-clickhouse-olap.md |
| SCIM 供应与 IdP | knowledge/web-scim-idp-keycloak.md |
| Serverless 与边缘函数攻击面 | knowledge/web-serverless-edge.md |
| API 网关攻击面 | knowledge/web-api-gateway-kong-apisix.md |
| VDF / 可验证延迟函数 | knowledge/crypto-vdf.md |
| 环签名 / key image | knowledge/crypto-ring-signatures.md |
| 混淆电路 / Yao | knowledge/crypto-garbled-circuits.md |
| 功耗侧信道 / CPA-DPA | knowledge/crypto-dpa-cpa-aes.md |
| STARK / FRI | knowledge/crypto-stark-fri.md |
| SMT/SAT 约束求解破哈希原像 | knowledge/crypto-sat-preimage-hash.md |
| 大整数分解工具链 | knowledge/crypto-integer-factorization.md |
| MAC 伪造族 | knowledge/crypto-mac-forgery.md |
| Merkle 树证明与验证器缺陷 | knowledge/crypto-merkle-proof.md |
| 背包与子集和问题 | knowledge/crypto-knapsack-subset.md |
| Schwartz–Zippel 引理与多项式恒等检测 | knowledge/crypto-schwartz-zippel.md |
| 链上取证 / RLP / 合约地址 | knowledge/misc-blockchain-forensics.md |
| LLM 提示注入 / Agent 劫持 | knowledge/misc-prompt-injection-llm.md |
| Windows EVTX 解析 | knowledge/misc-evtx-forensics.md |
| RTSP / ONVIF 摄像头 | knowledge/misc-rtsp-onvif-camera.md |
| 日志归一化 / 时间线重建 | knowledge/misc-log2timeline.md |
| Windows 注册表 hive 深度解析 | knowledge/misc-registry-hive-deep.md |
| USB HID 流量深度解析 | knowledge/misc-usb-hid-traffic.md |
| 反取证与痕迹对抗 | knowledge/misc-anti-forensics-techniques.md |
| 卫星遥感与地理空间数据 | knowledge/misc-satellite-geo.md |
| 3D 模型与 G-code 数据 | knowledge/misc-3d-model-gcode.md |
| 软件包供应链攻击面 | knowledge/misc-supply-chain-package.md |
| OCR 与文档图像重建 | knowledge/misc-ocr-document-reconstruction.md |
| 隐藏数问题与 ECDSA nonce 格攻击 | knowledge/crypto-hnp-ecdsa.md |
| GCM nonce 重用与 GHASH 伪造 | knowledge/crypto-gcm-forgery.md |
| AEAD 模式误用与降级攻击 | knowledge/crypto-aead-misuse.md |
| 后量子实现侧信道与解封装失败 | knowledge/crypto-pq-implementation.md |
| PLONK/Halo2 约束系统漏洞 | knowledge/crypto-plonk-halo2.md |
| Bulletproofs 范围证明与内积论证 | knowledge/crypto-bulletproofs.md |
| Sumcheck 协议与 GKR | knowledge/crypto-sumcheck-gkr.md |
| 承诺方案：Pedersen、向量与 KZG | knowledge/crypto-commitment-schemes.md |
| 不经意传输与恶意安全 MPC | knowledge/crypto-ot-mpc.md |
| 可验证随机函数 VRF | knowledge/crypto-vrf.md |
| 时间锁谜题与可验证延迟 | knowledge/crypto-time-lock.md |
| 码密码：McEliece 与 Goppa 码 | knowledge/crypto-mceliece.md |
| NTRU 格密码与解密失败 | knowledge/crypto-ntru.md |
| RLWE 样本与密钥恢复 | knowledge/crypto-rlwe.md |
| SM4 分组密码与差分/白盒 | knowledge/crypto-sm4.md |
| Enigma 转子机与古典机电密码 | knowledge/crypto-enigma.md |
| Hill 密码与矩阵型古典密码 | knowledge/crypto-hill-cipher.md |
| 一次性密码本重用与 crib dragging | knowledge/crypto-otp-misuse.md |
| Keccak 海绵结构与长度扩展替代 | knowledge/crypto-keccak-sponge.md |
| RSA-OAEP 与 Bleichenbacher 类攻击 | knowledge/crypto-rsa-oaep.md |
| 双变量 Coppersmith 与多项式小根 | knowledge/crypto-coppersmith-bivariate.md |
| p-adic 赋值与 LTE 引理 | knowledge/crypto-padic-lte.md |
| 奇异椭圆曲线与异常曲线 | knowledge/crypto-singular-curve.md |
| MOV/Frey–Rück 配对攻击 | knowledge/crypto-mov-attack.md |
| 小群攻击与无效曲线 | knowledge/crypto-small-subgroup.md |
| BLS 聚合签名与 rogue-key | knowledge/crypto-bls-signature.md |
| KZG 多项式承诺 | knowledge/crypto-kzg-commitment.md |
| Fiat-Shamir 变换缺陷 | knowledge/crypto-fiat-shamir.md |
| Sigma 协议与知识证明 | knowledge/crypto-sigma-protocols.md |
| 分布式密钥生成与 VSS | knowledge/crypto-dkg-vss.md |
| 全同态加密 TFHE/CKKS 与参数攻击 | knowledge/crypto-tfhe-ckks.md |
| NTFS $MFT 记录、fixup 与双时间戳 | knowledge/forensics-ntfs-mft.md |
| Windows Prefetch 执行痕迹（MAM/SCCA） | knowledge/forensics-windows-prefetch.md |
| Windows Amcache.hve 程序执行与文件溯源 | knowledge/forensics-windows-amcache.md |
| Windows SRUM（ESE 数据库）使用痕迹 | knowledge/forensics-windows-srum.md |
| Windows USN Journal 变更日志 | knowledge/forensics-windows-usn.md |
| Windows AppCompatCache（Shimcache）解析 | knowledge/forensics-windows-shimcache.md |
| Windows 卷影副本（VSS）历史文件提取 | knowledge/forensics-windows-vss.md |
| Windows hiberfil.sys 与 pagefile 内存取证 | knowledge/forensics-windows-hiberfil.md |
| Windows Jump List 与 AutomaticDestinations | knowledge/forensics-windows-jumplist.md |
| Windows LNK 快捷方式结构与时间戳伪造判据 | knowledge/forensics-windows-lnk.md |
| UsrClass.dat 与 Shellbags 目录访问痕迹 | knowledge/forensics-registry-usrclass.md |
| ext4 journal 与 inode 级删除恢复 | knowledge/forensics-ext4-journal.md |
| Btrfs CoW、子卷与快照取证 | knowledge/forensics-btrfs-snapshot.md |
| ZFS uberblock、ZIL 与数据集取证 | knowledge/forensics-zfs-forensics.md |
| APFS 容器、快照与加密卷取证 | knowledge/forensics-apfs.md |
| RAID/LVM 重组与条带偏移 | knowledge/forensics-raid-lvm.md |
| EWF/E01 证据容器解析 | knowledge/forensics-ewf-e01.md |
| VMDK/VHDX 虚拟磁盘解析 | knowledge/forensics-vmdk-vhdx.md |
| LUKS1/LUKS2 头与密钥槽恢复（AF 拆分/Argon2/头重建） | knowledge/forensics-luks.md |
| Windows 内存镜像结构化分析（KDBG/EPROCESS/VAD/分页） | knowledge/forensics-windows-memory.md |
| macOS 内存镜像与内核结构（slide/task/zone/压缩机） | knowledge/forensics-macos-memory.md |
| iOS sysdiagnose 日志包分析（logarchive/tracev3/panic/analytics… | knowledge/forensics-ios-sysdiagnose.md |
| Android bugreport 与 dumpsys 取证（logcat/dropbox/tombstone） | knowledge/forensics-android-bugreport.md |
| 容器 overlay2 层与运行时取证（whiteout/layerdb/containerd） | knowledge/forensics-container-overlay.md |
| Kubernetes 审计日志与集群取证 | knowledge/forensics-k8s-audit.md |
| Azure 活动日志与 Entra 登录取证 | knowledge/forensics-cloud-azure.md |
| GCP Cloud Audit Logs 取证 | knowledge/forensics-cloud-gcp.md |
| PCAP 中的 TLS 解密与明文恢复 | knowledge/forensics-tls-decrypt.md |
| SMB2 与 Kerberos 流量取证 | knowledge/forensics-smb-kerberos.md |
| 文件雕复与碎片重组 | knowledge/forensics-file-carving.md |
| systemd journal 二进制日志分析 | knowledge/misc-journald-logs.md |
| Shell 历史与命令审计取证 | knowledge/misc-shell-history.md |
| macOS plist 与 unified log 解析 | knowledge/misc-plist-unifiedlog.md |
| Volatility 3 内存镜像分析 | knowledge/misc-volatility3.md |
| Sleuth Kit 与磁盘镜像分析 | knowledge/misc-sleuthkit.md |
| YARA 规则与 capa 能力识别 | knowledge/misc-yara-capa.md |
| Sigma 检测规则与日志狩猎 | knowledge/misc-sigma.md |
| ATT&CK 战术映射与攻击链还原 | knowledge/misc-mitre-attack.md |
| 工业协议 S7comm/Modbus 分析 | knowledge/misc-s7comm-ics.md |
| AIS 船舶报文解析 | knowledge/misc-ais-ship.md |
| WebAssembly 沙箱与 CTF 解题 | knowledge/misc-wasm-sandbox.md |
| Lua 沙箱逃逸与字节码分析 | knowledge/misc-lua-sandbox.md |
| Java 沙箱与反序列化边界 | knowledge/misc-java-sandbox.md |
| Node.js 沙箱逃逸 | knowledge/misc-node-sandbox.md |
| Z3 约束求解与逆向建模 | knowledge/misc-z3-solver.md |
| PowerPC 逆向与 CTF 二进制 | knowledge/misc-powerpc.md |
| 棋类引擎逻辑与 CTF 博弈题 | knowledge/misc-chess-engine.md |
| 扑克/概率博弈类 CTF | knowledge/misc-poker-game.md |
| DNA/生物序列编码隐写 | knowledge/misc-dna-encoding.md |
| JSFuck/JS 混淆还原 | knowledge/misc-jsfuck.md |
| Emoji 与 Unicode 隐写 | knowledge/misc-emoji-cipher.md |
| 电子表格隐藏数据与公式分析 | knowledge/misc-spreadsheet-forensics.md |
| SQLite 数据库与 WAL 恢复 | knowledge/misc-sqlite-wal.md |
| DNSSEC 与 DNS 数据伪造 | knowledge/misc-dnssec.md |
| TOTP/HOTP 一次性口令分析 | knowledge/misc-totp-hotp.md |
| NTP 协议与时间伪造 | knowledge/misc-ntp.md |
| 赔率/博彩类题目的数学建模 | knowledge/misc-betting-odds.md |
| 控制系统仿真题（PID/状态空间） | knowledge/misc-control-system-sim.md |
| MIDI 文件与音频事件隐写 | knowledge/misc-midi.md |
| 零宽字符与不可见文本隐写 | knowledge/misc-zero-width.md |
| AndroidManifest 导出组件与权限面 | knowledge/mobile-android-manifest-exposure.md |
| Android Intent 重定向与隐式 Intent 劫持 | knowledge/mobile-android-intent-redirect.md |
| Android Deep Link/App Links 与参数注入 | knowledge/mobile-android-deeplink.md |
| Android Content Provider 路径穿越与 SQL 注入 | knowledge/mobile-android-content-provider.md |
| Android 广播接收器劫持与有序广播 | knowledge/mobile-android-broadcast-receiver.md |
| Android Keystore 与硬编码密钥 | knowledge/mobile-android-keystore.md |
| Android 证书绑定与流量拦截绕过 | knowledge/mobile-android-ssl-pinning.md |
| Android Native Hook 与 inline patch | knowledge/mobile-android-native-hook.md |
| Android 模拟器与虚拟环境检测对抗 | knowledge/mobile-android-emulator-detection.md |
| Android 任务劫持与 Activity 覆盖攻击 | knowledge/mobile-android-task-hijack.md |
| Android 无障碍服务滥用 | knowledge/mobile-android-accessibility.md |
| Android Device Admin 与设备管理器 | knowledge/mobile-android-device-admin.md |
| Android 备份、debuggable 与 run-as | knowledge/mobile-android-backup-debuggable.md |
| Android 媒体库、Scoped Storage 与文件共享 | knowledge/mobile-android-mediastore.md |
| ADB 暴露与调试接口攻击 | knowledge/mobile-android-adb-attack.md |
| Android 抓包：代理、VPN 与证书安装 | knowledge/mobile-android-mitm-capture.md |
| Android WebView 本地文件与桥接攻击 | knowledge/mobile-android-webview-local-file.md |
| Android 动态加载与插件化 | knowledge/mobile-android-dynamic-load.md |
| Android 构建配置与密钥泄露 | knowledge/mobile-android-gradle-secrets.md |
| Android 应用数据库与文件取证 | knowledge/mobile-android-sqlite-forensics.md |
| iOS URL Scheme 注册与劫持 | knowledge/mobile-ios-url-scheme.md |
| iOS Universal Link 与 Associated Domains | knowledge/mobile-ios-universal-link.md |
| iOS Keychain 与数据保护 | knowledge/mobile-ios-keychain.md |
| iOS 越狱检测与绕过 | knowledge/mobile-ios-jailbreak-detection.md |
| iOS dylib 注入与重签名 | knowledge/mobile-ios-dylib-injection.md |
| iOS Frida 动态分析 | knowledge/mobile-ios-frida.md |
| iOS XPC 与 Mach 服务 | knowledge/mobile-ios-xpc.md |
| iOS 数据保护类与文件加密 | knowledge/mobile-ios-data-protection.md |
| iOS IPA 解密与二进制提取 | knowledge/mobile-ios-ipa-decrypt.md |
| iOS WKWebView 与 JS Bridge | knowledge/mobile-ios-wkwebview.md |
| 经典 House of 系列逐条实战 | knowledge/pwn-house-of-classic.md |
| fork 型服务的爆破与状态复用 | knowledge/pwn-fork-server-brute.md |
| 静态 PIE 与 ret2syscall/ret2dlresolve | knowledge/pwn-static-pie-ret2syscall.md |
| uClibc/musl 堆与 glibc 差异 | knowledge/pwn-uclibc-heap.md |
| Large Bin Attack 与 unsorted bin 细节 | knowledge/pwn-largebin-attack.md |
| one_gadget 约束与可用性判断 | knowledge/pwn-one-gadget.md |
| AArch64 ROP 与调用约定 | knowledge/pwn-arm64-rop.md |
| MIPS 栈溢出与 shellcode | knowledge/pwn-mips-rop.md |
| C++ shared_ptr/unique_ptr 与 UAF | knowledge/pwn-cpp-shared-ptr-uaf.md |
| Lua C API 误用与类型混淆 | knowledge/pwn-lua-c-api.md |
| OpenSSH regreSSHion 类信号处理漏洞 | knowledge/pwn-openssh-regresshion.md |
| Samba 堆溢出与协议栈利用 | knowledge/pwn-samba-heap.md |
| runc 容器逃逸与文件描述符继承 | knowledge/pwn-runc-escape.md |
| cgroup v1/v2 提权面 | knowledge/pwn-cgroup-v2.md |
| polkit 认证绕过漏洞利用 | knowledge/pwn-polkit.md |
| sudo 提权漏洞族 | knowledge/pwn-sudo-cve.md |
| DirtyCred 与内核凭证替换 | knowledge/pwn-dirtycred.md |
| OverlayFS 提权与文件能力 | knowledge/pwn-overlayfs.md |
| userfaultfd 利用与内核配置 | knowledge/pwn-userfaultfd.md |
| 网络栈 sk_buff 与内核堆布局 | knowledge/pwn-skbuff.md |
| AppContainer/沙箱进程逃逸 | knowledge/pwn-appcontainer.md |
| 内核池与 Pool Party 类技术 | knowledge/pwn-pool-partition.md |
| iOS 沙箱逃逸与内核攻击面 | knowledge/pwn-ios-sandbox.md |
| GPU/图形驱动攻击面 | knowledge/pwn-graphics-driver.md |
| KVM/虚拟化逃逸 | knowledge/pwn-kvm-virt.md |
| 浏览器 IPC 与沙箱逃逸 | knowledge/pwn-firefox-ipc.md |
| Hermes/JS 引擎 JIT 漏洞 | knowledge/pwn-hermes-jit.md |
| Node.js 原生插件与内存破坏 | knowledge/pwn-nodejs-addon.md |
| macOS 内核扩展 UAF | knowledge/pwn-macos-kext-uaf.md |
| TLS/DTV 劫持与静态 TLS 攻击 | knowledge/pwn-tls-dtv-hijack.md |
| angr 符号执行实战 | knowledge/reverse-angr.md |
| Nuitka/Cython 编译产物还原 | knowledge/reverse-nuitka-cython.md |
| PyInstaller 打包程序还原 | knowledge/reverse-pyinstaller.md |
| GraalVM Native Image 逆向 | knowledge/reverse-graalvm-native.md |
| .NET NativeAOT 与 R2R 逆向 | knowledge/reverse-dotnet-nativeaot.md |
| Unity IL2CPP 与 global-metadata | knowledge/reverse-il2cpp-metadata.md |
| Cocos2d-x 游戏资源与脚本 | knowledge/reverse-cocos2d-x.md |
| Wails/Electron 混合应用逆向 | knowledge/reverse-wails.md |
| Rust 异步与 Future 状态机逆向 | knowledge/reverse-rust-async.md |
| C++20 协程与模板展开 | knowledge/reverse-cpp-coroutine.md |
| Kotlin/Native 与 KMP 产物 | knowledge/reverse-kotlin-native.md |
| Go plugin 与 c-shared 库分析 | knowledge/reverse-go-plugin-cshared.md |
| macOS Universal 二进制与 dyld 缓存 | knowledge/reverse-macos-universal.md |
| Swift 符号还原与 demangle | knowledge/reverse-swift-demangle.md |
| HarmonyOS HAP 与 ABC 字节码 | knowledge/reverse-harmony-abc.md |
| MSI 安装包与自定义动作 | knowledge/reverse-msi-custom-actions.md |
| ClickOnce 部署与清单分析 | knowledge/reverse-clickonce.md |
| NSIS 安装包解包与脚本还原 | knowledge/reverse-nsis.md |
| Inno Setup 安装包分析 | knowledge/reverse-inno.md |
| VS Code 扩展逆向 | knowledge/reverse-vscode-extension.md |
| JetBrains 插件逆向 | knowledge/reverse-jetbrains-plugin.md |
| Blender 插件与 Python 字节码 | knowledge/reverse-blender-addon.md |
| 汽车 UDS 诊断协议逆向 | knowledge/reverse-uds-diagnostics.md |
| SOME/IP 与车载以太网协议 | knowledge/reverse-someip.md |
| DDS 发布订阅协议分析 | knowledge/reverse-dds.md |
| OPC UA 协议与二进制编码 | knowledge/reverse-opcua.md |
| Unreal Engine .uasset 解析 | knowledge/reverse-ue-uasset.md |
| Zephyr RTOS 固件逆向 | knowledge/reverse-zephyr.md |
| VxWorks 固件与符号恢复 | knowledge/reverse-vxworks.md |
| LLVM IR 与 bitcode 逆向 | knowledge/reverse-llvm-ir.md |
| PostgreSQL COPY PROGRAM 与扩展注入 | knowledge/web-postgres-copy-program.md |
| Oracle PL/SQL 与 Java 存储过程 | knowledge/web-oracle-plsql-java.md |
| MSSQL CLR 程序集与 OLE 自动化 | knowledge/web-mssql-clr-ole.md |
| Elasticsearch Painless 脚本注入与 RCE | knowledge/web-elasticsearch-painless.md |
| PHP Session 与上传进度利用 | knowledge/web-php-session-upload-progress.md |
| phpMyAdmin 与 Adminer 攻击面 | knowledge/web-phpmyadmin-adminer.md |
| Kibana 未授权与原型链污染 | knowledge/web-kibana.md |
| Jenkins Pipeline 与 Groovy 沙箱 | knowledge/web-jenkins-pipeline.md |
| GitHub Actions 工作流注入 | knowledge/web-github-actions.md |
| GitLab CI 与 Runner 利用 | knowledge/web-gitlab-runner.md |
| AWS Lambda 与事件注入 | knowledge/web-aws-lambda.md |
| Cloudflare Workers 与边缘运行时 | knowledge/web-cloudflare-workers.md |
| Vercel/Netlify 部署面与函数 | knowledge/web-vercel-netlify.md |
| 无头浏览器渲染型 SSRF/XSS | knowledge/web-headless-browser-render.md |
| Magento 电商漏洞面 | knowledge/web-magento.md |
| CakePHP 框架漏洞与利用 | knowledge/web-cakephp.md |
| Zimbra 邮件系统漏洞链 | knowledge/web-zimbra.md |
| Nextcloud 文件平台漏洞 | knowledge/web-nextcloud.md |
| Trusted Types 与 DOM XSS 绕过 | knowledge/web-trusted-types.md |
| WebDAV/FTP 上传与执行 | knowledge/web-webdav-ftp.md |
| ASP.NET ViewState 反序列化 | knowledge/web-aspnet-viewstate.md |
| .NET 反序列化 gadget 与利用 | knowledge/web-dotnet-ysoserial.md |
| Envoy 管理接口与配置滥用 | knowledge/web-envoy-admin.md |
| Traefik 路由与中间件漏洞 | knowledge/web-traefik.md |
| HAProxy 配置与请求走私 | knowledge/web-haproxy.md |
| Deno/Bun 运行时安全边界 | knowledge/web-deno-bun.md |
| 图像/视频处理链命令注入 | knowledge/web-imagemagick-ffmpeg.md |
| Webshell 流量特征与检测绕过 | knowledge/web-webshell-traffic.md |
| Django Session 与签名机制 | knowledge/web-django-session.md |
| JDWP 调试端口与远程代码执行 | knowledge/web-jdwp.md |

| Linux eBPF 与 io_uring 监控盲区 | knowledge/misc-linux-ebpf-evasion.md |
| Linux LD_PRELOAD 用户态 Rootkit | knowledge/misc-linux-ldpreload-rootkit.md |
| macOS EndpointSecurity 与公证规避 | knowledge/misc-macos-endpointsecurity.md |
| macOS TCC 与 Gatekeeper 绕过 | knowledge/misc-macos-tcc-gatekeeper.md |
| Windows AMSI 对抗现状与可用绕过面 | knowledge/misc-windows-amsi-bypass-current.md |
| AMSI Provider 与 COM 注册滥用 | knowledge/misc-windows-amsi-provider.md |
| API 哈希与运行时解析 | knowledge/misc-windows-api-hashing.md |
| .NET AppDomainManager 注入 | knowledge/misc-windows-appdomainmanager.md |
| BYOVD 与脆弱驱动击杀 EDR | knowledge/misc-windows-byovd.md |
| 回调与线程池执行注入 | knowledge/misc-windows-callback-injection.md |
| COM 劫持与 Shell 扩展持久化 | knowledge/misc-windows-com-hijacking.md |
| 容器镜像与快捷方式投递（ISO/IMG/VHD/LNK） | knowledge/misc-windows-container-delivery.md |
| DLL 搜索顺序与代理转发劫持 | knowledge/misc-windows-dll-search-order.md |
| DLL 侧加载与签名程序配对 | knowledge/misc-windows-dll-sideloading.md |
| 驱动签名策略、HVCI 与测试签名 | knowledge/misc-windows-driver-signing.md |
| Defender/EDR 遥测位与规避取舍 | knowledge/misc-windows-edr-telemetry.md |
| 直接与间接系统调用（Syscall Stub 与门控） | knowledge/misc-windows-indirect-syscalls.md |
| LOLBAS 执行链与日志特征 | knowledge/misc-windows-lolbins.md |
| MOTW 绕过与 Zone.Identifier 对抗 | knowledge/misc-windows-motw.md |
| MSI、ClickOnce 与 AppInstaller 投递 | knowledge/misc-windows-msi-clickonce.md |
| PE 静态免杀：头、节区与导入表 | knowledge/misc-windows-pe-static-evasion.md |
| 父进程、命令行与令牌伪造 | knowledge/misc-windows-ppid-spoofing.md |
| Process Hollowing 与 Doppelgänging 家族 | knowledge/misc-windows-process-hollowing.md |
| 现代进程注入原语（APC/线程劫持/Early Bird） | knowledge/misc-windows-process-injection-modern.md |
| 签名二进制代理执行（Signed Binary Proxy） | knowledge/misc-windows-signed-binary-proxy.md |
| 字符串加密与栈上构造 | knowledge/misc-windows-string-encryption.md |
| 用户态 Hook 移除（Unhooking）与重映射 | knowledge/misc-windows-unhooking.md |
| 回调执行型 Shellcode | knowledge/pwn-shellcode-callback-execution.md |
| Egghunter 与小缓冲利用 | knowledge/pwn-shellcode-egghunter.md |
| 加密 Shellcode Loader | knowledge/pwn-shellcode-encrypted-loader.md |
| PEB 遍历与动态 API 解析 Shellcode | knowledge/pwn-shellcode-peb-walk.md |
| 分阶段 Shellcode Loader | knowledge/pwn-shellcode-staged-loader.md |
| 纯 Syscall Shellcode（无导入表） | knowledge/pwn-shellcode-syscall-only.md |
| Authenticode 签名滥用与窃取 | knowledge/reverse-authenticode-abuse.md |
| .NET 混淆免杀（ConfuserEx 之后） | knowledge/reverse-dotnet-obfuscation-evasion.md |
| 驱动签名绕过与证书滥用 | knowledge/reverse-driver-signing-bypass.md |
| macOS 代码签名与公证规避 | knowledge/reverse-macos-codesign-evasion.md |
| Packer/Crypter 工程与检测对抗 | knowledge/reverse-packer-crypter-engineering.md |
| PE 头与节区伪装免杀 | knowledge/reverse-pe-header-evasion.md |
| 命令注入的 WAF 变形与盲区 | knowledge/web-command-injection-waf-bypass.md |
| 上传检测与沙箱/二次渲染绕过 | knowledge/web-upload-sandbox-evasion.md |
| 云 WAF 语义引擎绕过 | knowledge/web-waf-bypass-cloud-vendor.md |
| WAF 编码层绕过（Unicode/JSON/分块） | knowledge/web-waf-bypass-encoding.md |
| GraphQL 查询层 WAF 绕过 | knowledge/web-waf-bypass-graphql.md |
| HTTP/2 与 HTTP/3 层 WAF 绕过 | knowledge/web-waf-bypass-http2-http3.md |
| 机器学习与语义 WAF 对抗 | knowledge/web-waf-bypass-ml-semantic.md |
| WAF 解析差异绕过（WAFFLED 类） | knowledge/web-waf-bypass-parser-discrepancy.md |
| TLS 指纹与 JA3/JA4 规避 | knowledge/web-waf-bypass-tls-fingerprint.md |
| JSP/ASPX Webshell 免杀 | knowledge/web-webshell-jsp-aspx-av-bypass.md |
| PHP Webshell 免杀与静态特征规避 | knowledge/web-webshell-php-av-bypass.md |
| Webshell 静态特征与熵规避 | knowledge/web-webshell-static-signature-evasion.md |
| NtCreateUserProcess 直接进程创建 | knowledge/reverse-ntcreateuserprocess-exec.md |
| NtMapViewOfSection 跨进程节映射注入 | knowledge/reverse-section-map-injection.md |
| ALPC 端口消息注入 | knowledge/reverse-alpc-injection.md |
| rpcrt4 远程调用链注入 | knowledge/reverse-rpcrt4-injection.md |
| AppInit_DLLs 与 IFEO 执行面 | knowledge/reverse-appinit-ifeo.md |
| Fiber 纤程本地执行转移 | knowledge/reverse-fiber-execution.md |
| UUID Shellcode 编码 | knowledge/reverse-uuid-shellcode.md |
| MAC 与 IPv6 Shellcode 编码 | knowledge/reverse-mac-ipv6-shellcode.md |
| Donut PE 转 Shellcode 加载 | knowledge/reverse-donut-loader.md |
| sRDI 反射 DLL 转 Shellcode | knowledge/reverse-srdi-loader.md |
| COFF 与 BOF 加载 | knowledge/reverse-coff-bof-loader.md |
| 栈加密与休眠期栈隐藏 | knowledge/reverse-stack-encryption.md |
| Shellcode 隐写载体 | knowledge/reverse-shellcode-stego.md |
| WMI 沙箱指纹探针 | knowledge/reverse-wmi-sandbox-probe.md |
| 显示与设备指纹 | knowledge/reverse-display-fingerprint.md |
| 音频与摄像头设备栈探测 | knowledge/reverse-device-stack-probe.md |
| 用户画像痕迹检查 | knowledge/reverse-user-profile-triage.md |
| 域加入与环境键控 | knowledge/reverse-domain-join-gating.md |
| Locale 与地域键控 | knowledge/reverse-locale-geofencing.md |
| EDR 进程与服务枚举 | knowledge/reverse-edr-process-enumeration.md |
| 网络配置与 DC 发现 | knowledge/reverse-network-dc-discovery.md |
| BYOI 安装器滥用与 EDR 击杀窗口 | knowledge/reverse-byoi-installer-abuse.md |
| EDR 服务降级与回滚 | knowledge/reverse-edr-service-downgrade.md |
| PPL 保护绕过 | knowledge/reverse-ppl-bypass.md |
| SSDT 与 IDT Hook 对抗 | knowledge/reverse-ssdt-idt-hooks.md |
| HVCI 与 PatchGuard 绕过面 | knowledge/reverse-hvci-patchguard-bypass.md |
| CDN Fronting 前置 | knowledge/reverse-cdn-fronting.md |
| Domain Fronting 与 SNI 分离 | knowledge/reverse-domain-fronting.md |
| Malleable C2 Profile | knowledge/reverse-malleable-c2-profile.md |
| DoH 与 DoT 隐蔽信道 | knowledge/reverse-doh-dot-c2.md |
| DNS TXT 与 AAAA 隧道 | knowledge/reverse-dns-tunnel-c2.md |
| SaaS 中继 C2 | knowledge/reverse-saas-c2-relay.md |
| P2P C2 无中心节点 | knowledge/reverse-p2p-c2.md |
| Dead Drop Resolver | knowledge/reverse-dead-drop-resolver.md |
| HTML Smuggling 浏览器侧落地 | knowledge/reverse-html-smuggling.md |
| SVG Smuggling 载荷投递 | knowledge/reverse-svg-smuggling.md |
| OneNote 内嵌载荷投递 | knowledge/reverse-onenote-delivery.md |
| search-ms URI 投递 | knowledge/reverse-search-ms-delivery.md |
| library-ms 与 website 投递 | knowledge/reverse-library-ms-delivery.md |
| XLL 与 Excel 4.0 执行 | knowledge/reverse-xll-excel4-delivery.md |
| CHM 帮助文件投递 | knowledge/reverse-chm-delivery.md |
| MSIX 与 AppX 信任链 | knowledge/reverse-msix-appx-trust.md |
| macOS launchd 持久化 | knowledge/reverse-macos-launchd-persistence.md |
| macOS XPC 服务滥用 | knowledge/reverse-macos-xpc-abuse.md |
| macOS SIP 绕过 | knowledge/reverse-macos-sip-bypass.md |
| Linux ptrace 注入 | knowledge/reverse-linux-ptrace-injection.md |
| Linux userfaultfd 规避 | knowledge/reverse-linux-userfaultfd-evasion.md |
| Linux io_uring 后门 | knowledge/reverse-linux-io-uring-rootkit.md |
| Kubernetes 审计规避 | knowledge/reverse-k8s-audit-evasion.md |
| Rust 静态 Loader | knowledge/reverse-rust-loader.md |
| Go 静态 Loader | knowledge/reverse-go-loader.md |
| Nim 与 Zig Loader | knowledge/reverse-nim-zig-loader.md |
| .NET CLR Hosting 加载 | knowledge/reverse-clr-hosting-loader.md |
| PowerShell Runspace 内存执行 | knowledge/reverse-powershell-runspace.md |
| Electron ASAR 加载 | knowledge/reverse-electron-asar-loader.md |
| 云日志规避 | knowledge/reverse-cloud-log-evasion.md |

| 滚动 XOR 与位置相关密钥 | knowledge/pwn-shellcode-rolling-xor.md |
| 加法与减法链式编码 | knowledge/pwn-shellcode-add-sub-chain.md |
| ROL/ROR 与字节置换编码 | knowledge/pwn-shellcode-ror-permutation.md |
| x64 字母数字编码 | knowledge/pwn-shellcode-alphanumeric-x64.md |
| 可打印 ASCII 编码 | knowledge/pwn-shellcode-printable-ascii.md |
| UTF-16 宽字符 Shellcode | knowledge/pwn-shellcode-utf16-wide.md |
| 大小写不敏感字母表编码 | knowledge/pwn-shellcode-case-insensitive.md |
| Hex 字符集与数字编码 | knowledge/pwn-shellcode-hex-charset.md |
| URL/JSON/XML 元字符安全编码 | knowledge/pwn-shellcode-meta-safe.md |
| Z3 求解坏字符约束 | knowledge/pwn-shellcode-z3-constraints.md |
| 自修改解码器与指令缓存刷新 | knowledge/pwn-smc-self-decoder.md |
| 嵌套解码器 | knowledge/pwn-nested-decoder.md |
| 多态引擎：指令替换与寄存器轮换 | knowledge/pwn-polymorphic-engine.md |
| 变形引擎：垃圾指令与等价重写 | knowledge/pwn-metamorphic-engine.md |
| 哈希驱动按需解码 | knowledge/pwn-hash-driven-decoder.md |
| 环境绑定密钥 | knowledge/pwn-env-bound-key.md |
| 白盒密钥拆分 | knowledge/pwn-whitebox-key-split.md |
| 解码 Stub 指令级多态 | knowledge/pwn-stub-polymorphism.md |
| 解码 Stub 控制流平坦化 | knowledge/pwn-stub-control-flatten.md |
| 解码器指纹规避 | knowledge/pwn-decoder-fingerprint.md |
| 双视图 Section 映射 | knowledge/pwn-dual-view-section.md |
| SEC_IMAGE 节空隙与新增节 | knowledge/pwn-sec-image-slack.md |
| 模块踩踏/DLL 镂空/模块重载 | knowledge/pwn-module-stomping-family.md |
| MEM_IMAGE 伪装与 .text 补丁 | knowledge/pwn-mem-image-patch.md |
| 可执行堆 | knowledge/pwn-executable-heap.md |
| 栈执行与 Stack Pivot | knowledge/pwn-stack-execution-pivot.md |
| JIT 区复用 | knowledge/pwn-jit-region-reuse.md |
| 线程池回调执行 | knowledge/pwn-threadpool-execution.md |
| APC 变体与 Ex2 调度 | knowledge/pwn-apc-variants.md |
| 无新线程上下文重定向 | knowledge/pwn-context-redirect.md |
| 调用栈伪造 | knowledge/pwn-callstack-spoofing.md |
| 栈展开伪造 | knowledge/pwn-unwind-spoofing.md |
| ETW-TI 与 DR 寄存器抗规避 | knowledge/pwn-etw-ti-dr-registers.md |
| 硬件断点与 VEH 对抗 | knowledge/pwn-hw-breakpoint-evasion.md |
| ThreadHideFromDebugger 隐藏 | knowledge/pwn-hide-from-debugger.md |
| XFG 合法目标复用 | knowledge/pwn-xfg-reuse.md |
| InstrumentationCallback 回调劫持 | knowledge/pwn-instrumentation-callback.md |
| ACG 线程级豁免 | knowledge/pwn-acg-exemption.md |
| 缓解策略查询与降级 | knowledge/pwn-mitigation-downshift.md |
| ETW-TI 事件字段规避 | knowledge/pwn-etw-ti-fields.md |
| PE-sieve shellc 特征规避 | knowledge/pwn-pe-sieve-evasion.md |
| 映像页不一致规避 | knowledge/pwn-image-mismatch-evasion.md |
| Moneta 扫描规避 | knowledge/pwn-moneta-evasion.md |
| YARA/熵/字符串规则规避 | knowledge/pwn-yara-entropy-evasion.md |
| 低熵与英文文本 Shellcode | knowledge/pwn-low-entropy-shellcode.md |
| 非连续分片与别名映射 | knowledge/pwn-fragmented-mapping.md |
| 休眠混淆（Ekko/Foliage/RtlCreateTimer） | knowledge/pwn-sleep-obfuscation-current.md |
| Sleepmask 与 BeaconGate | knowledge/pwn-sleepmask-beacongate.md |
| 自毁与一次执行 | knowledge/pwn-self-destruct.md |
| 沙箱指纹规避 | knowledge/pwn-sandbox-fingerprint.md |
| Threadless Injection | knowledge/pwn-threadless-injection.md |
| PoolParty 线程池注入 | knowledge/pwn-poolparty-injection.md |
| Process Ghosting | knowledge/pwn-process-ghosting.md |
| Doppelgänging/Herpaderping/事务镂空 | knowledge/pwn-doppelganger-family.md |
| NtCreateSection 远程映射 | knowledge/pwn-section-remote-map.md |
| NtCreateThreadEx 与 RtlCreateUserThread | knowledge/pwn-thread-create-primitives.md |
| QueueUserAPC2/SpecialUserAPC | knowledge/pwn-queue-user-apc2.md |
| 加载器通知与 TLS 回调 | knowledge/pwn-loader-notification-tls.md |
| FLS/ETW 回调执行面 | knowledge/pwn-callback-execution-surfaces.md |
| 线程劫持与 SetThreadContext | knowledge/pwn-thread-hijack.md |
| memfd_create 与 fexecve | knowledge/pwn-memfd-fexecve.md |
| RW→RX 与 mprotect/mremap | knowledge/pwn-wx-two-step.md |
| seccomp 白名单 ORW | knowledge/pwn-seccomp-orw.md |
| seccomp 架构绕过 | knowledge/pwn-seccomp-arch-bypass.md |
| shm_open 与 memfd_secret | knowledge/pwn-memfd-secret-shm.md |
| openat2/sendfile/splice 受限 IO | knowledge/pwn-openat2-splice.md |
| SIGSYS 与 SECCOMP_RET_USER_NOTIF | knowledge/pwn-sigsys-user-notif.md |
| PR_SET_VMA_ANON_NAME 伪装 | knowledge/pwn-vma-anon-name.md |
| clone3/vfork 无 fork 执行 | knowledge/pwn-clone3-vfork.md |
| PKU/pkey_mprotect 执行权限 | knowledge/pwn-pku-exec.md |
| ARM64 svc 与 PAC/BTI | knowledge/pwn-arm64-svc-pac.md |
| RISC-V ecall 与 fence.i | knowledge/pwn-riscv-ecall.md |
| MIPS cache 一致性与延迟槽 | knowledge/pwn-mips-cache-delay.md |
| macOS MAP_JIT 与 JIT 写保护 | knowledge/pwn-macos-map-jit.md |
| iOS dynamic-codesigning 权限 | knowledge/pwn-ios-dynamic-codesign.md |
| Android memfd/ashmem/JIT cache | knowledge/pwn-android-anon-exec.md |
| WASM JIT code space 与 W^X | knowledge/pwn-wasm-jit-wx.md |
| 网络 Stage：DNS/HTTP/SMB | knowledge/pwn-network-stager.md |
| 注册表/WMI/COM/Section 载体 | knowledge/pwn-image-stager.md |
| CTF 极小缓冲与可打印栈迁移 | knowledge/pwn-ctf-tiny-buffer.md |
| DKOM 进程断链与三表交叉 | knowledge/forensics-dkom-process-unlink.md |
| VAD 树摘除与私有 RX 隐藏 | knowledge/forensics-vad-private-rx-hiding.md |
| PEB/Ldr 模块链表断链 | knowledge/forensics-peb-ldr-unlink.md |
| ETHREAD 线程断链与 SystemThread 伪装 | knowledge/forensics-ethread-unlink.md |
| Process Hollowing 与 Doppelgänging 的内存残片 | knowledge/forensics-hollowing-memory-residue.md |
| Process Ghosting 与 Herpaderping 的删除文件证据 | knowledge/forensics-ghosting-deleted-file-evidence.md |
| 内存载荷加密与 sleep 混淆的证据窗口 | knowledge/forensics-memory-payload-sleep.md |
| 反内存采集：阻断 LiME/AVML/WinPmem | knowledge/forensics-anti-memory-acquisition.md |
| 取证工具指纹对抗 | knowledge/forensics-forensic-tool-fingerprint.md |
| 崩溃转储、WER 与 pagefile 清理 | knowledge/forensics-crashdump-wer-pagefile.md |
| USN Journal 删除与截断 | knowledge/forensics-usn-journal-deletion.md |
| $LogFile 回绕与伪造 | knowledge/forensics-logfile-wrap-forgery.md |
| MFT SI/FN 双时间戳定向篡改 | knowledge/forensics-mft-timestomp-si-fn.md |
| 短名、ADS 与目录索引伪装 | knowledge/forensics-shortname-ads-disguise.md |
| Prefetch 删除与禁用 | knowledge/forensics-prefetch-removal.md |
| Amcache/Shimcache/SRUM 定向清理 | knowledge/forensics-registry-artifact-wipe.md |
| VSS 删除与差异区清理 | knowledge/forensics-vss-diff-area-deletion.md |
| 文件雕复对抗 | knowledge/forensics-carving-resistance.md |
| SSD TRIM、GC 与 secure erase 的恢复窗口 | knowledge/forensics-ssd-trim-gc-window.md |
| HPA/DCO 与服务区隐藏 | knowledge/forensics-hpa-dco-service-area.md |
| EVTX 单条删除与通道清除 | knowledge/forensics-evtx-record-deletion.md |
| EVTX 二进制修补与事件注入 | knowledge/forensics-evtx-binary-patch.md |
| ETW 用户态补丁致盲 | knowledge/forensics-etw-userpatch.md |
| ETW-TI 内核 registration handle 摘链 | knowledge/forensics-etwti-registration-dkom.md |
| Sysmon 句柄复制与 ETW 对象篡改 | knowledge/forensics-sysmon-handle-duplication.md |
| AMSI provider 禁用与 patchless AMSI | knowledge/forensics-amsi-provider-disable.md |
| PowerShell 4104/转录抑制 | knowledge/forensics-powershell-logging-evasion.md |
| Defender/MDE 排除项与事件抑制 | knowledge/forensics-defender-exclusion-suppression.md |
| EDR-Freeze 与 WER PPL 挂起安全进程 | knowledge/forensics-edr-freeze-wer-ppl.md |
| 时钟偏移与时间线拼接伪造 | knowledge/forensics-clock-skew-timeline-forgery.md |
| journald vacuum 与轮转清理 | knowledge/forensics-journald-vacuum.md |
| syslog/auth.log 截断与 inode 证据 | knowledge/forensics-syslog-inode-truncation.md |
| auditd 规则删除与服务停止 | knowledge/forensics-auditd-rule-suppression.md |
| wtmp/utmp/lastlog 编辑 | knowledge/forensics-wtmp-utmp-editing.md |
| shell history 清除与 HISTFILE 重定向 | knowledge/forensics-shell-history-evasion.md |
| ext4 journal 与 inode 时间戳篡改 | knowledge/forensics-ext4-timestamp-tamper.md |
| eBPF/LKM rootkit 的隐藏与反查 | knowledge/forensics-ebpf-lkm-rootkit-hiding.md |
| /proc 与 /sys 视图伪造 | knowledge/forensics-proc-sys-view-spoofing.md |
| systemd unit/timer 痕迹清除 | knowledge/forensics-systemd-unit-cleanup.md |
| 容器逃逸后的宿主机日志缺口 | knowledge/forensics-container-host-log-gap.md |
| macOS unified log 删除与 log erase | knowledge/forensics-unifiedlog-erase.md |
| FSEvents 与 Spotlight 索引清理 | knowledge/forensics-fsevents-spotlight-cleanup.md |
| TCC.db 篡改与授权伪造 | knowledge/forensics-tcc-db-tamper.md |
| launchd 持久化痕迹删除 | knowledge/forensics-launchd-persistence-cleanup.md |
| EndpointSecurity 客户端盲区 | knowledge/forensics-endpointsecurity-blindspot.md |
| iOS sysdiagnose 裁剪 | knowledge/forensics-sysdiagnose-trim.md |
| iOS 备份与 Keychain 清除 | knowledge/forensics-ios-backup-keychain-erase.md |
| Android logcat/dropbox 清理 | knowledge/forensics-android-logcat-cleanup.md |
| Android 文件擦除、TRIM 与 f2fs GC | knowledge/forensics-android-trim-f2fs.md |
| 移动端媒体时间戳与 EXIF 伪造 | knowledge/forensics-mobile-exif-timestamp.md |
| PCAP snaplen 与捕获过滤规避 | knowledge/forensics-pcap-snaplen-filter.md |
| TCP 分段/重叠/分片规避 | knowledge/forensics-tcp-reassembly-evasion.md |
| TLS 指纹伪装（JA3/JA4/uTLS） | knowledge/forensics-tls-ja-fingerprint-spoof.md |
| ECH/DoH/DoT 下的可见性缺口 | knowledge/forensics-ech-doh-dot.md |
| 域前置与 CDN 前置 | knowledge/forensics-domain-fronting-cdn.md |
| DNS 隧道与 DoH 外传 | knowledge/forensics-dns-tunnel-doh-exfil.md |
| QUIC/HTTP3 旁路 | knowledge/forensics-quic-http3-bypass.md |
| 包时间戳、TSval 与序号伪造 | knowledge/forensics-packet-timestamp-forgery.md |
| ICMP/DNS/HTTP 隐蔽信道 | knowledge/forensics-covert-channel-encoding.md |
| NetFlow/IPFIX 采样规避 | knowledge/forensics-netflow-sampling-evasion.md |
| CloudTrail StopLogging 与 DeleteTrail | knowledge/forensics-cloudtrail-stoplogging.md |
| CloudTrail S3 bucket policy 篡改 | knowledge/forensics-cloudtrail-bucket-policy.md |
| CloudWatch/Firehose 日志管道丢事件 | knowledge/forensics-log-pipeline-drop.md |
| GuardDuty 抑制规则与自动归档 | knowledge/forensics-guardduty-suppression.md |
| Azure 诊断设置关闭与保留期缩短 | knowledge/forensics-azure-diagnostic-off.md |
| GCP audit sink 删除与排除项 | knowledge/forensics-gcp-sink-removal.md |
| K8s audit policy 删除与 level 降低 | knowledge/forensics-k8s-audit-downgrade.md |
| Falco ConfigMap 与规则篡改 | knowledge/forensics-falco-config-tamper.md |
| 容器日志驱动 none 与节点日志清理 | knowledge/forensics-container-log-driver-none.md |
| 云 IAM 临时凭证与角色信任伪造 | knowledge/forensics-cloud-iam-credential-forgery.md |
| SSD 固件隐藏区与 OP 区 | knowledge/forensics-ssd-firmware-hidden-area.md |
| UEFI/SPI flash bootkit 痕迹清除 | knowledge/forensics-uefi-spi-bootkit-trace.md |
| TPM 与 Measured Boot 日志篡改 | knowledge/forensics-tpm-measuredboot-tamper.md |
| 虚拟机快照与差分盘合并 | knowledge/forensics-vm-snapshot-merge.md |
| Hypervisor 日志缺失与 VM escape 痕迹 | knowledge/forensics-hypervisor-log-gap.md |
| DMA/PCIe 采集对抗 | knowledge/forensics-dma-acquisition-block.md |
| 供应链签名与构建日志伪造 | knowledge/forensics-supply-chain-signature-forgery.md |
| 勒索软件影子副本、备份与日志清除链 | knowledge/forensics-ransomware-backup-deletion.md |
| 反取证工具链痕迹 | knowledge/forensics-anti-forensic-tool-traces.md |
| 跨层校验：镜像裁剪、日志注入与时间线矛盾 | knowledge/forensics-ctf-multilayer-gap.md |

| opcache.preload 预加载常驻 | knowledge/web-opcache-preload-memshell.md |
| JSP 预编译与 .class 直投 | knowledge/web-jsp-precompiled-class.md |
| ASPX 预编译与 App_Code 动态编译 | knowledge/web-aspx-appcode-dynamic.md |
| 执行原语替换（词法层抹掉危险函数） | knowledge/web-primitive-substitution.md |
| 业务同构伪装（vendor 供应链式落地） | knowledge/web-vendor-supply-chain-camouflage.md |
| JSP 标签文件与 EL 函数 | knowledge/web-jsp-tagfile-el-function.md |
| Next.js 原型污染内存马 | knowledge/web-nextjs-prototype-memshell.md |
| Node 中间件/路由表内存马 | knowledge/web-node-router-memshell.md |
| ASP.NET Core DI/中间件内存马 | knowledge/web-aspnetcore-di-memshell.md |
| Java WebSocket Endpoint 内存马 | knowledge/web-java-websocket-endpoint-memshell.md |
| Java WebFlux/Reactor 内存马 | knowledge/web-java-webflux-memshell.md |
| 隐藏类承载内存马 | knowledge/web-hidden-class-memshell.md |
| Tomcat 资源层注入 | knowledge/web-tomcat-resource-injection.md |
| Content-Encoding 压缩体绕过 | knowledge/web-waf-content-encoding-bypass.md |
| HTTP Trailer 解释漂移 | knowledge/web-http-trailer-desync.md |
| 慢速分块与 chunk 扩展 | knowledge/web-slow-chunked-bypass.md |
| Cookie/Authorization 解析差异 | knowledge/web-cookie-authorization-parser-diff.md |
| Expect: 100-continue 检查时序 | knowledge/web-expect-100-continue.md |
| WAF 规则指纹与变异搜索 | knowledge/web-waf-rule-fingerprint-mutation.md |
| 自定义二进制协议回显 | knowledge/web-custom-binary-protocol-c2.md |
| 业务同构加密回显 | knowledge/web-business-isomorphic-c2.md |
| WebSocket 全双工信道 | knowledge/web-websocket-full-duplex-c2.md |
| SSE/长轮询节律伪装 | knowledge/web-sse-longpoll-beacon.md |
| 合法托管滥用 | knowledge/web-legit-hosting-abuse.md |
| 应用层隐蔽信道 | knowledge/web-app-layer-covert-channel.md |
| ClickFix 假 CAPTCHA | knowledge/web-clickfix-fake-captcha.md |
| AiTM 反向代理钓鱼 | knowledge/web-aitm-proxy-phishing.md |
| SEO 投毒与恶意广告 | knowledge/web-seo-poisoning-malvertising.md |
| 二维码钓鱼（Quishing） | knowledge/web-quishing-qr-phishing.md |
| 云文档/网盘投递 | knowledge/web-cloud-doc-delivery.md |
| 假更新站与仿冒软件供应链 | knowledge/web-fake-update-sites.md |
| LLM/多视图检测对抗 | knowledge/web-llm-detector-evasion.md |
| 云 RASP/内存马检测绕过 | knowledge/web-rasp-memshell-bypass.md |
| 沙箱/蜜罐识别 | knowledge/web-sandbox-honeypot-detection.md |
| 内存扫描对抗（web 侧移植） | knowledge/web-memory-scan-evasion.md |
| 扫描器指纹与差异化响应 | knowledge/web-scanner-fingerprint-cloaking.md |
| 访问日志定向清理 | knowledge/web-access-log-targeted-cleanup.md |
| WAF/CDN 侧日志盲区 | knowledge/web-waf-cdn-log-blindspot.md |
| 应用框架日志清理 | knowledge/web-framework-log-cleanup.md |
| 跨源时间线矛盾构造 | knowledge/web-cross-source-timeline-forgery.md |
| RtlCreateProcessReflection 进程反射注入 | knowledge/misc-rtl-create-process-reflection.md |
| FullTrustProcessLauncher 跳出 AppContainer | knowledge/misc-fulltrust-process-launcher.md |
| AtomBombing 全局原子表注入 | knowledge/misc-atom-bombing.md |
| PROPagate 窗口子类化注入 | knowledge/misc-propagate-window-subclass.md |
| ConsoleWindowClass 与 conhost 注入 | knowledge/misc-conhost-injection.md |
| TSF 输入法框架注入 | knowledge/misc-tsf-input-method-injection.md |
| UIAccess 清单与跨级输入 | knowledge/misc-uiaccess-manifest.md |
| AppExecutionAlias 别名劫持 | knowledge/misc-appexecutionalias-hijack.md |
| NtUserSendInput 直接系统调用注入 | knowledge/misc-ntusersendinput-syscall.md |
| DelegateExecute 文件关联动词劫持 | knowledge/misc-delegateexecute-verb.md |
| WDAC 策略滥用屏蔽 EDR | knowledge/misc-wdac-edr-block.md |
| KDP 与 DSE 数据型绕过 | knowledge/misc-kdp-dse-data-bypass.md |
| CatRoot2 与 CRL 缓存信任投毒 | knowledge/misc-catroot2-trust-poisoning.md |
| SystemModuleInformation 驱动枚举隐藏 | knowledge/misc-systemmoduleinformation-hiding.md |
| ETW Autologger 关键字篡改 | knowledge/misc-etw-autologger-tampering.md |
| PnP 与 DriverStore 驱动安装链 | knowledge/misc-pnp-driverstore-install.md |
| WinRE 恢复环境持久化 | knowledge/misc-winre-persistence.md |
| 自注册 minifilter 与 Altitude 伪装 | knowledge/misc-minifilter-altitude.md |
| WFP callout 驱动断遥测 | knowledge/misc-wfp-callout-telemetry.md |
| WSL2 载荷暂存与遥测盲区 | knowledge/misc-wsl2-payload-staging.md |
| TaskCache 直写计划任务 | knowledge/misc-taskcache-direct-write.md |
| ServiceDll 共享 svchost 持久化 | knowledge/misc-servicedll-svchost.md |
| WMI 永久事件订阅持久化 | knowledge/misc-wmi-permanent-subscription.md |
| BITS NotifyCmdLine 回调执行 | knowledge/misc-bits-notifycmdline.md |
| AppCertDlls 进程创建全局注入 | knowledge/misc-appcertdlls.md |
| Userinit 与 Winlogon 登录链 | knowledge/misc-userinit-winlogon.md |
| BootExecute 原生应用加载 | knowledge/misc-bootexecute-native.md |
| 打印处理器 DLL 加载 | knowledge/misc-print-processor.md |
| COM+ 目录注册代理加载 | knowledge/misc-com-plus-catalog.md |
| Network Provider 登录期加载 | knowledge/misc-network-provider.md |
| PssCaptureSnapshot 读取 LSASS | knowledge/misc-psscapturesnapshot-lsass.md |
| 无 dbghelp 的 LSASS 手工重建 | knowledge/misc-lsass-manual-rebuild.md |
| DPAPI 主密钥与凭据解封 | knowledge/misc-dpapi-masterkey.md |
| DPAPI-NG 与保护描述符 | knowledge/misc-dpapi-ng.md |
| Kerberos S4U 委派链 | knowledge/misc-kerberos-s4u.md |
| AD CS ESC1 与 ESC8 证书攻击 | knowledge/misc-adcs-esc1-esc8.md |
| NTLM 中继与认证投毒 | knowledge/misc-ntlm-relay.md |
| LSA Secrets 离线读取 | knowledge/misc-lsa-secrets.md |
| LSAISO 与 Credential Guard 隔离 | knowledge/misc-lsaiso-credential-guard.md |
| NGC 与 Windows Hello 密钥容器 | knowledge/misc-ngc-windows-hello.md |
| Publisher .pub 文档投递 | knowledge/misc-publisher-pub.md |
| Access .accdb 宏投递 | knowledge/misc-access-accdb.md |
| Visio .vsd 文档投递 | knowledge/misc-visio-vsd.md |
| MHTML 远程内容投递 | knowledge/misc-mhtml-delivery.md |
| .url 快捷方式与 UNC 触发 | knowledge/misc-url-file-unc.md |
| Office DDE 字段执行 | knowledge/misc-dde-field.md |
| RTF objupdate 自动加载 | knowledge/misc-rtf-objupdate.md |
| INCLUDEPICTURE 远程字段 | knowledge/misc-includepicture-field.md |
| Office URI 协议拉起远程文档 | knowledge/misc-office-uri-protocol.md |
| .cpl 控制面板小程序 | knowledge/misc-cpl-control-panel.md |
| macOS osascript 与 Script Editor ClickFix | knowledge/misc-macos-osascript-clickfix.md |
| hdiutil 静默挂载 DMG | knowledge/misc-macos-hdiutil-dmg.md |
| XProtect Remediator 规避 | knowledge/misc-macos-xprotect-evasion.md |
| TCC AppleEvents 授权滥用 | knowledge/misc-macos-tcc-appleevents.md |
| AuthorizationExecuteWithPrivileges 提权 | knowledge/misc-macos-authorization-execute.md |
| SecurityAgent 登录插件 | knowledge/misc-macos-securityagent-plugins.md |
| DirectoryService 插件加载 | knowledge/misc-macos-directoryservice-plugin.md |
| Safari Web Extension 注入 | knowledge/misc-safari-web-extension.md |
| iOS WebClip 描述文件投递 | knowledge/misc-ios-webclip.md |
| iOS MDM 注册与静默安装 | knowledge/misc-ios-mdm-enrollment.md |
| BPF token 非特权加载 | knowledge/misc-linux-bpf-token.md |
| binfmt_misc 解释器注册 | knowledge/misc-linux-binfmt-misc.md |
| initramfs 启动前持久化 | knowledge/misc-linux-initramfs-persistence.md |
| ld.so.cache 与 soname 投毒 | knowledge/misc-linux-ld-so-cache-poison.md |
| Android hiddenapi 绕过 | knowledge/misc-android-hiddenapi-bypass.md |
| APK Signing Block 隐蔽数据 | knowledge/misc-apk-signing-block-covert.md |
| Play Integrity 判定绕过 | knowledge/misc-android-play-integrity-bypass.md |
| Zygisk 与 DenyList 隐藏 | knowledge/misc-android-zygisk-denylist.md |
| Defender 提交样本同意项探测 | knowledge/misc-defender-submitsamples-consent.md |
| PE 元数据污染与情报误导 | knowledge/misc-pe-metadata-pollution.md |
| LLM 辅助多态与聚类检测 | knowledge/misc-llm-assisted-polymorphism.md |
| 云沙箱指纹与延迟执行 | knowledge/misc-cloud-sandbox-fingerprint.md |
| 伪造 AV 注册与安全中心欺骗 | knowledge/misc-fake-av-registration.md |
| SmartScreen 信誉洗白 | knowledge/misc-smartscreen-reputation-farming.md |
| 多层遥测缺口叠加（CTF 综合） | knowledge/misc-composite-telemetry-gap.md |

### 读取策略

1. 先读 specialist reference（~50 行技术速查）
2. 遇到具体技术方向时再加载对应 knowledge 文件
3. knowledge 文件内有目录，可以只读取相关章节

---

## 并行调度规则

使用 Claude Code 的 Agent tool 进行并行仅当：
- 题目明确需要两个 category 的独立工作面
- 两个方向不共享写入目标
- 预计并行比串行显著节省时间
- 当前会话已存在团队上下文时，**复用现有 team**；不要重复调用 `TeamCreate`
- 只有在上一轮并行批次已经结束，且需要开启全新独立批次时，才先 `TeamDelete` 再 `TeamCreate`

**典型并行模式**：

| 场景 | Agent A | Agent B |
|------|---------|---------|
| RE + Pwn | reverse: 静态分析恢复逻辑 | pwn: checksec + 远程交互 |
| Web + Crypto | web: 路由审计 | crypto: JWT/签名分析 |
| Forensics + Misc | forensics: PCAP 提取 | misc: 编码/解码管道 |

**不要并行** 当：
- 下一步取决于当前步结果
- 题目足够简单，串行 5 分钟内能解
- 只有一个工作面

---

## Agent 返回结果规范

并行 Agent 返回时，Lead Agent 需要结构化地处理结果。

### Agent 启动上下文模板

启动 Agent 时，在 prompt **开头**附加当前上下文摘要，确保 Agent 不从零开始：

```
## 当前上下文
- **题目**: [名称] ([分类])
- **远程目标**: [IP:Port / URL]（如有）
- **附件**: [文件列表]
- **已知发现**:
  - [wp.process 最近 Stage 的 1-3 条关键结论]
- **当前假设**: [hypothesis], confidence=[guess/evidence/verified]
- **你的任务**: [具体分析方向，如"静态分析 binary 恢复加密函数逻辑"]
- **约束**:
  - [已排除的路径/不要重复的操作]
  - [不要修改的文件]
```

**上下文来源优先级**：
1. wp.process 最后一个 Stage 的"发现"和"结论"
2. task_plan.md 中该题的备注
3. 上一个 Agent 的返回结果（如果是链式调度）

**最小上下文原则**：只传递与该 Agent 任务相关的信息，避免传递整个 wp.process（浪费 Agent 的 context window）。

---

### Agent Prompt 模板

启动 Agent 时，在 prompt **末尾**附加：
```
请在分析完成后，按以下格式总结结果：

## 结论
- **hypothesis**: [一句话核心假设]
- **confidence**: guess / evidence / verified
- **evidence**: [支持假设的关键证据，列表]

## 产物
- [创建/修改的文件列表]

## 下一步建议
- [基于发现的推荐行动，列表]

## 阻塞项
- [如有] 需要其他 specialist 或用户协助的事项
```

### 结果合并协议

当多个 Agent 返回后：

1. **无冲突**: 两个 Agent 的发现互补 → 直接合并到 wp.process 新 Stage
2. **部分冲突**: 假设不同但证据不矛盾 → 保留两个 hypothesis，优先追证据更强的
3. **直接冲突**: 结论矛盾 → Lead Agent 独立评估证据质量，选择更可靠的路线
   - 如无法判断，串行验证两个方向（先验证成本更低的）

### 合并输出模板

```markdown
## Stage XXX: 并行结果集成
**Agent A (reverse)**: [一句话结论], confidence=evidence
**Agent B (pwn)**: [一句话结论], confidence=guess
**集成结论**: [Lead Agent 的综合判断]
**冲突解决**: [如有] 选择了 A 因为 [原因]
**下一步**: [基于集成结果的行动]
```

---

## 集成循环

每次分析步骤完成后：

1. 提取本步的 hypothesis 和 evidence
2. 记录创建/修改的文件
3. 与 wp.process 中已有结论对比
4. 发现矛盾立即解决，不要让并行假说漂移
5. 更新 wp.process 当前 Stage
6. 维护一条可复现的解题主线

**Re-dispatch 触发条件**：
- 缺少工具或提取产物
- exploit 被逻辑恢复阻塞
- 逻辑已恢复但无法证明 flag 路径
- 分类判断已改变

**不要仅因为"另一个角度有趣"就 re-dispatch。**

---

## 置信度标准

全局统一：

| 级别 | 含义 |
|------|------|
| `guess` | 有可能的线索，证据不足 |
| `evidence` | 强证据/产物，但未端到端复现 |
| `verified` | 可复现的 flag 路径，或 flag 已被比赛平台接受 |

**只有 Lead Agent 可以做最终 verified 判定。**

---

## WP 与 Flag 维护

### wp.process 更新时机
- Phase 2 分类完成后创建
- 每完成一个分析步骤更新一个 Stage
- 发现 flag 候选时标注 status 变更
- 确认失败路径时记录到失败路径表

### 最终 WP 写作时机
- 单题模式：Lead Agent 端到端确认并达到 `verified` 后
- Solo 模式：子 Agent 本地确认 flag 并达到 `solved` 后立即写题目 WP，Lead Agent 汇总后再标记 `verified`
- 格式严格遵循 references/wp-format.md

### flag.log 维护（Lead Agent 唯一写者）

**核心原则**：仅 Lead Agent 有权写入比赛根目录的 `flag.log`。子 Agent 不直接写入，只产出题目目录下的 `flag.found`。

Solo 模式汇总时直接调用脚本；模型无需读取脚本内容：

```bash
python3 "$SKILL_DIR/scripts/CollectFlags.py" $COMPETITION_DIR --json
```

只需要使用脚本 JSON 输出：
- `summary.appended` — 新增写入数量
- `summary.skipped` — 已存在而跳过数量
- `summary.invalid` — 格式无效数量
- `appended[]` / `skipped[]` / `invalid[]` — 需要记录到 `progress.md` 的明细

汇总后查看状态：

```bash
python3 "$SKILL_DIR/scripts/status.py" $COMPETITION_DIR --json
```

### 经验库回写（去并发化）

**子 Agent 产出**：每个子 Agent 将经验写入题目目录内的 `exp_candidate.jsonl`，每行一条完整 JSON 记录。

**⚠️ 凭据过滤**：`exp_candidate.jsonl` 中禁止包含 `token`、`api_key`、`session`、`authorization`、`cookie`、`password` 等敏感字段。CTFd Token 仅允许保留在 `findings.md` 中本地使用。

**Lead Agent 合并**：
1. 收集所有 `exp_candidate.jsonl`
2. 逐条校验 JSON 格式合法性
3. 对每条记录使用 `AddExp.py --commit` 追加（自动去重 + 同步全部仓库）：
   ```bash
   python3 "$SKILL_DIR/scripts/AddExp.py" --commit '<json_line>'
   ```
   `AddExp.py` 自动发现 `~/.claude/skills/ctf-agents-team/exp/` 和 `~/.codex/skills/ctf-agents-team/exp/` 并同时写入，确保两个用户级仓库一致。**不写入项目本地 `$SKILL_DIR/exp/`**（如需将用户级最新内容拉到项目本地，使用 `python3 "$SKILL_DIR/scripts/AddExp.py" --debug-syn` 手动同步）。
4. 合并完成后执行 `python3 "$SKILL_DIR/scripts/ClearExp.py" $COMPETITION_DIR` 清理所有 `exp_candidate.jsonl`

### 题目状态枚举

| 状态 | 含义 | 触发条件 |
|------|------|---------|
| `enumerated` | 题目已发现，尚未分配 | Lead Agent 完成侦察/分类后设置 |
| `in_progress` | 子 Agent 已接管，正在解题 | Lead Agent 分发任务后标记 |
| `solved` | 解出 flag，已生成 flag.found | 子 Agent 写入 flag.found 后 |
| `verified` | Lead Agent 已确认并汇入 flag.log | Lead Agent 写入 flag.log 后 |

状态流转：`enumerated → in_progress → solved → verified`

---

## Solo 模式调度

### Solo vs 单题并行的区别

| 维度 | 单题内并行 Agent | Solo 品类 Agent |
|------|----------------|----------------|
| 职责 | 单题的单个分析方向 | 该品类下所有题目的完整解题 |
| 生命周期 | 一次分析即返回 | 完成所有题目后返回 |
| wp.process | 不管理 (Lead Agent 管) | 每题独立创建和管理 |
| 最终 WP | 不写 | 每题独立写 |
| exploit.py | 不写 | Pwn/Web/Crypto 等可脚本化的题创建 |
| flag | 不直接产出 | 每题 flag 写入 `flag.found`（不写 flag.log） |
| 经验库 | 不更新 | 写入题目目录 `exp_candidate.jsonl`（Lead Agent 最终合并） |

### Solo 品类 Agent Prompt 模板

启动品类 Agent 时使用以下 prompt 结构：

```
你是一名专业 CTF 选手，专精 [品类名称] 方向。你将独立解决以下题目，按顺序逐题作答。

## 比赛信息
- **比赛名称**: [比赛名]
- **品类**: [web/pwn/re/misc/crypto/forensics/mobile]
- **总时间预算**: [Lead Agent 计算填入] 分钟
- **比赛限制**: [Lead Agent 从 limit.md 读取后填入；空则写“无特殊限制”]
- **题目列表** (按优先级排序，最多 5 道):
  1. [题目名A] — [目录路径]
  2. [题目名B] — [目录路径]
  ...

## 你可以加载的技术参考
先由 Lead Agent 提供 `$SKILL_DIR`，再按显式映射读取 specialist reference：

| 品类 | reference |
|------|-----------|
| `re` | `$SKILL_DIR/references/reverse-agent.md` |
| `web` | `$SKILL_DIR/references/web-agent.md` |
| `pwn` | `$SKILL_DIR/references/pwn-agent.md` |
| `mobile` | `$SKILL_DIR/references/mobile-agent.md` |
| `misc` | `$SKILL_DIR/references/misc-agent.md` |
| `crypto` | `$SKILL_DIR/references/crypto-agent.md` |
| `forensics` | `$SKILL_DIR/references/forensics-agent.md` |

- 按需读取 `$SKILL_DIR/knowledge/` 下的深度文档（参见 orchestrator-playbook.md 知识加载指南）

## 经验库
- 读取 `$SKILL_DIR/exp/[品类]/[品类].jsonl` 查看历史经验（如 `$SKILL_DIR/exp/pwn/pwn.jsonl`）
  - **Mobile Agent 注意**：Mobile 经验存储在 `$SKILL_DIR/exp/re/re.jsonl`（通过 `challenge: "Mobile"` 字段区分），请读取该文件并在搜索时用 `grep '"challenge": "Mobile"'` 过滤 Mobile 相关条目。
- 解完每道题后，若有可复用经验则写入题目目录下 `exp_candidate.jsonl`（纯模板题/签到题跳过）
- **注意**：经验库路径是 `$SKILL_DIR/exp/`，不是比赛目录；写入经验候选到题目目录，由 Lead Agent 最终合并

## 每道题的工作流程（严格串行，逐题交付）

核心原则：对每道题执行完整的 6 步流程，必须完成当前题的交付检查点后才能进入下一题**。

对每道题依次执行：
1. 侦察** — 进入题目目录，file/strings/xxd/curl 等初步分析
2. Quick Check** — 30 秒快速筛选（按品类执行对应模板，见 Auto-Solve Quick Patterns 章节）
3. 分类确认** — 确认题目确实属于本品类（若发现分类错误，在 wp.process 中标注并继续解题，不回交重分发）
4. 解题** — 应用技术参考中的方法，遵守 2-Action Rule（每 2 次操作更新 wp.process）
5. 验证** — 本地确认/复现 flag，状态最多达到 `solved`
6. 交付检查点（阻断，必须完成）** — 完成以下清单后才能进入下一题：
   - `题目名称.md`（最终 WP，如题目叫 overflow 则文件为 `overflow.md`）
   - `exploit.py`（Pwn/Web/Crypto/Mobile 等可脚本化的题必须写）
   - `flag.found`（三行格式：FLAG/STATUS/TIMESTAMP）
   - `exp_candidate.jsonl`（如有可复用经验；纯模板题/签到题可跳过）
   - `wp.process`（解题过程，应已在步骤 1-5 中持续更新）

严禁的错误模式：
```
错误：解题A → 解题B → 解题C → 回头统一写 WP
正确：[解题A → 交付A] → [解题B → 交付B] → [解题C → 交付C]
```

检查点执行要求：
- 在进入下一题之前，必须**回看当前题目目录，确认交付清单文件存在且内容完整
- 如果发现遗漏任何交付文件，立即补全后再继续
- 延迟交付风险极高：上下文压缩会导致解题细节丢失，无法补写准确的 WP

逐题交付原则：每道题 `solved` 后立即完成全部题目目录内交付再进入下一题。不要等所有题做完再统一写 — 这是最常见的失败模式。

## 时间管理
- 简单题 ≤30min, 中等题 ≤60min, 困难题 ≤90min
- **总时间预算**: [由 Lead Agent 计算填入，公式: min(题目数 × 45min, 180min)]
- 超过总时间预算后，停止当前题目，立即返回已完成的结果
- 每 20 分钟检查收益递减
- 3-Strike Protocol: 同方向 3 次失败 → 停止该题（状态保持 in_progress，标注 blocker），继续下一题
- **不要在一道题上恋战** — 比赛时间有限
- **每解完一题立即交付** — 防止 context 饱和后丢失信息

## 输出约定
- 每道题创建 wp.process（Stage 编号制）
- solved 后**立即**创建 题目名称.md（如 `overflow.md`，**禁止** `wp：` 或 `wp:` 前缀）
- solved 后创建 exploit.py（Pwn/Web/Crypto 等可脚本化的题必须写，纯手工分析题可跳过）
- solved 后创建 flag.found（三行格式）：
  ```
  FLAG: flag{...}
  STATUS: solved
  TIMESTAMP: 2026-05-21T14:30:00Z
  ```
- **⚠️ 读写边界** — 可读取题目目录内全部题目文件；只写题目目录内交付文件。`limit.md`、`task_plan.md`、`findings.md`、`progress.md`、`flag.log` 等比赛级文件仅 Lead Agent 有权读写
- 有价值的经验写入题目目录下 `exp_candidate.jsonl`（每行一条 JSON，遵循经验库 schema）
- 题目无法解决时：wp.process 最后 Stage 写明 blocker，状态保持 `in_progress`

## 完成后返回
所有题目处理完毕后，返回以下格式的摘要：

### [品类] 解题摘要
| 题目 | 状态 | Flag | 用时 |
|------|------|------|------|
| 题目A | solved | flag{...} | 25min |
| 题目B | in_progress (blocker) | — | 45min (blocker: ...) |
...
```

### Solo Dispatch 流程

Lead Agent 在 Phase 1.5 中不要手工复刻扫描/排序/Gate 规则，直接调用脚本生成调度计划；模型无需读取脚本内容：

```bash
python3 "$SKILL_DIR/scripts/DispatchPlan.py" $COMPETITION_DIR --exp-dir "$SKILL_DIR/exp" --json
```

只需要使用脚本 JSON 输出：
- `summary` — 总体未解/跳过/Agent 数量
- `categories[]` — 每个品类的 dispatch/skip 状态和原因
- `dispatch_agents[]` — 需要启动的 Agent 批次、题目列表、`time_budget_min`

只对 `dispatch_agents[]` 中的批次启动 Agent；若数组为空，不启动任何品类 Agent。

**TeamContext**：若当前已在 `default` 或其他 team 中，直接复用该 team；不要为了分发再次 `TeamCreate`。

### Agent 返回校验与容错

品类 Agent 返回后，Lead Agent 对每个 Agent 的结果进行校验：

| 返回状态 | 判定条件 | 处理 |
|---------|---------|------|
| **正常** | 包含结构化摘要表（题目/状态/Flag/用时） | 正常汇总 |
| **部分完成** | 返回内容不完整但有部分结果 | 提取可用信息，标记剩余题目为 in_progress |
| **空返回** | Agent 返回为空或仅有错误信息 | 运行 `status.py` 扫描产物，标记剩余题目为 in_progress |
| **超时** | Agent 未在预期时间内返回 | 同空返回处理 |

**容错操作**：
1. 在 `progress.md` 记录失败的品类 Agent 及原因
2. 运行 `python3 "$SKILL_DIR/scripts/status.py" $COMPETITION_DIR --json` 查看已产出文件
3. 未完成的题目标记为 `in_progress`，在最终摘要中报告给用户
4. **不重试整个品类 Agent** — 成本高且可能重复已完成工作，由用户决定后续

### flag 汇总协议（Solo 模式）

**子 Agent 职责**：
- 解出 flag 后在题目目录根创建 `flag.found`（三行格式：FLAG/STATUS/TIMESTAMP）
- **不直接写入** `flag.log` — 避免并发写入冲突

**Lead Agent 汇总**：直接调用脚本，读取 JSON 摘要，不手工扫描：

```bash
python3 "$SKILL_DIR/scripts/CollectFlags.py" $COMPETITION_DIR --json
```

汇总后运行：

```bash
python3 "$SKILL_DIR/scripts/status.py" $COMPETITION_DIR --json
```

---

## 终止条件

**停止扩展调查** 当：
- Lead Agent 可以复现一条 dominant 解题路径
- flag 已被平台接受
- 剩余旁路不会改变最终答案

**题目未解决时**：
- 更新 wp.process 到最新状态
- 在最后 Stage 写明当前 blocker 和推荐下一步
- 更新 task_plan.md 标记为 in_progress
- 不要发起更多投机性工作

---

## Auto-Solve Quick Patterns

**在深度分析前，先用 30 秒检查这些快速路径**：

### 通用（所有品类）

| 检查 | 命令/方法 | 常见命中 |
|------|----------|---------|
| Flag 明文 | `strings * \| grep -iE 'flag\|ctf'` | Misc/Forensics |
| Base64 | 识别 Base64 字符串 → 直接解码 | Misc 编码题 |
| 经验库命中 | `grep -ri "关键词" $SKILL_DIR/exp/web/web.jsonl ...` (6 库全部) | 历史相似题 |

### Web

| 检查 | 命令/方法 | 常见命中 |
|------|----------|---------|
| 源码/Git 泄露 | `curl -s http://target/.git/HEAD` | Web 题 30%+ |
| robots.txt | `curl -s http://target/robots.txt` | 禁止目录含 flag |
| 默认凭据 | admin:admin, admin:password, root:toor | 弱密码题 |
| 注释/备份 | `curl http://target/index.php.bak` | .bak/.swp/.DS_Store |
| 已知 CVE | 识别框架+版本 → 查 CVE | Web/Pwn |

### Pwn

| 检查 | 命令/方法 | 常见命中 |
|------|----------|---------|
| 保护机制 | `checksec --file=[binary]` | 无 canary/PIE → 简单溢出 |
| 架构确认 | `file [binary]` | 32/64 位、静态/动态链接 |
| 硬编码 flag | `strings [binary] \| grep -i flag` | 签到 Pwn |
| 远程探测 | `echo test \| nc [host] [port]` | 观察交互格式 |

### Reverse

| 检查 | 命令/方法 | 常见命中 |
|------|----------|---------|
| 文件类型 | `file [binary]` | ELF/PE/Mach-O/pyc |
| 关键字符串 | `strings [binary] \| grep -iE "flag\|key\|secret"` | 明文 flag/密钥 |
| 入口点速览 | `objdump -d [binary] \| head -50` | 简单逻辑直接可见 |

### Crypto

| 检查 | 命令/方法 | 常见命中 |
|------|----------|---------|
| 密文格式 | `cat [challenge_file]` 观察格式 | 识别编码/算法类型 |
| 简单解码 | `echo "..." \| base64 -d` 或 `xxd -r -p` | 伪 Crypto 编码题 |
| RSA 弱模数 | 检查公钥文件模数位数、是否可分解 | 小 n / 共模攻击 |

### Forensics

| 检查 | 命令/方法 | 常见命中 |
|------|----------|---------|
| 真实类型 | `file [challenge_file]` | 伪装扩展名 |
| 嵌入文件 | `binwalk -Me [file]` | 隐藏压缩包/图片 |
| 明文流量 | `tcpdump -r [file] -A \| head -50` | HTTP 明文传输 flag |
| 字符串搜索 | `strings [file] \| grep -iE "flag\|CTF"` | 内存/磁盘残留 |

### Mobile

| 检查 | 命令/方法 | 常见命中 |
|------|----------|---------|
| 文件类型 | `file [apk/ipa]` | 确认是 APK/IPA |
| 包内容 | `unzip -l [app.apk]` 或 `zipinfo [app.ipa]` | 异常文件/资源 |
| 字符串线索 | `strings [file] \| grep -iE "flag\|http\|api"` | 硬编码 URL/flag |

---

## CTFd Flag 提交

当比赛使用 CTFd 平台且用户已提供 API Token 时：

```bash
# 提交 flag (challenge_id 从 API 获取)
curl -s -X POST https://ctf.example.com/api/v1/challenges/attempt \
  -H "Authorization: Token ctfd_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"challenge_id": ID, "submission": "flag{...}"}'

# 获取题目列表
curl -s https://ctf.example.com/api/v1/challenges \
  -H "Authorization: Token ctfd_TOKEN" | jq '.data[] | {id, name, category}'
```

详见 [knowledge/ctfd-navigation.md](../knowledge/ctfd-navigation.md)。

---

## Windows 操作委托

当解题过程需要 Windows 工具时：

1. 在 wp.process 当前 Stage 中标注"需要 Windows 端操作"
2. 向用户提供精确指令：
   ```
   请在 Windows 端执行：
   1. 打开 x64dbg，加载 challenge.exe
   2. bp 0x401234
   3. 运行到断点
   4. 执行: dump rsp L100
   5. 将输出粘贴回来
   ```
3. 等待用户返回结果
4. 基于结果继续解题，将结果记录到 wp.process
