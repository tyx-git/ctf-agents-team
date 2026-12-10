---
title: "CTF Pwn - USB gadget 与 raw-gadget：设备侧注入面"
categories: ["pwn"]
topics:
  - "gadget 侧 UDC/复合设备模型与 configfs 接口"
  - "raw-gadget 的 ioctl 协议与 USB_RAW_IOCTL_* 编号"
  - "端点缓冲与 request 生命周期（usb_request 回收）；描述符解析与 f_fs 的 functionfs 接口"
  - "host 侧 usb 驱动与 gadget 联动的越界点"
  - "syzkaller 的 usb 描述符模糊与复现要点"
signals:
  - "/dev/raw-gadget 存在且 open 成功"
  - "/sys/kernel/config/usb_gadget 可写，说明 configfs gadget 可用"
  - "DWC2/UDC 控制器名字出现在 /sys/class/udc"
  - "内核 ≥ 5.7 且 USB_RAW_IOCTL_INIT 返回 0，说明 UDC 可绑定"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - USB gadget 与 raw-gadget：设备侧注入面

> **适用版本**：Linux 5.7–6.12（raw-gadget 自 5.7 合入）、dummy_hcd、FunctionFS、syzkaller 2023–2025
> **最后更新**：2026-12-10
> **覆盖**：UDC 与 composite 模型、configfs 绑定、raw-gadget ioctl 协议、usb_request 生命周期、描述符与 FunctionFS、host 侧驱动越界点、syzkaller 复现
> **参考**：内核 raw-gadget 与 gadget API 文档、syzkaller USB fuzzing 文档、USB 2.0 规范第 9 章

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

USB gadget 题的第一判据不是附件，而是运行环境里有没有设备侧入口：`/dev/raw-gadget`、可写的 `/sys/kernel/config/usb_gadget`、`/sys/class/udc` 下的控制器名。三者出现任意一个，说明内核具备"用软件假装成一个 USB 设备"的能力，攻击面随之从本机 syscall 转到 host 侧 USB 驱动。

**信号：`/dev/raw-gadget` 可 open**
5.7 以后的内核把 raw-gadget 作为 legacy gadget 提供；`open` 成功即代表可以在用户态完整接管枚举与端点传输。先 `cat /sys/class/udc` 确认有 UDC，否则 `USB_RAW_IOCTL_INIT` 无处可绑。

**信号：`/sys/kernel/config/usb_gadget` 可写**
说明 configfs 与 libcomposite 已就绪，可以走 `f_fs` 路线自定义描述符；但 configfs 的挂载与目录写权限通常只给 root，容器内多半被裁掉，能看见目录不代表能绑定。

**信号：`/sys/class/udc` 出现 `dummy_udc.0` 或 `dwc2`**
`dummy_hcd` 会同时注册 HCD 与 UDC，gadget 发出的包在同一内核里被 host 侧驱动 probe，这是本地复现的标准闭环；`dwc2` 意味着真实控制器，需要另一台 host 或 USB/IP 才能形成回路。

**信号：`/sys/kernel/debug/usb/devices` 有新设备但 `Driver=(none)`**
说明描述符被 USB core 接受却没有驱动绑定；对照 `idVendor`/`idProduct`/`bInterfaceClass` 与驱动的 `MODULE_ALIAS`，或确认目标驱动是否已加载、是否只匹配某个接口类。

**判读：题目给了内核模块或 patch**
把注意力放到 host 侧 `drivers/usb/*`：`modinfo` 看 alias、`dmesg | grep -i usb` 看 probe 记录、对比源码找被删掉的长度校验，而不是先审 gadget 框架本身。

**判读：flag 在另一台机器或宿主**
此时目标是设备模拟（键盘、网卡、存储），不是本机提权；优先 HID 报告描述符与 RNDIS 控制消息，成功判据是 host 上出现新设备节点或新网卡。

## 核心知识点

USB gadget 的关键不是"模拟一个设备"，而是"模拟一个 host 驱动完全信任的描述符集合"。下面六节按数据流向排列：控制器与 configfs → raw-gadget 协议 → request 生命周期 → 描述符与 FunctionFS → host 驱动越界点 → 模糊复现。

### 1. gadget 侧 UDC/复合设备模型与 configfs 接口

UDC（USB Device Controller）是设备侧控制器抽象，内核用 `struct usb_gadget` 表示，每个实例在 `/sys/class/udc/` 下有一个同名目录。gadget driver 通过 `usb_gadget_probe_driver()` 绑定到某个 UDC，绑定后由 UDC 驱动回调 `bind`/`setup`/`disconnect`。

复合设备把多个 function 塞进一个配置：`usb_composite_probe()` 注册，configfs 是它的用户态构造接口。典型目录结构：

```text
/sys/kernel/config/usb_gadget/g1/
├── idVendor  idProduct  bcdUSB  bcdDevice
├── strings/0x409/{serialnumber,manufacturer,product}
├── configs/c.1/{MaxPower,strings/0x409/configuration}
├── functions/f_fs.usb0
└── UDC
```

绑定顺序固定：写 `idVendor`/`idProduct` → 建 strings → 建 `configs/c.1` → 建 `functions/<name>` → `ln -s` 到配置目录 → `echo dummy_udc.0 > UDC`。解绑写空串；`Device or resource busy` 表示 UDC 已被占用，`No such device` 表示名字与 `/sys/class/udc` 不一致。

常用 function：`f_fs`（FunctionFS，自定义协议与任意描述符）、`acm`（CDC 串口）、`mass_storage`、`hid`、`rndis`、`uvc`、`loopback`、`sourcesink`。CTF 里 `f_fs` 最通用，`sourcesink` 适合压端点吞吐。

权限模型：configfs 挂载需要 CAP_SYS_ADMIN，写 `UDC` 本身只受文件权限约束；因此拿到可写目录的普通用户也能绑定 UDC，这是共享内核与容器场景里值得先试的入口。

### 2. raw-gadget 的 ioctl 协议与 USB_RAW_IOCTL_* 编号

`/dev/raw-gadget` 是 misc 字符设备，一次 `open` 对应一个 gadget 实例。所有操作都是 ioctl，编号定义在 `include/uapi/linux/usb/raw_gadget.h`，由 `_IO/_IOW/_IOR/_IOWR('U', n, type)` 生成：

```c
struct usb_raw_init {          /* ioctl 0 */
    __u8 driver_name[128];     /* "dummy_udc" */
    __u8 device_name[128];     /* "dummy_udc.0" */
    __u8 speed;                /* USB_SPEED_HIGH = 3 */
};
/* 1 RUN  2 EVENT_FETCH  3 EP0_WRITE  4 EP0_READ  5 EP_ENABLE
   6 EP_DISABLE  7 EP_WRITE  8 EP_READ  9 CONFIGURE  10 VBUS_DRAW
   11 EPS_INFO  12 EP0_STALL  13 EP_SET_HALT  14 EP_CLEAR_HALT  15 EP_SET_WEDGE */
```

编码方式为 `(dir << 30) | (size << 16) | ('U' << 8) | nr`，可以按值比对：`INIT = 0x41015500`（结构体 257 字节）、`EP_ENABLE = 0x40095505`（端点描述符 9 字节）、`EP_DISABLE = 0x40045506`、`EP_SET_HALT = 0x4004550D`、`CONFIGURE = 0x00005509`、`EVENT_FETCH = 0x80085502`。

`EVENT_FETCH` 取 `struct usb_raw_event { __u32 type; __u32 length; __u8 data[]; }`：type=1 是 CONNECT，type=2 是 CONTROL（`data` 为 8 字节 `usb_ctrlrequest`）。控制传输按方向处理：IN 用 `EP0_WRITE`（`ep=0`），OUT 用 `EP0_READ`，拒绝用 `EP0_STALL`；`CONFIGURE` 要在处理 `SET_CONFIGURATION` 事件时调用（早于零长度应答），完成配置后才能 `EP_ENABLE`。

`EP_WRITE`/`EP_READ` 的载体是 `struct usb_raw_ep_io { __u16 ep; __u16 flags; __u32 length; __u8 data[]; }`，`ep` 取 `EPS_INFO` 返回的编号，ZERO 位对应 `usb_request.zero`（长度恰为最大包整数倍时补一个零长度包）。错误语义：`EINVAL` 字段非法，`EBUSY` 表示 UDC 已被绑定，`ENODEV` 表示未 `INIT` 或未 `RUN`，`ESHUTDOWN` 表示已断开，`ENOMEM` 是请求分配失败。

### 3. 端点缓冲与 request 生命周期

UDC 侧的传输单位是 `struct usb_request`：`buf`、`length`、`actual`、`status`、`complete()` 回调、`context`。任何 gadget driver（包括 raw-gadget 与 f_fs）都绕不开这条生命周期：

```c
req = usb_ep_alloc_request(ep, GFP_KERNEL);
req->buf = buf; req->length = len; req->complete = done;
usb_ep_queue(ep, req, GFP_KERNEL);   /* 0 成功，负值 errno */
/* done(ep, req) 在传输完成或出错时被调用 */
usb_ep_free_request(ep, req);
```

规则：入队后不能释放，必须等 `complete` 回调；`usb_ep_dequeue()` 会取消并同步等待回调，返回后才可以释放。断开连接时队列里所有请求都会以 `-ESHUTDOWN` 完成，驱动若在 `disconnect` 里直接 `kfree` 容器结构，就会留下 UAF。

raw-gadget 的 `EP_READ`/`EP_WRITE` 是同步封装：内核替用户态 alloc、queue，然后 `wait_for_completion`，完成后把 `actual` 写回 `usb_raw_ep_io.length`。信号打断是特例：ioctl 被中断时请求的回收时序由驱动与 UDC 共同决定，用户态必须等返回并确认状态后才释放或复用缓冲区。

端点缓冲上限由 UDC 与 `wMaxPacketSize` 共同决定：HS 批量端点单包 512 字节，一次 request 可以跨多包；`actual` 小于 `length` 是正常短包，host 驱动若拿 `actual` 当"已写满"就会读越界。

`dummy_hcd` 把 gadget request 直接映射成 host 侧 URB，`actual_length` 不再经过真实 PHY 裁剪，这也是本地环境更容易复现长度类 bug 的原因。

### 4. 描述符解析与 f_fs 的 functionfs 接口

描述符是自描述的 TLV：首字节 `bLength`，第二字节 `bDescriptorType`。设备描述符 18 字节（bLength=18、type=1），配置 9 字节（type=2），接口 9 字节（type=4），端点 `struct usb_endpoint_descriptor` 9 字节（bLength=9、bDescriptorType=5），字符串 type=3，HID 报告 0x22，类特定接口 0x24。

端点描述符的关键字段：`bEndpointAddress` 的 bit7 是方向（0x80 表示 IN）、bit0–3 是端点号；`bmAttributes` 的 bit0–1 是传输类型（0 控制、1 等时、2 批量、3 中断）；`wMaxPacketSize` 的 bit10–0 是最大包长，HS 高带宽用 bit12–11 表示每微帧额外包数。

配置描述符的 `wTotalLength` 必须覆盖其下所有接口与端点，`bNumInterfaces`/`bNumEndpoints` 要与实际数量一致。host 侧 `usb_parse_configuration()` 只做基础校验，不会验证驱动私有假设（例如"第 N 个端点一定是 bulk IN"），畸形字段会原样进入 `probe()`。

字符串描述符是 UTF-16LE，`bLength = 2 + 2 * 字符数`；长度与实际内容不符时，host 侧按 `bLength` 拷贝，是常见的越界读起点。

限定符描述符（type=6，10 字节）与其他速度配置（type=7）常被忽略：host 在复位前后可能各取一次描述符，两套字段不一致时驱动的 probe 与 `SET_CONFIGURATION` 会走到不同分支，这是隐藏校验缺口的常用位置。

FunctionFS 路线：`mount -t functionfs none <dir>` 后出现 `ep0`，向 `ep0` 写入 `usb_functionfs_descs_head_v2`（magic=3，flags 的 bit0/bit1 表示带 FS/HS 描述符），再写 strings（magic=2），随后读取事件。

`functionfs_event` 编号：BIND=1、UNBIND=2、ENABLE=3、DISABLE=4、SETUP=5、SUSPEND=6、RESUME=7。SETUP 事件携带 8 字节 `usb_ctrlrequest`；ENABLE 之后才能 open `ep1`…`epN` 做读写。少写一个 descs head 的 flag 就会在枚举阶段得到 `-EINVAL`。

descs head 的 `length` 必须等于头部长加描述符总长，flags 与实际写入的 FS/HS 段严格对应；strings 头 magic=2，后接 langid 与 UTF-8 字符串，写入顺序固定为先描述符后字符串。

`SETUP` 事件里 `wLength=0` 时直接发零长度 `EP0_WRITE` 应答；有数据时先准备缓冲再写，写入长度不得超过 `wLength`，超长在部分 UDC 上会被截断或以 `EINVAL` 拒绝，表现为 host 侧枚举超时。

### 5. host 侧 usb 驱动与 gadget 联动的越界点

`dummy_hcd` 让"设备"和"主机"在同一内核里对接：gadget 侧 queue 的数据经 HCD 变成 URB，USB core 解析描述符后按 `id_table` 匹配 `struct usb_driver` 并调用 `probe()`。从这一刻起，攻击面就是 host 驱动的解析代码。

能被 gadget 直接控制的输入：全部描述符字节、每个控制请求的 `wValue`/`wIndex`/`wLength`、端点数据与短包时机、`SET_INTERFACE`/`SET_CONFIGURATION` 的切换序列。危险写法集中在"描述符里的数字直接当索引或长度"。

典型面：`usbhid` 的 report descriptor 解析（`hid_parse_report` 按 report count/size 建字段）、`usb-storage` 的 CBW（31 字节，`dCBWDataTransferLength` 与 `bCBWCBLength` 决定后续 SCSI 命令长度）、`rndis_host` 的 OID 响应消息、`uvcvideo` 的 VC/VS 描述符链、各类 `usb-serial` 的私有端点布局。

触发手法：让 `bNumEndpoints` 大于实际描述符数、`wTotalLength` 小于真实长度、`wMaxPacketSize` 为 0 或超上限、在 `SET_INTERFACE` 后换成另一套端点、故意发短包让 `actual_length` 与驱动预期不符。

后果通常是 slab 越界读写：读可泄漏相邻对象内容做 KASLR 与堆地址，写可覆盖函数指针或长度字段。判定依据是 KASAN 报告里的对象类型与栈帧，而不是崩溃地址本身。

同一个驱动可能有多个入口：`probe` 阶段的描述符解析、`SET_INTERFACE` 后的端点重配、以及 read/write 回调里的长度换算，三处都要各给一组畸形输入。

URB 完成路径同样要盯：`urb->actual_length` 由 HCD 按实际收到的字节填写，驱动若直接拿它与 `transfer_buffer_length` 混用，超长 IN 包或提前短包都会把长度算错。

类请求是第二条通道：`GET_DESCRIPTOR`（HID 报告）、`GET_STATUS`、`SET_REPORT`、厂商自定义 `bRequest` 往往在 probe 之后才发，描述符校验再严也拦不住它们。

端点索引也是常见错误：`bEndpointAddress & 0x0f` 被直接当作数组下标、`bInterfaceNumber` 被当作定长表索引，都是 gadget 侧完全可控的数字。

### 6. syzkaller 的 usb 描述符模糊与复现要点

syzkaller 用伪系统调用 `syz_usb_connect(bus, addr, descriptors, len)` 驱动 raw-gadget：executor 把描述符 blob 原样喂给内核，host 侧真实驱动完成 probe，因此崩溃栈就是驱动栈。

描述符由 `syz_usb_descriptor` 模板拼接：device、config、interface、endpoint、string、HID report、CDC、UVC 等类型可以任意组合，未指定的字节用随机值填充，这正是发现"字段未校验"的主要方式。

端点数据用 `syz_usb_ep_write`/`syz_usb_ep_read`，控制请求用 `syz_usb_control_io`，断开用 `syz_usb_disconnect`。复现时先把 `dummy_hcd` 的 `num` 参数调大，避免上一个实例残留占用 UDC。

复现环境要素：内核开 KASAN/KCOV、串口 console 落地、`raw_gadget` 可加载、`dummy_hcd` 可加载；QEMU 下加 `-s` 便于 gdb 断在 `probe` 或解析函数。

拿到 C repro 后重点看三件事：描述符字节、ioctl 调用顺序（INIT→RUN→EVENT_FETCH→EP0 应答→CONFIGURE→EP_ENABLE）、以及触发用的端点写读时序。改写成独立程序时不要重排这些步骤。

自己写 harness 时用"父进程收 crash、子进程跑一次连接"的模式，避免一次 oops 带走整个 fuzz 循环；同时记录每次的描述符 hash 与 `dmesg` 尾部，才能把崩溃和输入对应起来。

读报告时分清上下文：`probe` 里发生的越界是最容易稳定复现的；`urb` 完成回调或 workqueue 里的崩溃还需要补齐收包时序，通常要连续写多个端点包才会命中。

`syzkaller` 的描述符模板保存在 `sys/linux` 的设备描述里，可以只改一个字段（例如 `wTotalLength` 或某个 `bLength`）生成变体，比从零手写 blob 快得多。

## 攻击链与解题流程

这类题的推进顺序与普通内核题相反：先证明"我能在内核里制造一个设备"，再证明"这个设备能让目标驱动解析错误"，最后才是常规的越界利用。每一步都要有可观测的成功判据，否则后面的调试会被环境噪声淹没。

### Step 1：确认设备侧入口与 UDC

**目的**：判断走 raw-gadget、configfs 还是纯 host 侧路线，并拿到可绑定的 UDC 名字。
**命令**：`ls -l /dev/raw-gadget; cat /sys/class/udc; grep -E 'dummy_hcd|raw_gadget' /proc/modules; dmesg | tail -n 30`
**失败分支**：没有 `/dev/raw-gadget` 就试 configfs 加 `f_fs`；`/sys/class/udc` 为空说明 `dummy_hcd` 未加载或未编译，`modprobe dummy_hcd` 失败则只能走真实 UDC 或放弃设备侧路线。

### Step 2：最小骨架跑通枚举

**目的**：用最短路径证明 INIT/RUN/EVENT_FETCH/EP0 四件套可用，排除环境问题后再谈利用。
**命令**：写一个 C 程序：`INIT("dummy_udc","dummy_udc.0",USB_SPEED_HIGH)` → `RUN` → 循环 `EVENT_FETCH`，对 `GET_DESCRIPTOR` 回设备/配置描述符，对 `SET_CONFIGURATION` 调 `CONFIGURE`。
**失败分支**：INIT 返 `EINVAL` 查名字与 UDC 是否一致；`EVENT_FETCH` 阻塞查是否先 `RUN`；host 不枚举就看 `dmesg` 是否出现 `new high-speed USB device`。

### Step 3：按目标驱动构造描述符

**目的**：让目标 `usb_driver` 的 `id_table` 命中并 probe 成功，同时把畸形字段带进解析路径。
**命令**：用 Python `struct.pack` 拼 blob，`xxd` 逐字节核对 `bLength`/`bDescriptorType`/`wTotalLength`，再按控制请求的 `wLength` 分片经 `EP0_WRITE` 返回。
**失败分支**：probe 未触发查 `idVendor`/`idProduct`/`bInterfaceClass` 与 `MODULE_ALIAS`；probe 返 `-ENODEV` 多为描述符被 USB core 拒绝，`dmesg` 会打印具体校验失败点。

### Step 4：触发越界并稳定复现

**目的**：命中解析缺陷，拿到可解释的 KASAN 报告或可控崩溃。
**命令**：循环执行连接→配置→写端点→断开；`dmesg -w` 盯报告；QEMU 下 `gdb -ex 'b usbhid_parse'` 或断在目标 `probe`。
**失败分支**：没有报告先查是否被短包提前结束、长度是否被 clamp；报告对象不对就调整描述符顺序与端点数量，让目标对象落在同一 slab。

### Step 5：把越界变成泄漏与覆写

**目的**：从"能崩"推进到"能读 flag"，确定原语方向与目标对象。
**命令**：读原语先泄漏相邻对象（`msg_msg`、`pipe_buffer`、`sk_buff`）拿内核基址与堆地址；写原语优先改 `modprobe_path` 或当前进程 `cred`，完成后解绑 UDC 并停止发包。
**失败分支**：只有读没有写就换触发点找写路径；覆写后立刻 panic 多为对象已被释放，检查 request/urb 的引用计数与 RCU 宽限期。

## 常见变体与绕过

1. 无 raw-gadget、只有 configfs → 走 `f_fs` 写完整描述符；前提是 configfs 已挂载且目录可写（挂载这一步需要 CAP_SYS_ADMIN），否则先找 userns 或提权点。
2. `dummy_hcd` 未编译、只有真实 UDC（`dwc2`/`udc-core`）→ 需要另一台 host 或 USB/IP 对端，时序以真实枚举为准。
3. 目标内核无 KASAN → 依赖 oops 与 QEMU gdb，减少触发次数，先备份串口日志再重试。
4. 描述符被 USB core 严格校验 → 改走类请求或厂商请求，把畸形字段放进 `wValue`/`wIndex` 而不是长度字段。
5. 漏洞在 gadget 侧（`dummy_hcd`、raw-gadget 自身）→ 反向从 host 侧发畸形控制请求，攻击面变成"设备控制器驱动"。
6. 目标是 BadUSB 或键盘注入 → 用 HID report descriptor 加 `EP0` 控制传输，成功判据是 host 出现按键，不需要内存破坏。
7. 多配置或多接口设备 → 用 `bNumConfigurations>1`、`bAlternateSetting` 切换，让同一驱动在不同 probe 路径上各跑一次。
8. 有 usb-storage 但没有块设备节点 → 走 SCSI 透传与 `SG_IO`，把攻击面推到 SCSI mid-layer。

## 工具与脚本模板

    - `lsusb -v` 与 `usb-devices`：抄真实设备的描述符层级与字段取值。
    - `/sys/kernel/debug/usb/devices`：确认 host 侧枚举结果与 `Driver=` 绑定。
    - `usbmon`（`/sys/kernel/debug/usb/usbmon/0u`）：抓 host 与 gadget 的 URB，核对实际长度。
    - `dummy_hcd` 与 `raw_gadget` 模块：本地自环环境，`num=` 可一次给出多个 UDC。
    - 自写 raw-gadget C 骨架：INIT/RUN/EVENT_FETCH/EP0 四件套，几十行即可跑通。
    - `syz_usb_connect` 系列伪系统调用：复用 syzkaller 的描述符模板与 repro。
    - `syz-execprog` 与 `syz-repro`：批量重放、最小化崩溃输入。
    - `pahole`：核对 `usb_request`、`urb`、驱动私有结构体的布局与 padding。
    - QEMU `-s -S` 加 gdb：断在 `probe` 或解析函数，观察越界时的对象与寄存器。
    - `drgn` 与 `crash`：离线分析 vmcore 或活内核里的对象图。
    - `bpftrace`：kprobe `usb_ep_queue`/`usb_submit_urb`，统计长度分布找异常。
    - Python `struct` 与 `xxd`：拼描述符并逐字节校验长度字段。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `INIT` 返回 `EINVAL` | `driver_name`/`device_name` 与 UDC 不匹配 | `cat /sys/class/udc` 复制全名，驱动名去掉实例后缀 |
| `RUN` 返回 `EBUSY` | UDC 已被 configfs gadget 绑定 | `echo "" > UDC` 解绑，或换另一个 `dummy_udc.N` |
| `EVENT_FETCH` 永久阻塞 | 未 `RUN`，或 host 侧未连接 | 严格按 INIT→RUN→fetch 顺序，查 `dmesg` 枚举日志 |
| `EP_ENABLE` 返回 `EINVAL` | 端点地址或类型超出 UDC 能力 | 先 `EPS_INFO` 取能力表，按返回的 `addr` 填描述符 |
| 枚举卡在 `GET_DESCRIPTOR` | 返回长度与 `wLength` 不符或短包时机错 | 设备描述符固定 18 字节，配置按 `wTotalLength` 分片 |
| 有 crash 但无 KASAN 报告 | 走了通用 USB core 校验，或对象已被回收 | 断在目标 `probe`，核对 `Driver=` 与 `dmesg` 栈帧 |

验证要点：

- `dmesg` 应同时出现 `new high-speed USB device` 与目标驱动的 probe 日志，缺一说明没走到驱动。
- `/sys/kernel/debug/usb/devices` 的 `Driver=` 必须是目标驱动名，而不是通用 `usb`。
- KASAN 栈顶应落在驱动解析函数；落在 `usb_parse_configuration` 说明描述符在 core 层就被拒绝。
- 同一描述符重复触发三次，崩溃对象类型与偏移应一致，否则先解决时序不稳定。
- 用 `usbmon` 抓到的 URB 长度与描述符里的 `wMaxPacketSize` 对照，短包出现的位置应与触发点对得上。

## 进阶方向

- gadget 侧 fuzzing：对 `usb_ep_queue` 的 `length`/`actual` 组合做变异，观察 UDC 驱动与 HCD 的边界。
- 真实控制器时序：`dwc2` 的 FIFO 深度与 transfer complete 中断会改变短包语义，需按硬件手册建模。
- USB 3.x 超速描述符：`bMaxBurst`、`wBytesPerInterval`、companion descriptor 是新校验面的常见缺口。
- FunctionFS 并发：`ep0` 事件线程与端点读写线程并发时的生命周期竞争，是 UAF 的富矿。
- USB/IP 与远程 gadget：把设备侧搬到另一台机器，可跨越虚拟化边界测试 host 驱动。
- 内核加固演进：`CONFIG_USB_RAW_GADGET` 的门槛、userns 下 configfs 的权限收敛，会影响老 exp 的可移植性。
- 复合设备状态机：`SET_CONFIGURATION`/`SET_INTERFACE` 的非法顺序是否被驱动拒绝，是区分"core 校验"与"驱动自负"的探针。
- 端点带宽与间隔字段：`bInterval` 被当成移位或定时参数时，取 0 与取 255 往往落在不同的除零/溢出分支。

## 参考来源

- Linux 内核文档中的 raw-gadget 与 gadget API 章节
- Linux 内核源码 `drivers/usb/gadget/legacy/raw_gadget.c` 与 `include/uapi/linux/usb/raw_gadget.h`
- syzkaller 文档的 USB fuzzing 章节与 `sys/linux` 下的 USB 描述
- USB 2.0 Specification 第 9 章（设备框架与描述符）
- Linux 内核文档中的 FunctionFS 说明
- USB Device Class Specification 中的 HID 与 CDC 类文档