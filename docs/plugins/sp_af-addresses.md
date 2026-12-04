# SP 单点侦测掩码地址登记

本文登记单点 AF 拍摄对象侦测（SP 移植）的模式掩码地址。后续任务从这里取值，不另行散写。三项地址与 SP 上游完全一致。

## 地址

| 项 | 地址 |
|---|---|
| 掩码基址（MASK_BASE） | 0xA03D49D04 |
| 照片掩码字 | 0xA03D49D08 |
| 视频掩码字 | 0xA03D49D0C |

照片掩码字在基址加 4，视频掩码字在基址加 8。两个字段各 4 字节，布局照 SP 原形。SP 代码字面量写作 0x0A03D49D04，与表中数值相同。

## 依据

### 一、SP 机制文档的搬移表与真机测试记录

vendor 快照 `vendor/SP-z8-spd-v36lite/docs/01-mechanism.md` 第 3 节给出掩码搬移表：旧基址 0x0A02A60668 改到 0x0A03D49D04，照片掩码 0x0A02A6066C 改到 0x0A03D49D08，视频掩码 0x0A02A60670 改到 0x0A03D49D0C。`vendor/SP-z8-spd-v36lite/docs/04-test-record.md` 的 Persistence evidence 一节记录：0xA03D49D08 写入 DEADBEEF，电池拔出冷启动后保持。

### 二、该地址是工厂记录表里的一个 0x20 字节记录位，不是块间空隙

stock 镜像（inputs/z8-c311-main.bin，VA = 文件偏移加 0x40160000）的 ROM 记录表条目 0x44DC3158 记录 {大小 0x20、0、地址 0xA03D49D04}。从这一位到 0xA03D49DA4 连着六个 0x20 字节记录。指针表 0x44DB7F40 与 0x44DB7F70 都把它列在这组记录的条目里，0x44DB7F98 处有计数 6。同组条目 0xA03D49CE4 在 ROM 表里记 0x240 字节，掩码位本身是 0x20 字节记录。设计文档第 5.1 节按同一口径登记。

### 三、已知限制

恢复出厂设置与 A/B 库切换可能按记录表重写该记录位，掩码可能丢失。SP 上游把 reset settings 与 bank switching 列为未测项，见 04-test-record.md 的 Not tested / open 一节。此限制与设计文档第 5.2 节（写入通路）和第 5.3 节（库跟随）的限制合并记录。

## 消费图谱

本节回答两个问题：掩码字 0xA03D49D08 与 0xA03D49D0C 被哪些代码读，被哪些代码写。分析对象是 SP v36-lite 的完整镜像，由 stock 加 39 个 span、core-lite 的 33 个钩子与 1552 字节 core、7600 字节 arena、26 条补丁重建。重建结果的 SHA-256 是 84c9b6f66dcd33dacfe89fe98ca61249df79e88c8d6b01cbdab727ac73df493f，与上游 02-build.md 写的预期值相同。解码用 capstone 5.0 与 llvm-objdump 19.1.7 两套工具交叉核对，下面引用的指令两套解码结果逐条相同。stock 与底座两个镜像在本文涉及的全部区域逐字节相同，所以下文说 stock 时也包括底座。

### 结论一：引擎门是提取代码里唯一的掩码读取路径

引擎门是 span 代码 0x40F41100 到 0x40F41204。入口在 stock 代码 0x40F18DDC：span 0xDB8DDC 把原来的 `cmp w0, #0xd`（7100341f）换成 `b 0x40F41100`（c9a00014）。出口在 0x40F41200 的 `b 0x40F18DFC`，回到 stock 代码继续执行。

门所在的函数是 0x40F18554 到 0x40F18E50，栈帧 0x150 字节。动态子类型记录 0x44E96038（ID 0x040021F6）的第五个字段 0x44E96058 存着函数指针 0x40F18554，该函数是这条记录的处理函数。镜像里没有直接 B 或 BL 到该函数的指令，它只经记录里的函数指针被调用。下游类型消费者在 0x40FDBC8C 处经 0x40EC44E4 读取项 0x040021F6，0x40EC44E4 调 0x40F23658，再调 0x41012CF0。项的读取怎样到达处理函数，本文只追到记录这一层，再往下的分发没有逐条追。

门的指令按作用分组如下。

| 地址 | 指令 | 说明 |
|---|---|---|
| 0x40F41100 | mov w8, wzr | 模式位的默认值 0 |
| 0x40F41104 | cmp w0, #0xd | w0 是 AF 区域模式号 |
| 0x40F41108 | b.hi 0x40F411E4 | 模式号大于 0xD 时直接去读掩码，位为 0 |
| 0x40F4110C 到 0x40F4119C | 对模式 1、2、3、4、5、6、0xB、0xC、0xD 的九组比较与分支，各组给 w8 赋一个位 | 模式到位，见下表 |
| 0x40F411A0 到 0x40F411E0 | 模式 2 的子模式分支 | 仅 w24 为 0 时，按子模式给 w8 赋 0x2、0x4 或 0x8 |
| 0x40F411E4 | ldr x14, =0x40F41208 | 读字面量，值 0x0A03D49D04 |
| 0x40F411E8 | ldr w9, [x14, #4] | 照片掩码 0xA03D49D08 |
| 0x40F411EC | ldr w12, [x14, #8] | 视频掩码 0xA03D49D0C |
| 0x40F411F0 | cmp w24, #0 | w24 是域标志，0 照片，1 视频 |
| 0x40F411F4 | csel w9, w9, w12, eq | 按域选一个掩码字 |
| 0x40F411F8 | tst w8, w9 | 模式位与掩码字相与 |
| 0x40F411FC | csel w11, w10, wzr, ne | 置位时 w11 取 w10（候选有效类型），否则取 0 |
| 0x40F41200 | b 0x40F18DFC | 回到 stock 代码 |

门有四项性质。

第一，掩码地址只经 0x40F411E4 的字面量取得。门内没有 movz、movk 或 ADRP 拼地址的指令。

第二，门内没有 STR 指令，两个掩码字在门的每次执行时从内存重新读取，门不保存任何副本。所在函数把结果 w11 写到栈上（0x40F18E00，sp 加 0xEC），再由 0x40F18E2C 的 `bl 0x40ED3E24` 写进调用者给的输出缓冲。这两处写的都是本次调用的结果，不是掩码的缓存。所以掩码字改了以后，函数下一次执行就按新值计算。本节能证明的是每次执行都重读且无缓存。处理函数的调用频率由原厂读取项 0x040021F6 的路径决定，本文没有追到周期一级的证据。

第三，全镜像扫描（表见本节末）表明读掩码字的代码只有四处：引擎门的 0x40F411E4、填充函数的 0x40F413AC、切换函数的 0x40F41464，三条都经字面量 0x40F41208 或 0x40F414F8，再加 arena 的 0x401E43E0 经 movz 与 movk 拼地址。后三处都随菜单层与 toggle 路径丢弃，所以无论 Task 4 提取哪些函数，提取代码里读掩码的只可能是引擎门这一条路径。引擎门自身不调用任何函数，是叶子代码。

第四，门把 stock 的模式门块整个替换掉。stock 的 0x40F18DE0 到 0x40F18EC4 用常量族 0x3058 做位测试，再对模式 5（照片）与 0xB（视频）单独处理。SP 的门改为按模式取一个位，再与运行期掩码字相与。

门内直接解出的模式到位表如下。Task 7 的前端行映射以这张表为准。

| 模式号 w0 | 位 w8 | 条件 |
|---|---|---|
| 1 | 0x1 | 无 |
| 2 | 0x2、0x4、0x8 | 仅 w24 为 0。子模式值 w9 为 0、1、2 时分别取三位中的一位，大于 2 时位为 0 |
| 3 | 0x10 | 无 |
| 4 | 0x20 | 无 |
| 5 | 0x100 | 仅 w24 为 0（照片） |
| 6 | 0x400 | 无 |
| 0xB | 0x200 | 仅 w24 为 1（视频） |
| 0xC | 0x40 | 无 |
| 0xD | 0x80 | 无 |
| 其余 | 0 | 无 |

模式 2 的子模式值 w9 来自三处：sp 加 0xA4 处的值为 1 时取 [x26+0xD8]，为 2 时取 [x20+0x424] 减 1（结果小于 4 时），其余情况取 [x20+0xAC4]。stock 常量族 0x3058 的位是 3、4、6、12、13，与门里模式 3、4、6、0xC、0xD 一一对应。门的位集合与 SP 勾选页的两张位表一致：照片位表 0x4327A528 十行，并集 0x5FF，视频位表 0x4327A92C 七行，并集 0x6F1。两张表里 0x1、0x10、0x20、0x40、0x80、0x400 六个位两域都有，0x2、0x4、0x8、0x100 只在照片表，0x200 只在视频表。

全镜像扫描结果如下。扫描覆盖整个 81,807,709 字节镜像，按 4 字节对齐逐字解码。

| 扫描项 | 结果 |
|---|---|
| LDR 字面量读 0x40F41208 或 0x40F414F8 | 三条：0x40F411E4（读 0x40F41208）、0x40F413AC 与 0x40F41464（都读 0x40F414F8） |
| ADR 指向这两个字面量 | 0 处 |
| movz 与 movk 拼出 0x0A03D49D04、0x0A03D49D08 或 0x0A03D49D0C | 一处：0x401E43F8 起拼出 0x0A03D49D08，只供 0x401E4404 的 cmp x21, x9 使用 |
| ADRP 加偏移访问 0xA03D49CE4 到 0xA03D49DC4 | 0 处 |
| 8 字节值等于 0x0A03D49D04 | 0x40F41208、0x40F414F8，加三处记录表数据 0x44DB7F40、0x44DB7F70、0x44DC3168 |
| 8 字节值等于 0x0A03D49D08 或 0x0A03D49D0C | 0 处 |

### 结论二：另两条 LDR 属于勾选页函数，随菜单层丢弃

0x40F413AC 在填充函数 0x40F41394 到 0x40F41438 内。函数读 [x19+2] 处的 16 位页号，与 0x1AB（照片，10 行）和 0x1B1（视频，7 行）比较。按页取照片或视频掩码字，再取两张表：照片的位表 0x4327A528 与行 ID 表 0x4327A500，视频的位表 0x4327A92C 与行 ID 表 0x4327A910。函数把每一位转成勾选状态，写到 0x0A032F9C04 起的数组，最后调 0x40511CE8 建行。

0x40F41464 在切换函数 0x40F4143C 到 0x40F414EC 内。函数同样比较 0x1AB 与 0x1B1，按页让 x21 指向照片掩码字（基址加 4）或视频掩码字（基址加 8）。函数校验行 ID 后在 0x40F414D0 执行 `str w11, [x21]` 翻转该位，调填充函数，再尾跳 arena 的 0x401E43E0。

两个函数的进入点只有 SP 自定义页的数据，全部在要丢弃的 span 里：

- 页回调结构 0x4327A550（照片）与 0x4327A948（视频）在页面数据 span（VA 0x43279498 起 11,128 字节）里。它们指向入口处理器 0x40F41338 与 0x40F41360，处理器先调 0x403B0048，再调填充函数。
- 事件指针 0x43279FA0、0x43279FC0、0x4327A020、0x4327A060 指向切换函数，也在页面数据 span 里。
- 这两个页结构由 0x44D69D08、0x44D69D30、0x44D69F48、0x44D69F70 四个 span 从原厂隐藏的自定义状态页改指过来。

镜像内没有其它 B、BL 或 8 字节字面量引用这两个函数。直接的 B 或 BL 只有同一簇里的 0x40F41354、0x40F4137C、0x40F414D8 三处调填充函数，另有 arena 的 0x401E4450 经 0x40F414F0 回到 0x40F41210。页面数据 span 与四个页面指针 span 都属菜单层，按设计丢弃，所以两个函数不提取。

### 结论三：原厂页对掩码无写入路径

stock 镜像（inputs/z8-c311-main.bin）里，值 0x0A03D49D04（即登记的掩码基址 0xA03D49D04）的 8 字节只出现在三处记录表数据：0x44DB7F40、0x44DB7F70、0x44DC3168。第三处是 ROM 记录条目 0x44DC3158 的地址字段。0x0A03D49D08 与 0x0A03D49D0C 在 stock 里没有任何出现。movz 与 movk、8 字节字面量、ADRP 加偏移三种扫描在 stock 里都没有代码命中。stock 里唯一拼出旧基址 0x0A02A60668 的指令链在 0x40F3AA74，它是函数指针表，见结论四。底座镜像在这几项上与 stock 相同。

SP 镜像里写掩码字的指令只有 0x40F414D0 一条，在结论二的切换函数内。arena 的 0x401E43E0 读掩码字做比较，再走设置事务（0x41014524、0x4101438C、0x41014200），自身不写掩码字。这两处都随 toggle 路径丢弃。

原厂 A 菜单页的行写入各自走自己的 DS 项。全镜像没有任何 8 字节值落在记录位组 0xA03D49CE4 到 0xA03D49DC4 里（上面三处记录表项除外），所以没有 DS 项的存储落在本记录位。本记录位的内容只被设置子系统的整体保存恢复、恢复出厂与库切换改写，这三条已在本文「已知限制」一节登记。

掩码字因此只有一个写入方，就是本插件的写入处理器（入口在 Z8Mouldes 页）。单入口成立。

### 结论四：stock 分发链保持 stock

stock 的 0x40F3AA60 到 0x40F3AA88 是一个五路分发器。

| 地址 | 指令 |
|---|---|
| 0x40F3AA60 | mov w8, #0xd78a |
| 0x40F3AA64 | movk w8, #0xf9ff, lsl #16 |
| 0x40F3AA68 | add w8, w0, w8 |
| 0x40F3AA6C | cmp w8, #4 |
| 0x40F3AA70 | b.hi 0x40F3B764 |
| 0x40F3AA74 | mov x9, #0x668 |
| 0x40F3AA78 | movk x9, #0x2a6, lsl #16 |
| 0x40F3AA7C | movk x9, #0xa, lsl #32 |
| 0x40F3AA80 | movk x9, #0, lsl #48 |
| 0x40F3AA84 | ldr x8, [x9, x8, lsl #3] |
| 0x40F3AA88 | br x8 |

w0 加 0xF9FFD78A 得到索引，等价于 w0 减 0x60002876，合法索引 0 到 4。表在 RAM 0x0A02A60668，每项 8 字节。表内容来自模板 0x44ECB668，五项依次是 0x40F3AA8C、0x40F3C600、0x40F3C62C、0x40F3C658、0x40F3C684，都是 stock 区里的处理函数。

本路线下这一整条链都是 stock 字节。底座在大 span 区 0x40F3911C 到 0x40F433EC 与 stock 逐字节相同，模板 0x44ECB668 起 40 字节相同，引擎门补丁位点 0x40F18DD8 到 0x40F18DFC 相同。本文登记的 16 条补丁没有一条落在大 span 区。索引计算、表基址、模板与五个处理函数因此互相一致，分发表现与 stock 相同。SP 的 span 把这一带重排：stock 0x40F3AA60 的分发器搬到 SP 0x40F3A8BC，表基址从 RAM 0xA02A60668 改成 ROM 0x4327A9C0，本路线不采用那部分，见「分发器：压缩重排与 stock 等价」。（Task 4 勘误：本文上一版写「SP 在 0x40F3AA64 处把表基址拼成另一个值 0x0A02A5FD40」。SP 0x40F3AA64 对应 stock 0x40F3AC44，两条指令字相同，都是另一张表的 stock 基址，不是改动。）

## stock 侧补丁集

数据文件是 host/data/sp-af-patches.json，schema 为 fenestra.sp-af-patches/v1，共 16 条，每条带 purpose 与 evidence。前像一律对底座镜像 inputs/cold-retry3-main.bin（SHA-256 0e011426 开头）核对，16 条全部成立，对 stock 也全部成立。16 条都是 4 字节对齐的 4 字节指令补丁，对应胶囊里的 INSTRUCTION 钩子。

来源是 vendor 快照的 data/patches-lite.json，共 26 条，文件 SHA-256 以 8d2f4fc7 开头。保留 16 条，丢弃 10 条：toggle_hook、mask_literal_A、mask_literal_B、public_version、identity_runtime、identity_trailer 与 carrier 四条。丢弃理由记在数据文件的 source.dropped_reason。与 vendor 不同的只有两条入口分支的 new_hex，其余 14 条的 old_hex 与 new_hex 逐字节照抄。

### 模式掩码立即数（11 条）

11 条都是 `mov wN, #imm16`，寄存器不变，立即数只加位不减位，每条新值都置起位 1（单点 AF）。

| 名称 | VA | 旧 | 新 | 加的位 |
|---|---|---|---|---|
| mask_4042C044 | 0x4042C044 | mov w10, #0x3878（0a0f8752） | mov w10, #0x387e（ca0f8752） | 1、2 |
| mask_40DB64B4 | 0x40DB64B4 | mov w13, #0x3878（0d0f8752） | mov w13, #0x387e（cd0f8752） | 1、2 |
| mask_40DFC6B8 | 0x40DFC6B8 | mov w10, #0x3018（0a038652） | mov w10, #0x301e（ca038652） | 1、2 |
| mask_40E2CC14 | 0x40E2CC14 | mov w10, #0x3018（0a038652） | mov w10, #0x301e（ca038652） | 1、2 |
| mask_40E3E698 | 0x40E3E698 | mov w11, #0x3058（0b0b8652） | mov w11, #0x305a（4b0b8652） | 1 |
| mask_40F18DE8 | 0x40F18DE8 | mov w9, #0x3058（090b8652） | mov w9, #0x305a（490b8652） | 1，但在不可达路径上，见下文 |
| mask_40F2D450 | 0x40F2D450 | mov w10, #0x3858（0a0b8752） | mov w10, #0x385e（ca0b8752） | 1、2 |
| mask_40F2D7CC | 0x40F2D7CC | mov w11, #0x3838（0b078752） | mov w11, #0x383e（cb078752） | 1、2 |
| mask_40F2CC68 | 0x40F2CC68 | mov w10, #0x3878（0a0f8752） | mov w10, #0x387e（ca0f8752） | 1、2 |
| mask_40F2ED7C | 0x40F2ED7C | mov w10, #0x3018（0a038652） | mov w10, #0x301e（ca038652） | 1、2 |
| mask_40FDBC7C | 0x40FDBC7C | mov w9, #0x3878（090f8752） | mov w9, #0x387e（c90f8752） | 1、2 |

mask_40FDBC7C 所在的代码是下游类型消费者：0x40FDBC70 先比较模式号，0x40FDBC7C 的掩码做位测试，通过后 0x40FDBC8C 读有效类型项 0x040021F6。这一条在 SP 里同时由 span 0xE7BC7C 写入相同的字节，本路线丢弃该 span，只靠这条补丁。

### 入口分支改指槽位（2 条）

两条分支的目标从 SP 的 arena（0x401E4000）改到本路线的槽位 0x409B0000，槽位内偏移不变。编码用本仓库 host/z8_native_capsule.py 的 branch_word 重算，再用 llvm-objdump 19.1.7 独立解码核对。

| 名称 | VA | 旧 | SP 新 | 本路线新 | 目标 |
|---|---|---|---|---|---|
| entry_S1_producer | 0x40DFF688 | bl 0x40E236B0（0a900094） | bl 0x401E4000（5e92cf97） | bl 0x409B0000（5ec2ee97） | 槽位加 0 |
| entry_S2_dualbox_E | 0x403852C4 | cmp w8, #0x13（1f4d0071） | b 0x401E5D50（a382f917） | b 0x409B1D50（a3b21814） | 槽位加 0x1D50 |

推导。B 与 BL 的 imm26 等于目标减 VA 再除以 4，取 26 位补码。producer：(0x409B0000 减 0x40DFF688) 除以 4 得负 0x113DA2，26 位补码是 0x3EEC25E，或上 0x94000000 得 0x97EEC25E，小端字节是 5e c2 ee 97。双框：(0x409B1D50 减 0x403852C4) 除以 4 得 0x18B2A3，或上 0x14000000 得 0x1418B2A3，小端字节是 a3 b2 18 14。

用同一公式反算 SP 的两个字，得 0x97CF925E 与 0x17F982A3，小端字节是 5e92cf97 与 a382f917，与 vendor 数据相同。公式与字节序因此都对。

### 其余三条补丁

| 名称 | VA | 旧 | 新 | 说明 |
|---|---|---|---|---|
| naturalize_40e2f7e4 | 0x40E2F7E4 | mov w8, #1（e8030032） | b 0x40E2F7D0（fbffff17） | 跳到 stock 助手。助手开头是 str wzr, [x26, #0x178] 与 bl 0x40E24C60，SP 文档说明它在单点模式写 5 而不是 1 |
| cond_branch_40f2cb70 | 0x40F2CB70 | b.hi 0x40F2CBD0（54000308） | b 0x40F2CBD0（14000018） | imm19 与 imm26 都是 0x18，目标不变，只去掉条件 |
| logical_imm_4102fee4 | 0x4102FEE4 | orr w9, wzr, #0x3ff8（321d2be9） | orr w9, wzr, #0x3ffe（321f33e9） | 32 位逻辑立即数，immr 29，imms 10，加位 1 与位 2 |

### mask_40F18DE8 的不可达路径

该补丁改的是 stock 模式门块里的 `mov w9, #0x3058`（0x40F18DE8）。stock 代码如下。

```
40f18dd8  cbz w23, 0x40f18df8
40f18ddc  cmp w0, #0xd          引擎门补丁位点，改指门后是一条 B
40f18de0  b.hi 0x40f18ec0
40f18de4  mov w8, #1
40f18de8  mov w9, #0x3058       mask_40F18DE8
40f18dec  lsl w8, w8, w0
40f18df0  tst w8, w9
40f18df4  b.eq 0x40f18e54
40f18df8  mov w11, w10
40f18dfc  cmp w13, #1           门回到这里
```

0x40F18DDC 一旦是 B 指令，0x40F18DE0 到 0x40F18DF4 只能靠顺序落入到达，而顺序落入已被跳转截断。全镜像扫描 stock：没有任何 B、BL、B.cond、CBZ 或 TBZ 的目标落在 0x40F18DE0 到 0x40F18DF8 之间。进入 0x40F18DD8 到 0x40F18DFC 区间的分支只有 0x40F18DD8 自己的 cbz，它的目标 0x40F18DF8 在块外。SP v36-lite 里 0x40F18DDC 已经是 `b 0x40F41100`，同样不可达。本路线由 Task 4 的引擎门补丁把这条分支改指槽位里的门，结论不变。mask_40F18DE8 因此没有运行效果，照 SP 原样转录并在数据文件里标 unreachable_path。

## 分解

本节是引擎 span 的分解结果：哪些代码提取进槽位、哪些回退 stock、哪些丢弃，每项附字节证据。数据文件是 host/data/sp-af-extracted.json（schema fenestra.sp-af-extracted/v1）与 host/data/sp-af-slotmap.json（schema fenestra.sp-af-slotmap/v1），本节的每个地址与数量都由 tests/test_sp_af_extraction.py 对镜像重新算一遍。分析对象与「消费图谱」一节相同：stock 镜像加 vendor 快照重建的 SP v36-lite 完整镜像（SHA-256 84c9b6f6 开头）。解码用 capstone 5.0 与 llvm-objdump 19.1.7 两套工具交叉核对，下文引用的指令两套解码结果相同。VA 等于文件偏移加 0x40160000。

### 可达性分析

大 span（文件偏移 0xDD911C，VA 0x40F3911C 起 41,680 字节）在 stock 里正好是一个函数：AF cache 分发器 0x40F3911C 到 0x40F433EC，10,420 个字，尾声在 0x40F433E0。本文把这个范围叫重排区。SP 的 span 把它分成五段：

| SP 地址范围 | 内容 | 处置 |
|---|---|---|
| 0x40F3911C 到 0x40F41028 | 压缩后的分发器，8,131 个字，尾声在 0x40F4101C | 回退 stock |
| 0x40F41028 | 字面量池，值 0xA02A616B0 | 随分发器丢弃 |
| 0x40F41030 到 0x40F41100 | NOP 填充 | 丢弃 |
| 0x40F41100 到 0x40F4164C | SP 新写的代码 | 只有引擎门提取，其余丢弃 |
| 0x40F4164C 到 0x40F433EC | NOP 填充 | 丢弃 |

保留入口有四类，逐一在 span 代码上做可达性。

1. arena 三段：producer shim（加 0）、Z9 切片（加 0x500）、双框 stub（加 0x1D50）。对三段的每个字解码 B、BL、B.cond、CBZ、TBZ、ADR、ADRP、LDR 字面量，以及 movk xN, #0x40F3 或 #0x40F4, lsl #16 形式的地址物化，目标落在重排区内的引用是零。只有不移植的 toggle stub 有引用：arena 加 0x450 的 b 0x40F414F0，加 0x44C 的 movk x30, #0x40F4。arena 三段不进入重排区。
2. 引擎门 0x40F41100。门是叶子代码，没有 BL。25 条内部转移都落在 0x40F41100 到 0x40F41204 内，一条 LDR 字面量读 0x40F41208，出口 0x40F41200 的 b 0x40F18DFC 回到 stock。门只到达它自己。
3. 跳转表指向 span 代码的条目：1,441 条，都指向压缩后的分发器，见「跳转表重定」。
4. 直接调用点：3 处代码调用点，都进分发器入口，见「直接调用点清单」。

core-lite 的 1,552 字节与 33 个钩子对大 span 零引用。SP 新增的其它入口全部属于菜单层：0x4032DB6C 一带九条小 span 各跳进 0x40F4123C 到 0x40F41320 的九个跳板之一；页面数据 span 的回调结构与事件指针指向 0x40F41338、0x40F41360、0x40F41394、0x40F4143C；arena 的 toggle stub 经 0x40F414F0 回到 0x40F41210。

新写代码 0x40F41100 到 0x40F4164C 逐段处置如下。

| 地址范围 | 内容 | 处置 |
|---|---|---|
| 0x40F41100 到 0x40F41210 | 引擎门与字面量 | 提取 |
| 0x40F41210 到 0x40F4123C | 对项 0x040021F6 调 0x40EC4E08(1, &id, 0) 做有效类型刷新，唯一入口 0x40F414F0 | 丢弃（toggle 路径） |
| 0x40F4123C 到 0x40F41338 | 九个菜单钩子跳板 | 丢弃（菜单层） |
| 0x40F41338 到 0x40F41394 | 勾选页入口处理器 0x40F41338、0x40F41360 与两个空回调 | 丢弃（菜单层） |
| 0x40F41394 到 0x40F414F4 | 填充函数、切换函数、返回点 0x40F414F0 | 丢弃（菜单层） |
| 0x40F414F4 到 0x40F41520 | 填充与切换函数的字面量池 | 丢弃 |
| 0x40F41520 到 0x40F4164C | 自定义菜单刷新包装器 | 丢弃，见「判归：0x4BF4FE8」 |

### 分发器：压缩重排与 stock 等价

SP 对分发器只做了两种机械改动。第一，763 组把 0xA02A616B0 拼进 x1 的指令折成一条 LDR 字面量。stock 的每组是四条：mov x1, #0x16b0（字 d282d601）、movk x1, #0x2a6, lsl #16、movk x1, #0xa, lsl #32、movk x1, #0, lsl #48，四条与其它指令交错；SP 折成 ldr x1, =0x40F41028，字面量值 0xA02A616B0，与拼出的值相同。第二，859 条回尾声的 b 0x40F433E0 改指新尾声 b 0x40F4101C，全部分支的目标随指令位置重算。

判定方法是逐指令对齐。一侧是 stock 的 10,420 个字，另一侧是 SP 的 8,131 个字。分支按「操作码加条件或寄存器字段」比较，不看目标；拼地址链的第一条与 LDR 字面量配对，其余三条 movk 记为被折叠；用序列对齐求一一对应，再逐条核对分支目标。结果如下。

| 项 | 数量 |
|---|---|
| 配对的指令 | 8,128 |
| 字完全相同 | 5,354 |
| 折叠：四条拼地址对一条 LDR 字面量 | 763（被折叠的 movk 共 2,289 个字） |
| B，目标经地址映射后相同 | 923 |
| BL，目标相同 | 859 |
| B.cond，目标经地址映射后相同 | 229 |
| 目标在函数内的分支对 | 1,151，全部经映射相等 |
| 目标在函数外的分支对 | 860，全部相等：763 条 bl 0x41012C84、96 条 bl 0x40F23244、1 条 b 0x41012D68 |
| 目标不符 | 0 |
| 未配对 | stock 3 个字，SP 3 个字，就是下面这一处例外 |

唯一的例外是模板分发点的表基址。stock 0x40F3AA74 到 0x40F3AA7C 拼出 RAM 地址 0xA02A60668（mov x9, #0x668；movk x9, #0x2a6, lsl #16；movk x9, #0xa, lsl #32）。SP 0x40F3A8D0 到 0x40F3A8D8 拼出 ROM 地址 0x4327A9C0（mov x9, #0xa9c0；movk x9, #0x4327, lsl #16；movk x9, #0, lsl #32）。第四条 movk x9, #0, lsl #48 两边相同。0x4327A9C0 在页面数据 span（VA 0x43279498 起 5,564 字节）里，内容是五个压缩后处理块的地址；stock 模板 0x44ECB668 则被 SP 改写成私有配置。这是 SP 改写模板带来的连带改动。本路线模板保持 stock，分发器整函数回退，不提取。

分发器共 39 个 br x8 分发点（38 个用 x9 做表基址，1 个用 x8：0x40F39490 的 ldr x8, [x8, x9, lsl #3]，基址 0xA02A600A0），读 39 个 RAM 表，基址从 0xA02A5E4B0 到 0xA02A611A8。39 个基址与跳转表 span 内的 ROM 地址一一对应，差值都是 0x9BDB95000（例：ROM 0x44ECB668 对应 RAM 0xA02A60668），与开机时整块拷贝一致。SP 机制文档说 0x4016138C 在每次开机时把模板拷到 RAM；该处是一条按描述符表拷贝的循环（0x4016138C 到 0x401613A8，调 0x40160B94），拷贝描述符本身本文没有逐条追。本路线 ROM 表区与分发器都是 stock 字节，RAM 副本随之相同。

### 模板五个目标函数的等价性判定

stock 模板 0x44ECB668 的五项是 0x40F3AA8C、0x40F3C600、0x40F3C62C、0x40F3C658、0x40F3C684，都是分发器里的处理块，每块到 b 0x40F433E0 结束。SP 在页面数据 span 的 0x4327A9C0 放了这五块的压缩后地址：0x40F3A8E8、0x40F3BE98、0x40F3BEB8、0x40F3BED8、0x40F3BEF8，与逐指令对齐给出的映射逐一相同。五块逐字比对如下。

| 序号 | stock 地址 | SP 地址 | stock 字数 | SP 字数 | 作用 | 判定 |
|---|---|---|---|---|---|---|
| 0 | 0x40F3AA8C | 0x40F3A8E8 | 10 | 7 | x1 = 0xA02A616B0；w0 = 0x6002876；w2 = 0xDC6；bl 0x41012C84；str w0, [x19, #0xA78]；b 尾声 | 等价 |
| 1 | 0x40F3C600 | 0x40F3BE98 | 11 | 8 | w0 = 0x6002877；w2 = 0xDE1；str w0, [x19, #0xA9C] | 等价 |
| 2 | 0x40F3C62C | 0x40F3BEB8 | 11 | 8 | w0 = 0x6002878；w2 = 0xDE7；str w0, [x19, #0xAA4] | 等价 |
| 3 | 0x40F3C658 | 0x40F3BED8 | 11 | 8 | w0 = 0x6002879；w2 = 0xDED；str w0, [x19, #0xAAC] | 等价 |
| 4 | 0x40F3C684 | 0x40F3BEF8 | 11 | 8 | w0 = 0x600287A；w2 = 0xDF3；str w0, [x19, #0xAB4] | 等价 |

每块只有拼地址链被折叠，其余指令字相同，bl 的目标 0x41012C84 相同，结尾的 b 改指新尾声。五块全部等价，不需要停下报告时序问题。SP 对模板本身的改写（0x44ECB668 起 40 字节，折 6 个 4 字节字：首项打包 magic 0x3146415A 与照片默认值 0x5F0，次项是视频默认值 0x6F0，其余三项清零）不移植。零默认设计下模板保持 stock 的五个函数指针。

### 跳转表重定

跳转表 span（文件偏移 0x4D694B0，VA 0x44EC94B0 起 11,584 字节）是 1,448 个 8 字节项，stock 值全部落在分发器函数内。逐项比较：

| 类别 | 项数 | 处置 |
|---|---|---|
| SP 值与 stock 相同 | 2：0x44ECBD40 指 0x40F39218，0x44ECBF90 指 0x40F39184，这两块在压缩后没有挪位 | 不出记录 |
| SP 值指向压缩后的处理块 | 1,441，803 个不同目标；每个目标经逐指令对齐与 stock 对应块一一相配 | 回退 stock，不出记录 |
| 模板五项（0x44ECB668 到 0x44ECB688，折 6 个字） | 5 | 不移植，不出记录 |

记录集为空。记录规则：对每一项，SP 值等于 stock 值的不出记录；SP 值指向压缩后分发器的，处理块与 stock 等价则回退 stock、不出记录；只有最终新值仍不等于 stock 值的项才出一条记录，新值只能是 stock 地址或槽位地址。合并规则（记录集非空时才用）：相邻索引且新值连续递增 8 字节的表项合并成一条 POINTER 记录，字段是起始项地址、项数与新值序列；单项也是 POINTER 记录，长 8 字节。两条规则都写在数据文件里。

### 提取段：引擎门

引擎门是 0x40F41100 到 0x40F41204，65 条指令，260 字节。它是 SP 新写的代码，stock 没有对应函数，整段提取：span 内偏移 0x7FE4，槽位偏移 0x2000。门内的 PC 相对与字面量引用逐条解码：

| 类别 | 数量 | 搬到槽位后的目标 |
|---|---|---|
| 内部转移：B.cond 14、B 9、CBNZ 2 | 25 | 都在门内，相对位移不变，落在槽位镜像 0x409B2000 到 0x409B2104 内 |
| LDR 字面量 0x40F411E4 | 1 | 位移 0x24，落到槽位加 0x2108 的字面量 |
| B 0x40F41200 到 0x40F18DFC | 1 | stock 代码不动，目标不变；构建期按槽位位置重算这条 B 的偏移 |

门内没有 ADR、ADRP、BL。门的出口回到 stock 函数 0x40F18554 的 0x40F18DFC。回到 stock 后只用到门留下的 w11（0x40F18E00 把它写到栈上 sp 加 0xEC）。门改写的 w8、w9、w12、x14 在 0x40F18DFC 之后没有被读，0x40F18E08 的 w8 是从栈上重新装入的。

门的逻辑照 SP 原样转录，不做改动。stock 在这里用常量族 0x3058 做位测试：模式 3、4、6、0xC、0xD 直接让 w11 取 w10，模式 5 只在照片域取 w10，模式 0xB 只在视频域取 w10，其余模式 w11 取 0。SP 的门改为按模式取一个位，再与运行期掩码字相与，位表见「结论一」。SP 的默认掩码 0x5F0（照片）与 0x6F0（视频）正好把 stock 这六个模式的位置起。掩码全零时，门对所有模式都把 w11 清零，包括 stock 原本直接放行的五个模式，这与「掩码全零等于回到原厂行为」的说法不同，留给设计方决定。

### 字面量物化

门内 0x40F411E4 的 ldr x14, =0x40F41208 读 8 字节字面量，SP 值是 0x0A03D49D04，与登记的 MASK_BASE 相同。stock 在 0x40F41208 是分发器代码，不是这个值。提取时字面量按数据文件的 literals 清单在槽位加 0x2108 物化，值不变，LDR 的编码不改。槽位里代码区 0x2000 到 0x2104，对齐填充 0x2104 到 0x2108，字面量 0x2108 到 0x2110，三者都在页 0x409B2000 内，同 EXEC 标志。

### 引擎门补丁 0xDB8DDC

文件偏移 0xDB8DDC（VA 0x40F18DDC）的 stock 指令是 cmp w0, #0xd，字 0x7100341F，内存字节 1f 34 00 71。SP 的 span 把它换成 b 0x40F41100，字 1400a0c9，内存字节 c9 a0 00 14。本路线改指槽位里的门：

| 项 | 值 |
|---|---|
| 旧 | cmp w0, #0xd（old_hex 1f340071） |
| 新 | b 0x409B2000，字 17ea6489，new_hex 8964ea17 |
| 目标 | 槽位 0x409B0000 加 0x2000，引擎门入口 |

编码用 host/z8_native_capsule.py 的 branch_word 重算。0x409B2000 减 0x40F18DDC 得负 0x566DDC，除以 4 得负 0x159B77，26 位补码是 0x3EA6489，或上 0x14000000 得 0x17EA6489，小端字节是 89 64 ea 17。capstone 与 llvm-objdump 19.1.7 都把它解码为 b 0x409b2000。前像对底座成立。槽位 0x409B0000 起 64 KiB 在 stock 与底座全零。补丁位点不在任何家族窗口内：catalog 里落在重排区的窗口只有 framing 的 Q3 钩子 0x40F3E78C，它在压缩后的分发器里，不在提取段里。

### 直接调用点清单

对 stock 镜像逐字扫描 B 与 BL 位模式，目标落在重排区内的命中 25 处，23 个不同目标。逐处看命中字前后 64 字节的 32 个字能否全部解码为 AArch64 指令，结果分成两类。

| 类别 | 处数 | 证据 | 处置 |
|---|---|---|---|
| 代码 | 3：0x40ED3B90（b）、0x40ED3C4C（bl）、0x40F43420（bl） | 周围 32 个字全部可解码；三条都进分发器入口 0x40F3911C | 分发器回退 stock，调用点不改，不出 HOOK |
| 数据字 | 22，逐处见数据文件 call_sites | 每处 32 个字里 9 到 24 个无法解码；地址都在 0x41600000 以上，主代码区 0x40170000 到 0x41290000 之外 | 不是调用点，无动作 |

计划文字里列出的起点 0x41741BF4、0x41821EA8、0x420B0C48、0x420F9558、0x421CFEF0 都在数据字一类。例如 0x41741BF4 前后是 000000fa、490064c0、000700f8 这类无法解码的字；0x43900F20 的字 9759004b 按 UTF-16 读是「K電」，前一行 0x43900F18 同样是文本。真正的代码调用点只有 3 处，目标只有分发器入口一个。没有目标函数被提取，HOOK 数是零。

处置规则：目标函数被判不等价并提取的，每处调用点出一条 HOOK 改指槽位副本；目标等价回退 stock 的，调用点不改。本路线全部属于后一种。

### 判归：0x4D36070

文件偏移 0x4D36070（VA 0x44E96070）在 stock 全零，SP 写入指针 0x4327A9F0。该位是动态子类型记录表里第 0x0600069B 号记录的第二个字段。记录表每条 0x30 字节、六个 8 字节字段；这条记录的头在 0x44E96068，第五个字段 0x44E96088 是处理函数 0x40F19220，第六个字段是 0x40F1931C。0x40F19220 按与引擎门相同的子模式规则算一个值，读 [x22+0xAC4]、[x8+0xD8]、[x22+0x424]；门在 0x40F411A4 到 0x40F411E0 读的也是这三处。stock 里这条记录的第二个字段是零；同表其它记录的第二个字段有的非零（例如 0x44E960A0 的 0xA02A327B8），所以这是记录本就有的字段。

SP 的指针 0x4327A9F0 在页面数据 span 末尾，内容是 {1, 0x4327A9E8}，0x4327A9E8 处是 {0x040021F6, 1}，再往后是 UTF-16 标题「Active subject detection options」。也就是「关联一项：有效类型项 0x040021F6」。SP 自述这条 span 是「Raw dynamic subtype record adds existing effective-type refresh association」。

按服务对象判。引擎门不读 0x44E96070，也不读关联表。门每次执行都重读掩码，有效类型项每次被读取时都经处理函数重新求值。关联表的目标在要丢弃的页面数据 span 里。判为菜单层的刷新触发器，丢弃，该位保持 stock 的零。它是否影响「勾选后即时生效」由 Task 9 冒烟核验；若需要移植，代价是一个 8 字节指针加 24 字节关联数据。

### 判归：0x4BF4FE8

文件偏移 0x4BF4FE8（VA 0x44D54FE8）的 stock 值是 0x40518D90，SP 改指 0x40F41520。该位在菜单页回调向量表里（0x44D512B0 起，每页七个 8 字节槽），是页记录 0x44D54FC0 的第六个槽。stock 全镜像只有这一处引用 0x40518D90。

0x40F41520 的包装器先原样调用 0x40518D90（mov x16, #0x8d90；movk x16, #0x4051, lsl #16；blr x16），然后读页号 [x19+2]，不等于 0x17E 就直接返回。等于 0x17E 时查两个行元素（0x33A5 与 0x4BAA、0x31F3 与 0x4BAA，经 0x4050A6F0），再经 0x403F645C、0x403F6254、0x403F17F0 改它们的图标与值占位。全部是菜单 UI 操作，不碰引擎门与掩码。SP 自述「Custom menu refresh wrapper calls original once then fixes only two new parent group glyphs/value placeholders」。判为菜单层，丢弃，回调槽保持 stock 值 0x40518D90。

### 槽位布局契约

数据文件是 host/data/sp-af-slotmap.json。偏移都相对槽位基址 0x409B0000，总长上限 64 KiB，到 0x409C0000。

| 区间 | 偏移 | 长度 | 标志 | 归属 |
|---|---|---|---|---|
| producer shim | 0x0 | 924 | EXEC | Task 5 |
| 组件入口（初始化例程） | 0x3E0 | 192 | EXEC | Task 5 |
| 写入处理器 | 0x4A0 | 40 | EXEC | Task 5 |
| Z9 5.30 切片 | 0x500 | 6,224 | EXEC | Task 5 |
| 双框 stub | 0x1D50 | 96 | EXEC | Task 5 |
| 提取代码（引擎门） | 0x2000 | 260 | EXEC | Task 6 |
| 字面量池（掩码基址） | 0x2108 | 8 | EXEC | Task 6 |

空闲区间是 0x39C 到 0x3E0、0x4C8 到 0x500、0x1DB0 到 0x2000、0x2104 到 0x2108、0x2110 到 0x10000。区间与空闲区间一起铺满 64 KiB，任两个区间不相交。0x3E0 到 0x500 这一段覆盖 SP 的 toggle stub 区（原 116 字节 stub 加 172 字节 NOP 填充）：组件入口占 0x3E0 到 0x4A0，在用 176 字节，预留区到 0x4A0；写入处理器占 0x4A0 到 0x4C8；其余是 NOP 填充。组件入口是胶囊的 entry，地址槽位加 0x3E0；处理器绑定地址是槽位加 0x4A0。逐段布局与两个例程的反汇编在「搬迁」一节。提取代码从 0x2000 起，4 字节对齐，再增段时接在前一段之后。字面量池放在读它的代码同一页（页 0x409B2000），同 EXEC 标志；将来若独立成页，该页标志与所在 IMAGE 记录一致。整个槽位以一条 EXEC 的 IMAGE 记录交付。共用到 0x2110 字节。

## 搬迁

本节是 arena 搬迁的结果：arena_v35.bin 怎样搬进槽位、哪 35 条分支要重编码、0x3E0 到 0x500 这一段放什么。数据文件是 host/data/sp-af-arena.json（schema fenestra.sp-af-arena/v1），本节的每个数量与地址都由 tests/test_sp_af_arena.py 对 vendor 字节重新算一遍。解码用 capstone 5.0.7 与 llvm-objdump 19.1.5 两套工具交叉核对，下文引用的指令两套解码结果相同。

### arena 三段的布局与 toggle stub 边界

arena_v35.bin 长 7,600 字节，SHA-256 是 68f01f1cb9df467ce8a9a8d3dc25545c4d7c3fd85529c8fcf5ffb1fa07b0b86f，与 vendor 锁一致。SP 镜像把它放在 0x401E4000：补丁 entry_S1_producer 把 stock 0x40DFF688 的 bl 0x40E236B0 改成 bl 0x401E4000，数据文件 host/data/sp-af-patches.json 记的 sp_target 就是这个地址。本路线把整个 blob 放到槽位 0x409B0000，三段的相对位置不变。

逐字分类（NOP 是 d503201f，其余能解码的算代码），blob 分 25 段：

| 偏移 | 长度 | 内容 | 处置 |
|---|---|---|---|
| 0x000 到 0x39C | 924 | producer shim | 搬迁 |
| 0x39C 到 0x3E0 | 68 | NOP 填充 | 原样保留 |
| 0x3E0 到 0x454 | 116 | SP 的 toggle stub，29 条指令 | 丢弃，整段覆盖 |
| 0x454 到 0x500 | 172 | NOP 填充 | 覆盖 |
| 0x500 到 0x1D50 | 6,224 | Z9 5.30 producer 切片 | 搬迁 |
| 0x1D50 到 0x1DB0 | 96 | 双框 stub | 搬迁 |

shim 内部还有六个单字 NOP（0x12C、0x268、0x358、0x364、0x370、0x37C 各一个），它们夹在代码段之间，上表把它们算进 shim。

toggle stub 的边界由字节确定。第一条在 0x3E0，字 b8745ac9，是 ldr w9, [x22, w20, uxtw #2]；它前面 0x39C 到 0x3E0 全是 NOP。最后一条在 0x450，字 14357428，是 b 0x40F414F0；它前面一条 0x44C 是 f2a81e9e，即 movk x30, #0x40f4, lsl #16。0x3F8 到 0x400 三条字 d29ba109、f2a07a89、f2c00149 拼出 0xA03D49D08，就是掩码地址。stub 经 0x40F414F0 进入不移植的勾选页路径，所以整段丢弃。0x454 起到 0x500 全是 NOP。

三段里没有 ADRP、ADR，也没有 LDR 字面量。用 movz、movk 拼出的绝对值共 80 个，全部是 0xA0 开头的 RAM 地址或小常量，没有一个落在 arena 自身（0x401E4000 到 0x401E5DB0）或槽位里。因此 blob 可以整体搬到任意 4 字节对齐的位置，只受下节的段外分支约束。

### 段外分支清单（35 条）

对三段的每个字解码 B、BL、B.cond、CBZ、CBNZ、TBZ、TBNZ，共 465 条 PC 相对指令。按目标分类：目标在三段并集之内的 430 条（B.cond 146、CBZ 与 CBNZ 116、TBZ 与 TBNZ 36、B 96、BL 36），源与目标一起搬，编码不变；目标在三段并集之外的 35 条，逐条重算偏移。

| 段 | 条数 | 指令 | 目标 | 含义 |
|---|---|---|---|---|
| shim | 4 | B，偏移 0x35C、0x368、0x374、0x380 | 都是 0x40E236B0 | 回落到 stock producer，即 stock 在 0x40DFF688 原本 bl 的函数 |
| Z9 切片 | 30 | BL | 10 个工厂函数，见下表 | 调原厂代码，目标不动 |
| 双框 stub | 1 | B，偏移 0x1DAC | 0x403852C8 | 补回 cmp w8, #0x13（0x1DA8）后跳回 stock 0x403852C4 的下一条 |

30 条 Z9 BL 的目标分布：

| 目标 | 条数 |
|---|---|
| 0x40DFE988 | 8 |
| 0x40DFE878 | 6 |
| 0x40E03740 | 5 |
| 0x40E116E8 | 4 |
| 0x40DFE898 | 2 |
| 0x40DB7650 | 1 |
| 0x40DFEA00 | 1 |
| 0x40E038E8 | 1 |
| 0x40E03DB0 | 1 |
| 0x40E24E18 | 1 |

12 个目标都是 4 字节对齐、落在主代码区（0x40170000 到 0x41290000）内、在重排区与槽位之外的 stock 地址，且 stock 镜像与底座 cold-retry3 在这些地址上的 16 字节相同。

重编码用 host/z8_native_capsule.py 的 branch_word，只改 imm26。因为整个 blob 平移 0x7CC000 字节，35 条的 imm26 都恰好减 0x1F3000（mod 2 的 26 次方）。三条例子的推导：

- shim 0x35C：旧字 1430FCD5，从 0x401E435C 到 0x40E236B0，位移 0xC3F354，除 4 得 0x30FCD5。新位置 0x409B035C，位移 0x473354，除 4 得 0x11CCD5，新字 1411CCD5。
- Z9 0x5FC：旧字 942F4C15，从 0x401E45FC 到 0x40DB7650，位移 0xBD3054，除 4 得 0x2F4C15。新位置 0x409B05FC，位移 0x407054，除 4 得 0x101C15，新字 94101C15。
- 双框 0x1DAC：旧字 14067D47，从 0x401E5DAC 到 0x403852C8，位移 0x19F51C，除 4 得 0x67D47。新位置 0x409B1DAC，位移负 0x62CAE4，除 4 得负 0x18B2B9，26 位补码是 0x3E74D47，新字 17E74D47。

数据文件 branches.reencode 逐条记偏移、指令类、旧字、目标与新字。构建期先核对旧字与 arena 该偏移处的字相同，再写入新字。35 个偏移两两不同，且都不在 0x3E0 到 0x500 之内。

### 跨段调用与绝对地址

430 条段内分支里有 1 条跨出自己所在的段：shim 偏移 0x260 的 BL 940000A8，目标 0x401E4500，即 arena 加 0x500，Z9 切片的入口。它在 blob 内部，相对位移 0x2A0 不变，编码保持原样，搬到槽位后目标是 0x409B0500。这是 shim 里唯一一条跨出 shim 段的 BL。blob 内的 BL 共 36 条：shim 段内 20 条加这 1 条，Z9 切片段内 15 条，双框 stub 没有。除此之外没有任何分支进入 0x39C 到 0x500 这一段，所以替换 toggle stub 不会断掉任何现有分支。

### 初始化例程（组件入口）

胶囊头的 entry 字段指向槽位加 0x3E0。装载器不是把它当普通函数调：src/pack_registry.c 的 fx_pack_registry_stage_many 执行 entries[i](&host, &exports)，也就是 include/fenestra_native_pack.h 定义的 FxNativePackEntry，原型是 FxResult entry(const FxNativePackHost *host, FxNativePackExports *out)。它要求返回 FX_OK，并填好 56 字节的 FxNativePackExports；随后的 stage_exports 检查 abi 等于 1、bytes 等于 56，再用 code_pointer 确认 event 与 pending 两个回调地址落在带 EXEC 标志的 IMAGE 记录内且 4 字节对齐，用 data_pointer 确认 context 指向 IMAGE 记录或 staging 内的至少 1 个可读字节。任何一项不满足，整个胶囊在 stage 阶段失败。仓库里最小的先例是 nativepacks/wlm_controls/locale.c 的 fx_wlm_locale_entry：校验 host、填一张空导出表、返回 FX_OK。初始化例程照这个先例写，再加上掩码的播种。

单元的布局（相对槽位）：

| 内容 | 偏移 | 长度 |
|---|---|---|
| sp_af_init 入口 | 0x3E0 | 140（35 条指令） |
| event 回调 | 0x46C | 24 |
| pending 回调 | 0x484 | 8 |
| context 零字 | 0x48C | 4 |
| 保留余量 | 0x490 到 0x4A0 | 16 |

行为。x0 是 host，x1 是 exports。先校验 x0、x1 非空，host->abi 等于 1，host->bytes 不小于 40（sizeof(FxNativePackHost)），否则返回 FX_ARGUMENT（1），一个字节也不写。然后读 0xA03D49D04：不等于 0x3146415A 时依次直写 0xA03D49D08 等于 0x5F0、0xA03D49D0C 等于 0x6F0、0xA03D49D04 等于 0x3146415A；等于时跳过。两个掩码在前，标记最后（裁定 U-4）：标记是提交点，装载在任一次写入之后被打断，至多留下标记缺失，不会出现标记在场而掩码未写，下次冷启动重新初始化。实现上 w11 在比较之前装好 0x3146415A，一直到最后那条存储指令都不再改动，两个默认值走 w12。最后填导出表：abi 1、bytes 56、provider_count 与 symbol_count 为 0、providers 与 symbols 为空、context 指向 0x409B048C 的零字、event 指向 0x409B046C、pending 指向 0x409B0484，返回 FX_OK（0）。event 对 1 到 6 六个注册表事件（GUI_POLL、STOP、FAULT、RESUME、ABORT、PUBLISH）返回 FX_OK，其余返回 FX_ARGUMENT；pending 返回 0。

单元只写 x0、x9 到 x12 与 w0、w11，不碰栈，不碰 x19 到 x29 与 x30。它不含 movk 到 0x401E 或 0x409B 的拼址，三条 ADR 是仅有的非分支 PC 相对字，由 nativepacks/sp_af/sp_af.ld 在链接期按最终地址解析。完整反汇编（llvm-objdump 19.1.5）：

```
409b03e0  cbz     x0, 0x409b0464
409b03e4  cbz     x1, 0x409b0464
409b03e8  ldr     w9, [x0]
409b03ec  ldr     w11, [x0, #0x4]
409b03f0  mov     w10, #0x28
409b03f4  cmp     w9, #0x1
409b03f8  ccmp    w11, w10, #0x0, eq
409b03fc  b.lo    0x409b0464
409b0400  mov     x9, #0x9d04
409b0404  movk    x9, #0x3d4, lsl #16
409b0408  movk    x9, #0xa, lsl #32
409b040c  ldr     w10, [x9]
409b0410  mov     w11, #0x415a
409b0414  movk    w11, #0x3146, lsl #16
409b0418  cmp     w10, w11
409b041c  b.eq    0x409b0434
409b0420  mov     w12, #0x5f0
409b0424  str     w12, [x9, #0x4]
409b0428  mov     w12, #0x6f0
409b042c  str     w12, [x9, #0x8]
409b0430  str     w11, [x9]
409b0434  mov     w9, #0x38
409b0438  mov     w10, #0x1
409b043c  stp     w10, w9, [x1]
409b0440  stp     wzr, wzr, [x1, #0x8]
409b0444  stp     xzr, xzr, [x1, #0x10]
409b0448  adr     x10, 0x409b0484
409b044c  adr     x11, 0x409b046c
409b0450  adr     x12, 0x409b048c
409b0454  stp     x11, x10, [x1, #0x28]
409b0458  str     x12, [x1, #0x20]
409b045c  mov     w0, #0x0
409b0460  ret
409b0464  mov     w0, #0x1
409b0468  ret
409b046c  sub     w9, w1, #0x1
409b0470  cmp     w9, #0x5
409b0474  mov     w0, #0x1
409b0478  mov     w9, #0x0
409b047c  csel    w0, w9, w0, ls
409b0480  ret
409b0484  mov     w0, #0x0
409b0488  ret
409b048c  .word   0x00000000
```

ccmp 一条的字是 7A4A0160。用 clang 19.1.5 分别汇编改 nzcv、改 Rn、改 Rm、改 cond、改 sf 的五个变体，位差说明字段位置：nzcv 在 4 到 0 位，Rn 在 9 到 5 位，Rm 在 20 到 16 位，cond 在 15 到 12 位。7A4A0160 因此是 32 位、Rn 等于 w11、Rm 等于 w10、cond 等于 eq、nzcv 等于 0。abi 等于 1 时它比较 bytes 与 40；abi 不等于 1 时把四个标志位全部清零，C 等于 0 使 b.lo 成立。两种情况都由 b.lo 转到 FX_ARGUMENT。注意 nzcv 的位序是 N、Z、C、V：写 #2 是 C 等于 1，会让错误 abi 落到播种路径。本仓库第一版就写错了这一处，由 Unicorn 仿真在 abi 等于 2 的用例上抓出来，改成 #0 后用例通过。

### 写入处理器与调用约定

写路径走 include/fenestra_sdk.h 的 fx_sdk_call_frame：它提交 FX_BIND_CALL，数据是 560 字节的 FxNativeCallFrame。核心侧 fx_platform_invoke_native 先 fx_native_call_frame_check（frame.abi 等于 1、frame.bytes 等于 560、flags 与 reserved 为 0、stack_bytes 为 0），再调 src/platform_native.c 的 call_frame，最终由 src/native_call_a64.S 的 fx_native_aapcs64 执行：frame.integer[0] 到 integer[8] 装进 x0 到 x8，blr 进绑定地址，返回后 x0、x1 存回 frame.result[0]、result[1]（偏移 480），reply.value[0]、value[1] 也是这两个值。

前端要声明的绑定：kind 等于 FX_BIND_FUNCTION（1），abi 等于 FX_CALL_AAPCS64（5），bytes 等于 0，flags 等于 0，address 等于 0x409B04A0（槽位加 0x4A0，常量）。调用帧：abi 1、bytes 560、integer[0] 是照片字新值、integer[1] 是视频字新值，其余为 0。

处理器在槽位加 0x4A0，10 条指令，40 字节：

```
409b04a0  mov     w9, #0x5ff
409b04a4  mov     w10, #0x6f1
409b04a8  and     w0, w0, w9
409b04ac  and     w1, w1, w10
409b04b0  mov     x11, #0x9d08
409b04b4  movk    x11, #0x3d4, lsl #16
409b04b8  movk    x11, #0xa, lsl #32
409b04bc  str     w0, [x11]
409b04c0  str     w1, [x11, #0x4]
409b04c4  ret
```

x0 是照片字，x1 是视频字。两个位集 0x5FF 与 0x6F1 不是连续位掩码，AND 指令的立即数编码不了，所以先用 movz 装进 w9、w10 再 AND；32 位 AND 顺带清掉寄存器高半，返回值是干净的 u32。然后写 [0xA03D49D08] 与 [0xA03D49D0C]，返回 x0 等于过滤后的照片字、x1 等于过滤后的视频字。输入 0xFFFFFFFF、0xFFFFFFFF 时写入 0x5FF 与 0x6F1，返回 (0x5FF, 0x6F1)；输入 0、0 时写入 0 与 0，全零是合法值。处理器无 PC 相对字，位置无关，只写 x0、x1、x9 到 x11，不碰栈与 x19 到 x30。

读路径不用处理器：前端声明 TABLE 绑定，kind 等于 FX_BIND_TABLE（2），abi 等于 FX_CALL_BYTES（2），bytes 等于 8，flags 等于 FX_BIND_READ（1），address 等于 0xA03D49D08，用 FX_BIND_COPY 读原始两字，再按位集自行过滤。读请求的布局是：操作 FX_S_PLATFORM，arg[0] 是 FX_BIND_COPY（值 4），arg[1] 是租约，arg[2] 是表内偏移 0，arg[3] 是字节数 8。src/platform.c 的 binding() 按 arg[0] 分发，所以 arg[0] 必须是 FX_BIND_COPY 本身，不能写成别的操作字而把 FX_BIND_COPY 挪到 arg[2]。arg[0] 写成 FX_BIND_CALL（值 3）时走的是函数调用路径，表绑定在 fx_platform_prepare_native 返回 FX_CAPABILITY，模块在 READ 阶段出错退出；Task 7 接手的继承模块正是这样错的，布局记录在 host/data/sp-af-persist.json 的 paths.read.call。

### 0x3E0 到 0x500 的覆盖

| 内容 | 偏移 | 长度 |
|---|---|---|
| 初始化例程单元（入口、两个回调、context 零字） | 0x3E0 到 0x490 | 176 |
| NOP 填充 | 0x490 到 0x4A0 | 16 |
| 写入处理器 | 0x4A0 到 0x4C8 | 40 |
| NOP 填充 | 0x4C8 到 0x500 | 56 |

合计 288 字节，等于 slotmap 里 component_entry 区 192 字节加 write_handler 区 40 字节加空闲区间 56 字节，整段盖住 SP 的 toggle stub（0x3E0 到 0x454）与它的 NOP 填充（0x454 到 0x500）。填充字是 NOP（d503201f），沿用 arena 自己的约定。初始化例程的保留区到 0x4A0 为止，例程最多可长到 192 字节而处理器地址不动。0x39C 到 0x3E0 的 68 字节 NOP 属于 shim 区之后的空闲段，原样保留。

汇编用 19.1.5 工具链，源文件在 nativepacks/sp_af/：component_entry.S、write_handler.S、链接脚本 sp_af.ld。链接脚本把两个段分别钉在 0x409B03E0 与 0x409B04A0，位置计数器只向前走，单元超出预留区时链接失败。产物用 llvm-objcopy -O binary --only-section 逐段导出，再按上表填进搬迁 blob。汇编产物是构建输出，不进 git。

## 参考

设计文档：docs/superpowers/specs/2026-12-01-single-point-subject-detection-wlm-design.md。
