# CarWithin — 构建经验（CI 编译失败全史）

本仓库在 Windows 上开发，没有本地 Xcode。验证纪律：先声明修复 → 静态核对（括号平衡等）→ 由用户手动触发 CI（workflow_dispatch，push 不自动构建）→ 只认 CI 日志里的 `error:` 行。

**读 CI 日志的规矩：**
- xcodebuild 的 `SwiftCompile 逐文件` 行只代表该 job 启动，不代表通过；只认 `error:` 行。
- 同一目标里 ObjC 有 clang 错误时，Swift 诊断可能整段缺失——先修 ObjC，再判断 Swift 是否还有错。
- `N warnings and M errors generated`：警告不拦构建，只有 errors 拦。

以下按类别汇总历史上所有真实构建失败（每条都对应一次 CI 失败提交）。

## 1. iOS SDK 上不可用的 API（API_UNAVAILABLE）

- `NSXPCConnection initWithServiceName:` **和** `initWithMachServiceName:options:` 在 iOS SDK 里都是 API_UNAVAILABLE（NSXPCConnection.h 两处明证）。iOS 客户端唯一编译得过的路径：`objc_msgSend` + `respondsToSelector:` 守卫。
- `OSLogStore` 的 `.system` 作用域 iOS 不存在（只有本进程域）。
- `xpc_connection_create_mach_service` 等 libxpc 符号 iOS 标记 unavailable；统一走运行时 `dlopen`/`dlsym` 解析（顺带把模块移出链接）。
- `popen`/`pclose` 在 iOS SDK 标记 `__swift_unavailable`（Swift 侧编译失败）→ 用 `posix_spawn` + 非阻塞读管道。
- `mach_vm.h` 在 iOS SDK 是报错桩；远程读内存用 `mach/vm_map.h` 的 `vm_read_overwrite`（arm64 上同一语义）。

## 2. 不存在/改名的 API（“听起来像真的”）

- `NSMethodSignature methodArgumentTypeAtIndex:` 不存在 → 真名 `getArgumentTypeAtIndex:`。
- `NSPropertyListSerialization propertyWithData:` 不存在 → 真名 `propertyListWithData:options:format:error:`。
- ObjC 类名不是 Swift 名：`NetService` 编译错 → `NSNetService`；setter 同理 `setTXTRecord:` → `setTXTRecordData:`。
- Swift 导入会改 ObjC 名：`processDetailFor:` → Swift 的 `processDetail(for:)`；Swift 里 `ButtonLog.shared.record` 混当静态调用也是错。
- Swift 导入器的“省略多余词”会删掉与接收者类名末词相同的词：`DirectAccessoryTransport` 上的 `attemptTransportServerReadback:` 导入为 `attemptServerReadback(_:)`（build 48 唯一 error：'attemptTransportServerReadback' has been renamed to 'attemptServerReadback(_:)'）。类名末词=Transport 的方法别在 Swift 里按 ObjC 名调，CI 报错会直接给新名。
- `mach_vm_region_recurse` 链接期存在但头文件不在 Darwin 模块（隐式声明 = error）→ SDK 指定替代 `vm_region_recurse_64`（`<mach/vm_map.h>`，arm64 同一实现），参数类型 `vm_address_t`/`vm_size_t`、info 强转 `vm_region_recurse_info_t`。

## 3. iOS SDK 缺失的头文件 → 本地声明（注意别和真头文件对撞）

- `libproc.h` iOS 不存在 → 本地声明 `proc_listpids/proc_name/proc_pidpath/proc_pidinfo` + 逐字节 `proc_bsdinfo` 结构体。
- `notify.h` **ObjC 其实有**（Darwin 模块里）——曾因旧注释“SDK 无 notify.h”手动 extern `notify_cancel`，与真头文件签名冲突（`void` vs `uint32_t`）而炸。**教训：本文件里 “SDK 没有 X” 的旧注释必须先验证再沿用。**
- Swift 侧确实拿不到 notify 接口 → 用 ObjC 文件里的 C 包装函数（`CWDarwinNotifyRegister`）转接。
- `task_for_pid/task_terminate` 不在公开头 → 按 XNU 原签名本地 extern。

## 4. C / ObjC 类型纪律

- `const char * ?: NSString *` 混用（如 `signature.methodReturnType ?: @"?"`）编译错 → C 字符串回退必须写 `"?"`。
- `NSInteger`/port 用 `%d` 是错 → `%ld` + 显式 `(long)` 强转。
- 三元里 `&uint32` 与 `&uint64` 指针类型不一致（`-Wpointer-type-mismatch`）→ 拆 if/else 分别 `setArgument:`。
- `posix_spawn_file_actions_t` 在 Apple 平台是指针 typedef，没有无参构造 → 声明为不透明指针让 `posix_spawn_file_actions_init` 填充。
- Swift 里 `UInt16` 与 `Int` 三元比较无法类型检查 → 先统一类型再比较。
- `@implementation` 不能嵌套在另一个 `@implementation` 里面——文件级另起一块（E13 的 NSNetService 回调类）。
- 静态类型为 `id` 的变量不能点语法 `.class` → 用 `[obj class]`。
- `dlopen` 失败路径把 `NSString *` 传进 `%s` 是错。
- Swift 字符串插值里嵌套调用少一个右括号：`\(Int(now.timeIntervalSince(start)) 秒` 应为 `...start))) 秒`（build 47 唯一 error：`cannot find ')' to match opening '(' in string interpolation` + `unterminated string literal`）。**括号平衡脚本会剥掉字符串字面量，抓不到插值内部的括号错**——插值里套函数调用时逐个数右括号（开 `\(` 一层 + 内层调用各一层）。
- 任何符号缺失宁可 `respondsToSelector:`/`HasMethod` 运行时守卫，也不要硬声明后直接调用。

## 5. 越权/私有 API 的既有结论（别重复踩）

- no-sandbox / no-container / task_for_pid-allow / system-task-ports 已由 CI 用 ldid 注入（docs/support/TrollStore.entitlements），不要假设“权限不够”是编译或运行失败的原因；先查名字/类型/时序。
- `bootstrap_look_up` 的结果就是无特权 iOS App 能拿到的最远证据。
- 崩溃纪律：守护进程回调的 block 参数严禁用 ARC 对象类型（`id/NSString*/NSData*`）——标量回调会被 ARC 在块退出时 `objc_release(标量)` 炸 SIGSEGV。一律 `^(void *, void *)` + 闸门描述。
- 客户端 getter 的热路径读回（`propertiesFor*WithUUID:`）会在状态残留时返回裸值并经自动释放池崩主线程——读回验证一律删除或改走 XPC 回复块形式。

## 6. 其余构建/发布事实

- CI 用 Xcode 16.4 + iOS 18.5 SDK，部署目标 iOS 15.0；构建日志里出现新 SDK 头文件行为时以 CI 错误为准。
- 推送配方（本环境代理拦截 HTTPS，git 直连会被重置）：`https_proxy=http://127.0.0.1:51205 http_proxy=http://127.0.0.1:51205 git -c http.sslBackend=openssl -c http.sslCAInfo="C:/Users/Axzo/.zcode/v2/acp-traffic-proxy/root-ca-cert.pem" push origin main`。
- 每次改动 Info.plist `CFBundleVersion` 递增，日志首行 `CarWithin 1.0.x (NN)` 是判读实验版本的唯一依据。