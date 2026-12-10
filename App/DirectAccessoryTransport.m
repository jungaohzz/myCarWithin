#import "DirectAccessoryTransport.h"
#import <TargetConditionals.h>
#import <dlfcn.h>
#import <errno.h>
#import <malloc/malloc.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <mach/mach.h>
#import <pthread.h>
#import <signal.h>
#import <Security/Security.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/sysctl.h>
#import <sys/time.h>
#import <sys/types.h>
#import <sys/ucontext.h>
#import <notify.h>
#import <unistd.h>
#import <arpa/inet.h>
#import <fcntl.h>
#import <netinet/in.h>
#include <stdatomic.h>

// Not in the public iOS SDK headers, but exported by libsystem_kernel. The iOS SDK
// ships no <libproc.h>, so the proc_* entry points this file uses are declared here
// with the same signatures the XNU header has.
extern int task_for_pid(mach_port_t target_tport, int pid, mach_port_t *t);
extern int proc_listpids(uint32_t type, uint32_t typeinfo, void *buffer, int buffersize);
extern int proc_name(int pid, void *buffer, uint32_t buffersize);
extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int buffersize);
// task_terminate lives in <mach/task.h> behind the umbrella <mach/mach.h>; redeclared
// defensively with the compatible signature (task_t is a mach_port_t typedef).
extern kern_return_t task_terminate(mach_port_t target_task);

// Byte-for-byte the bsd/sys/proc_info.h proc_bsdinfo layout (MAXCOMLEN == 16), so the
// kernel fills it correctly when asked for PROC_PIDTBSDINFO.
struct CWProcBSDInfo {
    uint32_t pbi_flags;
    uint32_t pbi_status;
    uint32_t pbi_xstatus;
    uint32_t pbi_pid;
    uint32_t pbi_ppid;
    uid_t pbi_uid;
    gid_t pbi_gid;
    uid_t pbi_ruid;
    gid_t pbi_rgid;
    uid_t pbi_svuid;
    gid_t pbi_svgid;
    uint32_t rfu_1;
    char pbi_comm[16];
    char pbi_name[32];
    uint32_t pbi_nfiles;
    uint32_t pbi_pgid;
    uint32_t pbi_pjobc;
    uint32_t e_tdev;
    uint32_t e_tpgid;
    int32_t pbi_nice;
    uint64_t pbi_start_tvsec;
    uint64_t pbi_start_tvusec;
};
#define CWPROC_ALL_PIDS 1
#define CWPROC_PIDTBSDINFO 3

// <notify.h> (imported above) declares the libsystem_notify entry points; the manual
// externs that used to live here conflicted with it (void vs uint32_t notify_cancel).
int CWDarwinNotifyRegister(NSString *name, dispatch_queue_t queue, void (^handler)(void)) {
    if (name.length == 0 || handler == nil || queue == NULL) return -1;
    int token = 0;
    uint32_t status = notify_register_dispatch(name.UTF8String, &token, queue, ^(int value) {
        if (handler) handler();
    });
    return status == 0 ? token : -1;
}

void CWDarwinNotifyCancel(int token) {
    if (token > 0) notify_cancel(token);
}

#pragma mark - 崩溃现场

// The crash log needs async-signal-safe code only: no ObjC, no allocation, no locks.
// The breadcrumb buffer is written on any thread and read from the signal handler; a
// torn read is acceptable because the text is evidence, not control flow.
static volatile int CWCrashLogFD = -1;
static char CWCrashCrumbBuffer[192] = "启动";
static volatile uint64_t CWCrashCrumbThread = 0;
static volatile uint64_t CWCrashCrumbTick = 0;

void CWCrashSetLogFD(int fd) { CWCrashLogFD = fd; }

void CWCrashBreadcrumb(const char *crumb) {
    if (crumb == NULL) return;
    size_t length = strnlen(crumb, sizeof(CWCrashCrumbBuffer) - 1);
    memcpy(CWCrashCrumbBuffer, crumb, length);
    CWCrashCrumbBuffer[length] = '\0';
    CWCrashCrumbThread = (uint64_t)(uintptr_t)pthread_self();
    CWCrashCrumbTick++;
}

typedef struct {
    char bytes[2048];
    size_t count;
} CWCrashText;

static void CWCrashAppend(CWCrashText *buffer, const char *text) {
    size_t length = strlen(text);
    if (buffer->count + length >= sizeof(buffer->bytes)) return;
    memcpy(buffer->bytes + buffer->count, text, length);
    buffer->count += length;
}

static void CWCrashAppendHex(CWCrashText *buffer, uint64_t value) {
    static const char digits[] = "0123456789abcdef";
    char text[19] = "0x0000000000000000";
    for (int index = 0; index < 16; index++) {
        text[2 + index] = digits[(value >> ((15 - index) * 4)) & 0xF];
    }
    CWCrashAppend(buffer, text);
}

static void CWCrashAppendDecimal(CWCrashText *buffer, uint64_t value) {
    char reversed[21];
    int length = 0;
    if (value == 0) reversed[length++] = '0';
    while (value > 0 && length < 20) {
        reversed[length++] = (char)('0' + (value % 10));
        value /= 10;
    }
    char text[21];
    for (int index = 0; index < length; index++) text[index] = reversed[length - 1 - index];
    text[length] = '\0';
    CWCrashAppend(buffer, text);
}

// Symbolicates one frame address with dladdr, for the signal handler. Six same-signature
// crashes (37B/39/40/43, fault 0x130 in objc_release called from three unnamed app frames)
// stayed unsymbolized because the .ips never left the device; dladdr answers "which
// function" from inside the dying process instead. Not async-signal-safe by contract, so
// the raw addresses are written first and this pass only adds information.
static void CWCrashAppendSymbol(CWCrashText *buffer, uint64_t address) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr((void *)(uintptr_t)address, &info) == 0) return;
    if (info.dli_sname != NULL && info.dli_sname[0] != '\0') {
        CWCrashAppend(buffer, info.dli_sname);
        CWCrashAppend(buffer, "+");
        CWCrashAppendHex(buffer, address - (uint64_t)(uintptr_t)info.dli_saddr);
    } else if (info.dli_fname != NULL && info.dli_fname[0] != '\0') {
        // Stripped or anonymous symbol: the image-relative offset is still offline-
        // symbolizable against the .ipa from CI.
        const char *slash = strrchr(info.dli_fname, '/');
        CWCrashAppend(buffer, "(");
        CWCrashAppend(buffer, slash ? slash + 1 : info.dli_fname);
        CWCrashAppend(buffer, "+");
        CWCrashAppendHex(buffer, address - (uint64_t)(uintptr_t)info.dli_fbase);
        CWCrashAppend(buffer, ")");
    }
}

static void CWCrashSignalHandler(int number, siginfo_t *info, void *context) {
    CWCrashText buffer;
    buffer.count = 0;
    CWCrashAppend(&buffer, "\n!!! 崩溃现场 · ");
    const char *name = "信号";
    switch (number) {
        case SIGABRT: name = "SIGABRT（异常中止）"; break;
        case SIGSEGV: name = "SIGSEGV（访问非法内存）"; break;
        case SIGBUS: name = "SIGBUS（总线错误）"; break;
        case SIGILL: name = "SIGILL（非法指令）"; break;
        case SIGFPE: name = "SIGFPE（算术异常）"; break;
        case SIGTRAP: name = "SIGTRAP（陷阱）"; break;
        default: break;
    }
    CWCrashAppend(&buffer, name);
    CWCrashAppend(&buffer, " · 崩溃线程 ");
    CWCrashAppendHex(&buffer, (uint64_t)(uintptr_t)pthread_self());
    if (info != NULL) {
        CWCrashAppend(&buffer, " · 错误地址 ");
        CWCrashAppendHex(&buffer, (uint64_t)(uintptr_t)info->si_addr);
    }
    CWCrashAppend(&buffer, "\n   最后阶段（线程 ");
    CWCrashAppendHex(&buffer, CWCrashCrumbThread);
    CWCrashAppend(&buffer, " 序号 ");
    CWCrashAppendDecimal(&buffer, CWCrashCrumbTick);
    CWCrashAppend(&buffer, "）：");
    CWCrashAppend(&buffer, CWCrashCrumbBuffer);
    CWCrashAppend(&buffer, "\n");
    // Write the phase evidence before touching the stack: a frame walk over a corrupted
    // stack can fault again, and then the crumb would be lost with it.
    if (CWCrashLogFD >= 0) {
        ssize_t written = write(CWCrashLogFD, buffer.bytes, buffer.count);
        (void)written;
    }
#if defined(__arm64__)
    ucontext_t *state = (ucontext_t *)context;
    if (state != NULL) {
        uint64_t pc = state->uc_mcontext->__ss.__pc;
        uint64_t lr = state->uc_mcontext->__ss.__lr;
        uint64_t fp = state->uc_mcontext->__ss.__fp;
        uint64_t sp = state->uc_mcontext->__ss.__sp;
        CWCrashText tail;
        tail.count = 0;
        CWCrashAppend(&tail, "   寄存器 pc ");
        CWCrashAppendHex(&tail, pc);
        CWCrashAppend(&tail, " lr ");
        CWCrashAppendHex(&tail, lr);
        CWCrashAppend(&tail, " fp ");
        CWCrashAppendHex(&tail, fp);
        CWCrashAppend(&tail, " sp ");
        CWCrashAppendHex(&tail, sp);
        CWCrashAppend(&tail, "\n   帧链");
        uint64_t previous = sp;
        uint64_t frame = fp;
        // Frame pointers grow towards higher addresses; a chain that stops growing or
        // loses 16-byte alignment is already outside the real stack.
        for (int depth = 0; depth < 16; depth++) {
            if (frame == 0 || (frame & 0xF) != 0 || frame < previous) break;
            uint64_t *entry = (uint64_t *)(uintptr_t)frame;
            CWCrashAppend(&tail, " ← ");
            CWCrashAppendHex(&tail, entry[1]);
            previous = frame;
            frame = entry[0];
        }
        CWCrashAppend(&tail, "\n");
        if (CWCrashLogFD >= 0) {
            ssize_t written = write(CWCrashLogFD, tail.bytes, tail.count);
            (void)written;
        }
        // Second pass: the same frame chain, now as function names / image offsets.
        // Written after the raw tail so a fault inside dladdr loses nothing already saved.
        CWCrashText symbols;
        symbols.count = 0;
        CWCrashAppend(&symbols, "   符号 pc ");
        CWCrashAppendSymbol(&symbols, pc);
        CWCrashAppend(&symbols, " ← lr ");
        CWCrashAppendSymbol(&symbols, lr);
        uint64_t symbolPrevious = sp;
        uint64_t symbolFrame = fp;
        for (int depth = 0; depth < 16; depth++) {
            if (symbolFrame == 0 || (symbolFrame & 0xF) != 0 || symbolFrame < symbolPrevious) break;
            uint64_t *entry = (uint64_t *)(uintptr_t)symbolFrame;
            CWCrashAppend(&symbols, " ← ");
            CWCrashAppendSymbol(&symbols, entry[1]);
            symbolPrevious = symbolFrame;
            symbolFrame = entry[0];
        }
        CWCrashAppend(&symbols, "\n");
        if (CWCrashLogFD >= 0) {
            ssize_t symbolWritten = write(CWCrashLogFD, symbols.bytes, symbols.count);
            (void)symbolWritten;
        }
    }
#endif
    // Let the system produce its own crash report too: the .ips carries a symbolized
    // backtrace, which makes the raw frame addresses above verifiable.
    signal(number, SIG_DFL);
    raise(number);
}

void CWCrashInstallHandlers(void) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = CWCrashSignalHandler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    int numbers[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP};
    for (size_t index = 0; index < sizeof(numbers) / sizeof(numbers[0]); index++) {
        sigaction(numbers[index], &action, NULL);
    }
}

// libxpc exports the Mach-service constructor, but the iOS SDK marks it and
// xpc_connection_get_pid unavailable, so every xpc symbol is resolved at runtime.
// Nothing here references the XPC module, which also keeps libxpc out of the link.
typedef void *CWXPCConnection;
typedef void *CWXPCObject;
typedef void *CWXPCType;

static CWXPCConnection (*CWXPCCreateMachService)(const char *, dispatch_queue_t, uint64_t);
static void (*CWXPCSetEventHandler)(CWXPCConnection, void (^)(CWXPCObject));
static void (*CWXPCResume)(CWXPCConnection);
static void (*CWXPCCancel)(CWXPCConnection);
static int (*CWXPCGetPID)(CWXPCConnection);
static CWXPCType (*CWXPCGetType)(CWXPCObject);
static const char *(*CWXPCDictionaryGetString)(CWXPCObject, const char *);
static CWXPCType CWXPCTypeError;
static CWXPCType CWXPCTypeDictionary;
static CWXPCObject CWXPCErrorConnectionInvalid;
static CWXPCObject CWXPCErrorConnectionInterrupted;

static BOOL CWLoadXPC(void) {
    static dispatch_once_t onceToken;
    static BOOL loaded = NO;
    dispatch_once(&onceToken, ^{
        void *handle = dlopen("/usr/lib/system/libxpc.dylib", RTLD_LAZY);
        if (!handle) handle = dlopen("/usr/lib/libxpc.dylib", RTLD_LAZY);
        if (!handle) return;
        CWXPCCreateMachService = (CWXPCConnection (*)(const char *, dispatch_queue_t, uint64_t))
            dlsym(handle, "xpc_connection_create_mach_service");
        CWXPCSetEventHandler = (void (*)(CWXPCConnection, void (^)(CWXPCObject)))
            dlsym(handle, "xpc_connection_set_event_handler");
        CWXPCResume = (void (*)(CWXPCConnection))dlsym(handle, "xpc_connection_resume");
        CWXPCCancel = (void (*)(CWXPCConnection))dlsym(handle, "xpc_connection_cancel");
        CWXPCGetPID = (int (*)(CWXPCConnection))dlsym(handle, "xpc_connection_get_pid");
        CWXPCGetType = (CWXPCType (*)(CWXPCObject))dlsym(handle, "xpc_get_type");
        CWXPCDictionaryGetString = (const char *(*)(CWXPCObject, const char *))
            dlsym(handle, "xpc_dictionary_get_string");
        CWXPCTypeError = dlsym(handle, "_xpc_type_error");
        CWXPCTypeDictionary = dlsym(handle, "_xpc_type_dictionary");
        CWXPCErrorConnectionInvalid = dlsym(handle, "_xpc_error_connection_invalid");
        CWXPCErrorConnectionInterrupted = dlsym(handle, "_xpc_error_connection_interrupted");
        loaded = CWXPCCreateMachService && CWXPCSetEventHandler && CWXPCResume && CWXPCCancel
            && CWXPCGetPID && CWXPCGetType && CWXPCDictionaryGetString && CWXPCTypeError
            && CWXPCTypeDictionary && CWXPCErrorConnectionInvalid && CWXPCErrorConnectionInterrupted;
    });
    return loaded;
}

/// Delegate callbacks we explicitly implement. Parameters are declared as `void *` on purpose:
/// the caller retains object arguments for the duration of the call, while integer arguments
/// stay small register values, so DescribeArgument can tell them apart without ever
/// retaining or releasing a value ARC does not own.
@interface ACCDelegateTrampoline : NSObject
@property(nonatomic, copy) void (^onLog)(NSString *message);
@end

static NSString *DescribeArgument(void *pointer) {
    uintptr_t raw = (uintptr_t)pointer;
    if (raw == 0) return @"nil";
    if (raw < 0x10000) return [NSString stringWithFormat:@"数值 %lu", (unsigned long)raw];
    if (malloc_size((const void *)raw) == 0) {
        // Not a heap allocation: tagged pointers and stack values land here.
        return [NSString stringWithFormat:@"非堆指针 %lu", (unsigned long)raw];
    }
    @try {
        NSString *text = [NSString stringWithFormat:@"%@", (__bridge id)pointer];
        return text.length > 320 ? [text substringToIndex:320] : text;
    } @catch (NSException *exception) {
        return [NSString stringWithFormat:@"无法描述的堆指针 %lu", (unsigned long)raw];
    }
}

/// For call sites where the value is known to be an ObjC object. ACC property tables and
/// handler callbacks hand back CF singletons (kCFBooleanTrue, __NSDictionary0__) that live
/// in __DATA, so DescribeArgument's malloc_size gate mislabels them as "非堆指针".
static NSString *DescribeObject(id object) {
    if (!object) return @"nil";
    @try {
        NSString *text = [NSString stringWithFormat:@"%@", object];
        return text.length > 320 ? [text substringToIndex:320] : text;
    } @catch (NSException *exception) {
        return [NSString stringWithFormat:@"无法描述的对象 %p", (__bridge void *)object];
    }
}

/// For values the system passes INTO our handler blocks. Their ABI is unverified: the
/// property-change callback has arrived as a raw integer (0x130) and as a non-heap
/// non-object pointer (0xcd6870f20), and describing those as objects faults inside
/// objc_msgSend — @try cannot catch SIGSEGV, so the app died on every launch. Compare the
/// known CF singletons by address (no dereference), keep the small-int and malloc_size
/// gates, and only then treat the value as an object.
static NSString *DescribeCallbackValue(void *pointer) {
    uintptr_t raw = (uintptr_t)pointer;
    if (raw == 0) return @"nil";
    if (pointer == (void *)kCFBooleanTrue) return @"kCFBooleanTrue";
    if (pointer == (void *)kCFBooleanFalse) return @"kCFBooleanFalse";
    if (pointer == (__bridge void *)@{}) return @"空字典单例";
    if (raw < 0x10000) return [NSString stringWithFormat:@"数值 %lu", (unsigned long)raw];
    if (malloc_size((const void *)raw) == 0) return [NSString stringWithFormat:@"非堆指针 0x%lx", (unsigned long)raw];
    return DescribeObject((__bridge id)pointer);
}

/// 值能不能当对象发消息：小整数、未对齐、非堆分配一律不是 ObjC 对象。ACC 的
/// getter/回调都交付过裸值（0x130、非堆指针），发消息即 SIGSEGV；@try 挡不住信号。
static BOOL CWIsPlausibleObject(void *pointer) {
    uintptr_t raw = (uintptr_t)pointer;
    return raw >= 0x10000 && (raw & 0x3) == 0 && malloc_size((const void *)raw) != 0;
}

/// XPC 回复参数的深度描述：DescribeCallbackValue 的分类闸门（0/小整数=BOOL，非堆=裸
/// 指针，CF 单例按地址比对）过了才当对象读，NSError 额外解 domain/code。几十轮日志
/// 从没等到过真回复；keep-alive 修活连接后，第一条真回复必须可读，不能只打指针值。
static NSString *CWDescribeReplyArg(void *pointer) {
    uintptr_t raw = (uintptr_t)pointer;
    if (raw == 0 || raw < 0x10000 || malloc_size((const void *)raw) == 0)
        return DescribeCallbackValue(pointer);
    @try {
        id value = (__bridge id)pointer;
        if ([value isKindOfClass:NSError.class]) {
            NSError *error = (NSError *)value;
            return [NSString stringWithFormat:@"NSError domain=%@ code=%ld：%@",
                error.domain, (long)error.code, error.localizedDescription ?: @""];
        }
        return DescribeObject(value);
    } @catch (NSException *exception) {
        return [NSString stringWithFormat:@"堆指针 0x%lx（描述异常 %@）", (unsigned long)raw, exception.name];
    }
}

@implementation ACCDelegateTrampoline
- (void)reportLine:(NSString *)text {
    void (^block)(NSString *) = self.onLog;
    if (!block) return;
    dispatch_async(dispatch_get_main_queue(), ^{ block(text); });
}
- (void)propertiesDidChange:(void *)properties forConnectionWithUUID:(void *)uuid previousProperties:(void *)previous {
    CWCrashBreadcrumb("ACC委托·连接属性变化");
    [self reportLine:[NSString stringWithFormat:@"ACC 委托 · 连接 %@ 属性变化：%@（之前 %@）",
        DescribeArgument(uuid), DescribeArgument(properties), DescribeArgument(previous)]];
}
- (void)propertiesDidChange:(void *)properties forEndpointWithUUID:(void *)uuid previousProperties:(void *)previous connectionUUID:(void *)connection {
    CWCrashBreadcrumb("ACC委托·端点属性变化");
    [self reportLine:[NSString stringWithFormat:@"ACC 委托 · 端点 %@（连接 %@）属性变化：%@（之前 %@）",
        DescribeArgument(uuid), DescribeArgument(connection), DescribeArgument(properties), DescribeArgument(previous)]];
}
- (void)authStateDidChange:(void *)state forConnectionWithUUID:(void *)uuid previousAuthState:(void *)previous authType:(void *)type {
    CWCrashBreadcrumb("ACC委托·认证状态变化");
    [self reportLine:[NSString stringWithFormat:@"ACC 委托 · 连接 %@ 认证状态变化：%@（之前 %@，authType %@）",
        DescribeArgument(uuid), DescribeArgument(state), DescribeArgument(previous), DescribeArgument(type)]];
}
- (void)connectionIsAuthenticated:(void *)uuid {
    CWCrashBreadcrumb("ACC委托·connectionIsAuthenticated");
    [self reportLine:[NSString stringWithFormat:@"ACC 委托 · connectionIsAuthenticated %@",
        DescribeArgument(uuid)]];
}
- (void)connectionWasAuthenticated:(void *)uuid {
    CWCrashBreadcrumb("ACC委托·connectionWasAuthenticated");
    [self reportLine:[NSString stringWithFormat:@"ACC 委托 · connectionWasAuthenticated %@",
        DescribeArgument(uuid)]];
}
@end

// E13 的 NetService 发布回调转发：类必须在文件级定义（@implementation 不可嵌套）。
@interface CWE13NetServiceLogger : NSObject <NSNetServiceDelegate>
@property(nonatomic, copy) void (^onLog)(NSString *);
@end
@implementation CWE13NetServiceLogger
- (void)netServiceDidPublish:(NSNetService *)sender {
    if (self.onLog) self.onLog([NSString stringWithFormat:
        @"E13 假车广告 · 发布确认：_carplay-ctrl._tcp.local 上的 %@（端口 %ld）", sender.name, (long)sender.port]);
}
- (void)netService:(NSNetService *)sender didNotPublish:(NSDictionary<NSString *, NSNumber *> *)errorDict {
    if (self.onLog) self.onLog([NSString stringWithFormat:@"E13 假车广告 · 发布失败：%@", errorDict]);
}
@end

@interface DirectAccessoryTransport ()
@property(nonatomic, strong) id client;
@property(nonatomic, copy) NSString *connection;
@property(nonatomic, copy) NSString *endpoint;
@property(nonatomic, strong) NSUUID *generation;
@property(nonatomic, strong) ACCDelegateTrampoline *delegateProbe;
@property(nonatomic, readwrite, copy, nullable) NSString *connectionTypeDescription;
@end

@implementation DirectAccessoryTransport
static BOOL Failed(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"TDSCarKit.DirectTransport" code:1
                                      userInfo:@{NSLocalizedDescriptionKey:message}];
    return NO;
}
static BOOL HasMethod(id object, NSString *name, NSUInteger arguments) {
    SEL selector = NSSelectorFromString(name);
    return [object respondsToSelector:selector] &&
           [object methodSignatureForSelector:selector].numberOfArguments == arguments + 2;
}
static Class ACCClientClass(void) {
    Class cls = NSClassFromString(@"ACCTransportClient");
    if (!cls) {
        [[NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/CoreAccessories.framework"] load];
        cls = NSClassFromString(@"ACCTransportClient");
    }
    return cls;
}
+ (NSString *)apiSummary {
    @try {
        Class cls = ACCClientClass();
        if (!cls) return @"ACCTransportClient 不可用";
        NSMutableArray<NSString *> *names = [NSMutableArray arrayWithObject:@"类方法:"];
        unsigned int count = 0;
        Method *methods = class_copyMethodList(object_getClass(cls), &count);
        for (unsigned int i = 0; i < count; i++) [names addObject:NSStringFromSelector(method_getName(methods[i]))];
        free(methods);
        [names addObject:@"| 实例方法:"];
        count = 0;
        methods = class_copyMethodList(cls, &count);
        for (unsigned int i = 0; i < count; i++) [names addObject:NSStringFromSelector(method_getName(methods[i]))];
        free(methods);
        return [names componentsJoinedByString:@" "];
    } @catch (NSException *exception) {
        return [NSString stringWithFormat:@"枚举异常 %@：%@", exception.name, exception.reason];
    }
}
+ (NSString *)coreAccessoriesClassSummary {
    NSMutableString *out = [NSMutableString string];
    @try {
        unsigned int imageCount = 0;
        const char **images = objc_copyImageNames(&imageCount);
        NSMutableArray<NSString *> *loaded = [NSMutableArray array];
        char *coreImage = NULL;
        for (unsigned int i = 0; images && i < imageCount; i++) {
            NSString *path = @(images[i]);
            NSString *lower = path.lowercaseString;
            if ([lower containsString:@"car"] || [lower containsString:@"air"]
                || [lower containsString:@"accessor"] || [lower containsString:@"iap"])
                [loaded addObject:path.lastPathComponent];
            if (!coreImage && [lower containsString:@"coreaccessories.framework/coreaccessories"])
                coreImage = strdup(images[i]);
        }
        if (images) free(images);
        [out appendFormat:@"本进程已加载 Car/Air/配件镜像 %lu 个：%@。",
            (unsigned long)loaded.count, [loaded componentsJoinedByString:@"，"]];
        if (!coreImage) { [out appendString:@"CoreAccessories 镜像未加载。"]; return out; }
        unsigned int classCount = 0;
        const char **names = objc_copyClassNamesForImage(coreImage, &classCount);
        free(coreImage);
        NSMutableArray<NSString *> *matched = [NSMutableArray array];
        for (unsigned int i = 0; names && i < classCount; i++) {
            NSString *name = @(names[i]);
            NSString *lower = name.lowercaseString;
            if ([lower containsString:@"car"] || [lower containsString:@"air"]
                || [lower containsString:@"session"] || [lower containsString:@"play"]
                || [lower containsString:@"transport"] || [lower containsString:@"accessor"])
                [matched addObject:name];
        }
        if (names) free(names);
        [out appendFormat:@"CoreAccessories 共 %u 个类，命名相关的 %lu 个：%@。",
            classCount, (unsigned long)matched.count,
            [[matched subarrayWithRange:NSMakeRange(0, MIN(matched.count, (NSUInteger)40))] componentsJoinedByString:@"，"]];
        unsigned int dumped = 0;
        for (NSString *name in matched) {
            if (dumped >= 3) break;
            if (!([name.lowercaseString containsString:@"play"] || [name.lowercaseString containsString:@"session"])) continue;
            Class cls = NSClassFromString(name);
            if (!cls) continue;
            unsigned int methodCount = 0;
            Method *methods = class_copyMethodList(cls, &methodCount);
            NSMutableArray<NSString *> *selectors = [NSMutableArray array];
            for (unsigned int i = 0; methods && i < methodCount && i < 30; i++)
                [selectors addObject:NSStringFromSelector(method_getName(methods[i]))];
            if (methods) free(methods);
            [out appendFormat:@"%@ 方法：%@。", name, [selectors componentsJoinedByString:@" "]];
            dumped++;
        }
    } @catch (NSException *exception) {
        [out appendFormat:@"类枚举异常 %@：%@", exception.name, exception.reason];
    }
    return out;
}
+ (NSArray<NSDictionary<NSString *, id> *> *)processSnapshot {
    CWCrashBreadcrumb("探针·内核进程表");
    NSMutableArray<NSDictionary<NSString *, id> *> *rows = [NSMutableArray array];
    int capacity = 4096;
    pid_t *pids = calloc((size_t)capacity, sizeof(pid_t));
    if (!pids) return rows;
    int bytes = proc_listpids(CWPROC_ALL_PIDS, 0, pids, capacity * (int)sizeof(pid_t));
    int count = bytes / (int)sizeof(pid_t);
    for (int i = 0; i < count; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;
        char name[64] = {0};
        char path[4096] = {0};
        proc_name(pid, name, (uint32_t)sizeof(name));
        proc_pidpath(pid, path, (uint32_t)sizeof(path));
        struct CWProcBSDInfo info = {0};
        NSString *started = @"?";
        if (proc_pidinfo(pid, CWPROC_PIDTBSDINFO, 0, &info, (int)sizeof(info)) > 0) {
            started = [NSString stringWithFormat:@"ppid=%d uid=%u start=%llu", (int)info.pbi_ppid,
                       (unsigned int)info.pbi_uid, (unsigned long long)info.pbi_start_tvsec];
        }
        [rows addObject:@{@"pid": @(pid), @"name": name[0] ? @(name) : @"",
                          @"path": path[0] ? @(path) : @"", @"info": started}];
    }
    free(pids);
    return rows;
}
+ (NSString *)processListSummary {
    NSArray<NSDictionary<NSString *, id> *> *rows = [self processSnapshot];
    NSMutableString *out = [NSMutableString stringWithFormat:@"内核进程表共 %lu 个进程。", (unsigned long)rows.count];
    NSMutableArray<NSString *> *interesting = [NSMutableArray array];
    for (NSDictionary *row in rows) {
        NSString *text = [NSString stringWithFormat:@"%@ %@", row[@"name"], row[@"path"]].lowercaseString;
        if ([text containsString:@"car"] || [text containsString:@"play"]
            || [text containsString:@"accessor"] || [text containsString:@"iap"]
            || [text containsString:@"springboard"] || [text containsString:@"backboard"])
            [interesting addObject:[NSString stringWithFormat:@"%@(pid %@)", row[@"name"], row[@"pid"]]];
    }
    [out appendFormat:@" Car/配件/界面相关 %lu 个：%@", (unsigned long)interesting.count,
        [interesting componentsJoinedByString:@"，"]];
    return out;
}
+ (NSString *)processDetailFor:(NSArray<NSString *> *)needles {
    NSArray<NSDictionary<NSString *, id> *> *rows = [self processSnapshot];
    NSMutableArray<NSString *> *matched = [NSMutableArray array];
    for (NSDictionary *row in rows) {
        NSString *text = [NSString stringWithFormat:@"%@ %@", row[@"name"], row[@"path"]].lowercaseString;
        for (NSString *needle in needles) {
            if ([text containsString:needle.lowercaseString]) {
                [matched addObject:[NSString stringWithFormat:@"%@ pid=%@ %@ %@",
                    row[@"name"], row[@"pid"], row[@"path"], row[@"info"]]];
                break;
            }
        }
    }
    return [matched componentsJoinedByString:@"｜"];
}
+ (NSString *)ownEntitlements {
    CWCrashBreadcrumb("探针·SecTask权限");
    typedef void *(*CreateFromSelf)(const void *);
    typedef void *(*CopyValue)(void *, void *, void *);
    void *security = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    if (!security) return @"Security.framework 打不开";
    CreateFromSelf create = (CreateFromSelf)dlsym(security, "SecTaskCreateFromSelf");
    CopyValue copy = (CopyValue)dlsym(security, "SecTaskCopyValueForEntitlement");
    if (!create || !copy) { dlclose(security); return @"SecTask 符号缺失"; }
    void *task = create(NULL);
    if (!task) { dlclose(security); return @"SecTaskCreateFromSelf 返回空"; }
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    for (NSString *key in @[@"platform-application", @"com.apple.private.security.no-sandbox",
                            @"com.apple.private.security.no-container",
                            @"com.apple.private.security.storage.Keychains",
                            @"com.apple.developer.networking.wifi-info",
                            @"com.apple.private.network.socketfilterfw"]) {
        void *value = copy(task, (__bridge void *)key, NULL);
        if (!value) { [lines addObject:[NSString stringWithFormat:@"%@=缺失", key]]; continue; }
        NSString *text = [(__bridge id)value description];
        [lines addObject:[NSString stringWithFormat:@"%@=%@", key, text]];
        CFRelease(value);
    }
    CFRelease(task);
    dlclose(security);
    return [lines componentsJoinedByString:@"，"];
}
static NSString *ReadRemoteString(mach_port_t task, uint64_t address, size_t limit) {
    if (address == 0 || limit == 0) return nil;
    char *buffer = calloc(1, limit + 1);
    if (!buffer) return nil;
    // The iOS SDK ships only <mach/vm_map.h>; on arm64 vm_address_t/vm_size_t are
    // 64-bit, so vm_read_overwrite has the same semantics as mach_vm_read_overwrite.
    vm_size_t outsize = 0;
    kern_return_t kr = vm_read_overwrite(task, (vm_address_t)address,
        (vm_size_t)limit, (vm_address_t)(uintptr_t)buffer, &outsize);
    NSString *result = nil;
    if (kr == KERN_SUCCESS && outsize > 0) {
        buffer[limit] = 0;
        result = [NSString stringWithUTF8String:buffer];
    }
    free(buffer);
    return result;
}
+ (NSString *)remoteImageListForProcessNames:(NSArray<NSString *> *)names {
    CWCrashBreadcrumb("探针·远程镜像");
    NSMutableString *out = [NSMutableString string];
    NSArray<NSDictionary<NSString *, id> *> *rows = [self processSnapshot];
    for (NSString *needle in names) {
        @try {
            NSDictionary *match = nil;
            for (NSDictionary *row in rows) {
                NSString *name = row[@"name"];
                if (name && [name caseInsensitiveCompare:needle] == NSOrderedSame) { match = row; break; }
            }
            if (!match) { [out appendFormat:@"%@：进程表无此进程；", needle]; continue; }
            pid_t pid = (pid_t)[match[@"pid"] intValue];
            mach_port_t task = MACH_PORT_NULL;
            CWCrashBreadcrumb([NSString stringWithFormat:@"探针·task_for_pid %@(%d)", needle, (int)pid].UTF8String);
            int tfp = task_for_pid(mach_task_self(), (int)pid, &task);
            if (tfp != 0 || task == MACH_PORT_NULL) {
                [out appendFormat:@"%@(pid %d)：task_for_pid 失败 %d；", needle, (int)pid, tfp];
                continue;
            }
            struct task_dyld_info dyldInfo = {0};
            mach_msg_type_number_t infoCount = TASK_DYLD_INFO_COUNT;
            kern_return_t infoKr = task_info(task, TASK_DYLD_INFO, (task_info_t)&dyldInfo, &infoCount);
            if (infoKr != KERN_SUCCESS) {
                [out appendFormat:@"%@(pid %d)：TASK_DYLD_INFO 失败 %d；", needle, (int)pid, infoKr];
                mach_port_deallocate(mach_task_self(), task);
                continue;
            }
            uint64_t arrayAddress = (uint64_t)dyldInfo.all_image_info_addr;
            uint8_t head[32] = {0};
            vm_size_t got = 0;
            if (arrayAddress == 0
                || vm_read_overwrite(task, (vm_address_t)arrayAddress, (vm_size_t)sizeof(head),
                                     (vm_address_t)(uintptr_t)head, &got) != KERN_SUCCESS
                || got < 16) {
                [out appendFormat:@"%@(pid %d)：读取 dyld 头部失败；", needle, (int)pid];
                mach_port_deallocate(mach_task_self(), task);
                continue;
            }
            uint32_t imageCount = 0;
            memcpy(&imageCount, head + 4, 4);
            uint64_t infoArray = 0;
            memcpy(&infoArray, head + 8, 8);
            if (imageCount > 4096) imageCount = 4096;
            size_t tableBytes = (size_t)imageCount * 24;
            uint8_t *table = malloc(tableBytes);
            NSMutableArray<NSString *> *matched = [NSMutableArray array];
            BOOL readOK = table && infoArray != 0
                && vm_read_overwrite(task, (vm_address_t)infoArray, (vm_size_t)tableBytes,
                                     (vm_address_t)(uintptr_t)table, &got) == KERN_SUCCESS;
            if (readOK) {
                for (uint32_t i = 0; i < imageCount; i++) {
                    uint64_t pathAddress = 0;
                    memcpy(&pathAddress, table + (size_t)i * 24 + 8, 8);
                    NSString *path = ReadRemoteString(task, pathAddress, 512);
                    if (!path) continue;
                    NSString *lower = path.lowercaseString;
                    if ([lower containsString:@"car"] || [lower containsString:@"play"]
                        || [lower containsString:@"accessor"] || [lower containsString:@"air"]
                        || [lower containsString:@"iap"])
                        [matched addObject:path.lastPathComponent];
                }
            }
            free(table);
            mach_port_deallocate(mach_task_self(), task);
            if (!readOK) { [out appendFormat:@"%@(pid %d)：读取镜像数组失败；", needle, (int)pid]; continue; }
            [out appendFormat:@"%@(pid %d)：共 %u 个镜像，Car/Play/配件相关 %lu 个：%@；",
                needle, (int)pid, imageCount, (unsigned long)matched.count,
                matched.count > 0 ? [matched componentsJoinedByString:@"，"] : @"无"];
        } @catch (NSException *exception) {
            [out appendFormat:@"%@：异常 %@；", needle, exception.name];
        }
    }
    return out;
}
+ (NSString *)sharedCacheContainment {
    CWCrashBreadcrumb("探针·共享缓存");
    void *handle = dlopen("/usr/lib/system/libdyld.dylib", RTLD_LAZY);
    typedef BOOL (*ContainsPath)(const char *);
    ContainsPath contains = handle ? (ContainsPath)dlsym(handle, "_dyld_shared_cache_contains_path") : NULL;
    if (!contains) {
        if (handle) dlclose(handle);
        return @"_dyld_shared_cache_contains_path 不可用";
    }
    NSArray<NSString *> *paths = @[
        @"/System/Library/PrivateFrameworks/CarPlay.framework/CarPlay",
        @"/System/Library/PrivateFrameworks/CarKit.framework/CarKit",
        @"/System/Library/PrivateFrameworks/CarPlayServices.framework/CarPlayServices",
        @"/System/Library/PrivateFrameworks/CarPlayUIServices.framework/CarPlayUIServices",
        @"/System/Library/PrivateFrameworks/CarAccessoryFramework.framework/CarAccessoryFramework",
        @"/System/Library/PrivateFrameworks/CoreAccessories.framework/CoreAccessories",
        @"/System/Library/PrivateFrameworks/AirPlaySender.framework/AirPlaySender",
        @"/usr/libexec/carplayd",
        @"/usr/libexec/carkitd",
    ];
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    for (NSString *path in paths)
        [lines addObject:[NSString stringWithFormat:@"%@=%@", path.lastPathComponent,
                          contains(path.UTF8String) ? @"在共享缓存" : @"不在"]];
    dlclose(handle);
    return [lines componentsJoinedByString:@"，"];
}
+ (NSString *)frameworkClassSummary {
    CWCrashBreadcrumb("探针·框架类枚举");
    NSMutableString *out = [NSMutableString string];
    NSArray<NSString *> *paths = @[
        @"/System/Library/PrivateFrameworks/CarPlay.framework/CarPlay",
        @"/System/Library/PrivateFrameworks/CarKit.framework/CarKit",
        @"/System/Library/PrivateFrameworks/CarPlayServices.framework/CarPlayServices",
        @"/System/Library/PrivateFrameworks/CarPlayUIServices.framework/CarPlayUIServices",
        @"/System/Library/PrivateFrameworks/CarAccessoryFramework.framework/CarAccessoryFramework",
    ];
    for (NSString *path in paths) {
        @try {
            void *handle = dlopen(path.UTF8String, RTLD_LAZY);
            if (!handle) {
                const char *reason = dlerror();
                [out appendFormat:@"%@：dlopen 失败（%s）；", path.lastPathComponent, reason ? reason : "?"];
                continue;
            }
            unsigned int classCount = 0;
            const char **classes = objc_copyClassNamesForImage(path.UTF8String, &classCount);
            NSMutableArray<NSString *> *interesting = [NSMutableArray array];
            for (unsigned int i = 0; classes && i < classCount; i++) {
                NSString *className = @(classes[i]);
                NSString *lower = className.lowercaseString;
                if ([lower containsString:@"session"] || [lower containsString:@"request"]
                    || [lower containsString:@"vehicle"] || [lower containsString:@"accessory"])
                    [interesting addObject:className];
            }
            if (classes) free(classes);
            [out appendFormat:@"%@：%u 个类，会话/请求相关 %lu 个", path.lastPathComponent,
                classCount, (unsigned long)interesting.count];
            if (interesting.count > 0)
                [out appendFormat:@"（%@）",
                    [[interesting subarrayWithRange:NSMakeRange(0, MIN(interesting.count, (NSUInteger)25))]
                     componentsJoinedByString:@"，"]];
            // 会话请求类的方法列表是下一步“真实验证”的签名依据，必须打出来。
            for (NSString *className in interesting) {
                NSString *lower = className.lowercaseString;
                if (!([lower containsString:@"sessionrequest"] || [lower containsString:@"requestservice"]
                      || [lower containsString:@"sessionstatus"])) continue;
                Class cls = NSClassFromString(className);
                if (!cls) continue;
                unsigned int methodCount = 0;
                Method *methods = class_copyMethodList(cls, &methodCount);
                NSMutableArray<NSString *> *selectors = [NSMutableArray array];
                for (unsigned int i = 0; methods && i < methodCount && i < 25; i++)
                    [selectors addObject:NSStringFromSelector(method_getName(methods[i]))];
                if (methods) free(methods);
                [out appendFormat:@"｜%@ 方法：%@", className, [selectors componentsJoinedByString:@" "]];
            }
            [out appendString:@"；"];
            dlclose(handle);
        } @catch (NSException *exception) {
            [out appendFormat:@"%@：异常 %@；", path.lastPathComponent, exception.name];
        }
    }
    for (NSString *path in paths) {
        NSString *plistPath = [path.stringByDeletingLastPathComponent stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
        if (![plist isKindOfClass:NSDictionary.class]) {
            [out appendFormat:@"%@ Info.plist 不可读；", path.lastPathComponent];
            continue;
        }
        [out appendFormat:@"%@ Info：id=%@ 版本=%@/%@ 键 %lu 个%@；",
            path.lastPathComponent, plist[@"CFBundleIdentifier"] ?: @"-",
            plist[@"CFBundleShortVersionString"] ?: @"-", plist[@"CFBundleVersion"] ?: @"-",
            (unsigned long)plist.count,
            plist[@"XPCService"] ? @"（含 XPCService）" : @""];
    }
    return out;
}
+ (NSInteger)tcpSocketRecordCount {
    size_t length = 0;
    if (sysctlbyname("net.inet.tcp.pcblist", NULL, &length, NULL, 0) != 0 || length == 0) return -1;
    uint8_t *buffer = malloc(length);
    if (!buffer) return -1;
    if (sysctlbyname("net.inet.tcp.pcblist", buffer, &length, NULL, 0) != 0) { free(buffer); return -1; }
    uint32_t offset = 0;
    NSInteger records = 0;
    while (offset + 16 <= length) {
        uint32_t recordLength = 0;
        memcpy(&recordLength, buffer + offset, 4);
        if (recordLength < 16 || offset + recordLength > length) break;
        records++;
        offset += recordLength;
    }
    free(buffer);
    return records;
}
+ (NSString *)tcpSocketTableSummary {
    CWCrashBreadcrumb("探针·TCP套接字表");
    size_t length = 0;
    int result = sysctlbyname("net.inet.tcp.pcblist", NULL, &length, NULL, 0);
    if (result != 0 || length == 0)
        return [NSString stringWithFormat:@"net.inet.tcp.pcblist 查询失败 errno %d（长度 %zu）", errno, length];
    uint8_t *buffer = malloc(length);
    if (!buffer) return @"内存不足";
    result = sysctlbyname("net.inet.tcp.pcblist", buffer, &length, NULL, 0);
    if (result != 0) {
        int code = errno;
        free(buffer);
        return [NSString stringWithFormat:@"net.inet.tcp.pcblist 读取失败 errno %d", code];
    }
    uint32_t offset = 0;
    int records = 0;
    NSMutableString *samples = [NSMutableString string];
    while (offset + 16 <= length) {
        uint32_t recordLength = 0;
        memcpy(&recordLength, buffer + offset, 4);
        if (recordLength < 16 || offset + recordLength > length) break;
        records++;
        if (records <= 8) {
            size_t dump = MIN((size_t)recordLength, (size_t)96);
            [samples appendFormat:@"[%d]", records];
            for (size_t i = 0; i < dump; i++) [samples appendFormat:@"%02x", buffer[offset + i]];
            [samples appendString:@" "];
        }
        offset += recordLength;
    }
    free(buffer);
    return [NSString stringWithFormat:@"net.inet.tcp.pcblist %zu 字节、记录 %d 条；前 8 条原始字节：%@",
            length, records, samples];
}
+ (NSString *)udpSocketTableSummary {
    CWCrashBreadcrumb("探针·UDP套接字表");
    size_t length = 0;
    int result = sysctlbyname("net.inet.udp.pcblist", NULL, &length, NULL, 0);
    if (result != 0 || length == 0)
        return [NSString stringWithFormat:@"net.inet.udp.pcblist 查询失败 errno %d（长度 %zu）", errno, length];
    uint8_t *buffer = malloc(length);
    if (!buffer) return @"内存不足";
    result = sysctlbyname("net.inet.udp.pcblist", buffer, &length, NULL, 0);
    if (result != 0) {
        int code = errno;
        free(buffer);
        return [NSString stringWithFormat:@"net.inet.udp.pcblist 读取失败 errno %d", code];
    }
    uint32_t offset = 0;
    int records = 0;
    NSMutableString *samples = [NSMutableString string];
    while (offset + 16 <= length) {
        uint32_t recordLength = 0;
        memcpy(&recordLength, buffer + offset, 4);
        if (recordLength < 16 || offset + recordLength > length) break;
        records++;
        if (records <= 8) {
            size_t dump = MIN((size_t)recordLength, (size_t)96);
            [samples appendFormat:@"[%d]", records];
            for (size_t i = 0; i < dump; i++) [samples appendFormat:@"%02x", buffer[offset + i]];
            [samples appendString:@" "];
        }
        offset += recordLength;
    }
    free(buffer);
    return [NSString stringWithFormat:@"net.inet.udp.pcblist %zu 字节、记录 %d 条；前 8 条原始字节：%@",
            length, records, samples];
}
+ (NSString *)keychainSummary {
    CWCrashBreadcrumb("探针·钥匙串");
    NSMutableString *out = [NSMutableString string];
    NSArray<NSString *> *groups = @[@"apple-isc-keychain", @"com.apple.token",
                                    @"com.apple.carplay", @"com.apple.carplayd", @"com.apple.airplay"];
    for (NSString *group in groups) {
        @try {
            NSDictionary *query = @{
                (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                (__bridge id)kSecAttrAccessGroup: group,
                (__bridge id)kSecReturnAttributes: @YES,
                (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
            };
            CFTypeRef result = NULL;
            OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
            if (status != errSecSuccess || !result) {
                [out appendFormat:@"%@：状态 %d；", group, (int)status];
                continue;
            }
            NSArray *items = nil;
            if ([(__bridge id)result isKindOfClass:[NSArray class]]) items = (__bridge_transfer NSArray *)result;
            else items = @[(__bridge_transfer id)result];
            [out appendFormat:@"%@：%lu 项", group, (unsigned long)items.count];
            for (NSDictionary *item in [items subarrayWithRange:NSMakeRange(0, MIN(items.count, (NSUInteger)8))]) {
                if (![item isKindOfClass:[NSDictionary class]]) continue;
                [out appendFormat:@"｜服务=%@ 账户=%@ 标签=%@ 组=%@", item[(__bridge id)kSecAttrService] ?: @"-",
                    item[(__bridge id)kSecAttrAccount] ?: @"-", item[(__bridge id)kSecAttrLabel] ?: @"-",
                    item[(__bridge id)kSecAttrAccessGroup] ?: @"-"];
            }
            [out appendString:@"；"];
        } @catch (NSException *exception) {
            [out appendFormat:@"%@：异常 %@；", group, exception.name];
        }
    }
    return out;
}
// E7：apple-isc-keychain 三条身份项的数据本体（上一版只读属性）。参考 PoC 把自己的
// 身份写进了 com.hanlinzhou...tailing.identity.v1，与 local.tds.carkit.airplay/identity
// 读出来对比——相同=同源身份材料，不同=各自注册的身份；配对存档认哪个，序列号就是
// 哪个。只打长度+前 32 字节 hex，完整身份材料不进日志。
+ (NSString *)keychainIdentityDump {
    CWCrashBreadcrumb("探针·钥匙串身份数据");
    NSMutableString *out = [NSMutableString string];
    NSArray<NSString *> *services = @[
        @"local.tds.carkit.airplay",
        @"com.hanlinzhou.SameDeviceCarPlayPoC.tailing.identity.v1",
        @"local.tds.carkit.wifi",
    ];
    NSMutableDictionary<NSString *, NSData *> *identityData = [NSMutableDictionary dictionary];
    for (NSString *service in services) {
        @try {
            NSDictionary *query = @{
                (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                (__bridge id)kSecAttrAccessGroup: @"apple-isc-keychain",
                (__bridge id)kSecAttrService: service,
                (__bridge id)kSecReturnAttributes: @YES,
                (__bridge id)kSecReturnData: @YES,
                (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
            };
            CFTypeRef result = NULL;
            OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
            if (status != errSecSuccess || !result) {
                [out appendFormat:@"%@：状态 %d；", service, (int)status];
                continue;
            }
            NSArray *items = nil;
            if ([(__bridge id)result isKindOfClass:NSArray.class]) items = (__bridge_transfer NSArray *)result;
            else items = @[(__bridge_transfer id)result];
            for (NSDictionary *item in items) {
                if (![item isKindOfClass:NSDictionary.class]) continue;
                NSString *account = item[(__bridge id)kSecAttrAccount] ?: @"-";
                NSData *data = item[(__bridge id)kSecValueData];
                if (!data) {
                    [out appendFormat:@"%@/%@：属性可读但数据缺失；", service, account];
                    continue;
                }
                NSMutableString *hex = [NSMutableString string];
                const uint8_t *bytes = data.bytes;
                for (NSUInteger i = 0; i < data.length && i < 32; i++) [hex appendFormat:@"%02x", bytes[i]];
                [out appendFormat:@"%@/%@：%lu 字节，前 32 字节 %@；", service, account,
                    (unsigned long)data.length, hex];
                if ([account isEqualToString:@"identity"]) identityData[service] = data;
            }
        } @catch (NSException *exception) {
            [out appendFormat:@"%@：异常 %@；", service, exception.name];
        }
    }
    if (identityData.count == 2) {
        NSArray *keys = [identityData.allKeys sortedArrayUsingSelector:@selector(compare:)];
        NSData *first = identityData[keys[0]];
        NSData *second = identityData[keys[1]];
        [out appendFormat:@"身份数据对比：%@ 与 %@ %@（%lu vs %lu 字节）；", keys[0], keys[1],
            [first isEqual:second] ? @"完全相同（同源身份）" : @"不同（各自的身份材料）",
            (unsigned long)first.length, (unsigned long)second.length];
    } else {
        [out appendFormat:@"身份数据对比：identity 项只读到 %lu 条，无法对比；", (unsigned long)identityData.count];
    }
    return out;
}
- (void)sweepConnectionTypes {
    Class cls = ACCClientClass();
    if (!cls || !HasMethod(cls, @"sharedClient", 0)) {
        [self reportDiag:@"ACC 类型扫描 · 客户端不可用"];
        return;
    }
    id client = ((id (*)(id, SEL))objc_msgSend)(cls, NSSelectorFromString(@"sharedClient"));
    if (!HasMethod(client, @"createConnectionWithType:andIdentifier:", 2)
        || !HasMethod(client, @"destroyConnectionWithUUID:", 1)) {
        [self reportDiag:@"ACC 类型扫描 · 创建/销毁方法不可用"];
        return;
    }
    NSMutableString *out = [NSMutableString string];
    for (NSUInteger type = 0; type <= 5; type++) {
        @try {
            CWCrashBreadcrumb([NSString stringWithFormat:@"类型扫描·type %lu", (unsigned long)type].UTF8String);
            NSString *identifier = [NSString stringWithFormat:@"CarWithinSweep%lu", (unsigned long)type];
            id created = ((id (*)(id, SEL, NSUInteger, id))objc_msgSend)(client,
                NSSelectorFromString(@"createConnectionWithType:andIdentifier:"), type, identifier);
            if ([created isKindOfClass:NSString.class]) {
                NSString *uuid = created;
                [out appendFormat:@"type %lu → 接受（%@）；", (unsigned long)type,
                    uuid.length > 16 ? [uuid substringToIndex:16] : uuid];
                ((void (*)(id, SEL, id))objc_msgSend)(client,
                    NSSelectorFromString(@"destroyConnectionWithUUID:"), created);
            } else {
                [out appendFormat:@"type %lu → %@；", (unsigned long)type,
                    created ? [NSString stringWithFormat:@"非 UUID 返回（%@）", NSStringFromClass([created class])] : @"拒绝(nil)"];
            }
        } @catch (NSException *exception) {
            [out appendFormat:@"type %lu 异常 %@；", (unsigned long)type, exception.name];
        }
    }
    [self reportDiag:[NSString stringWithFormat:@"ACC 连接类型扫描（0–5，逐个创建后销毁）：%@", out]];
}
+ (void)xpcProbe:(NSString *)service log:(void (^)(NSString *))log {
    if (service.length == 0 || !log) return;
    CWCrashBreadcrumb([NSString stringWithFormat:@"探针·XPC %@", service].UTF8String);
    if (!CWLoadXPC()) {
        log([NSString stringWithFormat:@"XPC 连接 · %@：libxpc 符号不可用，跳过", service]);
        return;
    }
    CWXPCConnection connection = CWXPCCreateMachService(service.UTF8String, NULL, 0);
    if (!connection) {
        log([NSString stringWithFormat:@"XPC 连接 · %@：创建失败", service]);
        return;
    }
    CWXPCSetEventHandler(connection, ^(CWXPCObject event) {
        if (event == CWXPCErrorConnectionInvalid) {
            log([NSString stringWithFormat:@"XPC 连接 · %@：连接无效（服务拒绝或不存在）", service]);
        } else if (event == CWXPCErrorConnectionInterrupted) {
            log([NSString stringWithFormat:@"XPC 连接 · %@：连接中断", service]);
        } else if (CWXPCGetType(event) == CWXPCTypeError) {
            const char *text = CWXPCDictionaryGetString(event, "XPCErrorDescription");
            log([NSString stringWithFormat:@"XPC 连接 · %@：错误事件 %s", service, text ? text : "未知"]);
        } else if (CWXPCGetType(event) == CWXPCTypeDictionary) {
            log([NSString stringWithFormat:@"XPC 连接 · %@：收到字典回复（对端接受了空客户端）", service]);
        } else {
            log([NSString stringWithFormat:@"XPC 连接 · %@：收到非字典事件", service]);
        }
    });
    CWXPCResume(connection);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        int pid = CWXPCGetPID(connection);
        log([NSString stringWithFormat:@"XPC 连接 · %@：1.5 秒后对端 pid=%d", service, pid]);
        CWXPCCancel(connection);
    });
}
// ---- 真实 Mach 服务名（LaunchDaemon / XPC bundle plist 里 launchd 注册的标签）----
// 12-02 的 XPC 复探全是对着猜的名字打：carkitd/accessoryd 进程明明在跑，
// 服务却“连接无效”，说明猜的名字 ≠ launchd 注册名。no-sandbox 下 plist 可读，
// 直接把注册名读出来，探测才有意义。
static NSArray<NSString *> *CWRealMachServiceNames(NSMutableString *originOut) {
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    void (^collect)(NSDictionary *, NSString *) = ^(NSDictionary *plist, NSString *source) {
        if (![plist isKindOfClass:NSDictionary.class]) {
            [originOut appendFormat:@"%@：不是字典 plist；", source.lastPathComponent];
            return;
        }
        NSMutableString *found = [NSMutableString string];
        NSDictionary *mach = plist[@"MachServices"];
        if ([mach isKindOfClass:NSDictionary.class]) {
            for (NSString *name in mach.allKeys) { [found appendFormat:@"%@ ", name]; [names addObject:name]; }
        }
        NSDictionary *services = plist[@"Services"];
        if ([services isKindOfClass:NSDictionary.class]) {
            for (NSString *service in services.allKeys) {
                NSDictionary *entry = services[service];
                if ([entry isKindOfClass:NSDictionary.class] && [entry[@"MachServices"] isKindOfClass:NSDictionary.class]) {
                    for (NSString *name in [entry[@"MachServices"] allKeys]) { [found appendFormat:@"%@ ", name]; [names addObject:name]; }
                }
            }
        }
        NSString *keys = [[plist allKeys] componentsJoinedByString:@","];
        if (found.length > 0) [originOut appendFormat:@"%@：%@（键 %@）；", source.lastPathComponent, found, keys];
        else [originOut appendFormat:@"%@：无 MachServices 键（键 %@）；", source.lastPathComponent, keys];
    };
    NSArray<NSString *> *fixedPaths = @[
        @"/System/Library/LaunchDaemons",
        @"/System/Library/PrivateFrameworks/CoreAccessories.framework/XPCServices/ACCCarPlayService.xpc/Info.plist",
    ];
    for (NSString *path in fixedPaths) {
        @try {
            BOOL isDir = NO;
            if ([[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDir] && isDir) {
                NSArray<NSString *> *files = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:path error:NULL] ?: @[];
                for (NSString *file in files) {
                    NSString *lower = file.lowercaseString;
                    if (![lower containsString:@"car"] && ![lower containsString:@"accessor"] && ![lower containsString:@"iap"]) continue;
                    collect([NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:file]],
                            [path stringByAppendingPathComponent:file]);
                }
            } else {
                collect([NSDictionary dictionaryWithContentsOfFile:path], path);
            }
        } @catch (NSException *exception) {
            [originOut appendFormat:@"%@：读取异常 %@；", path.lastPathComponent, exception.name];
        }
    }
    NSOrderedSet *unique = [NSOrderedSet orderedSetWithArray:names];
    // build 32：运行时注册的真实服务名（build 31 从 serviceConnection.serviceName
    // 读到）不在任何 plist 里，并进探测名单。bootstrap 1102 与其他错误码的
    // 差别 = “launchd 认不认这个名字”。
    if (![unique containsObject:@"com.apple.carkit.sessionRequestHandler"])
        [names addObject:@"com.apple.carkit.sessionRequestHandler"];
    unique = [NSOrderedSet orderedSetWithArray:names];
    return unique.array;
}
+ (void)probeRealMachServices:(NSString *)tag log:(void (^)(NSString *))log {
    if (!log) return;
    CWCrashBreadcrumb([NSString stringWithFormat:@"探针·真实Mach %@", tag].UTF8String);
    static NSArray<NSString *> *names = nil;
    static NSMutableString *origin = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        origin = [NSMutableString string];
        names = CWRealMachServiceNames(origin);
    });
    if (names.count == 0) {
        log([NSString stringWithFormat:@"真实 Mach 服务（%@）· plist 一个服务名都没读到（被拒或不存在）：%@", tag, origin]);
        return;
    }
    NSString *originText = origin.length > 1500 ? [origin substringToIndex:1500] : origin;
    log([NSString stringWithFormat:@"真实 Mach 服务（%@）· %lu 个：%@ 来源：%@", tag,
        (unsigned long)names.count, [names componentsJoinedByString:@"，"], originText]);
    for (NSString *name in names) [DirectAccessoryTransport xpcProbe:name log:log];
}

// ---- 方法/属性表面 + 守护进程 entitlements ----
// 方法名只能说明“能调什么”；属性 attributes（如 T@"NSData"）才说明“该传什么类型”。
// setPublicKey: 传错类型会被静默吞掉——上一次按铃没回调，这也可能是一个原因。
static NSString *CWPropertyAttributes(Class cls, NSString *name) {
    unsigned int count = 0;
    objc_property_t *list = class_copyPropertyList(cls, &count);
    NSString *result = nil;
    for (unsigned int i = 0; list && i < count; i++) {
        if ([name isEqualToString:@(property_getName(list[i]))]) {
            const char *attrs = property_getAttributes(list[i]);
            result = attrs ? @(attrs) : nil;
            break;
        }
    }
    if (list) free(list);
    return result;
}
static SecKeyRef CWPublicKeyRefFromBundledLeaf(void) {
    NSString *path = [[NSBundle mainBundle] pathForResource:@"leaf" ofType:@"cer"];
    if (!path) return NULL;
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data) return NULL;
    SecCertificateRef cert = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)data);
    if (!cert) return NULL;
    SecKeyRef key = SecCertificateCopyKey(cert);
    CFRelease(cert);
    return key;
}
static NSString *CWClassSurface(Class cls) {
    if (!cls) return @"类缺失";
    NSMutableArray<NSString *> *methods = [NSMutableArray array];
    unsigned int methodCount = 0;
    Method *methodList = class_copyMethodList(cls, &methodCount);
    for (unsigned int i = 0; methodList && i < methodCount && i < 120; i++)
        [methods addObject:NSStringFromSelector(method_getName(methodList[i]))];
    if (methodList) free(methodList);
    NSMutableArray<NSString *> *properties = [NSMutableArray array];
    unsigned int propertyCount = 0;
    objc_property_t *propertyList = class_copyPropertyList(cls, &propertyCount);
    for (unsigned int i = 0; propertyList && i < propertyCount && i < 60; i++)
        [properties addObject:[NSString stringWithFormat:@"%s（%s）",
            property_getName(propertyList[i]), property_getAttributes(propertyList[i])]];
    if (propertyList) free(propertyList);
    return [NSString stringWithFormat:@"方法 %lu 个：%@｜属性 %lu 个：%@",
        (unsigned long)methods.count, [methods componentsJoinedByString:@" "],
        (unsigned long)properties.count, [properties componentsJoinedByString:@"；"]];
}
+ (void)logDaemonEntitlements:(void (^)(NSString *))log {
    if (!log) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *security = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
        typedef OSStatus (*CWStaticCodeCreateFn)(CFURLRef, uint32_t, void **);
        typedef OSStatus (*CWSigningInfoFn)(void *, uint32_t, CFDictionaryRef *);
        CWStaticCodeCreateFn create = security ? (CWStaticCodeCreateFn)dlsym(security, "SecStaticCodeCreateWithPath") : NULL;
        CWSigningInfoFn copyInfo = security ? (CWSigningInfoFn)dlsym(security, "SecCodeCopySigningInformation") : NULL;
        if (!create || !copyInfo) {
            log(@"守护进程 entitlement · SecCode 符号不可用（无法读守护进程签名）");
            return;
        }
        NSArray<NSString *> *paths = @[
            @"/usr/libexec/carkitd",
            @"/System/Library/PrivateFrameworks/CarKit.framework/Support/carkitd",
            @"/System/Library/PrivateFrameworks/CoreAccessories.framework/Support/accessoryd",
            @"/System/Library/PrivateFrameworks/CoreAccessories.framework/XPCServices/ACCCarPlayService.xpc/ACCCarPlayService",
        ];
        for (NSString *path in paths) {
            if (![[NSFileManager defaultManager] fileExistsAtPath:path]) {
                log([NSString stringWithFormat:@"守护进程 entitlement · %@：文件不存在", path.lastPathComponent]);
                continue;
            }
            void *code = NULL;
            OSStatus status = create((__bridge CFURLRef)[NSURL fileURLWithPath:path], 0, &code);
            if (status != 0 || !code) {
                log([NSString stringWithFormat:@"守护进程 entitlement · %@：SecStaticCode 失败 %d", path.lastPathComponent, (int)status]);
                continue;
            }
            CFDictionaryRef info = NULL;
            status = copyInfo(code, 2 /* kSecCSSigningInformation */, &info);
            if (status != 0 || !info) {
                log([NSString stringWithFormat:@"守护进程 entitlement · %@：签名信息失败 %d", path.lastPathComponent, (int)status]);
                CFRelease(code);
                continue;
            }
            NSDictionary *dict = (__bridge_transfer NSDictionary *)info;
            NSMutableString *summary = [NSMutableString string];
            for (id key in dict) {
                id value = dict[key];
                if (![value isKindOfClass:NSDictionary.class]) continue;
                NSArray *innerKeys = [(NSDictionary *)value allKeys];
                NSMutableString *joined = [NSMutableString string];
                for (id inner in innerKeys) {
                    if (joined.length > 0) [joined appendString:@" "];
                    [joined appendFormat:@"%@", inner];
                    if (joined.length > 600) break;
                }
                [summary appendFormat:@"%@@[%@] ", key, joined];
            }
            log([NSString stringWithFormat:@"守护进程 entitlement · %@：%@",
                path.lastPathComponent, summary.length > 0 ? summary : @"签名信息里没有字典值（可能无 entitlements）"]);
            CFRelease(code);
        }
    });
}

// ---- CarKit 私有 API 会话请求 ----
// 15.6 的 CarKit 框架带着完整会话请求层（CARSessionRequestClient/Host/Agent，框架类
// 枚举已证）。与其等 accessoryd 翻译 0x4301（四通道已证零动作），不如直接调系统自己
// 的同机 CarPlay 发起路径：构造 CARSessionRequestHost 并 startSessionWithHost:completion:。
static NSString *CWPointerDescribe(id value) {
    uintptr_t raw = (uintptr_t)value;
    if (raw == 0) return @"nil";
    if (raw < 0x10000 || (raw & 0x3) != 0) return [NSString stringWithFormat:@"非对象值 0x%lx", (unsigned long)raw];
    @try { return [NSString stringWithFormat:@"%@ %p", NSStringFromClass([value class]), (void *)raw]; }
    @catch (NSException *exception) { return @"不可描述对象"; }
}
// 只对“确定是真对象”的值用：getter 返回、我们自己的 status/client。回调参数不用它
// （那边维持指针分类的硬纪律）。
static NSString *CWDescribeValue(id value) {
    uintptr_t raw = (uintptr_t)value;
    if (raw == 0) return @"nil";
    if (raw < 0x10000 || (raw & 0x3) != 0) return [NSString stringWithFormat:@"非对象值 0x%lx", (unsigned long)raw];
    @try {
        if ([value isKindOfClass:NSString.class]) {
            NSString *text = value;
            return [NSString stringWithFormat:@"\"%@\"", text.length > 80
                ? [[text substringToIndex:80] stringByAppendingString:@"…"] : text];
        }
        if ([value isKindOfClass:NSData.class])
            return [NSString stringWithFormat:@"NSData %lu 字节", (unsigned long)[(NSData *)value length]];
        if ([value isKindOfClass:NSError.class]) {
            NSError *error = value;
            return [NSString stringWithFormat:@"NSError domain=%@ code=%ld desc=%@",
                error.domain, (long)error.code, error.localizedDescription];
        }
        return CWPointerDescribe(value);
    } @catch (NSException *exception) { return @"不可描述对象"; }
}
static BOOL CWReadNumericProperty(id target, NSString *getter, long long *out) {
    SEL sel = NSSelectorFromString(getter);
    if (![target respondsToSelector:sel]) return NO;
    NSMethodSignature *sig = [target methodSignatureForSelector:sel];
    if (sig.numberOfArguments != 2) return NO;
    const char *returnType = [sig methodReturnType];
    if (!returnType) return NO;
    NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:sig];
    invocation.target = target;
    invocation.selector = sel;
    @try { [invocation invoke]; } @catch (NSException *exception) { return NO; }
    switch (returnType[0]) {
        case 'q': { long long v; [invocation getReturnValue:&v]; *out = v; break; }
        case 'Q': { unsigned long long v; [invocation getReturnValue:&v]; *out = (long long)v; break; }
        case 'i': case 'I': { int v; [invocation getReturnValue:&v]; *out = v; break; }
        case 'c': case 'C': { char v; [invocation getReturnValue:&v]; *out = v; break; }
        default: return NO;
    }
    return YES;
}
static atomic_bool CWCarKitCallbackSeen = false;
static atomic_bool CWCarKitStatusUnavailable = false;
/// build 34 定案的自伤 bug：实验块/方法一结束，局部 client 被 ARC 释放，连接同一毫秒
/// 失效（E0 连铃都没按也一样死；E4/E5 的 4099 也是回包未到先自拆）。修复：所有要等
/// 异步回复的对象放进会话级 keep-alive，活到观察窗结束统一拆除。外层数组按会话只增
/// （每会话一个子数组），子数组在各自的 +45 秒拆除释放，互不清对方的——两次会话
/// 连续启动时不会误杀对方还活着的连接。
static NSMutableArray *CWCarKitSessionKeepAlive(void) {
    static NSMutableArray *array = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ array = [NSMutableArray array]; });
    return array;
}
static BOOL CWSetObjectProperty(id target, NSString *setter, id value) {
    SEL sel = NSSelectorFromString(setter);
    if (![target respondsToSelector:sel]) return NO;
    @try { ((void (*)(id, SEL, id))objc_msgSend)(target, sel, value); }
    @catch (NSException *exception) { return NO; }
    return YES;
}
static BOOL CWSetNumericProperty(id target, NSString *setter, unsigned long long value) {
    SEL sel = NSSelectorFromString(setter);
    if (![target respondsToSelector:sel]) return NO;
    NSMethodSignature *sig = [target methodSignatureForSelector:sel];
    const char *type = sig.numberOfArguments > 2 ? [sig getArgumentTypeAtIndex:2] : "q";
    if (!type) return NO;
    @try {
        switch (type[0]) {
            case 'c': case 'B': ((void (*)(id, SEL, char))objc_msgSend)(target, sel, (char)(value != 0)); break;
            case 'S': case 's': ((void (*)(id, SEL, unsigned short))objc_msgSend)(target, sel, (unsigned short)value); break;
            case 'I': case 'i': ((void (*)(id, SEL, unsigned int))objc_msgSend)(target, sel, (unsigned int)value); break;
            default: ((void (*)(id, SEL, unsigned long long))objc_msgSend)(target, sel, value); break;
        }
    } @catch (NSException *exception) { return NO; }
    return YES;
}
static NSData *CWPublicKeyFromBundledLeaf(void) {
    NSString *path = [[NSBundle mainBundle] pathForResource:@"leaf" ofType:@"cer"];
    if (!path) return nil;
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data) return nil;
    SecCertificateRef cert = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)data);
    if (!cert) return nil;
    NSData *keyData = nil;
    SecKeyRef key = SecCertificateCopyKey(cert);
    if (key) {
        CFDataRef external = SecKeyCopyExternalRepresentation(key, NULL);
        if (external) { keyData = (__bridge_transfer NSData *)external; }
        CFRelease(key);
    }
    CFRelease(cert);
    return keyData;
}
// build 31 复核：publicKey 属性是 T@"NSString"，而我们塞了 NSData——本生态的
// 公钥字符串形式就是逐字节小写 hex（自己 Bonjour TXT 的 pk= 正是这个格式，
// NativeReceiver.swift:203）。130 字符。
static NSString *CWPublicKeyHexFromBundledLeaf(void) {
    NSData *key = CWPublicKeyFromBundledLeaf();
    if (!key) return nil;
    const uint8_t *bytes = key.bytes;
    NSMutableString *hex = [NSMutableString stringWithCapacity:key.length * 2];
    for (NSUInteger i = 0; i < key.length; i++) [hex appendFormat:@"%02x", bytes[i]];
    return hex;
}
// build 32：host 归档 dump。host 走 NSCoding 过 XPC（encodeWithCoder:/initWithCoder:
// 在方法表里），归档内容 = 客户端实际序列化出的东西，在发送前就能看。
static void CWDumpHostArchive(id host, NSString *label, void (^log)(NSString *)) {
    SEL encodeSel = NSSelectorFromString(@"encodeWithCoder:");
    if (![host respondsToSelector:encodeSel]) {
        log([NSString stringWithFormat:@"CarKit host 归档 · %@：host 不响应 encodeWithCoder:，跳过", label]);
        return;
    }
    @try {
        NSMutableData *payload = [NSMutableData data];
        NSKeyedArchiver *archiver = [[NSKeyedArchiver alloc] initForWritingWithMutableData:payload];
        [archiver setOutputFormat:NSPropertyListBinaryFormat_v1_0];
        NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:
            [host methodSignatureForSelector:encodeSel]];
        invocation.target = host;
        invocation.selector = encodeSel;
        id archiverArgument = (id)archiver;
        [invocation setArgument:&archiverArgument atIndex:2];
        [invocation invoke];
        [archiver finishEncoding];
        // 归档 plist 顶层是 plist 字典，直接解析键名，二进制不猜。
        NSDictionary *plist = [NSPropertyListSerialization propertyListWithData:payload
            options:NSPropertyListImmutable format:NULL error:NULL];
        if ([plist isKindOfClass:NSDictionary.class]) {
            NSMutableString *keys = [NSMutableString string];
            for (id key in plist.allKeys) {
                if (keys.length > 0) [keys appendString:@" "];
                [keys appendFormat:@"%@", key];
                if (keys.length > 400) break;
            }
            log([NSString stringWithFormat:@"CarKit host 归档 · %@：%lu 字节，顶层键：%@",
                label, (unsigned long)payload.length, keys]);
            // 看每个键的值类型：$objects 数组是所有编码过的值（属性名→类型→值都在里面）。
            id objects = plist[@"$objects"];
            if ([objects isKindOfClass:NSArray.class]) {
                NSArray *array = objects;
                NSMutableString *valueTypes = [NSMutableString string];
                for (NSUInteger i = 1; i < array.count && valueTypes.length < 500; i++) {
                    id item = array[i];
                    [valueTypes appendFormat:@"[%lu]=%@", (unsigned long)i,
                        [item isKindOfClass:NSString.class]
                            ? [NSString stringWithFormat:@"\"%@\"", [(NSString *)item length] > 24
                                ? [[(NSString *)item substringToIndex:24] stringByAppendingString:@"…"] : item]
                            : NSStringFromClass([item class])];
                }
                log([NSString stringWithFormat:@"CarKit host 归档 · %@ $objects %lu 项：%@", label, (unsigned long)array.count, valueTypes]);
            }
        } else {
            log([NSString stringWithFormat:@"CarKit host 归档 · %@：%lu 字节（顶层不是字典：%@）",
                label, (unsigned long)payload.length, NSStringFromClass(plist.class)]);
        }
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"CarKit host 归档 · %@：异常 %@：%@", label, exception.name, exception.reason]);
    }
}
// ---- E6：ACCCarPlay 预言机（只读资格查询） ----
// ACCCarPlay 三个 reply 方法是系统侧资格判定的只读预言机：isCarPlayPairedWithCertSerial:
// 问答"本配件证书序列号是否已配对"、isWirelessCarPlayAllowed…问答"是否允许无线"。
// 0x4301 全静默只证明"没人应答"，无法区分资格被拒和消息没到判定层；预言机的
// 答复（或错误）补上这一环。ACCCarPlayService(pid 713) 常驻运行，连接自建。
// DER 长度字节：短格式单字节，长格式 0x81/0x82 后跟长度字节数。
static NSUInteger CWDerReadLength(const uint8_t **cursor, const uint8_t *end) {
    if (*cursor >= end) return 0;
    uint8_t first = *(*cursor)++;
    if (first < 0x80) return first;
    NSUInteger count = first & 0x7F;
    if (count == 0 || count > 4 || (NSUInteger)(end - *cursor) < count) { *cursor = end; return 0; }
    NSUInteger value = 0;
    for (NSUInteger i = 0; i < count; i++) value = (value << 8) | *(*cursor)++;
    return value;
}
// 从随包 leaf.cer 解析证书序列号（DER：SEQ{ tbs SEQ{ [0]版本可选, INTEGER序列号, … } }）。
// isCarPlayPairedWithCertSerial: 的入参就是它——系统按配件证书序列号记配对。
static NSString *CWCertSerialHexFromBundledLeaf(void) {
    NSString *path = [[NSBundle mainBundle] pathForResource:@"leaf" ofType:@"cer"];
    if (!path) return nil;
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data || data.length < 16) return nil;
    const uint8_t *cursor = data.bytes;
    const uint8_t *end = cursor + data.length;
    if (*cursor++ != 0x30) return nil;
    (void)CWDerReadLength(&cursor, end);
    if (cursor >= end || *cursor++ != 0x30) return nil;
    (void)CWDerReadLength(&cursor, end);
    if (cursor < end && *cursor == 0xA0) {
        cursor++;
        NSUInteger versionLength = CWDerReadLength(&cursor, end);
        cursor += versionLength;
    }
    if (cursor >= end || *cursor++ != 0x02) return nil;
    NSUInteger serialLength = CWDerReadLength(&cursor, end);
    if (serialLength == 0 || (NSUInteger)(end - cursor) < serialLength) return nil;
    const uint8_t *serial = cursor;
    while (serialLength > 1 && serial[0] == 0) { serial++; serialLength--; }
    NSMutableString *hex = [NSMutableString stringWithCapacity:serialLength * 2];
    for (NSUInteger i = 0; i < serialLength; i++) [hex appendFormat:@"%02x", serial[i]];
    return hex;
}
// plist 容器值（字典/数组）的 description 截断；其他类型走 CWDescribeValue。
static NSString *CWDumpPlistValue(id value, NSUInteger limit) {
    if (![value isKindOfClass:NSDictionary.class] && ![value isKindOfClass:NSArray.class])
        return CWDescribeValue(value);
    @try {
        NSString *text = [value description];
        return text.length > limit ? [[text substringToIndex:limit] stringByAppendingString:@"…"] : text;
    } @catch (NSException *exception) {
        return @"容器不可读";
    }
}
+ (void)logACCCarPlayOracles:(void (^)(NSString *))log {
    if (!log) return;
    CWCrashBreadcrumb("CarKit·E6预言机");
    @try {
        [[NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/CoreAccessories.framework"] load];
        // (a) 判定数据本体：com.apple.carplay.plist 的 pairings 是预言机背后的
        // 配对存档。空/缺 = 本机从未有配件完成 CarPlay 配对（同机自连的资格关）。
        NSDictionary *carplayPrefs = [NSDictionary dictionaryWithContentsOfFile:
            @"/var/mobile/Library/Preferences/com.apple.carplay.plist"];
        id pairings = carplayPrefs ? carplayPrefs[@"pairings"] : nil;
        id unpaired = carplayPrefs ? carplayPrefs[@"unpairedVehicleStorage"] : nil;
        log([NSString stringWithFormat:@"E6 预言机 · carplay.plist pairings = %@｜unpairedVehicleStorage = %@",
            pairings ? CWDumpPlistValue(pairings, 500) : @"（键不存在）",
            unpaired ? CWDumpPlistValue(unpaired, 200) : @"（键不存在）"]);
        Class carPlayClass = NSClassFromString(@"ACCCarPlay");
        if (!carPlayClass) { log(@"E6 预言机 · ACCCarPlay 类缺失（CoreAccessories 未加载？）"); return; }
        // (b) 服务名 = XPCService 的 CFBundleIdentifier（launchd 按需激活）。
        NSDictionary *serviceInfo = [NSDictionary dictionaryWithContentsOfFile:
            @"/System/Library/PrivateFrameworks/CoreAccessories.framework/XPCServices/ACCCarPlayService.xpc/Info.plist"];
        NSString *serviceName = serviceInfo[@"CFBundleIdentifier"];
        log([NSString stringWithFormat:@"E6 预言机 · ACCCarPlayService 服务名 = %@", serviceName ?: @"（Info.plist 不可读）"]);
        // (c) 实例化：方法表里是 _init（私有初始化器）而非 init。
        id carPlay = nil;
        SEL privateInit = NSSelectorFromString(@"_init");
        if ([carPlayClass instancesRespondToSelector:privateInit])
            carPlay = ((id (*)(id, SEL))objc_msgSend)((id)[carPlayClass alloc], privateInit);
        else
            carPlay = [[carPlayClass alloc] init];
        if (!carPlay) { log(@"E6 预言机 · ACCCarPlay 实例化失败"); return; }
        // 预言机答复是异步的：实例一释放（方法返回即发生），它自带的 xpcConnection
        // 就失效，回复永远到不了。进会话级 keep-alive 活到 +45 秒。
        NSMutableArray *liveObjects = [NSMutableArray array];
        [CWCarKitSessionKeepAlive() addObject:liveObjects];
        [liveObjects addObject:carPlay];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(45 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ [liveObjects removeAllObjects]; });
        SEL getter = NSSelectorFromString(@"xpcConnection");
        __unsafe_unretained id existingConnection = [carPlay respondsToSelector:getter]
            ? ((id (*)(id, SEL))objc_msgSend)(carPlay, getter) : nil;
        log([NSString stringWithFormat:@"E6 预言机 · ACCCarPlay 实例 %@ 自带 xpcConnection = %@",
            NSStringFromClass(carPlayClass), CWPointerDescribe(existingConnection)]);
        __unsafe_unretained id usableConnection = existingConnection;
        if (!existingConnection && serviceName.length > 0) {
            // iOS SDK 把两个按名初始化器都标了 API_UNAVAILABLE（纯编译期闸门）。只能经
            // objc_msgSend 调；运行时是否真有实现，先 respondsToSelector 取证再调，
            // 免得 unrecognized selector 把 App 打死。
            SEL machInit = NSSelectorFromString(@"initWithMachServiceName:options:");
            SEL nameInit = NSSelectorFromString(@"initWithServiceName:");
            BOOL hasMachInit = [NSXPCConnection instancesRespondToSelector:machInit];
            BOOL hasNameInit = [NSXPCConnection instancesRespondToSelector:nameInit];
            log([NSString stringWithFormat:@"E6 预言机 · 运行时初始化器：machServiceName=%d，serviceName=%d",
                hasMachInit, hasNameInit]);
            NSXPCConnection *connection = nil;
            @try {
                if (hasMachInit)
                    connection = ((id (*)(id, SEL, NSString *, NSUInteger))objc_msgSend)(
                        [NSXPCConnection alloc], machInit, serviceName, 0);
                else if (hasNameInit)
                    connection = ((id (*)(id, SEL, NSString *))objc_msgSend)(
                        [NSXPCConnection alloc], nameInit, serviceName);
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"E6 预言机 · 自建连接抛异常：%@", exception.reason ?: exception.name]);
            }
            if (connection) {
                connection.invalidationHandler = ^{ log(@"E6 预言机 · ACCCarPlayService 连接失效（对端拒绝或关闭）"); };
                connection.interruptionHandler = ^{ log(@"E6 预言机 · ACCCarPlayService 连接中断"); };
                [connection resume];
                usableConnection = connection;
                SEL setter = NSSelectorFromString(@"setXpcConnection:");
                if ([carPlay respondsToSelector:setter]) {
                    NSMethodSignature *setterSignature = [carPlay methodSignatureForSelector:setter];
                    const char *argType = setterSignature.numberOfArguments > 2
                        ? [setterSignature getArgumentTypeAtIndex:2] : NULL;
                    log([NSString stringWithFormat:@"E6 预言机 · setXpcConnection: 参数类型 = %s（'@'=对象）", argType ?: "?"]);
                    ((void (*)(id, SEL, id))objc_msgSend)(carPlay, setter, connection);
                    log(@"E6 预言机 · 已自建 NSXPCConnection 并 setXpcConnection:（invalidation/interruption 已监听）");
                } else {
                    log(@"E6 预言机 · setXpcConnection: 不存在，连接随本函数结束释放");
                }
            } else {
                log(@"E6 预言机 · 自建连接失败（初始化器运行时不存在或返回 nil）");
            }
        }
        // (d) 只读预言机三连：签名先打证据，参数类型按编码自适应（NSString/整型），
        // reply 按指针两参纪律（0x0/0x1 即 BOOL，堆指针打类名）。
        NSString *serialHex = CWCertSerialHexFromBundledLeaf();
        log([NSString stringWithFormat:@"E6 预言机 · 随包 leaf.cer 证书序列号 = %@", serialHex ?: @"（取不到，无法调预言机）"]);
        if (!serialHex.length) return;
        if (!usableConnection) {
            log(@"E6 预言机 · 无可用 XPC 连接，跳过三个预言机调用（避免对 nil 连接发请求）");
            return;
        }
        NSArray<NSString *> *oracleSelectors = @[
            @"isCarPlayPairedWithCertSerial:withReply:",
            @"isWirelessCarPlayAllowedForCertSerial:withReply:",
            @"carPlayAppLinksStateForCertSerial:withReply:",
        ];
        for (NSString *selectorName in oracleSelectors) {
            SEL sel = NSSelectorFromString(selectorName);
            if (![carPlay respondsToSelector:sel]) {
                log([NSString stringWithFormat:@"E6 预言机 · %@：实例不响应，跳过", selectorName]);
                continue;
            }
            // instanceMethodSignatureForSelector: 是 NSObject 的类方法：发实例上必抛
            // unrecognized selector（build 34 两次复现）。必须发到类对象上。
            NSMethodSignature *signature = [carPlayClass instanceMethodSignatureForSelector:sel];
            if (!signature || signature.numberOfArguments < 4) {
                log([NSString stringWithFormat:@"E6 预言机 · %@：签名不可用（参数 %lu）",
                    selectorName, (unsigned long)(signature ? signature.numberOfArguments : 0)]);
                continue;
            }
            NSMutableString *types = [NSMutableString string];
            for (NSUInteger i = 0; i < signature.numberOfArguments; i++)
                [types appendFormat:@"%@ ", [NSString stringWithUTF8String:[signature getArgumentTypeAtIndex:i]] ?: @"?"];
            log([NSString stringWithFormat:@"E6 预言机 · %@ 编码：[%@]返回 %@",
                selectorName, types, [NSString stringWithUTF8String:signature.methodReturnType ?: "?"]]);
            NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
            invocation.target = carPlay;
            invocation.selector = sel;
            const char *argumentType = [signature getArgumentTypeAtIndex:2];
            BOOL argumentSet = NO;
            if (argumentType && argumentType[0] == '@') {
                id serialArgument = serialHex;
                [invocation setArgument:&serialArgument atIndex:2];
                argumentSet = YES;
            } else if (argumentType && (argumentType[0] == 'q' || argumentType[0] == 'Q')) {
                unsigned long long serialValue = strtoull(serialHex.UTF8String, NULL, 16);
                [invocation setArgument:&serialValue atIndex:2];
                argumentSet = YES;
                log([NSString stringWithFormat:@"E6 预言机 · %@ 参数是整型，序列号按 16 进制传 %llu", selectorName, serialValue]);
            } else if (argumentType && (argumentType[0] == 'i' || argumentType[0] == 'I'
                || argumentType[0] == 'l' || argumentType[0] == 'L') && argumentType[1] == 0) {
                unsigned int serialValue = (unsigned int)strtoul(serialHex.UTF8String, NULL, 16);
                [invocation setArgument:&serialValue atIndex:2];
                argumentSet = YES;
                log([NSString stringWithFormat:@"E6 预言机 · %@ 参数是 32 位整型，序列号按 16 进制传 %u", selectorName, serialValue]);
            }
            if (!argumentSet) {
                log([NSString stringWithFormat:@"E6 预言机 · %@ 参数类型 %@ 不支持，跳过", selectorName,
                    argumentType ? @(argumentType) : @"?"]);
                continue;
            }
            // 回复块参数必须是 void*：预言机按标量回调（build 37 日志 121806 的崩溃
            // = 守护进程用原始值 6 调块，ARC 在块退出时 objc_release(0x6) → SIGSEGV
            // 在 XPC 连接队列线程）。id 参数隐含 __strong + 退出释放，void* 无任何
            // ARC 语义；描述前 CWDescribeReplyArg 自己有闸门。
            void (^reply)(void *, void *) = ^(void *first, void *second) {
                CWCrashBreadcrumb("CarKit·E6回复块");
                log([NSString stringWithFormat:@"E6 预言机回复 · %@：第1参 %@，第2参 %@",
                    selectorName,
                    CWDescribeReplyArg(first), CWDescribeReplyArg(second)]);
            };
            [invocation setArgument:&reply atIndex:3];
            [invocation retainArguments];
            @try {
                [invocation invoke];
                log([NSString stringWithFormat:@"E6 预言机 · %@ 已发出（回复异步到达）", selectorName]);
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"E6 预言机 · %@ 异常 %@：%@", selectorName, exception.name, exception.reason]);
            }
        }
        // (e) E6 差分：三个 oracle 全回“第1参 nil，第2参 数值 6”，但序列号一直是
        // NSString——CRVehicle.certificateSerialNumber 是 NSData，格式错了也可能
        // 回同一个错码。差分三连（NSData 原始 16 字节 / 全零串 / 空串）：回复变化
        // =6 的含义可破译；全不变=6 是“未配对”一类的通用状态码。
        SEL pairedSel = NSSelectorFromString(@"isCarPlayPairedWithCertSerial:withReply:");
        if ([carPlay respondsToSelector:pairedSel]) {
            NSMethodSignature *pairedSignature = [carPlayClass instanceMethodSignatureForSelector:pairedSel];
            const char *pairedArgumentType = pairedSignature ? [pairedSignature getArgumentTypeAtIndex:2] : NULL;
            if (pairedSignature && pairedSignature.numberOfArguments >= 4 && pairedArgumentType && pairedArgumentType[0] == '@') {
                NSMutableData *serialData = [NSMutableData dataWithCapacity:serialHex.length / 2];
                for (NSUInteger i = 0; i + 1 < serialHex.length; i += 2) {
                    unsigned byte = (unsigned)strtoul([serialHex substringWithRange:NSMakeRange(i, 2)].UTF8String, NULL, 16);
                    [serialData appendBytes:&byte length:1];
                }
                NSArray *variants = @[
                    @[@"NSData 原始 16 字节", (id)serialData],
                    @[@"全零串", (id)@"00000000000000000000000000000000"],
                    @[@"空串", (id)@""],
                ];
                for (NSArray *variant in variants) {
                    id argument = variant[1];
                    void (^reply)(void *, void *) = ^(void *first, void *second) {
                        CWCrashBreadcrumb("CarKit·E6差分回复块");
                        log([NSString stringWithFormat:@"E6 差分回复 · 序列号=%@：第1参 %@，第2参 %@",
                            variant[0], CWDescribeReplyArg(first), CWDescribeReplyArg(second)]);
                    };
                    NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:pairedSignature];
                    invocation.target = carPlay;
                    invocation.selector = pairedSel;
                    [invocation setArgument:&argument atIndex:2];
                    [invocation setArgument:&reply atIndex:3];
                    [invocation retainArguments];
                    @try {
                        [invocation invoke];
                        log([NSString stringWithFormat:@"E6 差分 · 序列号=%@ 已发出", variant[0]]);
                    } @catch (NSException *exception) {
                        log([NSString stringWithFormat:@"E6 差分 · 序列号=%@ 异常 %@", variant[0], exception.name]);
                    }
                }
            }
        }
        // carPlayStartSessionForConnectionID:properties: 的直呼在 E16
        // （attemptDirectCarPlaySessionStart:，+30 秒块里与 E10/E11 同窗执行）。
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"E6 预言机 · 异常 %@：%@", exception.name, exception.reason]);
    }
}
// ---- E10/E11：两条活 CoreAccessories XPC 连接的协议表面 ----
// build 34 日志的两条硬证据：sharedClient 的 serverConnection 真连上了 accessoryd
// （pid 12136，com.apple.accessories.transport-server——我们全部 iAP2 字节都走它，
// 对端还回 ACK/0x4300，是唯一确认在听我们说话的守护进程通道）；ACCCarPlay 实例
// 自带 xpcConnection（com.apple.coreaccessories.ACCCarPlayService）。两条连接的
// remoteObjectInterface→protocol 就是两个守护进程暴露的完整 service_* 入口清单
// ——accessoryd 吃下 0x4301 不翻印，但它的协议里可能就有直达的会话入口。
static void CWDumpLiveXPCProtocol(id connection, NSString *label, void (^log)(NSString *)) {
    if (!connection) { log([NSString stringWithFormat:@"%@ · 连接为 nil", label]); return; }
    @try {
        SEL interfaceSel = NSSelectorFromString(@"remoteObjectInterface");
        if (![connection respondsToSelector:interfaceSel]) {
            log([NSString stringWithFormat:@"%@ · 无 remoteObjectInterface（类 %@）", label, NSStringFromClass([connection class])]);
            return;
        }
        __unsafe_unretained id remoteInterface = ((id (*)(id, SEL))objc_msgSend)(connection, interfaceSel);
        SEL protocolSel = NSSelectorFromString(@"protocol");
        if (!CWIsPlausibleObject((__bridge void *)remoteInterface)
            || ![remoteInterface respondsToSelector:protocolSel]) {
            log([NSString stringWithFormat:@"%@ · 接口对象缺失或为裸值（%@）", label, CWPointerDescribe(remoteInterface)]);
            return;
        }
        Protocol *proto = ((Protocol *(*)(id, SEL))objc_msgSend)(remoteInterface, protocolSel);
        if (!proto) {
            log([NSString stringWithFormat:@"%@ · 协议为 nil，尝试 serviceName", label]);
            return;
        }
        log([NSString stringWithFormat:@"%@ · 协议 %@：全部方法如下", label, NSStringFromProtocol(proto)]);
        for (NSInteger pass = 0; pass < 2; pass++) {
            BOOL isRequired = (pass == 0);
            unsigned int count = 0;
            struct objc_method_description *list =
                protocol_copyMethodDescriptionList(proto, isRequired, YES, &count);
            if (list) {
                for (unsigned int i = 0; i < count; i++) {
                    log([NSString stringWithFormat:@"%@ · %@ 方法：%@ 类型 %@",
                        label, isRequired ? @"必须" : @"可选",
                        NSStringFromSelector(list[i].name),
                        list[i].types ? @(list[i].types) : @"?"]);
                }
                free(list);
            }
        }
        // 协议之外再看协议里引用不到的：connection 上的 remoteObjectProxy 不可碰
        // （会发消息），但 serviceName 是本地属性，读它=注册名证据。
        SEL nameSel = NSSelectorFromString(@"serviceName");
        if ([connection respondsToSelector:nameSel]) {
            __unsafe_unretained id name = ((id (*)(id, SEL))objc_msgSend)(connection, nameSel);
            log([NSString stringWithFormat:@"%@ · serviceName = %@", label, CWDescribeValue(name)]);
        }
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"%@ · 协议转储异常 %@：%@", label, exception.name, exception.reason]);
    }
}
+ (void)logCoreAccessoriesXPCInterfaces:(void (^)(NSString *))log {
    if (!log) return;
    CWCrashBreadcrumb("CarKit·E10活连接协议");
    @try {
        [[NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/CoreAccessories.framework"] load];
        // E10：sharedClient.serverConnection → accessoryd（transport-server）。
        Class clientClass = ACCClientClass();
        if (!clientClass || ![clientClass respondsToSelector:NSSelectorFromString(@"sharedClient")]) {
            log(@"E10 活连接协议 · CoreAccessories 客户端类缺失");
        } else {
            __unsafe_unretained id client = ((id (*)(id, SEL))objc_msgSend)(clientClass, NSSelectorFromString(@"sharedClient"));
            __unsafe_unretained id connection = [client respondsToSelector:NSSelectorFromString(@"serverConnection")]
                ? ((id (*)(id, SEL))objc_msgSend)(client, NSSelectorFromString(@"serverConnection")) : nil;
            log([NSString stringWithFormat:@"E10 活连接协议 · serverConnection = %@", CWPointerDescribe(connection)]);
            // getter 可能交付裸值（0x130 一族）：不过闸门不向它发消息。
            if (CWIsPlausibleObject((__bridge void *)connection))
                CWDumpLiveXPCProtocol(connection, @"E10 transport-server（accessoryd）", log);
            else if (connection)
                log(@"E10 活连接协议 · serverConnection 是裸值，跳过协议 dump");
        }
        // E11：ACCCarPlay 实例自带的 xpcConnection → ACCCarPlayService。
        Class carPlayClass = NSClassFromString(@"ACCCarPlay");
        if (!carPlayClass) {
            log(@"E11 活连接协议 · ACCCarPlay 类缺失");
        } else {
            id carPlay = nil;
            SEL privateInit = NSSelectorFromString(@"_init");
            if ([carPlayClass instancesRespondToSelector:privateInit])
                carPlay = ((id (*)(id, SEL))objc_msgSend)((id)[carPlayClass alloc], privateInit);
            else
                carPlay = [[carPlayClass alloc] init];
            if (!carPlay) { log(@"E11 活连接协议 · ACCCarPlay 实例化失败"); return; }
            // 异步回复在途期间实例必须活着，否则连接跟着失效（build 34 教训）。
            NSMutableArray *liveObjects = [NSMutableArray array];
            [CWCarKitSessionKeepAlive() addObject:liveObjects];
            [liveObjects addObject:carPlay];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(45 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ [liveObjects removeAllObjects]; });
            __unsafe_unretained id connection = [carPlay respondsToSelector:NSSelectorFromString(@"xpcConnection")]
                ? ((id (*)(id, SEL))objc_msgSend)(carPlay, NSSelectorFromString(@"xpcConnection")) : nil;
            log([NSString stringWithFormat:@"E11 活连接协议 · ACCCarPlay xpcConnection = %@", CWPointerDescribe(connection)]);
            if (CWIsPlausibleObject((__bridge void *)connection))
                CWDumpLiveXPCProtocol(connection, @"E11 ACCCarPlayService", log);
            else if (connection)
                log(@"E11 活连接协议 · xpcConnection 是裸值，跳过协议 dump");
            // 顺手补 ACCCarPlay 的完整方法清单：除三个只读 oracle 外还有哪些入口
            // （carPlayStartSessionForConnectionID:properties: 之类写动作就在这里）。
            unsigned int methodCount = 0;
            Method *methodList = class_copyMethodList(carPlayClass, &methodCount);
            NSMutableArray *selectors = [NSMutableArray array];
            for (unsigned int i = 0; methodList && i < methodCount && i < 60; i++)
                [selectors addObject:NSStringFromSelector(method_getName(methodList[i]))];
            if (methodList) free(methodList);
            log([NSString stringWithFormat:@"E11 活连接协议 · ACCCarPlay 方法 %lu 个：%@",
                (unsigned long)selectors.count, [selectors componentsJoinedByString:@" "]]);
        }
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"E10/E11 活连接协议 · 异常 %@：%@", exception.name, exception.reason]);
    }
}
// ---- E16/E20：直呼会话入口 + transport-server 安全读回 ----
// E11 协议清单里唯一没试过的写动作是 carPlayStartSessionForConnectionID:properties:
// （v36@0:8I16@20@?28——ConnectionID 是 uint32，不是 UUID 字符串）。E6 预言机已证
// ACCCarPlayService 的 XPC 通道活着并会回复，那就直接问它要会话，绕过 accessoryd
// 不翻译 0x4301 的死路。E20 同理：identifier/accessoryInfo/propertiesFor* 走
// transport-server 的协议回复块形式——回复是 XPC 反序列化后的真对象，不会像客户端
// getter 那样把裸值塞进主线程自动释放池（那是 build 37/39/40 四次同签名崩溃的
// 根因，build 41 已把热路径读回删干净）。
static id CWE20IdentifierResult = nil; // E20 的 identifier 回复落点，E16 二轮取用。
- (void)attemptDirectCarPlaySessionStart:(void (^)(NSString *))log {
    if (!log) return;
    CWCrashBreadcrumb("CarKit·E16直呼");
    @try {
        [[NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/CoreAccessories.framework"] load];
        // E20：accessoryd 视角里的我们（它到底记了我们什么）。
        Class clientClass = ACCClientClass();
        if (!clientClass || ![clientClass respondsToSelector:NSSelectorFromString(@"sharedClient")]) {
            log(@"E20 安全读回 · ACCTransportClient 不可用");
        } else {
            __unsafe_unretained id client = ((id (*)(id, SEL))objc_msgSend)(clientClass, NSSelectorFromString(@"sharedClient"));
            __unsafe_unretained id serverConnection = [client respondsToSelector:NSSelectorFromString(@"serverConnection")]
                ? ((id (*)(id, SEL))objc_msgSend)(client, NSSelectorFromString(@"serverConnection")) : nil;
            log([NSString stringWithFormat:@"E20 安全读回 · serverConnection = %@", CWPointerDescribe(serverConnection)]);
            if (CWIsPlausibleObject((__bridge void *)serverConnection)) {
                SEL interfaceSel = NSSelectorFromString(@"remoteObjectInterface");
                __unsafe_unretained id remoteInterface = [serverConnection respondsToSelector:interfaceSel]
                    ? ((id (*)(id, SEL))objc_msgSend)(serverConnection, interfaceSel) : nil;
                Protocol *serverProtocol = (CWIsPlausibleObject((__bridge void *)remoteInterface)
                    && [remoteInterface respondsToSelector:NSSelectorFromString(@"protocol")])
                    ? ((Protocol *(*)(id, SEL))objc_msgSend)(remoteInterface, NSSelectorFromString(@"protocol")) : NULL;
                SEL proxySel = NSSelectorFromString(@"remoteObjectProxyWithErrorHandler:");
                if (!serverProtocol) {
                    log(@"E20 安全读回 · 协议不可读，跳过 proxy 调用");
                } else if (![serverConnection respondsToSelector:proxySel]) {
                    log(@"E20 安全读回 · 无 remoteObjectProxyWithErrorHandler:，跳过");
                } else {
                    id proxy = ((id (*)(id, SEL, id))objc_msgSend)(serverConnection, proxySel, ^(void *error) {
                        CWCrashBreadcrumb("CarKit·E20错误回调");
                        log([NSString stringWithFormat:@"E20 安全读回 · XPC 错误 %@", CWDescribeReplyArg(error)]);
                    });
                    if (!CWIsPlausibleObject((__bridge void *)proxy)) {
                        log(@"E20 安全读回 · proxy 是裸值，跳过");
                    } else {
                        for (NSArray *call in @[
                            @[@"identifierForConnectionWithUUID:withReply:", @"连接 identifier"],
                            @[@"accessoryInfoForConnectionWithUUID:withReply:", @"连接 accessoryInfo"],
                            @[@"propertiesForConnectionWithUUID:withReply:", @"连接 properties"],
                            @[@"isConnectionAuthenticatedForUUID:withReply:", @"连接是否已认证"],
                            @[@"accessoryInfoForEndpointWithUUID:withReply:", @"端点 accessoryInfo"],
                            @[@"propertiesForEndpointWithUUID:withReply:", @"端点 properties"],
                        ]) {
                            NSString *selectorName = call[0];
                            NSString *label = call[1];
                            NSString *uuid = [selectorName containsString:@"Endpoint"] ? self.endpoint : self.connection;
                            if (![uuid isKindOfClass:NSString.class] || !uuid.length) {
                                log([NSString stringWithFormat:@"E20 安全读回 · %@：%@ UUID 缺失（会话已收尾？），跳过", label, [selectorName containsString:@"Endpoint"] ? @"端点" : @"连接"]);
                                continue;
                            }
                            SEL sel = NSSelectorFromString(selectorName);
                            struct objc_method_description desc = protocol_getMethodDescription(serverProtocol, sel, YES, YES);
                            if (!desc.types) desc = protocol_getMethodDescription(serverProtocol, sel, NO, YES);
                            if (!desc.types) { log([NSString stringWithFormat:@"E20 安全读回 · %@：协议里没有", label]); continue; }
                            NSMethodSignature *signature = [NSMethodSignature signatureWithObjCTypes:desc.types];
                            if (!signature || signature.numberOfArguments < 4) { log([NSString stringWithFormat:@"E20 安全读回 · %@：签名不可用", label]); continue; }
                            void (^reply)(void *, void *) = ^(void *first, void *second) {
                                CWCrashBreadcrumb("CarKit·E20回复块");
                                // identifier 回复是 E16 连接号的最大候选来源，存下来给 4 秒后的二轮用。
                                if ([selectorName isEqualToString:@"identifierForConnectionWithUUID:withReply:"] && first)
                                    CWE20IdentifierResult = CWIsPlausibleObject(first)
                                        ? ((__bridge id)first) : [NSNumber numberWithUnsignedLong:(uintptr_t)first];
                                log([NSString stringWithFormat:@"E20 安全读回回复 · %@（%@）：第1参 %@，第2参 %@",
                                    label, uuid, CWDescribeReplyArg(first), CWDescribeReplyArg(second)]);
                            };
                            NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
                            invocation.target = proxy;
                            invocation.selector = sel;
                            [invocation setArgument:&uuid atIndex:2];
                            [invocation setArgument:&reply atIndex:3];
                            [invocation retainArguments];
                            @try {
                                [invocation invoke];
                                log([NSString stringWithFormat:@"E20 安全读回 · %@（%@）已发出", label, uuid]);
                            } @catch (NSException *exception) {
                                log([NSString stringWithFormat:@"E20 安全读回 · %@ 异常 %@", label, exception.name]);
                            }
                        }
                    }
                }
            } else if (serverConnection) {
                log(@"E20 安全读回 · serverConnection 是裸值，跳过");
            }
        }
        // E16：ACCCarPlay 实例直呼会话入口。withReply: 变体优先（有回复才有证据），
        // 实例若只实现两参版就退回两参版。ConnectionID 先扫 0–3，4 秒后二轮用
        // E20 存下的 identifier 再试一次。
        Class carPlayClass = NSClassFromString(@"ACCCarPlay");
        if (!carPlayClass) { log(@"E16 直呼 · ACCCarPlay 类缺失"); return; }
        id carPlay = nil;
        SEL privateInit = NSSelectorFromString(@"_init");
        if ([carPlayClass instancesRespondToSelector:privateInit])
            carPlay = ((id (*)(id, SEL))objc_msgSend)((id)[carPlayClass alloc], privateInit);
        else
            carPlay = [[carPlayClass alloc] init];
        if (!carPlay) { log(@"E16 直呼 · ACCCarPlay 实例化失败"); return; }
        NSMutableArray *live = [NSMutableArray array];
        [CWCarKitSessionKeepAlive() addObject:live];
        [live addObject:carPlay];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ [live removeAllObjects]; });
        NSString *withReplyName = @"carPlayStartSessionForConnectionID:properties:withReply:";
        NSString *plainName = @"carPlayStartSessionForConnectionID:properties:";
        NSString *useName = [carPlay respondsToSelector:NSSelectorFromString(withReplyName)] ? withReplyName : plainName;
        NSMethodSignature *signature = [carPlayClass instanceMethodSignatureForSelector:NSSelectorFromString(useName)];
        if (!signature || signature.numberOfArguments < 4) { log(@"E16 直呼 · 签名不可用"); return; }
        BOOL hasReplyBlock = signature.numberOfArguments >= 5;
        // ConnectionID 槽位按真实类型填：协议说 I16（uint32），实例实现万一用 q/Q（64 位）
        // 时 setArgument 4 字节会越界读栈——E6 oracle 同款自适应。
        const char *idType = [signature getArgumentTypeAtIndex:2];
        BOOL idIs64 = idType && (idType[0] == 'q' || idType[0] == 'Q');
        log([NSString stringWithFormat:@"E16 直呼 · 用 %@（参数 %lu 个%@，ID 槽类型 %s）", useName,
            (unsigned long)signature.numberOfArguments, hasReplyBlock ? @"，含回复块" : @"，无回复块", idType ?: "?"]);
        for (uint32_t candidate = 0; candidate <= 3; candidate++) {
            NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
            invocation.target = carPlay;
            invocation.selector = NSSelectorFromString(useName);
            uint32_t connectionID = candidate;
            uint64_t connectionID64 = candidate;
            if (idIs64) [invocation setArgument:&connectionID64 atIndex:2];
            else [invocation setArgument:&connectionID atIndex:2];
            NSDictionary *properties = @{}; // 第一问只探 ConnectionID 有效性，属性留空。
            [invocation setArgument:&properties atIndex:3];
            if (hasReplyBlock) {
                void (^reply)(void *, void *) = ^(void *first, void *second) {
                    CWCrashBreadcrumb("CarKit·E16回复块");
                    log([NSString stringWithFormat:@"E16 直呼回复 · ConnectionID=%u：第1参 %@，第2参 %@",
                        candidate, CWDescribeReplyArg(first), CWDescribeReplyArg(second)]);
                };
                [invocation setArgument:&reply atIndex:4];
            }
            [invocation retainArguments];
            @try {
                [invocation invoke];
                log([NSString stringWithFormat:@"E16 直呼 · ConnectionID=%u 已发出", candidate]);
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"E16 直呼 · ConnectionID=%u 异常 %@", candidate, exception.name]);
            }
        }
        // 二轮（+4 秒）：E20 的 identifier 到手后按它再呼一次，带属性字典。
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            uint32_t identifier = 0;
            BOOL haveIdentifier = NO;
            if ([CWE20IdentifierResult isKindOfClass:NSNumber.class]) {
                identifier = [(NSNumber *)CWE20IdentifierResult unsignedIntValue];
                haveIdentifier = identifier != 0;
                log([NSString stringWithFormat:@"E16 直呼二轮 · E20 identifier = 数值 %u", identifier]);
            } else if ([CWE20IdentifierResult isKindOfClass:NSString.class]) {
                NSString *text = (NSString *)CWE20IdentifierResult;
                identifier = (uint32_t)strtoul(text.UTF8String, NULL, 10);
                haveIdentifier = identifier != 0;
                log([NSString stringWithFormat:@"E16 直呼二轮 · E20 identifier = 字符串“%@”（按 10 进制转成 %u）", text, identifier]);
            } else {
                log(@"E16 直呼二轮 · E20 identifier 未回（或不可用），只补属性字典变体");
            }
            NSArray *candidates = haveIdentifier ? @[@(identifier), @0] : @[@0];
            for (NSNumber *candidateNumber in candidates) {
                uint32_t candidate = candidateNumber.unsignedIntValue;
                // 属性字典带上配对记录里已有的字段（name/bluetoothAddress/carplayWiFiUUID），
                // 值取自 com.apple.carplay.plist 已存档的同一条记录。
                NSDictionary *properties = @{
                    @"name": @"CarWithin",
                    @"bluetoothAddress": @"AA:58:FA:98:4F:61",
                    @"carplayWiFiUUID": @"C27A1FCF-8E2B-46D8-9680-EABB902CF37A",
                };
                NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
                invocation.target = carPlay;
                invocation.selector = NSSelectorFromString(useName);
                uint32_t connectionID = candidate;
                uint64_t connectionID64 = candidate;
                if (idIs64) [invocation setArgument:&connectionID64 atIndex:2];
                else [invocation setArgument:&connectionID atIndex:2];
                [invocation setArgument:&properties atIndex:3];
                if (hasReplyBlock) {
                    void (^reply)(void *, void *) = ^(void *first, void *second) {
                        CWCrashBreadcrumb("CarKit·E16二轮回复块");
                        log([NSString stringWithFormat:@"E16 直呼二轮回复 · ConnectionID=%u（带属性字典）：第1参 %@，第2参 %@",
                            candidate, CWDescribeReplyArg(first), CWDescribeReplyArg(second)]);
                    };
                    [invocation setArgument:&reply atIndex:4];
                }
                [invocation retainArguments];
                @try {
                    [invocation invoke];
                    log([NSString stringWithFormat:@"E16 直呼二轮 · ConnectionID=%u（带属性字典）已发出", candidate]);
                } @catch (NSException *exception) {
                    log([NSString stringWithFormat:@"E16 直呼二轮 · ConnectionID=%u 异常 %@", candidate, exception.name]);
                }
            }
        });
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"E16/E20 直呼 · 异常 %@：%@", exception.name, exception.reason]);
    }
}
// ---- E9：参考 PoC 的 entitlements 对比 ----
// com.hanlinzhou.SameDeviceCarPlayPoC 在本机做成过同机 CarPlay（keychain 里留着
// 它的 identity）。找到它的 .app 读签名权利，差集就是候选准入钥匙（本进程 com.apple
// .carplay keychain 组报 -34018，PoC 若持有相关权利即是直接线索）。
+ (void)logReferencePoCEntitlements:(void (^)(NSString *))log {
    if (!log) return;
    CWCrashBreadcrumb("CarKit·参考PoC权利");
    @try {
        NSFileManager *manager = [NSFileManager defaultManager];
        NSString *root = @"/var/containers/Bundle/Application";
        NSString *appPath = nil;
        // 第一轮按目录名匹配（.app 目录名通常等于 bundle 名）。
        for (NSString *group in [manager contentsOfDirectoryAtPath:root error:NULL] ?: @[]) {
            NSString *groupPath = [root stringByAppendingPathComponent:group];
            for (NSString *entry in [manager contentsOfDirectoryAtPath:groupPath error:NULL] ?: @[]) {
                if (![entry hasSuffix:@".app"]) continue;
                if ([entry.lowercaseString containsString:@"samedevicecarplaypoc"]) {
                    appPath = [groupPath stringByAppendingPathComponent:entry];
                    break;
                }
            }
            if (appPath) break;
        }
        // 第二轮读 Info.plist 按 bundle ID 匹配（目录名不标准时）。
        if (!appPath) {
            for (NSString *group in [manager contentsOfDirectoryAtPath:root error:NULL] ?: @[]) {
                NSString *groupPath = [root stringByAppendingPathComponent:group];
                for (NSString *entry in [manager contentsOfDirectoryAtPath:groupPath error:NULL] ?: @[]) {
                    if (![entry hasSuffix:@".app"]) continue;
                    NSString *candidate = [groupPath stringByAppendingPathComponent:entry];
                    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                        [candidate stringByAppendingPathComponent:@"Info.plist"]];
                    NSString *bundleID = info[@"CFBundleIdentifier"];
                    if (bundleID && [bundleID.lowercaseString containsString:@"samedevicecarplaypoc"]) {
                        appPath = candidate;
                        break;
                    }
                }
                if (appPath) break;
            }
        }
        if (!appPath) { log(@"参考 PoC · /var/containers/Bundle/Application 下没找到 SameDeviceCarPlayPoC 的 .app"); return; }
        log([NSString stringWithFormat:@"参考 PoC · 找到 App 包 %@", appPath]);
        void *security = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
        typedef OSStatus (*CWStaticCodeCreateFn)(CFURLRef, uint32_t, void **);
        typedef OSStatus (*CWSigningInfoFn)(void *, uint32_t, CFDictionaryRef *);
        CWStaticCodeCreateFn create = security ? (CWStaticCodeCreateFn)dlsym(security, "SecStaticCodeCreateWithPath") : NULL;
        CWSigningInfoFn copyInfo = security ? (CWSigningInfoFn)dlsym(security, "SecCodeCopySigningInformation") : NULL;
        if (!create || !copyInfo) { log(@"参考 PoC · SecCode 符号不可用"); return; }
        void *code = NULL;
        OSStatus status = create((__bridge CFURLRef)[NSURL fileURLWithPath:appPath], 0, &code);
        if (status != 0 || !code) { log([NSString stringWithFormat:@"参考 PoC · SecStaticCode 失败 %d", (int)status]); return; }
        CFDictionaryRef info = NULL;
        status = copyInfo(code, 2 /* kSecCSSigningInformation */, &info);
        if (status != 0 || !info) {
            log([NSString stringWithFormat:@"参考 PoC · 签名信息失败 %d", (int)status]);
            CFRelease(code);
            return;
        }
        NSDictionary *dict = (__bridge_transfer NSDictionary *)info;
        NSMutableString *summary = [NSMutableString string];
        for (id key in dict) {
            id value = dict[key];
            if (![value isKindOfClass:NSDictionary.class]) continue;
            NSArray *innerKeys = [(NSDictionary *)value allKeys];
            NSMutableString *joined = [NSMutableString string];
            for (id inner in innerKeys) {
                if (joined.length > 0) [joined appendString:@" "];
                [joined appendFormat:@"%@", inner];
                if (joined.length > 600) break;
            }
            [summary appendFormat:@"%@@[%@] ", key, joined];
        }
        log([NSString stringWithFormat:@"参考 PoC · 签名信息：%@",
            summary.length > 0 ? summary : @"（无 entitlements 字典——可能是无 entitlement 签名）"]);
        CFRelease(code);
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"参考 PoC · 异常 %@：%@", exception.name, exception.reason]);
    }
}
+ (void)attemptCarKitSessionRequestWithDisplayName:(NSString *)displayName
                                          deviceID:(NSString *)deviceID
                                              port:(NSUInteger)port
                                               log:(void (^)(NSString *))log {
    if (!log) return;
    CWCrashBreadcrumb("CarKit·实验入口");
    @try {
        void *handle = dlopen("/System/Library/PrivateFrameworks/CarKit.framework/CarKit", RTLD_LAZY);
        if (!handle) {
            const char *reason = dlerror();
            log([NSString stringWithFormat:@"CarKit 会话请求 · CarKit dlopen 失败（%s）", reason ? reason : "?"]);
            return;
        }
        Class hostClass = NSClassFromString(@"CARSessionRequestHost");
        Class clientClass = NSClassFromString(@"CARSessionRequestClient");
        if (!hostClass || !clientClass) {
            log([NSString stringWithFormat:@"CarKit 会话请求 · 类缺失（host=%@ client=%@）",
                hostClass ? @"在" : @"缺", clientClass ? @"在" : @"缺"]);
            return;
        }
        // 调用前先打签名：参数个数/类型是证据，失败也是证据。
        SEL startSel = NSSelectorFromString(@"startSessionWithHost:completion:");
        NSMethodSignature *sig = [clientClass instanceMethodSignatureForSelector:startSel];
        if (sig) {
            NSMutableString *types = [NSMutableString string];
            for (NSUInteger index = 0; index < sig.numberOfArguments; index++)
                [types appendFormat:@"%@ ", [NSString stringWithUTF8String:[sig getArgumentTypeAtIndex:index] ?: "?"]];
            log([NSString stringWithFormat:@"CarKit 会话请求 · startSessionWithHost:completion: 签名：参数 %lu 个（%@）返回 %@",
                (unsigned long)sig.numberOfArguments, types,
                [NSString stringWithUTF8String:sig.methodReturnType ?: "?"]]);
        } else {
            log(@"CarKit 会话请求 · startSessionWithHost:completion: 签名取不到，不调用");
            return;
        }
        if (sig.numberOfArguments < 4) {
            log([NSString stringWithFormat:@"CarKit 会话请求 · 签名参数数 %lu 不足 4，拒绝调用",
                (unsigned long)sig.numberOfArguments]);
            return;
        }
        // 完整方法+属性表面：属性 attributes 里的类型编码是“该传什么”的唯一直接证据。
        for (NSString *className in @[@"CARSessionRequestClient", @"CARSessionRequestHost",
                                      @"CARSessionRequestAgent", @"CARSessionStatus"]) {
            Class cls = NSClassFromString(className);
            if (!cls) continue;
            NSString *surface = CWClassSurface(cls);
            if (surface.length > 900) surface = [[surface substringToIndex:900] stringByAppendingString:@"…"];
            log([NSString stringWithFormat:@"CarKit 接口表面 · %@：%@", className, surface]);
        }
        // ---- build 32 实验矩阵 ----
        // build 31 复核的三条教训：(a) 变体 4 的新连接没装监听，中断事件根本看不见；
        // (b) 直连调用打在 +24s 已失效的连接上，4099 纯时序问题；(c) publicKey 是
        // T@"NSString" 而我们塞 NSData，四次门铃全带错误类型。
        // 这轮：E0 对照（只连不发）→ E1 hex 公钥 → E2 +模拟器 → E3 系统真标识+真实
        // sourceVersion → E4 直连守护进程（活连接上）→ E5 直连广告入口（带 reply）。
        // 每次实验全新 client+host+连接+监听，互不污染；每个实验后 2 秒采 carkitd pid，
        // pid 变 = 崩溃重启，pid 不变 = 主动拒绝——这是“崩 vs 拒”的一锤定音证据。
        // build 34 定案补丁：块局部 client 在块结束即被释放，六个实验的连接全部死在
        // 创建同毫秒（E0 没按铃也死）＝自拆，不是拒绝。本轮全部对象进会话级
        // keep-alive 活到 +45 秒，拆除时打标记与真拒绝区分。
        atomic_store(&CWCarKitCallbackSeen, false);
        __block NSInteger pressCount = 0;
        __block BOOL keepAliveTeardown = NO;
        NSMutableDictionary<NSString *, NSNumber *> *connectionEventCounts = [NSMutableDictionary dictionary];
        NSMutableArray *sessionObjects = [NSMutableArray array];
        [CWCarKitSessionKeepAlive() addObject:sessionObjects];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(45 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            keepAliveTeardown = YES;
            [sessionObjects removeAllObjects];
            log(@"CarKit 实验 · keep-alive 拆除（此后同标签的失效=拆卸，非 carkitd 拒绝）");
        });

        // 公钥 hex 字符串（E1 起所有实验用正确类型）。
        NSString *publicKeyHex = CWPublicKeyHexFromBundledLeaf();
        log([NSString stringWithFormat:@"CarKit 会话请求 · 公钥 hex %lu 字符（publicKey 属性类型 NSString，与 Bonjour pk= 同格式）",
            (unsigned long)publicKeyHex.length]);

        // carkitd pid 采样：轻量直接走 proc_listpids，不动 AppLog 之外的任何状态。
        void (^checkCarkitdPID)(NSString *) = ^(NSString *label) {
            int capacity = 2048;
            pid_t *pids = calloc((size_t)capacity, sizeof(pid_t));
            if (!pids) return;
            int bytes = proc_listpids(CWPROC_ALL_PIDS, 0, pids, capacity * (int)sizeof(pid_t));
            int count = bytes / (int)sizeof(pid_t);
            NSMutableArray *found = [NSMutableArray array];
            for (int i = 0; i < count; i++) {
                if (pids[i] <= 0) continue;
                char name[64] = {0};
                proc_name(pids[i], name, (uint32_t)sizeof(name));
                if (name[0] && strstr(name, "carkitd")) {
                    [found addObject:@(pids[i])];
                } else if (name[0] && strstr(name, "accessoryd")) {
                    [found addObject:[NSString stringWithFormat:@"accessoryd=%d", pids[i]]];
                }
            }
            free(pids);
            log([NSString stringWithFormat:@"CarKit carkitd pid · %@：%@（与门铃前的 pid 比对，变了=崩溃重启，没变=主动拒绝）",
                label, found.count ? [found componentsJoinedByString:@"，"] : @"carkitd 不在进程表"]);
        };
        checkCarkitdPID(@"实验前基线");

        // 统一的连接监听安装：每次实验的连接都装，堵上变体 4 的观察盲区。
        void (^installConnectionWatchers)(id, NSString *) = ^(id connection, NSString *label) {
            if (![connection isKindOfClass:NSXPCConnection.class]) {
                log([NSString stringWithFormat:@"CarKit 连接事件 · %@：连接不是 NSXPCConnection（%@），装不了监听", label, NSStringFromClass([connection class])]);
                return;
            }
            NSXPCConnection *xpc = connection;
            @try {
                // invalidation/interruption 在连接的内部队列回调（非主队列）；
                // 计数字典和 keepAliveTeardown 都只在主队列碰，回调体整体跳主队列。
                xpc.invalidationHandler = ^{
                    dispatch_async(dispatch_get_main_queue(), ^{
                        connectionEventCounts[label] = @((connectionEventCounts[label] ?: @0).integerValue + 1);
                        log([NSString stringWithFormat:@"CarKit 连接事件 · %@：连接已失效%@",
                            label, keepAliveTeardown ? @"（keep-alive 拆卸）" : @"（keep-alive 存活期内失效＝对端主动关——真事件）"]);
                    });
                };
                xpc.interruptionHandler = ^{
                    dispatch_async(dispatch_get_main_queue(), ^{
                        connectionEventCounts[label] = @((connectionEventCounts[label] ?: @0).integerValue + 1);
                        log([NSString stringWithFormat:@"CarKit 连接事件 · %@：连接中断（对端崩溃？XPC 重连中？）", label]);
                    });
                };
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"CarKit 连接事件 · %@：装监听异常 %@", label, exception.name]);
            }
        };

        // 回调块按“指针两参”声明：先分类再读（CWDescribeReplyArg 内置闸门），绝不
        // 直接向可能是指针值的参数发消息。0x0/0x1 一眼可辨 BOOL；NSError 解
        // domain/code。必须先于 runExperiment 声明（C 块没有前向引用）。
        // 参数用 void* 而非 id：id 参数会被 ARC 在块退出时 objc_release，守护进程
        // 按标量调块时就是释放裸值（build 37 日志 121806 的 E6 回复即此崩法）。
        void (^completion)(void *, void *) = ^(void *first, void *second) {
            atomic_store(&CWCarKitCallbackSeen, true);
            CWCrashBreadcrumb("CarKit·回调已到达");
            log([NSString stringWithFormat:@"CarKit 会话请求回调 · 第1参 %@，第2参 %@",
                CWDescribeReplyArg(first), CWDescribeReplyArg(second)]);
        };

        // 每次实验的标准流程：新建 client → 取连接 → 装监听 → 建 host → 按 hostRecipe
        // 填充 → 归档 dump → 按铃（或跳过）→ +2 秒查 pid。
        void (^runExperiment)(NSString *, NSDictionary<NSString *, id> *, BOOL) = ^(
            NSString *label, NSDictionary<NSString *, id> *recipe, BOOL press) {
            pressCount += 1;
            @try {
                CWCrashBreadcrumb([NSString stringWithFormat:@"CarKit·实验%@ 开始", label].UTF8String);
                id experimentClient = [[clientClass alloc] init];
                if (!experimentClient) { log([NSString stringWithFormat:@"CarKit 实验 %@ · client init nil", label]); return; }
                [sessionObjects addObject:experimentClient];
                __block id experimentConnection = nil;
                if ([experimentClient respondsToSelector:NSSelectorFromString(@"serviceConnection")]) {
                    experimentConnection = ((id (*)(id, SEL))objc_msgSend)(experimentClient, NSSelectorFromString(@"serviceConnection"));
                    if (experimentConnection) {
                        installConnectionWatchers(experimentConnection, label);
                        if (pressCount == 1) {
                            // 首次才打：XPC 对端接口侦察（协议名+6 个 service_* 方法，build 31 已拿到）。
                            log([NSString stringWithFormat:@"CarKit 实验 %@ · 连接 %@（serviceName 只在首次实验打，避免刷屏）", label, CWPointerDescribe(experimentConnection)]);
                        }
                    } else {
                        log([NSString stringWithFormat:@"CarKit 实验 %@ · serviceConnection 为 nil", label]);
                    }
                }
                id experimentHost = [[hostClass alloc] init];
                [sessionObjects addObject:experimentHost];
                NSMutableString *filled = [NSMutableString string];
                for (NSString *key in recipe.allKeys) {
                    if ([key isEqualToString:@"port"]) {
                        if (CWSetNumericProperty(experimentHost, @"setPort:", [(NSNumber *)recipe[key] unsignedLongLongValue])) [filled appendString:@"port "];
                    } else if ([key isEqualToString:@"wiredCarPlaySimulator"]) {
                        if (CWSetNumericProperty(experimentHost, @"setWiredCarPlaySimulator:", [(NSNumber *)recipe[key] unsignedLongLongValue])) [filled appendString:@"simulator "];
                    } else {
                        NSString *setter = [NSString stringWithFormat:@"set%@%@:", key.uppercaseString.length ? [key substringToIndex:1].uppercaseString : @"", [key substringFromIndex:1]];
                        setter = [NSString stringWithFormat:@"set%@:", [key substringToIndex:1].capitalizedString];
                        if (CWSetObjectProperty(experimentHost, setter, recipe[key])) [filled appendFormat:@"%@ ", key];
                    }
                }
                log([NSString stringWithFormat:@"CarKit 实验 %@ · host 填上 %@", label, filled]);
                CWDumpHostArchive(experimentHost, label, log);
                if (!press) {
                    // E0 对照组：连接建好、监听装好、host 不发。keep-alive 后连接活满
                    // 45 秒——它的死活完全由“不说话”决定：E0 也断＝资格拒绝（连不上就
                    // 拒）；E0 不断而 E1 断＝消息触发（对端看了内容才关）。
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                                   dispatch_get_main_queue(), ^{
                        checkCarkitdPID(label);
                        NSInteger events = (connectionEventCounts[label] ?: @0).integerValue;
                        log([NSString stringWithFormat:@"CarKit 实验 %@ · 对照完成（未按铃，2 秒内连接事件 %ld 次：0=纯连接活着；>0=没发消息也被断，资格拒绝）",
                            label, (long)events]);
                    });
                    return;
                }
                if (atomic_load(&CWCarKitCallbackSeen)) {
                    log([NSString stringWithFormat:@"CarKit 实验 %@ · 已有按门铃回调，跳过按铃（仍装了监听）", label]);
                    return;
                }
                CWCrashBreadcrumb([NSString stringWithFormat:@"CarKit·实验%@ 按铃", label].UTF8String);
                ((void (*)(id, SEL, id, id))objc_msgSend)(experimentClient, startSel, experimentHost, completion);
                log([NSString stringWithFormat:@"CarKit 实验 %@ · startSessionWithHost:completion: 已发出", label]);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    checkCarkitdPID([NSString stringWithFormat:@"%@（按铃后 2 秒）", label]);
                });
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"CarKit 实验 %@ · 异常 %@：%@", label, exception.name, exception.reason]);
            }
        };

        // E0 对照组：只建连接装监听，不按铃。
        runExperiment(@"E0 对照（只连接不按铃）", @{}, NO);
        // E1 头号假设：publicKey 传 hex 字符串（类型终于对上属性声明）。
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(7 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            runExperiment(@"E1 hex公钥", @{ @"displayName": displayName ?: @"CarWithin",
                @"deviceIdentifier": deviceID ?: @"", @"sourceVersion": @"1.0.0",
                @"port": @(port), @"publicKey": publicKeyHex ?: @"" }, YES);
        });
        // E2：E1 + 模拟器标志（Xcode CarPlay 模拟器路径）。
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(14 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (atomic_load(&CWCarKitCallbackSeen)) { log(@"CarKit 实验 · E1 已有回调，跳过 E2/E3"); return; }
            runExperiment(@"E2 hex公钥+模拟器", @{ @"displayName": displayName ?: @"CarWithin",
                @"deviceIdentifier": deviceID ?: @"", @"sourceVersion": @"1.0.0",
                @"port": @(port), @"publicKey": publicKeyHex ?: @"",
                @"wiredCarPlaySimulator": @(1) }, YES);
        });
        // E3：E1 + 系统真标识 + 509.11（守护进程校验“身份真实度”假设）。
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(21 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (atomic_load(&CWCarKitCallbackSeen)) { log(@"CarKit 实验 · 已有回调，跳过 E3"); return; }
            runExperiment(@"E3 系统真标识", @{ @"displayName": displayName ?: @"CarWithin",
                @"deviceIdentifier": @"00008110-000409DA0C63801E", @"sourceVersion": @"509.11",
                @"port": @(port), @"publicKey": publicKeyHex ?: @"" }, YES);
        });
        // E4：直连守护进程——在活连接上按协议编码调 service_startSessionWithHost:reply:。
        // build 31 的 4099 是打在死连接上；这轮 E4 在 E3 之后 2 秒（连接 2 秒内无事件
        // 才说明活着），若有回调/连接死亡则跳过。reply 只按指针分类（崩溃纪律）。
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(23 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (atomic_load(&CWCarKitCallbackSeen)) {
                log(@"CarKit 守护进程调用 · 已有按门铃回调，跳过 E4 直连");
                return;
            }
            @try {
                id e4Client = [[clientClass alloc] init];
                [sessionObjects addObject:e4Client];
                id e4Connection = [e4Client respondsToSelector:NSSelectorFromString(@"serviceConnection")]
                    ? ((id (*)(id, SEL))objc_msgSend)(e4Client, NSSelectorFromString(@"serviceConnection")) : nil;
                if (!e4Connection) { log(@"CarKit 守护进程调用 · E4 连接取不到，跳过"); return; }
                installConnectionWatchers(e4Connection, @"E4 直连");
                SEL interfaceSel = NSSelectorFromString(@"remoteObjectInterface");
                if (![e4Connection respondsToSelector:interfaceSel]) { log(@"CarKit 守护进程调用 · E4 连接无 remoteObjectInterface"); return; }
                __unsafe_unretained id remoteInterface = ((id (*)(id, SEL))objc_msgSend)(e4Connection, interfaceSel);
                SEL protocolSel = NSSelectorFromString(@"protocol");
                if (!CWIsPlausibleObject((__bridge void *)remoteInterface)
                    || ![remoteInterface respondsToSelector:protocolSel]) { log(@"CarKit 守护进程调用 · E4 接口无 protocol"); return; }
                Protocol *remoteProtocol = ((Protocol *(*)(id, SEL))objc_msgSend)(remoteInterface, protocolSel);
                if (!remoteProtocol) { log(@"CarKit 守护进程调用 · E4 协议为 nil"); return; }
                SEL daemonSel = NSSelectorFromString(@"service_startSessionWithHost:reply:");
                struct objc_method_description daemonDesc = protocol_getMethodDescription(remoteProtocol, daemonSel, YES, YES);
                if (!daemonDesc.types) daemonDesc = protocol_getMethodDescription(remoteProtocol, daemonSel, NO, YES);
                if (!daemonDesc.types) { log(@"CarKit 守护进程调用 · E4 协议未声明该方法"); return; }
                NSMethodSignature *daemonSignature = [NSMethodSignature signatureWithObjCTypes:daemonDesc.types];
                if (!daemonSignature || daemonSignature.numberOfArguments < 4) { log(@"CarKit 守护进程调用 · E4 签名不可用"); return; }
                // E4 的 host：与 E1 相同配方（hex 公钥），单独构造。
                id e4Host = [[hostClass alloc] init];
                [sessionObjects addObject:e4Host];
                CWSetObjectProperty(e4Host, @"setDisplayName:", displayName ?: @"CarWithin");
                CWSetObjectProperty(e4Host, @"setDeviceIdentifier:", deviceID ?: @"");
                CWSetObjectProperty(e4Host, @"setSourceVersion:", @"1.0.0");
                CWSetNumericProperty(e4Host, @"setPort:", (unsigned long long)port);
                CWSetObjectProperty(e4Host, @"setPublicKey:", publicKeyHex ?: @"");
                SEL proxySel = NSSelectorFromString(@"remoteObjectProxyWithErrorHandler:");
                if (![e4Connection respondsToSelector:proxySel]) { log(@"CarKit 守护进程调用 · E4 无代理入口"); return; }
                id proxy = ((id (*)(id, SEL, id))objc_msgSend)(e4Connection, proxySel, ^(void *error) {
                    CWCrashBreadcrumb("CarKit·E4错误回调");
                    log([NSString stringWithFormat:@"CarKit 守护进程调用 · E4 XPC 错误 %@",
                        CWDescribeReplyArg(error)]);
                });
                if (!proxy) { log(@"CarKit 守护进程调用 · E4 代理为 nil"); return; }
                NSInvocation *daemonInvocation = [NSInvocation invocationWithMethodSignature:daemonSignature];
                daemonInvocation.target = proxy;
                daemonInvocation.selector = daemonSel;
                id hostArgument = e4Host;
                [daemonInvocation setArgument:&hostArgument atIndex:2];
                void (^daemonReply)(void *, void *) = ^(void *first, void *second) {
                    CWCrashBreadcrumb("CarKit·E4回复块");
                    log([NSString stringWithFormat:@"CarKit 守护进程回复 · E4 第1参 %@，第2参 %@",
                        CWDescribeReplyArg(first), CWDescribeReplyArg(second)]);
                };
                [daemonInvocation setArgument:&daemonReply atIndex:3];
                [daemonInvocation invoke];
                log(@"CarKit 守护进程调用 · E4 service_startSessionWithHost:reply: 已在活连接上直连发出");
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ checkCarkitdPID(@"E4 直连后 2 秒"); });
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"CarKit 守护进程调用 · E4 异常 %@：%@", exception.name, exception.reason]);
            }
        });
        // E5：直连广告入口（带 reply，能拿错误码）——广告路径此前只调用无应答版。
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(27 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            @try {
                id e5Client = [[clientClass alloc] init];
                [sessionObjects addObject:e5Client];
                id e5Connection = [e5Client respondsToSelector:NSSelectorFromString(@"serviceConnection")]
                    ? ((id (*)(id, SEL))objc_msgSend)(e5Client, NSSelectorFromString(@"serviceConnection")) : nil;
                if (e5Connection) installConnectionWatchers(e5Connection, @"E5 广告");
                SEL interfaceSel = NSSelectorFromString(@"remoteObjectInterface");
                SEL protocolSel = NSSelectorFromString(@"protocol");
                SEL advertiseUUIDSel = NSSelectorFromString(@"service_startAdvertisingCarPlayControlForWiFiUUID:reply:");
                if (e5Connection && [e5Connection respondsToSelector:interfaceSel]) {
                    __unsafe_unretained id remoteInterface = ((id (*)(id, SEL))objc_msgSend)(e5Connection, interfaceSel);
                    Protocol *remoteProtocol = CWIsPlausibleObject((__bridge void *)remoteInterface)
                        && [remoteInterface respondsToSelector:protocolSel]
                        ? ((Protocol *(*)(id, SEL))objc_msgSend)(remoteInterface, protocolSel) : NULL;
                    if (remoteProtocol) {
                        struct objc_method_description advertiseDesc = protocol_getMethodDescription(remoteProtocol, advertiseUUIDSel, YES, YES);
                        if (!advertiseDesc.types) advertiseDesc = protocol_getMethodDescription(remoteProtocol, advertiseUUIDSel, NO, YES);
                        if (advertiseDesc.types) {
                            NSMethodSignature *advertiseSignature = [NSMethodSignature signatureWithObjCTypes:advertiseDesc.types];
                            if (advertiseSignature && advertiseSignature.numberOfArguments >= 3) {
                                SEL proxySel = NSSelectorFromString(@"remoteObjectProxyWithErrorHandler:");
                                id proxy = [e5Connection respondsToSelector:proxySel]
                                    ? ((id (*)(id, SEL, id))objc_msgSend)(e5Connection, proxySel, ^(void *error) {
                                        CWCrashBreadcrumb("CarKit·E5错误回调");
                                        log([NSString stringWithFormat:@"CarKit 广告直连 · E5 XPC 错误 %@",
                                            CWDescribeReplyArg(error)]);
                                    }) : nil;
                                if (proxy) {
                                    NSInvocation *advertiseInvocation = [NSInvocation invocationWithMethodSignature:advertiseSignature];
                                    advertiseInvocation.target = proxy;
                                    advertiseInvocation.selector = advertiseUUIDSel;
                                    NSString *uuid = [[NSUUID UUID] UUIDString].lowercaseString;
                                    [advertiseInvocation setArgument:&uuid atIndex:2];
                                    void (^advertiseReply)(void *) = ^(void *first) {
                                        CWCrashBreadcrumb("CarKit·E5回复块");
                                        log([NSString stringWithFormat:@"CarKit 广告直连 · E5 回复第1参 %@",
                                            CWDescribeReplyArg(first)]);
                                    };
                                    [advertiseInvocation setArgument:&advertiseReply atIndex:3];
                                    [advertiseInvocation invoke];
                                    log([NSString stringWithFormat:@"CarKit 广告直连 · E5 已用 UUID %@ 直连发出（reply 只按指针分类）", uuid]);
                                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                                                   dispatch_get_main_queue(), ^{ checkCarkitdPID(@"E5 广告后 2 秒"); });
                                    return;
                                }
                            }
                        }
                    }
                }
                // 直连广告拿不到签名时退回客户端 API（总比没有强）。
                SEL advertiseUUID = NSSelectorFromString(@"startAdvertisingCarPlayControlForWiFiUUID:");
                if ([e5Client respondsToSelector:advertiseUUID]) {
                    NSString *uuid = [[NSUUID UUID] UUIDString].lowercaseString;
                    ((void (*)(id, SEL, id))objc_msgSend)(e5Client, advertiseUUID, uuid);
                    log([NSString stringWithFormat:@"CarKit 广告直连 · E5 退回客户端 API，已用 UUID %@ 广告", uuid]);
                } else {
                    log(@"CarKit 广告直连 · E5 广告入口全部不可用");
                }
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"CarKit 广告直连 · E5 异常 %@：%@", exception.name, exception.reason]);
            }
        });
        // 独立可观察的副作用：若系统因此开始广播 _carplay-ctrl，现有控制浏览器
        // 会记录“发现 N 个 CarPlay 控制服务”（它从监听器就绪起一直在浏览）。
        SEL advertiseSel = NSSelectorFromString(@"startAdvertisingCarPlayControlForUSB");
        id advertiseClient = [[clientClass alloc] init];
        [sessionObjects addObject:advertiseClient];
        if (advertiseClient && [advertiseClient respondsToSelector:advertiseSel]) {
            @try {
                ((void (*)(id, SEL))objc_msgSend)(advertiseClient, advertiseSel);
                log(@"CarKit 控制服务广告 · startAdvertisingCarPlayControlForUSB 已调用（看控制浏览器有没有发现 _carplay-ctrl）");
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"CarKit 控制服务广告 · 异常 %@", exception.name]);
            }
        } else {
            log(@"CarKit 控制服务广告 · startAdvertisingCarPlayControlForUSB 不可用");
        }
        // 下一轮的证据预置：CarPlayServices 的 CRSSession* 方法清单。
        dlopen("/System/Library/PrivateFrameworks/CarPlayServices.framework/CarPlayServices", RTLD_LAZY);
        for (NSString *className in @[@"CRSSessionService", @"CRSSessionController", @"CRSSessionSpecification"]) {
            Class cls = NSClassFromString(className);
            if (!cls) continue;
            unsigned int methodCount = 0;
            Method *methods = class_copyMethodList(cls, &methodCount);
            NSMutableArray *selectors = [NSMutableArray array];
            for (unsigned int i = 0; methods && i < methodCount && i < 20; i++)
                [selectors addObject:NSStringFromSelector(method_getName(methods[i]))];
            if (methods) free(methods);
            if (selectors.count > 0)
                log([NSString stringWithFormat:@"CarKit 会话请求 · %@ 方法：%@", className, [selectors componentsJoinedByString:@" "]]);
        }
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"CarKit 会话请求 · 异常 %@：%@", exception.name, exception.reason]);
    }
}
// 按门铃后的系统侧回读：CARSessionStatus.currentSession 非 nil = 系统真的开了
// 一个 CarPlay 会话对象（哪怕还没出画面）；始终 nil = carkitd 没接请求。
// 0.1 秒轮询用：每次新建实例读的是当下状态（不依赖实例内部观察者是否及时更新），
// 调用方负责变化检测与心跳，这里只返回一行快照；nil=结构性不可用（永久）。
+ (nullable NSString *)carKitCurrentSessionSnapshot {
    if (atomic_load(&CWCarKitStatusUnavailable)) return nil;
    @try {
        dlopen("/System/Library/PrivateFrameworks/CarKit.framework/CarKit", RTLD_LAZY);
        Class cls = NSClassFromString(@"CARSessionStatus");
        if (!cls) { atomic_store(&CWCarKitStatusUnavailable, true); return nil; }
        id status = [[cls alloc] init];
        if (!status) { atomic_store(&CWCarKitStatusUnavailable, true); return nil; }
        SEL currentSel = NSSelectorFromString(@"currentSession");
        if (![status respondsToSelector:currentSel]) { atomic_store(&CWCarKitStatusUnavailable, true); return nil; }
        id session = ((id (*)(id, SEL))objc_msgSend)(status, currentSel);
        if (!session) return @"nil";
        NSMutableString *detail = [NSMutableString stringWithFormat:@"currentSession=%@", CWDescribeValue(session)];
        for (NSString *getter in @[@"configuration", @"sessionConfiguration", @"sourceVersion", @"identifier"]) {
            SEL sel = NSSelectorFromString(getter);
            if (![session respondsToSelector:sel]) continue;
            @try {
                id value = ((id (*)(id, SEL))objc_msgSend)(session, sel);
                [detail appendFormat:@" %@=%@", getter, CWDescribeValue(value)];
            } @catch (NSException *exception) { [detail appendFormat:@" %@=异常", getter]; }
        }
        return detail;
    } @catch (NSException *exception) {
        return [NSString stringWithFormat:@"读取异常 %@", exception.name];
    }
}
// initForCarPlayShell 是 CarPlay 外壳（车载屏幕侧系统进程）内部建 status 的入口。
// 用系统自己的初始化方式再问一次 currentSession：普通 init 是壳外视角，两者都 nil
// 才说明会话对象真的不存在，而不是“我们没看对地方”。
+ (void)logCarPlayShellProbe:(void (^)(NSString *))log {
    if (!log) return;
    @try {
        dlopen("/System/Library/PrivateFrameworks/CarKit.framework/CarKit", RTLD_LAZY);
        Class cls = NSClassFromString(@"CARSessionStatus");
        if (!cls) { log(@"CarPlay Shell 探针 · CARSessionStatus 类缺失"); return; }
        SEL shellSel = NSSelectorFromString(@"initForCarPlayShell");
        if (![cls instancesRespondToSelector:shellSel]) {
            log(@"CarPlay Shell 探针 · initForCarPlayShell 不存在，跳过");
            return;
        }
        id status = ((id (*)(id, SEL))objc_msgSend)((id)[cls alloc], shellSel);
        log([NSString stringWithFormat:@"CarPlay Shell 探针 · initForCarPlayShell 返回 %@", CWPointerDescribe(status)]);
        if (!status) return;
        SEL currentSel = NSSelectorFromString(@"currentSession");
        if (![status respondsToSelector:currentSel]) {
            log(@"CarPlay Shell 探针 · currentSession 不可读");
            return;
        }
        id session = ((id (*)(id, SEL))objc_msgSend)(status, currentSel);
        log([NSString stringWithFormat:@"CarPlay Shell 探针 · currentSession = %@", CWDescribeValue(session)]);
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"CarPlay Shell 探针 · 异常 %@：%@", exception.name, exception.reason]);
    }
}
// 配对车辆 = carkitd 对“哪些车被允许发起 CarPlay”的持久记录。空表说明本机从未完成
// 过配对（这正是同机自连要先过的资格关）；有记录则给出真实对端长什么样。
+ (void)logPairedVehicles:(void (^)(NSString *))log {
    if (!log) return;
    @try {
        dlopen("/System/Library/PrivateFrameworks/CarKit.framework/CarKit", RTLD_LAZY);
        Class cls = NSClassFromString(@"CRPairedVehicleManager");
        if (!cls) {
            log(@"配对车辆 · CRPairedVehicleManager 类缺失");
        } else {
            id manager = [[cls alloc] init];
            if (!manager) {
                log(@"配对车辆 · CRPairedVehicleManager init 返回 nil");
            } else {
                BOOL readAny = NO;
                for (NSString *getter in @[@"allVehicles", @"pairedVehicles", @"vehicles"]) {
                    SEL sel = NSSelectorFromString(getter);
                    if (![manager respondsToSelector:sel]) continue;
                    @try {
                        id value = ((id (*)(id, SEL))objc_msgSend)(manager, sel);
                        readAny = YES;
                        if ([value isKindOfClass:NSArray.class]) {
                            NSArray *vehicles = value;
                            NSMutableString *head = [NSMutableString string];
                            NSUInteger limit = MIN(vehicles.count, (NSUInteger)3);
                            for (NSUInteger i = 0; i < limit; i++)
                                [head appendFormat:@"%@%@", i ? @" " : @"", CWDescribeValue(vehicles[i])];
                            log([NSString stringWithFormat:@"配对车辆 · %@ = %lu 辆 %@",
                                getter, (unsigned long)vehicles.count, head]);
                        } else {
                            log([NSString stringWithFormat:@"配对车辆 · %@ = %@", getter, CWDescribeValue(value)]);
                        }
                    } @catch (NSException *exception) {
                        log([NSString stringWithFormat:@"配对车辆 · %@ 读取异常 %@", getter, exception.name]);
                    }
                }
                if (!readAny) log(@"配对车辆 · 三个 getter 均不可用");
            }
        }
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"配对车辆 · 异常 %@：%@", exception.name, exception.reason]);
    }
    // 落盘证据：carkitd 的配对状态在 Preferences 与 Library/CarKit 目录里。
    NSFileManager *fileManager = [NSFileManager defaultManager];
    for (NSString *path in @[@"/var/mobile/Library/Preferences/com.apple.CarKit.plist",
                             @"/var/mobile/Library/Preferences/com.apple.carkitd.plist"]) {
        if (![fileManager fileExistsAtPath:path]) {
            log([NSString stringWithFormat:@"配对车辆 · %@ 不存在", path.lastPathComponent]);
            continue;
        }
        NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:path];
        if (![plist isKindOfClass:NSDictionary.class]) {
            log([NSString stringWithFormat:@"配对车辆 · %@ 无法解析", path.lastPathComponent]);
            continue;
        }
        NSMutableString *keys = [NSMutableString string];
        for (id key in plist.allKeys) {
            if (keys.length > 160) break;
            if (keys.length > 0) [keys appendString:@" "];
            [keys appendFormat:@"%@", key];
        }
        log([NSString stringWithFormat:@"配对车辆 · %@ 键：%@", path.lastPathComponent, keys]);
    }
    NSString *directory = @"/var/mobile/Library/CarKit";
    NSArray<NSString *> *entries = [fileManager contentsOfDirectoryAtPath:directory error:NULL];
    log([NSString stringWithFormat:@"配对车辆 · %@ %@", directory, entries
        ? [NSString stringWithFormat:@"%lu 项：%@", (unsigned long)entries.count, [entries componentsJoinedByString:@" "]]
        : @"不存在或不可读"]);
    // build 32：CRPairedVehicleManager 的完整方法清单——找写入方法（add/save/
    // pair/register）。空配对表若是资格关，写入方法就是自己补记录的入口。
    Class managerClass = NSClassFromString(@"CRPairedVehicleManager");
    if (managerClass) {
        unsigned int methodCount = 0;
        Method *methodList = class_copyMethodList(managerClass, &methodCount);
        NSMutableArray *selectors = [NSMutableArray array];
        for (unsigned int i = 0; methodList && i < methodCount && i < 80; i++)
            [selectors addObject:NSStringFromSelector(method_getName(methodList[i]))];
        if (methodList) free(methodList);
        log([NSString stringWithFormat:@"配对车辆 · CRPairedVehicleManager 方法 %lu 个：%@",
            (unsigned long)selectors.count, [selectors componentsJoinedByString:@" "]]);
    }
    // build 32：Preferences 全目录扫描——之前只猜了两个文件名，carkitd 的偏好
    // 文件可能叫别的名字。列出 /var/mobile/Library/Preferences 里名字含 car 的文件。
    NSArray<NSString *> *preferences = [fileManager contentsOfDirectoryAtPath:@"/var/mobile/Library/Preferences" error:NULL];
    if (preferences) {
        NSMutableArray *matched = [NSMutableArray array];
        for (NSString *file in preferences) {
            NSString *lower = file.lowercaseString;
            if ([lower containsString:@"car"] || [lower containsString:@"iap"] || [lower containsString:@"accessor"])
                [matched addObject:file];
        }
        log([NSString stringWithFormat:@"配对车辆 · Preferences 目录共 %lu 个文件，car/iap/accessor 相关 %lu 个：%@",
            (unsigned long)preferences.count, (unsigned long)matched.count,
            [matched componentsJoinedByString:@" "]]);
    } else {
        log(@"配对车辆 · Preferences 目录不可读");
    }
}
// ---- E12：补上 CarKit 侧配对记录（saveVehicle 写入实验）----
// build 34 两份日志的三个新事实合起来的入口：(1) CoreAccessories 侧 carplay.plist
// pairings 已有 CarWithin 记录（name/bluetoothAddress/carplayWiFiUUID/supports* 全在）；
// (2) CarKit 侧配对表全空（allVehicles=nil、CarKit.plist 不存在）——两套表分离，
// CarKit 侧的空表很可能就是 carkitd 资格拒的原因；(3) CRPairedVehicleManager 方法
// 清单里就有写入入口 saveVehicle:/saveVehicle:completion: 和按标识查询
// vehicleForBluetoothAddress:/vehicleForCertificateSerial:。
// 顺序：先读 4 个从未读过的 plist → CRVehicle 表面 → 按标识查询 → fetch → 构造
// CRVehicle（照抄 carplay.plist 那条记录）→ saveVehicle: → 复读配对表与落盘文件。
+ (void)attemptVehiclePairingWrite:(void (^)(NSString *))log {
    if (!log) return;
    CWCrashBreadcrumb("CarKit·E12配对写入");
    @try {
        [[NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/CarKit.framework"] load];
        // (a) 4 个从未读过的 plist——internal.carkitd 是全新发现，其余三个是配件
        // 守护进程自己的状态，哪个里面有 carplay/配对键都是证据。
        for (NSString *file in @[@"com.apple.internal.carkitd.plist", @"com.apple.accessoryd.plist",
                                 @"com.apple.CoreAccessories.plist", @"com.apple.iapd.plist",
                                 @"com.apple.carplay.pairings.plist"]) {
            NSString *path = [@"/var/mobile/Library/Preferences/" stringByAppendingPathComponent:file];
            NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:path];
            if (!plist) { log([NSString stringWithFormat:@"E12 配对写入 · %@ 不可读或不存在", file]); continue; }
            NSMutableString *keys = [NSMutableString string];
            for (id key in plist.allKeys) {
                if (keys.length > 200) break;
                if (keys.length > 0) [keys appendString:@" "];
                [keys appendFormat:@"%@", key];
            }
            log([NSString stringWithFormat:@"E12 配对写入 · %@ 键：%@", file, keys]);
            for (id key in plist.allKeys) {
                NSString *name = [key description];
                NSString *lower = name.lowercaseString;
                if ([lower containsString:@"car"] || [lower containsString:@"pair"]
                    || [lower containsString:@"vehicle"] || [lower containsString:@"session"]) {
                    log([NSString stringWithFormat:@"E12 配对写入 · %@[%@] = %@", file, name, CWDumpPlistValue(plist[key], 300)]);
                }
            }
        }
        // (a2) internal.carkitd 的 CRCarPlayCapabilitiesPlistPathKey 指向 MobileAsset 里
        // 的 CarPlay 能力清单——系统认为 CarPlay 该有哪些能力的官方文件，读出键名
        // 就是“缺什么资格”的对照表。值此前在 300 字截断里只露了开头。
        NSDictionary *internalPrefs = [NSDictionary dictionaryWithContentsOfFile:
            @"/var/mobile/Library/Preferences/com.apple.internal.carkitd.plist"];
        NSString *capabilitiesPath = internalPrefs ? internalPrefs[@"CRCarPlayCapabilitiesPlistPathKey"] : nil;
        if ([capabilitiesPath isKindOfClass:NSString.class] && capabilitiesPath.length) {
            log([NSString stringWithFormat:@"E12 配对写入 · 能力清单路径 = %@", capabilitiesPath]);
            NSDictionary *capabilities = [NSDictionary dictionaryWithContentsOfFile:capabilitiesPath];
            if (capabilities) {
                log([NSString stringWithFormat:@"E12 配对写入 · 能力清单键：%@",
                    [[capabilities allKeys] componentsJoinedByString:@" "]]);
                for (id key in capabilities.allKeys)
                    log([NSString stringWithFormat:@"E12 配对写入 · 能力清单[%@] = %@",
                        key, CWDumpPlistValue(capabilities[key], 200)]);
            } else {
                log(@"E12 配对写入 · 能力清单文件不可读或不存在");
            }
        }
        Class managerClass = NSClassFromString(@"CRPairedVehicleManager");
        Class vehicleClass = NSClassFromString(@"CRVehicle");
        if (!managerClass || !vehicleClass) {
            log([NSString stringWithFormat:@"E12 配对写入 · 类缺失（manager=%@ vehicle=%@）",
                managerClass ? @"在" : @"缺", vehicleClass ? @"在" : @"缺"]);
            return;
        }
        // CRVehicle 表面：构造车辆对象需要知道有哪些可写属性。
        log([NSString stringWithFormat:@"E12 配对写入 · CRVehicle：%@", CWClassSurface(vehicleClass)]);
        id manager = [[managerClass alloc] init];
        if (!manager) { log(@"E12 配对写入 · manager init nil"); return; }
        // manager 的 fetch/save 都是异步的，进会话级 keep-alive 活到 +45 秒。
        NSMutableArray *liveObjects = [NSMutableArray array];
        [CWCarKitSessionKeepAlive() addObject:liveObjects];
        [liveObjects addObject:manager];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(45 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ [liveObjects removeAllObjects]; });
        // (b) 按标识直查：蓝牙地址试我们 0x4301 原标识与系统生成的两个，证书序列号
        // 试随包 leaf.cer 的。非 nil=CarKit 侧其实有记录只是 allVehicles 没亮出来。
        for (NSString *address in @[@"AA:58:FA:98:4F:61", @"28:02:44:b1:2b:c2"]) {
            SEL lookup = NSSelectorFromString(@"vehicleForBluetoothAddress:");
            if (![manager respondsToSelector:lookup]) break;
            @try {
                __unsafe_unretained id vehicle = ((id (*)(id, SEL, id))objc_msgSend)(manager, lookup, address);
                log([NSString stringWithFormat:@"E12 配对写入 · vehicleForBluetoothAddress:%@ = %@", address, CWDescribeValue(vehicle)]);
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"E12 配对写入 · 按蓝牙 %@ 查询异常 %@", address, exception.name]);
            }
        }
        NSString *serialHex = CWCertSerialHexFromBundledLeaf();
        if (serialHex.length) {
            SEL lookup = NSSelectorFromString(@"vehicleForCertificateSerial:");
            if ([manager respondsToSelector:lookup]) {
                @try {
                    __unsafe_unretained id vehicle = ((id (*)(id, SEL, id))objc_msgSend)(manager, lookup, serialHex);
                    log([NSString stringWithFormat:@"E12 配对写入 · vehicleForCertificateSerial:%@ = %@", serialHex, CWDescribeValue(vehicle)]);
                } @catch (NSException *exception) {
                    log([NSString stringWithFormat:@"E12 配对写入 · 按序列号查询异常 %@", exception.name]);
                }
            }
        }
        // (c) fetch：allVehicles=nil 可能只是没拉取过。fetch 完成后复读 getter。
        SEL fetchSel = NSSelectorFromString(@"fetchAllVehiclesWithCompletion:");
        if ([manager respondsToSelector:fetchSel]) {
            NSMethodSignature *fetchSignature = [managerClass instanceMethodSignatureForSelector:fetchSel];
            if (fetchSignature && fetchSignature.numberOfArguments >= 3) {
                NSInvocation *fetchInvocation = [NSInvocation invocationWithMethodSignature:fetchSignature];
                fetchInvocation.target = manager;
                fetchInvocation.selector = fetchSel;
                void (^fetchReply)(void *) = ^(void *first) {
                    CWCrashBreadcrumb("CarKit·E12fetch回复块");
                    log([NSString stringWithFormat:@"E12 配对写入 · fetch 回复第1参 %@",
                        CWDescribeReplyArg(first)]);
                    // fetch 完成后立即复读配对表——此时非 nil 即真有记录。
                    for (NSString *getter in @[@"allVehicles", @"pairedVehicles"]) {
                        SEL sel = NSSelectorFromString(getter);
                        if (![manager respondsToSelector:sel]) continue;
                        @try {
                            __unsafe_unretained id value = ((id (*)(id, SEL))objc_msgSend)(manager, sel);
                            log([NSString stringWithFormat:@"E12 配对写入 · fetch 后 %@ = %@", getter, CWDescribeValue(value)]);
                        } @catch (NSException *exception) {
                            log([NSString stringWithFormat:@"E12 配对写入 · fetch 后 %@ 异常 %@", getter, exception.name]);
                        }
                    }
                };
                [fetchInvocation setArgument:&fetchReply atIndex:2];
                [fetchInvocation retainArguments];
                @try {
                    [fetchInvocation invoke];
                    log(@"E12 配对写入 · fetchAllVehiclesWithCompletion: 已发出");
                } @catch (NSException *exception) {
                    log([NSString stringWithFormat:@"E12 配对写入 · fetch 异常 %@：%@", exception.name, exception.reason]);
                }
            }
        } else {
            log(@"E12 配对写入 · fetchAllVehiclesWithCompletion: 不存在");
        }
        // (d) 构造 CRVehicle 并 saveVehicle:。字段照抄 carplay.plist 已存档的 CarWithin
        // 记录（name=CarWithin、蓝牙 AA:58:FA:98:4F:61、carplayWiFiUUID
        // C27A1FCF-8E2B-46D8-9680-EABB902CF37A）。setter 只调表面里真实存在的。
        id vehicle = [[vehicleClass alloc] init];
        if (!vehicle) { log(@"E12 配对写入 · CRVehicle init nil"); return; }
        [liveObjects addObject:vehicle];
        NSDictionary<NSString *, NSString *> *fields = @{
            @"displayName": @"CarWithin",
            @"bluetoothAddress": @"AA:58:FA:98:4F:61",
            @"carplayWiFiUUID": @"C27A1FCF-8E2B-46D8-9680-EABB902CF37A",
        };
        NSMutableString *filled = [NSMutableString string];
        for (NSString *key in fields.allKeys) {
            NSString *setter = [NSString stringWithFormat:@"set%@:", key.capitalizedString];
            if (CWSetObjectProperty(vehicle, setter, fields[key])) [filled appendFormat:@"%@ ", key];
        }
        log([NSString stringWithFormat:@"E12 配对写入 · CRVehicle 填上 %@", filled]);
        for (NSString *saveSelector in @[@"saveVehicle:", @"saveVehicle:completion:"]) {
            SEL saveSel = NSSelectorFromString(saveSelector);
            if (![manager respondsToSelector:saveSel]) continue;
            NSMethodSignature *saveSignature = [managerClass instanceMethodSignatureForSelector:saveSel];
            if (!saveSignature) continue;
            log([NSString stringWithFormat:@"E12 配对写入 · %@ 签名：参数 %lu 个返回 %s", saveSelector,
                (unsigned long)saveSignature.numberOfArguments, saveSignature.methodReturnType ?: "?"]);
            NSInvocation *saveInvocation = [NSInvocation invocationWithMethodSignature:saveSignature];
            saveInvocation.target = manager;
            saveInvocation.selector = saveSel;
            [saveInvocation setArgument:&vehicle atIndex:2];
            if (saveSignature.numberOfArguments >= 4) {
                void (^saveReply)(void *) = ^(void *first) {
                    CWCrashBreadcrumb("CarKit·E12save回复块");
                    log([NSString stringWithFormat:@"E12 配对写入 · save 回复第1参 %@",
                        CWDescribeReplyArg(first)]);
                    // 保存完成后复读配对表+落盘：写入是否真的生效。
                    for (NSString *getter in @[@"allVehicles", @"pairedVehicles"]) {
                        SEL sel = NSSelectorFromString(getter);
                        if (![manager respondsToSelector:sel]) continue;
                        @try {
                            __unsafe_unretained id value = ((id (*)(id, SEL))objc_msgSend)(manager, sel);
                            log([NSString stringWithFormat:@"E12 配对写入 · save 后 %@ = %@", getter, CWDescribeValue(value)]);
                        } @catch (NSException *exception) {
                            log([NSString stringWithFormat:@"E12 配对写入 · save 后 %@ 异常 %@", getter, exception.name]);
                        }
                    }
                    for (NSString *file in @[@"com.apple.CarKit.plist", @"com.apple.carkitd.plist",
                                             @"com.apple.internal.carkitd.plist"]) {
                        NSString *path = [@"/var/mobile/Library/Preferences/" stringByAppendingPathComponent:file];
                        NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:path];
                        if (!plist) { log([NSString stringWithFormat:@"E12 配对写入 · save 后 %@ 仍不存在", file]); continue; }
                        NSMutableString *keys = [NSMutableString string];
                        for (id key in plist.allKeys) {
                            if (keys.length > 200) break;
                            if (keys.length > 0) [keys appendString:@" "];
                            [keys appendFormat:@"%@", key];
                        }
                        log([NSString stringWithFormat:@"E12 配对写入 · save 后 %@ 键：%@", file, keys]);
                    }
                };
                [saveInvocation setArgument:&saveReply atIndex:3];
            }
            [saveInvocation retainArguments];
            @try {
                [saveInvocation invoke];
                log([NSString stringWithFormat:@"E12 配对写入 · %@ 已发出（车辆 CarWithin/AA:58:FA:98:4F:61）", saveSelector]);
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"E12 配对写入 · %@ 异常 %@：%@", saveSelector, exception.name, exception.reason]);
            }
            break; // 只调第一个存在的变体，避免双写。
        }
        if (![manager respondsToSelector:NSSelectorFromString(@"saveVehicle:")]
            && ![manager respondsToSelector:NSSelectorFromString(@"saveVehicle:completion:")]) {
            log(@"E12 配对写入 · 两个 saveVehicle 变体都不存在");
        }
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"E12 配对写入 · 异常 %@：%@", exception.name, exception.reason]);
    }
}

#pragma mark - E13/E14/E15

// E13 静态状态：广告必须进程级存活——注册由 mDNSResponder 托管，App 退后台冻结也不
// 撤销；诱饵端口的内核 backlog 同样在冻结期继续收连接，回前台后 accept 逐条补记。
// 这正是“切去设置页停留”流程的硬件前提。
static NSNetService *CWE13Service = nil;
static int CWE13ListenFD = -1;
static dispatch_queue_t CWE13Queue = nil;
static dispatch_source_t CWE13AcceptSource = nil;
static id CWE13Delegate = nil;

+ (void)startCarPlayControlAdvertisement:(void (^)(NSString *))log {
    if (CWE13Service) { log(@"E13 假车广告 · 已在广播（本进程只发一次），继续观察诱饵端口"); return; }
    CWCrashBreadcrumb("E13·假车广告");
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { log(@"E13 假车广告 · socket() 失败"); return; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = 0; // 内核挑空闲端口，避开自己的 RTSP 监听
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(fd, 32) != 0) {
        log([NSString stringWithFormat:@"E13 假车广告 · 监听器建立失败 errno=%d", errno]);
        close(fd);
        return;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK); // accept 轮询不阻塞串行队列
    socklen_t bound = sizeof(address);
    if (getsockname(fd, (struct sockaddr *)&address, &bound) != 0) {
        log([NSString stringWithFormat:@"E13 假车广告 · getsockname 失败 errno=%d", errno]);
        close(fd);
        return;
    }
    int port = ntohs(address.sin_port);
    CWE13ListenFD = fd;
    CWE13Queue = dispatch_queue_create("cw.e13.bait", DISPATCH_QUEUE_SERIAL);
    CWE13AcceptSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, CWE13Queue);
    int baitPort = port;
    dispatch_source_set_event_handler(CWE13AcceptSource, ^{
        for (;;) {
            struct sockaddr_in peer;
            memset(&peer, 0, sizeof(peer));
            socklen_t peerLength = sizeof(peer);
            int client = accept(CWE13ListenFD, (struct sockaddr *)&peer, &peerLength);
            if (client < 0) break; // EWOULDBLOCK：积压已清空
            char ip[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
            NSString *peerText = [NSString stringWithFormat:@"%s:%d", ip, ntohs(peer.sin_port)];
            int captured = client;
            dispatch_async(CWE13Queue, ^{
                CWCrashBreadcrumb("E13·诱饵命中");
                struct timeval tv = {1, 0};
                setsockopt(captured, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                uint8_t buffer[192] = {0};
                ssize_t got = recv(captured, buffer, sizeof(buffer), 0);
                NSMutableString *hex = [NSMutableString string];
                for (ssize_t i = 0; i < got && i < 96; i++) [hex appendFormat:@"%02x", buffer[i]];
                log([NSString stringWithFormat:@"E13 诱饵命中 · %@ 连上假车端口 %d（1 秒内收到 %zd 字节%@）",
                    peerText, baitPort, got, got > 0 ? [NSString stringWithFormat:@"：%@", hex] : @"（只连不发也是证据）"]);
                close(captured);
            });
        }
    });
    dispatch_resume(CWE13AcceptSource);
    // TXT 键取本生态已证的形式：pk= 逐字节小写 hex（NativeReceiver.swift:203），
    // deviceid 用我们 0x4301 的原始标识——系统扫描到这台“车”会拿它们做什么全是观察点。
    NSNetService *service = [[NSNetService alloc] initWithDomain:@"local."
        type:@"_carplay-ctrl._tcp." name:@"CarWithin" port:port];
    NSString *pk = CWPublicKeyHexFromBundledLeaf();
    NSMutableDictionary<NSString *, NSData *> *txt = [NSMutableDictionary dictionary];
    if (pk) txt[@"pk"] = [pk dataUsingEncoding:NSUTF8StringEncoding];
    txt[@"deviceid"] = [@"AA:58:FA:98:4F:61" dataUsingEncoding:NSUTF8StringEncoding];
    txt[@"name"] = [@"CarWithin" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *txtData = [NSNetService dataFromTXTRecordDictionary:txt];
    if (txtData) [service setTXTRecordData:txtData];
    CWE13NetServiceLogger *logger = [[CWE13NetServiceLogger alloc] init];
    logger.onLog = log;
    service.delegate = logger;
    [service publish];
    CWE13Service = service;
    CWE13Delegate = logger;
    log([NSString stringWithFormat:@"E13 假车广告 · 已启动：_carplay-ctrl._tcp.local 实例 CarWithin、端口 %d，TXT %@（pk=%@）。可切到 设置→通用→CarPlay 停留 40 秒再回来看",
        port, [[txt allKeys] sortedArrayUsingSelector:@selector(compare:)],
        pk ? [NSString stringWithFormat:@"%lu 字符", (unsigned long)pk.length] : @"缺失"]);
}

// E14/E15 共用的进程查找：复用 processSnapshot 的完整内核进程表。
static pid_t CWFindPID(NSString *name) {
    for (NSDictionary *row in [DirectAccessoryTransport processSnapshot]) {
        if ([row[@"name"] caseInsensitiveCompare:name] == NSOrderedSame) return (pid_t)[row[@"pid"] intValue];
    }
    return -1;
}

// 杀系统守护进程：先 SIGTERM（干净退出，launchd 立即重拉、无限流），EPERM 时
// 用 task_terminate（task_for_pid-allow 资格；SIGKILL 语义，launchd 可能延迟重拉）。
static NSString *CWKillDaemon(pid_t pid, void (^log)(NSString *)) {
    if (pid <= 0) return @"pid 无效";
    CWCrashBreadcrumb("E14·杀carkitd");
    if (kill(pid, SIGTERM) == 0) return @"SIGTERM 已发出（干净退出）";
    int termErrno = errno;
    mach_port_t task = MACH_PORT_NULL;
    int tfp = task_for_pid(mach_task_self(), (int)pid, &task);
    if (tfp != 0 || task == MACH_PORT_NULL) {
        return [NSString stringWithFormat:@"SIGTERM errno=%d、task_for_pid 失败 %d——两条路都杀不了（本身是权限证据）", termErrno, tfp];
    }
    kern_return_t term = task_terminate(task);
    mach_port_deallocate(mach_task_self(), task);
    if (term == KERN_SUCCESS) return @"task_terminate 成功（SIGKILL 语义）";
    return [NSString stringWithFormat:@"SIGTERM errno=%d、task_terminate kr=%d", termErrno, (int)term];
}

// build 40 定案：kill(pid, SIGTERM) 返回 0（信号已送达）但 carkitd 活着——它无视
// SIGTERM。task_terminate 不可被捕获/无视；task 端口可得已被 E15 堆扫描证明。
static NSString *CWKillDaemonHard(pid_t pid) {
    if (pid <= 0) return @"pid 无效";
    CWCrashBreadcrumb("E14·task_terminate");
    mach_port_t task = MACH_PORT_NULL;
    int tfp = task_for_pid(mach_task_self(), (int)pid, &task);
    if (tfp != 0 || task == MACH_PORT_NULL)
        return [NSString stringWithFormat:@"task_for_pid 失败 %d", tfp];
    kern_return_t term = task_terminate(task);
    mach_port_deallocate(mach_task_self(), task);
    return term == KERN_SUCCESS
        ? @"task_terminate 成功（SIGKILL 语义，不可无视）"
        : [NSString stringWithFormat:@"task_terminate kr=%d", (int)term];
}

static void CWCarkitdReadback(NSString *phase, void (^log)(NSString *)) {
    Class managerClass = NSClassFromString(@"CRPairedVehicleManager");
    if (!managerClass) { log([NSString stringWithFormat:@"E14 复读 · %@：CRPairedVehicleManager 不存在", phase]); return; }
    @try {
        id manager = [[managerClass alloc] init];
        if (!manager) { log([NSString stringWithFormat:@"E14 复读 · %@：manager init nil", phase]); return; }
        NSMutableArray *live = [NSMutableArray array];
        [CWCarKitSessionKeepAlive() addObject:live];
        [live addObject:manager];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(45 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ [live removeAllObjects]; });
        for (NSString *getter in @[@"allVehicles", @"pairedVehicles"]) {
            SEL sel = NSSelectorFromString(getter);
            if (![manager respondsToSelector:sel]) continue;
            @try {
                __unsafe_unretained id value = ((id (*)(id, SEL))objc_msgSend)(manager, sel);
                log([NSString stringWithFormat:@"E14 复读 · %@ %@ = %@", phase, getter, CWDescribeValue(value)]);
            } @catch (NSException *exception) {
                log([NSString stringWithFormat:@"E14 复读 · %@ %@ 异常 %@", phase, getter, exception.name]);
            }
        }
        for (NSString *file in @[@"com.apple.CarKit.plist", @"com.apple.carkitd.plist",
                                 @"com.apple.internal.carkitd.plist", @"com.apple.carplay.pairings.plist"]) {
            NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:
                [@"/var/mobile/Library/Preferences/" stringByAppendingPathComponent:file]];
            log([NSString stringWithFormat:@"E14 复读 · %@ %@ %@", phase, file,
                plist ? [NSString stringWithFormat:@"存在，键：%@", [[plist allKeys] componentsJoinedByString:@" "]] : @"仍不存在"]);
        }
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"E14 复读 · %@ 异常 %@：%@", phase, exception.name, exception.reason]);
    }
}

static void CWWriteMirroredVehicleRecord(void (^log)(NSString *)) {
    // 镜像 CoreAccessories 侧已存档的记录结构（build 34 证据：pairings 字典、
    // 60A46596-… 键、name/bluetoothAddress/carplayWiFiUUID + 三个 supports 开关）。
    NSDictionary *record = @{
        @"name": @"CarWithin",
        @"bluetoothAddress": @"AA:58:FA:98:4F:61",
        @"carplayWiFiUUID": @"C27A1FCF-8E2B-46D8-9680-EABB902CF37A",
        @"supportsStartSessionRequest": @YES,
        @"supportsUSBCarPlay": @YES,
        @"supportsWirelessCarPlay": @YES,
    };
    NSDictionary *root = @{@"pairings": @{
        @"60A46596-927A-40BF-B35A-AE420CB3B618": record,
    }};
    // E15 考古（build 39/40）：carkitd 二进制内嵌 com.apple.carplay.pairings 存储域名
    // （还带“posting pairings changed”日志串）——这才是它真正读的配对域，此前
    // 只写过 carkitd.plist/CarKit 目录（我们自造的位置）。记录同时按 UUID 键和
    // 证书序列号键各放一份：isCarPlayPairedWithCertSerial 按序列号查，哪种键对上
    // 哪种就是对的。
    NSString *serialHex = CWCertSerialHexFromBundledLeaf();
    NSDictionary *pairingsRoot = @{@"pairings": (serialHex.length
        ? @{ @"60A46596-927A-40BF-B35A-AE420CB3B618": record, serialHex: record }
        : @{ @"60A46596-927A-40BF-B35A-AE420CB3B618": record })};
    NSFileManager *manager = [NSFileManager defaultManager];
    NSString *carKitDir = @"/var/mobile/Library/CarKit";
    NSString *pairingsPath = @"/var/mobile/Library/Preferences/com.apple.carplay.pairings.plist";
    if (![NSDictionary dictionaryWithContentsOfFile:pairingsPath])
        log(@"E14 镜像写入 · com.apple.carplay.pairings.plist 目前不存在（carkitd 的配对域是空的——与 E6 oracle 恒回“数值 6”互证）");
    NSError *error = nil;
    BOOL dirOK = [manager createDirectoryAtPath:carKitDir withIntermediateDirectories:YES attributes:nil error:&error];
    log([NSString stringWithFormat:@"E14 镜像写入 · %@ %@（no-sandbox 写权限的证据）",
        carKitDir, dirOK ? @"目录已建" : [NSString stringWithFormat:@"建目录失败：%@", error.localizedDescription]]);
    for (NSString *path in @[pairingsPath,
                             @"/var/mobile/Library/Preferences/com.apple.carkitd.plist",
                             [carKitDir stringByAppendingPathComponent:@"com.apple.CarKit.plist"]]) {
        NSDictionary *payload = [path isEqualToString:pairingsPath] ? pairingsRoot : root;
        BOOL ok = [payload writeToFile:path atomically:YES];
        log([NSString stringWithFormat:@"E14 镜像写入 · %@ %@", path, ok ? @"已写入" : @"写入失败"]);
    }
    // 写完广播：carkitd 字符串里可见 com.apple.carkit.capabilities-changed 与
    // “posting pairings changed”，通知名猜两个候选（错名只是空广播，无害）。
    notify_post("com.apple.carkit.capabilities-changed");
    notify_post("com.apple.carkit.pairings-changed");
    log(@"E14 镜像写入 · 已广播 com.apple.carkit.capabilities-changed / pairings-changed");
}

+ (void)restartCarkitdAndReprobe:(void (^)(NSString *))log {
    CWCrashBreadcrumb("E14·重启实验");
    log(@"E14 重启实验 · 已排入（+12 秒动手：等 E12 的 fetch/save 回复到齐、45 秒会话收尾之后再杀）");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        log(@"E14 重启实验 · 阶段1（单变量：只杀不写）：carkitd 启动早于 CoreAccessories 写入配对记录，重启应重读——allVehicles 由 nil 变有即假设成立");
        pid_t before = CWFindPID(@"carkitd");
        if (before <= 0) { log(@"E14 重启实验 · carkitd 进程未找到，实验终止"); return; }
        log([NSString stringWithFormat:@"E14 重启实验 · carkitd pid=%d，开始杀：%@", (int)before, CWKillDaemon(before, log)]);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            pid_t after = CWFindPID(@"carkitd");
            if (after > 0 && after != before) {
                log([NSString stringWithFormat:@"E14 重启实验 · 2 秒后 carkitd 已换新 pid=%d（launchd 重拉成功）", (int)after]);
            } else if (after == before) {
                log([NSString stringWithFormat:@"E14 重启实验 · 2 秒后 pid 仍为 %d——SIGTERM 被 carkitd 无视（kill 已送达），升级 task_terminate：%@", (int)after, CWKillDaemonHard(after)]);
            } else {
                log(@"E14 重启实验 · 2 秒后 carkitd 未回来（launchd 重拉延迟或被限流）；门铃的 XPC 连接会按需拉起它");
            }
            CWCarkitdReadback(@"阶段1重启后", log);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                log(@"E14 重启实验 · 阶段2：镜像记录写进 CarKit 侧候选存储，再杀一次看重读结果");
                CWWriteMirroredVehicleRecord(log);
                pid_t second = CWFindPID(@"carkitd");
                if (second > 0) {
                    log([NSString stringWithFormat:@"E14 重启实验 · 阶段2 杀 pid=%d：%@", (int)second, CWKillDaemon(second, log)]);
                } else {
                    log(@"E14 重启实验 · 阶段2：carkitd 当前不在跑，跳过第二次杀（写入已完成）");
                }
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    pid_t final = CWFindPID(@"carkitd");
                    if (final > 0 && final == second) {
                        log([NSString stringWithFormat:@"E14 重启实验 · 阶段2：pid 仍为 %d（SIGTERM 又被无视），升级 task_terminate：%@", (int)final, CWKillDaemonHard(final)]);
                    } else {
                        log([NSString stringWithFormat:@"E14 重启实验 · 阶段2重启后 carkitd pid=%@",
                            final > 0 ? [NSString stringWithFormat:@"%d（新进程）", (int)final] : @"未回来（门铃会按需拉起）"]);
                    }
                    // task_terminate 生效后 launchd 重拉需要一点时间，等 2 秒再复读+按门铃，
                    // 免得读的是尸体、门铃打在半死的连接上。
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        pid_t settled = CWFindPID(@"carkitd");
                        if (settled > 0 && settled != second)
                            log([NSString stringWithFormat:@"E14 重启实验 · 阶段2重启后 carkitd 已换 pid=%d（launchd 重拉成功）", (int)settled]);
                        else if (settled == second)
                            log([NSString stringWithFormat:@"E14 重启实验 · 阶段2重启后 pid 仍为 %d——两条杀法都无效（新权限证据）", (int)settled]);
                        else
                            log(@"E14 重启实验 · 阶段2重启后 carkitd 未回来（重拉延迟；门铃的 XPC 会按需拉起）");
                        CWCarkitdReadback(@"阶段2重启后", log);
                        log(@"E14 重启实验 · 对重启后的 carkitd 重新按门铃：回复与重启前门铃的对比就是资格是否被重启改变的直接答案");
                        [self attemptCarKitSessionRequestWithDisplayName:@"CarWithin"
                            deviceID:@"AA:58:FA:98:4F:61" port:7000 log:log];
                    });
                });
            });
        });
    });
}

// E15 关键字族：CarKit 生态的键名/字段名在二进制与共享缓存里的出现位置，就是
// “这段代码读写这个存储”的路标；命中上下文常直接带出相邻的未知键名。
static NSArray<NSString *> *CWE15StoreKeywords(void) {
    return @[@"carplayWiFiUUID", @"bluetoothAddress", @"supportsWirelessCarPlay", @"supportsUSBCarPlay",
             @"com.apple.carkit", @"com.apple.CarKit", @"sessionRequestHandler", @"CARSessionRequest",
             @"isCarPlayPaired", @"CRPairedVehicle", @"saveVehicle", @"vehicleForBluetoothAddress",
             @"carplay-ctrl", @"pairings"];
}
// 堆扫描找的是“它此刻记着我们的什么”：标识、字段名、被拒绝的痕迹。
static NSArray<NSString *> *CWE15HeapKeywords(void) {
    return @[@"CarWithin", @"hanlinzhou", @"SameDeviceCarPlayPoC", @"AA:58:FA:98", @"C27A1FCF",
             @"carplayWiFiUUID", @"bluetoothAddress", @"com.apple.carkit"];
}
static NSString *CWASCIIRunAt(const uint8_t *bytes, size_t length, size_t hit) {
    size_t begin = hit;
    while (begin > 0 && bytes[begin - 1] >= 0x20 && bytes[begin - 1] < 0x7f && hit - begin < 64) begin--;
    size_t end = hit;
    while (end < length && bytes[end] >= 0x20 && bytes[end] < 0x7f && end - hit < 64) end++;
    if (end <= begin) return nil;
    return [[NSString alloc] initWithBytes:bytes + begin length:end - begin encoding:NSUTF8StringEncoding];
}
// 首字符分派 + 每关键字封顶：一趟扫完大缓冲而不是每个关键字各扫一遍。
static void CWScanBufferForKeywords(const uint8_t *bytes, size_t length, NSArray<NSString *> *keywords,
                                    NSMutableDictionary<NSString *, NSMutableSet<NSString *> *> *found,
                                    NSInteger capPerKeyword) {
    if (!bytes || length < 4 || keywords.count == 0) return;
    NSUInteger count = keywords.count;
    const char **needles = calloc(count, sizeof(char *));
    size_t *needleLengths = calloc(count, sizeof(size_t));
    BOOL *capped = calloc(count, sizeof(BOOL));
    BOOL lead[256] = {NO};
    if (!needles || !needleLengths || !capped) { free(needles); free(needleLengths); free(capped); return; }
    for (NSUInteger k = 0; k < count; k++) {
        needles[k] = keywords[k].UTF8String;
        needleLengths[k] = needles[k] ? strlen(needles[k]) : 0;
        if (needleLengths[k] > 0) lead[(uint8_t)needles[k][0]] = YES;
        if (!found[keywords[k]]) found[keywords[k]] = [NSMutableSet set];
    }
    const uint8_t *limit = bytes + length - 1;
    for (const uint8_t *cursor = bytes; cursor < limit; cursor++) {
        if (!lead[cursor[0]]) continue;
        for (NSUInteger k = 0; k < count; k++) {
            if (capped[k] || needleLengths[k] == 0) continue;
            if ((size_t)(limit - cursor) + 1 < needleLengths[k]) continue;
            if (memcmp(cursor, needles[k], needleLengths[k]) != 0) continue;
            NSString *run = CWASCIIRunAt(bytes, length, (size_t)(cursor - bytes));
            NSMutableSet *hits = found[keywords[k]];
            if (run.length > 1) [hits addObject:run];
            if ((NSInteger)hits.count >= capPerKeyword) capped[k] = YES;
            break;
        }
    }
    free(needles); free(needleLengths); free(capped);
}
static void CWE15Report(NSString *source, NSDictionary<NSString *, NSMutableSet<NSString *> *> *found,
                        void (^log)(NSString *), NSInteger perKeyword) {
    NSInteger total = 0;
    for (NSString *keyword in found.allKeys) {
        NSArray *runs = [[found[keyword] allObjects] sortedArrayUsingSelector:@selector(compare:)];
        for (NSInteger i = 0; i < (NSInteger)runs.count && i < perKeyword; i++) {
            NSString *run = runs[i];
            if (run.length > 110) run = [run substringToIndex:110];
            log([NSString stringWithFormat:@"E15 考古 · %@ “%@”：%@", source, keyword, run]);
            total++;
        }
    }
    if (total == 0) log([NSString stringWithFormat:@"E15 考古 · %@ 零命中", source]);
}

+ (void)carkitdMemoryAndStringArchaeology:(void (^)(NSString *))log {
    CWCrashBreadcrumb("E15·考古");
    log(@"E15 考古 · 开始：磁盘串扫描立刻跑；堆扫描内部等 24 秒（E14 的第二次重启与重新按门铃之后，堆里可能有刚被拒绝的痕迹）");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @autoreleasepool {
            // (1) carkitd 二进制本体：iOS 15 的真实路径是 CarKit.framework/Support/carkitd，
            // 两处都试（读不到本身是 no-sandbox/文件存在性的证据）。
            for (NSString *path in @[@"/usr/libexec/carkitd",
                                     @"/System/Library/PrivateFrameworks/CarKit.framework/Support/carkitd"]) {
                NSData *data = [NSData dataWithContentsOfFile:path];
                if (!data) { log([NSString stringWithFormat:@"E15 考古 · %@ 读不到（不存在或无权限）", path]); continue; }
                log([NSString stringWithFormat:@"E15 考古 · %@ %lu 字节，键名扫描", path, (unsigned long)data.length]);
                NSMutableDictionary *found = [NSMutableDictionary dictionary];
                CWScanBufferForKeywords(data.bytes, (size_t)data.length, CWE15StoreKeywords(), found, 8);
                CWE15Report([path lastPathComponent], found, log, 6);
            }
            // (2) dyld 共享缓存：CarKit 等框架的真身只在缓存里（磁盘框架文件是空壳）。
            // 4 MB 流式读，关键字命中即记；跨块边界的字符串可能漏（记录在案）。
            NSString *cacheDirectory = @"/System/Library/Caches/com.apple.dyld";
            NSArray *entries = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:cacheDirectory error:NULL];
            NSUInteger const chunkSize = 4 * 1024 * 1024;
            for (NSString *entry in entries) {
                if (![entry hasPrefix:@"dyld_shared_cache"]) continue;
                NSString *path = [cacheDirectory stringByAppendingPathComponent:entry];
                NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:NULL];
                unsigned long long size = [attrs[NSFileSize] unsignedLongLongValue];
                log([NSString stringWithFormat:@"E15 考古 · %@ %llu MB，流式扫描开始", entry, size >> 20]);
                NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:path];
                if (!handle) { log([NSString stringWithFormat:@"E15 考古 · %@ 打不开", entry]); continue; }
                NSMutableDictionary *found = [NSMutableDictionary dictionary];
                uint64_t scanned = 0, reported = 0;
                CFAbsoluteTime started = CFAbsoluteTimeGetCurrent();
                for (;;) {
                    @autoreleasepool {
                        NSData *chunk = [handle readDataOfLength:chunkSize];
                        if (chunk.length == 0) break;
                        CWScanBufferForKeywords(chunk.bytes, (size_t)chunk.length, CWE15StoreKeywords(), found, 6);
                        scanned += chunk.length;
                        if (scanned - reported >= 512ULL * 1024 * 1024) {
                            reported = scanned;
                            log([NSString stringWithFormat:@"E15 考古 · %@ 已扫 %llu MB（%.0f 秒）", entry, scanned >> 20,
                                CFAbsoluteTimeGetCurrent() - started]);
                        }
                    }
                    BOOL allCapped = YES;
                    for (NSString *keyword in CWE15StoreKeywords()) {
                        if ([found[keyword] count] < 6) { allCapped = NO; break; }
                    }
                    if (allCapped) { log([NSString stringWithFormat:@"E15 考古 · %@ 全部关键字封顶，提前收尾", entry]); break; }
                }
                [handle closeFile];
                log([NSString stringWithFormat:@"E15 考古 · %@ 扫描完成：共 %llu MB、%.0f 秒", entry, scanned >> 20,
                    CFAbsoluteTimeGetCurrent() - started]);
                CWE15Report(entry, found, log, 4);
            }
        }
    });
    // (3) 堆扫描：等 E14 全部落定后读 carkitd 活内存。只用 vm_read_overwrite（ReadRemoteString
    // 已证可用），4 MB 槽探测、连续 128 MB 以上的巨型区跳过（共享缓存映射），预算 512 MB。
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(24 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        pid_t pid = CWFindPID(@"carkitd");
        if (pid <= 0) { log(@"E15 考古 · 堆扫描：carkitd 不在跑（门铃没拉起它），跳过"); return; }
        mach_port_t task = MACH_PORT_NULL;
        CWCrashBreadcrumb("E15·task_for_pid");
        int tfp = task_for_pid(mach_task_self(), (int)pid, &task);
        if (tfp != 0 || task == MACH_PORT_NULL) {
            log([NSString stringWithFormat:@"E15 考古 · 堆扫描：task_for_pid(%d) 失败 %d——与 build 21 远程镜像探测同一权限面", (int)pid, tfp]);
            return;
        }
        log([NSString stringWithFormat:@"E15 考古 · 堆扫描：carkitd pid=%d task 端口到手，区域枚举扫描（预算 512 MB）", (int)pid]);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool {
                // build 40 定案：盲探 4MB 对齐槽 0 命中——carkitd 的映射不在那些
                // 边界上。改用 mach_vm_region_recurse 枚举真实映射区域：跳过不可读
                // 与巨型区（共享缓存镜像），逐区域分块读。前 40 个区域本身先打日志，
                // 这就是“0 命中”谜底的解剖图——下一次再瞎猜地址区间就有据可依。
                // mach_vm_region_recurse 不在 Darwin 模块里；vm_region_recurse_64
                // （<mach/vm_map.h>，arm64 上同一实现）是 SDK 明确给出的替代。
                vm_address_t address = 0;
                vm_size_t size = 0;
                natural_t depth = 0;
                kern_return_t firstFailure = KERN_SUCCESS;
                uint64_t const budget = 512ULL * 1024 * 1024;
                uint64_t const chunkSize = 1024ULL * 1024;
                uint64_t const giantLimit = 128ULL * 1024 * 1024;
                uint8_t *buffer = malloc(1024 * 1024);
                NSUInteger regions = 0, regionsLogged = 0, regionsReadable = 0, giantSkipped = 0;
                uint64_t bytesScanned = 0;
                NSUInteger readChunks = 0;
                NSMutableDictionary *found = [NSMutableDictionary dictionary];
                if (buffer) {
                    while (bytesScanned < budget && regions < 200000) {
                        vm_region_submap_info_data_64_t info;
                        mach_msg_type_number_t infoCount = VM_REGION_SUBMAP_INFO_COUNT_64;
                        kern_return_t kr = vm_region_recurse_64(task, &address, &size, &depth,
                                                               (vm_region_recurse_info_t)&info, &infoCount);
                        if (kr != KERN_SUCCESS) { firstFailure = kr; break; }
                        if (info.is_submap) { depth++; continue; }
                        regions++;
                        if (regionsLogged < 40) {
                            regionsLogged++;
                            log([NSString stringWithFormat:@"E15 考古 · carkitd 区域 %lu：0x%llx + %llu KB（r%d w%d x%d，共享 %d）",
                                (unsigned long)regionsLogged, (unsigned long long)address,
                                (unsigned long long)(size >> 10),
                                (info.protection & VM_PROT_READ) ? 1 : 0,
                                (info.protection & VM_PROT_WRITE) ? 1 : 0,
                                (info.protection & VM_PROT_EXECUTE) ? 1 : 0,
                                (int)info.share_mode]);
                        }
                        if (!(info.protection & VM_PROT_READ)) { address += size; continue; }
                        if (size > giantLimit) { giantSkipped++; address += size; continue; }
                        regionsReadable++;
                        for (uint64_t offset = 0; offset < size && bytesScanned < budget; offset += chunkSize) {
                            uint64_t length = MIN(chunkSize, size - offset);
                            vm_size_t got = 0;
                            if (vm_read_overwrite(task, (vm_address_t)(address + offset), (vm_size_t)length,
                                                  (vm_address_t)(uintptr_t)buffer, &got) != KERN_SUCCESS) continue;
                            bytesScanned += got;
                            readChunks++;
                            CWScanBufferForKeywords(buffer, (size_t)got, CWE15HeapKeywords(), found, 8);
                        }
                        address += size;
                    }
                }
                free(buffer);
                mach_port_deallocate(mach_task_self(), task);
                log([NSString stringWithFormat:@"E15 考古 · 堆扫描完成：区域 %lu 个（可读 %lu、巨型跳过 %lu）、实读 %lu MB（%lu 块）",
                    (unsigned long)regions, (unsigned long)regionsReadable, (unsigned long)giantSkipped,
                    (unsigned long)(bytesScanned >> 20), (unsigned long)readChunks]);
                if (firstFailure != KERN_SUCCESS)
                    log([NSString stringWithFormat:@"E15 考古 · 区域枚举提前终止：vm_region_recurse_64 返回 %d——%s",
                        (int)firstFailure, regions == 0 ? "第一次调用即失败（上次 0 区域之谜）" : "中途失败"]);
                CWE15Report(@"carkitd堆", found, log, 8);
            }
        });
    });
}
- (void)reportDiag:(NSString *)text {
    void (^block)(NSString *) = self.onDiagnostic;
    if (!block) return;
    dispatch_async(dispatch_get_main_queue(), ^{ block(text); });
}
- (BOOL)startWithIdentifier:(NSString *)identifier transportType:(NSUInteger)transportType error:(NSError **)error {
    [self stop];
    if (transportType != 1 && transportType != 2 && transportType != 3 && transportType != 8) return Failed(error, @"不支持的本机传输类型。");
#if TARGET_OS_MACCATALYST || TARGET_OS_SIMULATOR
    return Failed(error, @"This transport test requires a physical iPhone; Catalyst and Simulator are not supported.");
#else
    @try {
        Class cls = NSClassFromString(@"ACCTransportClient");
        if (!cls) {
            [[NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/CoreAccessories.framework"] load];
            cls = NSClassFromString(@"ACCTransportClient");
        }
        if (!cls || !HasMethod(cls, @"sharedClient", 0))
            return Failed(error, @"CoreAccessories ACCTransportClient is unavailable on this iOS build.");
        self.client = ((id (*)(id, SEL))objc_msgSend)(cls, NSSelectorFromString(@"sharedClient"));
        NSString *create = @"createConnectionWithType:andIdentifier:";
        NSString *endpoint = @"createEndpointWithTransportType:andProtocol:andIdentifier:andDataOutHandler:forConnectionWithUUID:publishConnection:";
        if (!HasMethod(self.client, create, 2) || !HasMethod(self.client, endpoint, 6) ||
            !HasMethod(self.client, @"processIncomingData:forEndpointWithUUID:", 2) ||
            !HasMethod(self.client, @"destroyEndpointWithUUID:", 1) ||
            !HasMethod(self.client, @"destroyConnectionWithUUID:", 1)) {
            [self stop];
            return Failed(error, @"CoreAccessories transport methods are unavailable or have changed.");
        }
        // The delegate probe goes in before any connection exists, so callbacks from the very
        // first createConnection are captured. CoreAccessories calls back on its own queue.
        if (HasMethod(self.client, @"setDelegate:", 1)) {
            ACCDelegateTrampoline *trampoline = [[ACCDelegateTrampoline alloc] init];
            __weak DirectAccessoryTransport *weakSelf = self;
            trampoline.onLog = ^(NSString *message) {
                DirectAccessoryTransport *strongSelf = weakSelf;
                if (strongSelf.onDiagnostic) strongSelf.onDiagnostic(message);
            };
            self.delegateProbe = trampoline;
            ((void (*)(id, SEL, id))objc_msgSend)(self.client, NSSelectorFromString(@"setDelegate:"), trampoline);
            [self reportDiag:@"ACC 委托探针已安装（setDelegate:），本回合 CoreAccessories 的回调都会记录"];
        } else {
            [self reportDiag:@"ACC 委托探针不可用：setDelegate: 缺失"];
        }
        // The server daemon must already be running (the transport works), so this is a no-op
        // or an error; either outcome is evidence about how the client reaches the server.
        if (HasMethod(self.client, @"launchServer", 0)) {
            @try {
                ((void (*)(id, SEL))objc_msgSend)(self.client, NSSelectorFromString(@"launchServer"));
                [self reportDiag:@"已调用 launchServer（返回值类型未知，忽略）"];
            } @catch (NSException *exception) {
                [self reportDiag:[NSString stringWithFormat:@"launchServer 异常 %@", exception.name]];
            }
        }
        // Try connection type 2, then 1; the Wi-Fi endpoint uses transport type 2.
        // Which one the OS accepts is logged because iOS 15 may fall back to type 1.
        CWCrashBreadcrumb("transport·建连接");
        id connection = ((id (*)(id, SEL, NSUInteger, id))objc_msgSend)(self.client, NSSelectorFromString(create), 2, identifier);
        NSUInteger usedType = 2;
        if (!connection) {
            connection = ((id (*)(id, SEL, NSUInteger, id))objc_msgSend)(self.client, NSSelectorFromString(create), 1, identifier);
            usedType = 1;
        }
        if (![connection isKindOfClass:NSString.class]) {
            [self stop];
            return Failed(error, @"CoreAccessories refused the connection. This signed app may lack access to the private transport.");
        }
        self.connectionTypeDescription = usedType == 2 ? @"2" : @"1";
        self.connection = connection;
        if (self.publishExplicitly && HasMethod(self.client, @"publishConnectionWithUUID:", 1)) {
            @try {
                ((void (*)(id, SEL, id))objc_msgSend)(self.client,
                    NSSelectorFromString(@"publishConnectionWithUUID:"), self.connection);
                [self reportDiag:@"ACC 显式发布 · publishConnectionWithUUID: 已调用"];
            } @catch (NSException *exception) {
                [self reportDiag:[NSString stringWithFormat:@"ACC 显式发布 · 异常 %@", exception.name]];
            }
        }
        if (self.registerPropertyHandlers) [self installPropertyHandlers];
        self.generation = NSUUID.UUID;
        NSUUID *generation = self.generation;
        __weak DirectAccessoryTransport *weakSelf = self;
        // Transport callback signature: v32@?0@\"NSString\"8@\"NSString\"16@\"NSData\"24.
        // 崩溃A同类补漏（build 39 两次崩溃：fault 0x130，pc 在 libobjc）：这是最后一个
        // 还用 ARC 对象参数的守护进程回调块。会话间隔 <2 秒时 accessoryd 侧旧销毁未结算
        // 完，数据回调的对象槽会送达裸标量（0x130）——第一行 isKindOfClass: 就对 0x130
        // 发消息，SIGSEGV 发生在收数据块面包屑之前，所以两份崩溃日志的最后阶段都停在
        // 上一条同步调用上。参数一律 void*，先过 CWIsPlausibleObject 闸门再当对象用。
        void (^handler)(void *, void *, void *) = ^(void *endpointUUIDRaw, void *connectionUUIDRaw, void *dataRaw) {
            CWCrashBreadcrumb("transport·收数据块前");
            if (!CWIsPlausibleObject(dataRaw)) {
                CWCrashBreadcrumb("transport·收数据块·裸值");
                dispatch_async(dispatch_get_main_queue(), ^{
                    DirectAccessoryTransport *strongSelf = weakSelf;
                    if (strongSelf.onDiagnostic)
                        strongSelf.onDiagnostic([NSString stringWithFormat:
                            @"ACC 数据回调 · 对象槽收到裸值（端点=%@，连接=%@，数据=%@），本块已丢弃——这就是 build 39 崩溃根因的现场证据",
                            DescribeCallbackValue(endpointUUIDRaw), DescribeCallbackValue(connectionUUIDRaw),
                            DescribeCallbackValue(dataRaw)]);
                });
                return;
            }
            CWCrashBreadcrumb("transport·收数据块");
            __unsafe_unretained NSData *data = (__bridge NSData *)dataRaw;
            if (![data isKindOfClass:NSData.class] || data.length > 65536) return;
            NSData *copy = [data copy];
            dispatch_async(dispatch_get_main_queue(), ^{
                CWCrashBreadcrumb("transport·投递数据块");
                DirectAccessoryTransport *strongSelf = weakSelf;
                if ([strongSelf.generation isEqual:generation] && strongSelf.onData) strongSelf.onData(copy);
            });
        };
        CWCrashBreadcrumb("transport·建端点");
        id result = ((id (*)(id, SEL, NSUInteger, NSUInteger, id, id, id, BOOL))objc_msgSend)(
            self.client, NSSelectorFromString(endpoint), transportType, 4, nil, handler, self.connection, YES);
        if (![result isKindOfClass:NSString.class]) {
            [self stop];
            return Failed(error, @"CoreAccessories refused to publish an iAP2 endpoint.");
        }
        self.endpoint = result;
        return YES;
    } @catch (NSException *exception) {
        [self stop];
        return Failed(error, [NSString stringWithFormat:@"CoreAccessories exception: %@", exception.name]);
    }
#endif
}
- (void)dumpObjectMethod:(NSString *)name label:(NSString *)label argument:(NSString *)argument {
    if (!self.client) return;
    if (!HasMethod(self.client, name, 1)) {
        [self reportDiag:[NSString stringWithFormat:@"%@ · %@：方法不可用", label, name]];
        return;
    }
    @try {
        CWCrashBreadcrumb([NSString stringWithFormat:@"dump·%@", name].UTF8String);
        // ACC getter 会返回裸值：propertiesForEndpointWithUUID: 在 build 37 崩溃日志里
        // 回过 0x130（与属性回调传过的原始整数同款）。id 局部变量会被 ARC 在作用域
        // 退出时 objc_release——释放 0x130 同样是 SIGSEGV。__unsafe_unretained 关掉
        // 释放，描述一律走 DescribeCallbackValue 的闸门（小整数/非堆指针不当对象读）。
        __unsafe_unretained id result = ((id (*)(id, SEL, id))objc_msgSend)(self.client, NSSelectorFromString(name), argument);
        CWCrashBreadcrumb([NSString stringWithFormat:@"dump·%@·已返回", name].UTF8String);
        [self reportDiag:[NSString stringWithFormat:@"%@ · %@：%@", label, argument, DescribeCallbackValue((__bridge void *)result)]];
    } @catch (NSException *exception) {
        [self reportDiag:[NSString stringWithFormat:@"%@ · 调用异常 %@", label, exception.name]];
    }
}
- (void)dumpSignatures {
    if (!self.client) return;
    for (NSString *name in @[@"setConnectionAuthenticated:state:",
                             @"setProperties:forConnectionWithUUID:",
                             @"setProperties:forEndpointWithUUID:",
                             @"setAccessoryInfo:forEndpointWithUUID:",
                             @"setHandler:forConnectionProperty:",
                             @"setHandler:forEndpointProperty:"]) {
        SEL selector = NSSelectorFromString(name);
        CWCrashBreadcrumb([NSString stringWithFormat:@"签名·查方法 %@", name].UTF8String);
        if (![self.client respondsToSelector:selector]) {
            [self reportDiag:[NSString stringWithFormat:@"ACC 方法缺失 · %@", name]];
            continue;
        }
        CWCrashBreadcrumb([NSString stringWithFormat:@"签名·取签名 %@", name].UTF8String);
        NSMethodSignature *signature = [self.client methodSignatureForSelector:selector];
        NSMutableString *types = [NSMutableString string];
        for (NSUInteger index = 0; index < signature.numberOfArguments; index++) {
            [types appendFormat:@"%@ ",
                [NSString stringWithUTF8String:[signature getArgumentTypeAtIndex:index] ?: "?"]];
        }
        [self reportDiag:[NSString stringWithFormat:@"ACC 签名 · %@：参数 %lu 个（%@）返回 %@",
            name, (unsigned long)signature.numberOfArguments, types,
            [NSString stringWithUTF8String:signature.methodReturnType ?: "?"]]];
    }
}
- (void)dumpConnectionState:(NSString *)tag {
    if (!self.client || !self.connection) {
        [self reportDiag:[NSString stringWithFormat:@"ACC 状态 · %@：连接不存在", tag]];
        return;
    }
    [self reportDiag:[NSString stringWithFormat:@"ACC 状态快照 · %@（连接 %@，端点 %@）", tag, self.connection, self.endpoint ?: @"无"]];
    CWCrashBreadcrumb([NSString stringWithFormat:@"dumpConnectionState·%@", tag].UTF8String);
    [self dumpObjectMethod:@"identifierForConnectionWithUUID:" label:@"连接标识" argument:self.connection];
    [self dumpObjectMethod:@"propertiesForConnectionWithUUID:" label:@"连接属性" argument:self.connection];
    [self dumpObjectMethod:@"endpointUUIDsForConnectionWithUUID:" label:@"连接下端点" argument:self.connection];
    [self dumpObjectMethod:@"accessoryInfoForConnectionWithUUID:" label:@"连接配件信息" argument:self.connection];
    if (HasMethod(self.client, @"isConnectionAuthenticated:", 1)) {
        @try {
            CWCrashBreadcrumb("dump·isConnectionAuthenticated");
            BOOL authenticated = ((BOOL (*)(id, SEL, id))objc_msgSend)(self.client,
                NSSelectorFromString(@"isConnectionAuthenticated:"), self.connection);
            [self reportDiag:[NSString stringWithFormat:@"连接级认证 · isConnectionAuthenticated: %@",
                authenticated ? @"是" : @"否"]];
        } @catch (NSException *exception) {
            [self reportDiag:[NSString stringWithFormat:@"连接级认证 · 调用异常 %@", exception.name]];
        }
    } else {
        [self reportDiag:@"连接级认证 · isConnectionAuthenticated: 不可用"];
    }
    if (HasMethod(self.client, @"authStatusForConnectionWithUUID:authType:", 2)) {
        for (NSUInteger type = 0; type <= 7; type++) {
            @try {
                CWCrashBreadcrumb([NSString stringWithFormat:@"dump·authStatus type %lu", (unsigned long)type].UTF8String);
                NSInteger status = ((NSInteger (*)(id, SEL, id, NSUInteger))objc_msgSend)(self.client,
                    NSSelectorFromString(@"authStatusForConnectionWithUUID:authType:"), self.connection, type);
                [self reportDiag:[NSString stringWithFormat:@"认证状态 · authType %lu → %ld", (unsigned long)type, (long)status]];
            } @catch (NSException *exception) {
                [self reportDiag:[NSString stringWithFormat:@"认证状态 · authType %lu 调用异常 %@", (unsigned long)type, exception.name]];
            }
        }
    } else {
        [self reportDiag:@"认证状态 · authStatusForConnectionWithUUID:authType: 不可用"];
    }
    if (self.endpoint.length > 0) {
        [self dumpObjectMethod:@"identifierForEndpointWithUUID:" label:@"端点标识" argument:self.endpoint];
        [self dumpObjectMethod:@"propertiesForEndpointWithUUID:" label:@"端点属性" argument:self.endpoint];
        [self dumpObjectMethod:@"accessoryInfoForEndpointWithUUID:" label:@"端点配件信息" argument:self.endpoint];
        [self dumpObjectMethod:@"connectionUUIDForEndpointWithUUID:" label:@"端点所属连接" argument:self.endpoint];
    }
    CWCrashBreadcrumb("dump·dumpRuntime");
    [self dumpRuntime];
    CWCrashBreadcrumb("dump·dumpSignatures");
    [self dumpSignatures];
}
- (NSString *)authSummary {
    if (!self.client || !self.connection) return @"ACC连接认证=无连接";
    if (!HasMethod(self.client, @"isConnectionAuthenticated:", 1)) return @"ACC连接认证=方法不可用";
    @try {
        BOOL authenticated = ((BOOL (*)(id, SEL, id))objc_msgSend)(self.client,
            NSSelectorFromString(@"isConnectionAuthenticated:"), self.connection);
        return authenticated ? @"ACC连接认证=是" : @"ACC连接认证=否";
    } @catch (NSException *exception) {
        return @"ACC连接认证=调用异常";
    }
}
- (void)attemptSelfAuthentication {
    if (!self.client || !self.connection) {
        [self reportDiag:@"ACC 自证 · 连接不存在"];
        return;
    }
    NSString *name = @"setConnectionAuthenticated:state:";
    if (!HasMethod(self.client, name, 2)) {
        [self reportDiag:@"ACC 自证 · setConnectionAuthenticated:state: 不可用"];
        return;
    }
    CWCrashBreadcrumb("自证·取签名");
    NSMethodSignature *signature = [self.client methodSignatureForSelector:NSSelectorFromString(name)];
    NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
    [invocation setSelector:NSSelectorFromString(name)];
    [invocation setTarget:self.client];
    [invocation retainArguments];
    NSMutableString *plan = [NSMutableString string];
    BOOL filled = YES;
    for (NSUInteger index = 2; index < signature.numberOfArguments; index++) {
        const char *type = [signature getArgumentTypeAtIndex:index];
        if (type == NULL) { filled = NO; break; }
        if (type[0] == '@') {
            void *value = (__bridge void *)self.connection;
            [invocation setArgument:&value atIndex:index];
            [plan appendString:@"对象=连接UUID "];
        } else if (strlen(type) == 1 && (type[0] == 'B' || type[0] == 'c')) {
            BOOL value = YES;
            [invocation setArgument:&value atIndex:index];
            [plan appendString:@"是(BOOL) "];
        } else if (strlen(type) == 1) {
            NSInteger value = 1;
            [invocation setArgument:&value atIndex:index];
            [plan appendString:@"1(整数) "];
        } else {
            filled = NO;
            [plan appendFormat:@"未知类型%s ", type];
        }
    }
    if (!filled) {
        [self reportDiag:[NSString stringWithFormat:@"ACC 自证 · 参数类型无法安全填充（%@），只记录签名不调用", plan]];
        return;
    }
    [self reportDiag:[NSString stringWithFormat:@"ACC 自证 · 按真实签名填参（%@）调用 setConnectionAuthenticated:state:", plan]];
    @try {
        CWCrashBreadcrumb("自证·invoke");
        [invocation invoke];
        CWCrashBreadcrumb("自证·查结果");
        [self reportDiag:[NSString stringWithFormat:@"ACC 自证 · 调用完成，随后状态：%@", [self authSummary]]];
    } @catch (NSException *exception) {
        [self reportDiag:[NSString stringWithFormat:@"ACC 自证 · 调用异常 %@，随后状态：%@", exception.name, [self authSummary]]];
    }
}
- (void)installPropertyHandlers {
    if (!self.client) return;
    __weak DirectAccessoryTransport *weakSelf = self;
    NSDictionary<NSString *, NSArray<NSString *> *> *groups = @{
        @"setHandler:forConnectionProperty:": @[@"TransportType", @"ConnectionType", @"iAP2_Initialized"],
        @"setHandler:forEndpointProperty:": @[@"iAP2_Initialized", @"CarPlayAvailable", @"CarPlayTransport"],
    };
    for (NSString *name in groups) {
        if (!HasMethod(self.client, name, 2)) {
            [self reportDiag:[NSString stringWithFormat:@"ACC 处理器 · %@ 不可用", name]];
            continue;
        }
        for (NSString *key in groups[name]) {
            void (^handler)(void *) = ^(void *value) {
                CWCrashBreadcrumb([NSString stringWithFormat:@"处理器回调·%@", key].UTF8String);
                DirectAccessoryTransport *strongSelf = weakSelf;
                if (!strongSelf) return;
                dispatch_async(dispatch_get_main_queue(), ^{
                    [strongSelf reportDiag:[NSString stringWithFormat:@"ACC 处理器回调 · %@ = %@", key, DescribeCallbackValue(value)]];
                });
            };
            @try {
                CWCrashBreadcrumb([NSString stringWithFormat:@"注册处理器·%@", key].UTF8String);
                ((void (*)(id, SEL, id, id))objc_msgSend)(self.client, NSSelectorFromString(name), handler, key);
                [self reportDiag:[NSString stringWithFormat:@"ACC 处理器 · 已为 %@ 注册 %@", key, [name containsString:@"Endpoint"] ? @"端点" : @"连接"]];
            } @catch (NSException *exception) {
                [self reportDiag:[NSString stringWithFormat:@"ACC 处理器 · %@ 注册异常 %@", key, exception.name]];
            }
        }
    }
}
- (void)dumpRuntime {
    if (!self.client) return;
    @try {
        unsigned int count = 0;
        Ivar *ivars = class_copyIvarList(object_getClass(self.client), &count);
        NSMutableArray<NSString *> *names = [NSMutableArray array];
        for (unsigned int i = 0; ivars && i < count && i < 30; i++) {
            const char *name = ivar_getName(ivars[i]);
            [names addObject:name ? @(name) : @"?"];
        }
        if (ivars) free(ivars);
        [self reportDiag:[NSString stringWithFormat:@"ACC 实例变量（%u 个）：%@", count, [names componentsJoinedByString:@" "]]];
    } @catch (NSException *exception) {
        [self reportDiag:[NSString stringWithFormat:@"ACC 实例变量转储异常 %@", exception.name]];
    }
    SEL server = NSSelectorFromString(@"serverConnection");
    if ([self.client respondsToSelector:server]) {
        @try {
            CWCrashBreadcrumb("dumpRuntime·serverConnection");
            __unsafe_unretained id connection = ((id (*)(id, SEL))objc_msgSend)(self.client, server);
            [self reportDiag:[NSString stringWithFormat:@"ACC 服务连接 · %@", DescribeCallbackValue((__bridge void *)connection)]];
            if (CWIsPlausibleObject((__bridge void *)connection) && [connection respondsToSelector:@selector(endpoint)]) {
                __unsafe_unretained id endpoint = ((id (*)(id, SEL))objc_msgSend)(connection, NSSelectorFromString(@"endpoint"));
                [self reportDiag:[NSString stringWithFormat:@"ACC 服务连接端点 · %@", DescribeCallbackValue((__bridge void *)endpoint)]];
            }
        } @catch (NSException *exception) {
            [self reportDiag:[NSString stringWithFormat:@"ACC 服务连接转储异常 %@", exception.name]];
        }
    }
    for (NSString *name in @[@"connectionPropertyChangeHandlers", @"endpointPropertyChangeHandlers"]) {
        SEL selector = NSSelectorFromString(name);
        if (![self.client respondsToSelector:selector]) continue;
        @try {
            CWCrashBreadcrumb([NSString stringWithFormat:@"dumpRuntime·%@", name].UTF8String);
            __unsafe_unretained id handlers = ((id (*)(id, SEL))objc_msgSend)(self.client, selector);
            [self reportDiag:[NSString stringWithFormat:@"ACC 变更处理器表 · %@：%@", name, DescribeCallbackValue((__bridge void *)handlers)]];
        } @catch (NSException *exception) {
            [self reportDiag:[NSString stringWithFormat:@"ACC 变更处理器表 · %@ 异常 %@", name, exception.name]];
        }
    }
}
- (BOOL)writeProperty:(NSString *)key value:(id)value endpointLevel:(BOOL)endpointLevel {
    NSString *level = endpointLevel ? @"端点" : @"连接";
    if (!self.client) { [self reportDiag:[NSString stringWithFormat:@"ACC 写属性 · %@：客户端不存在", level]]; return NO; }
    if (key.length == 0) { [self reportDiag:[NSString stringWithFormat:@"ACC 写属性 · %@：键为空", level]]; return NO; }
    id target = endpointLevel ? self.endpoint : self.connection;
    if (![target isKindOfClass:NSString.class]) {
        [self reportDiag:[NSString stringWithFormat:@"ACC 写属性 · %@尚未建立（%@ = %@）", level, key, value]];
        return NO;
    }
    NSString *name = endpointLevel ? @"setProperties:forEndpointWithUUID:" : @"setProperties:forConnectionWithUUID:";
    if (!HasMethod(self.client, name, 2)) {
        [self reportDiag:[NSString stringWithFormat:@"ACC 写属性 · %@ 不可用", name]];
        return NO;
    }
    NSDictionary *properties = @{key: value ?: NSNull.null};
    @try {
        CWCrashBreadcrumb([NSString stringWithFormat:@"写属性·%@·%@", level, key].UTF8String);
        ((void (*)(id, SEL, id, id))objc_msgSend)(self.client, NSSelectorFromString(name), properties, target);
        [self reportDiag:[NSString stringWithFormat:@"ACC 写属性 · %@ %@ = %@ → 调用完成", level, key, value]];
        // 读回 getter（propertiesForEndpointWithUUID:/propertiesForConnectionWithUUID:）已删除：
        // 守护进程状态残留时 getter 会返回裸值（如 0x130），系统 ARC 侧 objc_autoreleaseReturnValue
        // 把它塞进主线程自动释放池，当前主队列块结束时弹池 objc_release(0x130) → SIGSEGV。
        // 这就是 build 37/39/40 四次同签名崩溃的根因；读回证据已从完整运行的日志里采齐。
        return YES;
    } @catch (NSException *exception) {
        [self reportDiag:[NSString stringWithFormat:@"ACC 写属性 · %@ 异常 %@", level, exception.name]];
        return NO;
    }
}
- (BOOL)setEndpointProperty:(NSString *)key value:(id)value {
    return [self writeProperty:key value:value endpointLevel:YES];
}
- (BOOL)setConnectionProperty:(NSString *)key value:(id)value {
    return [self writeProperty:key value:value endpointLevel:NO];
}
- (BOOL)sendData:(NSData *)data error:(NSError **)error {
    if (!self.endpoint || !self.client) return Failed(error, @"Direct transport is not open.");
    @try {
        CWCrashBreadcrumb("transport·发送iAP2");
        ((void (*)(id, SEL, id, id))objc_msgSend)(self.client,
            NSSelectorFromString(@"processIncomingData:forEndpointWithUUID:"), data, self.endpoint);
        CWCrashBreadcrumb("transport·发送iAP2·已返回");
        return YES;
    } @catch (NSException *exception) {
        return Failed(error, [NSString stringWithFormat:@"CoreAccessories write exception: %@", exception.name]);
    }
}
- (void)stop {
    CWCrashBreadcrumb("transport·stop");
    self.generation = nil;
    @try {
        if (self.client && HasMethod(self.client, @"setDelegate:", 1))
            ((void (*)(id, SEL, id))objc_msgSend)(self.client, NSSelectorFromString(@"setDelegate:"), nil);
    } @catch (NSException *exception) { /* The probe is dropped regardless. */ }
    self.delegateProbe = nil;
    // 12-02 崩溃日志（122152）5 秒内 3 次启动、崩在第 3 次会话发完 0x1D1 之后：
    // 前一次会话的销毁在 accessoryd 侧异步结算，新会话立刻复用同一个 sharedClient
    // 建对象。销毁/创建交错时客户端内部字典可能被并发改写。每次销毁前后都留面包屑，
    // 下次崩溃能看出是否死在销毁路径上。
    @try {
        if (self.endpoint && HasMethod(self.client, @"destroyEndpointWithUUID:", 1)) {
            CWCrashBreadcrumb("transport·销毁端点");
            ((void (*)(id, SEL, id))objc_msgSend)(self.client, NSSelectorFromString(@"destroyEndpointWithUUID:"), self.endpoint);
            CWCrashBreadcrumb("transport·销毁端点已返回");
        }
    } @catch (NSException *exception) { /* Continue cleaning up the connection. */ }
    @try {
        if (self.connection && HasMethod(self.client, @"destroyConnectionWithUUID:", 1)) {
            CWCrashBreadcrumb("transport·销毁连接");
            ((void (*)(id, SEL, id))objc_msgSend)(self.client, NSSelectorFromString(@"destroyConnectionWithUUID:"), self.connection);
            CWCrashBreadcrumb("transport·销毁连接已返回");
        }
    } @catch (NSException *exception) { /* State is cleared even when the OS refuses cleanup. */ }
    self.endpoint = nil; self.connection = nil; self.client = nil;
}
- (void)dealloc { [self stop]; }
@end
