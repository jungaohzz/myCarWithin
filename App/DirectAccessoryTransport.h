#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
NS_ASSUME_NONNULL_BEGIN

/// Darwin notification without <notify.h>: the iOS SDK does not publish that header to
/// Swift, and libsystem_notify only declares the entry points in it. Returns the
/// notification token, or -1 when registration failed.
int CWDarwinNotifyRegister(NSString *name, dispatch_queue_t queue, void (^handler)(void));
void CWDarwinNotifyCancel(int token);

/// Crash evidence. A sigaction handler with SA_SIGINFO records, for the crashing thread:
/// the signal, the fault address, pc/lr/fp/sp from the ucontext, a short frame-pointer
/// walk, and the last breadcrumb (with its thread and sequence number). The old handler
/// only wrote a fixed sentence, which said nothing about WHERE the process died.
void CWCrashSetLogFD(int fd);
void CWCrashInstallHandlers(void);
/// Copies the text into a static buffer; the pointer only has to stay valid for the call.
void CWCrashBreadcrumb(const char *crumb);

/// Direct accessory transport. All methods and callbacks run on the main queue.
@interface DirectAccessoryTransport : NSObject
@property(nonatomic, copy, nullable) void (^onData)(NSData *data);
/// Diagnostics line from the CoreAccessories layer (delegate callbacks, properties,
/// connection-level auth state). Arrives on an arbitrary thread; hop to main before use.
@property(nonatomic, copy, nullable) void (^onDiagnostic)(NSString *message);
/// "2" or "1" once the connection exists; nil before start. Which type CoreAccessories
/// actually accepted differs across iOS versions and decides how CarPlay sees the endpoint.
@property(nonatomic, readonly, nullable) NSString *connectionTypeDescription;
/// The CoreAccessories client surface this iOS build offers, with every method name.
+ (NSString *)apiSummary;
- (BOOL)startWithIdentifier:(NSString *)identifier transportType:(NSUInteger)transportType error:(NSError **)error;
- (BOOL)sendData:(NSData *)data error:(NSError **)error;
- (void)stop;
/// Dumps connection/endpoint properties, identifiers and connection-level auth state.
/// Read-only evidence: how CoreAccessories classifies our software endpoint.
- (void)dumpConnectionState:(NSString *)tag;
/// Compact heartbeat line for the connection-level authenticated flag.
- (NSString *)authSummary;
/// Experiment: signature-guarded attempt to flip the connection-level authenticated flag.
- (void)attemptSelfAuthentication;
/// Experiment: write one endpoint property, e.g. iAP2_Initialized. Logs the result and
/// the property table before/after so a rejected write is still evidence.
- (BOOL)setEndpointProperty:(NSString *)key value:(id)value;
/// Experiment: same for a connection-level property.
- (BOOL)setConnectionProperty:(NSString *)key value:(id)value;
/// Experiment: register property change handlers for plausible CarPlay keys.
@property(nonatomic) BOOL registerPropertyHandlers;
/// Experiment: call publishConnectionWithUUID: explicitly before the endpoint exists.
@property(nonatomic) BOOL publishExplicitly;
/// Every class CoreAccessories exports, filtered to Car/Air/Session names, with
/// method lists for the interesting ones. Answers "does 15.6 even ship this logic".
+ (NSString *)coreAccessoriesClassSummary;
/// Opens a real XPC connection to a Mach service and reports handshake outcome.
/// Connecting and cancelling is side-effect free; the daemon sees a short-lived client.
+ (void)xpcProbe:(NSString *)service log:(void (^)(NSString *message))log;
/// Reads the MachServices names the system daemons actually registered with launchd
/// (LaunchDaemon plists + the ACCCarPlayService XPC bundle plist), logs the origins
/// once, then XPC-probes each real name. The guessed names all returned "invalid".
+ (void)probeRealMachServices:(NSString *)tag log:(void (^)(NSString *message))log;
/// CarKit private-API experiment: build a CARSessionRequestHost (display name,
/// identifier, port, public key from the bundled leaf cert) and invoke
/// startSessionWithHost:completion: on CARSessionRequestClient — the system's own
/// same-device CarPlay request path, instead of waiting for accessoryd to act on 0x4301.
+ (void)attemptCarKitSessionRequestWithDisplayName:(NSString *)displayName
                                          deviceID:(NSString *)deviceID
                                              port:(NSUInteger)port
                                               log:(void (^)(NSString *message))log;
/// fullLadder=NO：E14 post-restart re-ring, E0 control + one immediate E1 doorbell
/// only (the 5-variant ladder never differed from the first ring across 20+ runs,
/// and re-running it was the bulk of the +63→+84s tail).
+ (void)attemptCarKitSessionRequestWithDisplayName:(NSString *)displayName
                                          deviceID:(NSString *)deviceID
                                              port:(NSUInteger)port
                                      fullLadder:(BOOL)fullLadder
                                               log:(void (^)(NSString *message))log;
/// One snapshot of CARSessionStatus.currentSession: @"nil" for no session,
/// otherwise a description with session details; nil means CARSessionStatus is
/// structurally unavailable on this OS (permanently — caller should stop polling).
/// A fresh instance per call reads the state as of the call, not a stale observer.
+ (nullable NSString *)carKitCurrentSessionSnapshot;
/// Reads the code-signing entitlements of carkitd/accessoryd/ACCCarPlayService via
/// SecStaticCode, once per process. What the daemons hold hints at what client
/// requirements they may enforce.
+ (void)logDaemonEntitlements:(void (^)(NSString *message))log;
/// CARSessionStatus via initForCarPlayShell: the shell's own entry, plus currentSession.
+ (void)logCarPlayShellProbe:(void (^)(NSString *message))log;
/// CRPairedVehicleManager vehicles + carkitd pairing state on disk (Preferences, Library/CarKit).
+ (void)logPairedVehicles:(void (^)(NSString *message))log;
/// Kernel process list via libproc. The ps/launchctl binaries are absent on iOS,
/// so this is the only way to see whether iapd/carplay-like processes run at all.
+ (NSString *)processListSummary;
/// Names and paths of processes whose name or path matches the given needles.
+ (NSString *)processDetailFor:(NSArray<NSString *> *)needles;
/// This process's own entitlements via SecTask, to confirm no-sandbox took effect.
+ (NSString *)ownEntitlements;
/// task_for_pid + remote dyld image walk: whether a running process (iapd,
/// backboardd, SpringBoard) actually loads CarPlay-ish code on this iOS build.
+ (NSString *)remoteImageListForProcessNames:(NSArray<NSString *> *)names;
/// _dyld_shared_cache_contains_path for each candidate framework path: is the
/// code even present in the OS image, independent of whether anything runs it.
+ (NSString *)sharedCacheContainment;
/// dlopen CarKit/CarPlay/CarPlayServices/CarPlayUIServices/CarAccessoryFramework and
/// enumerate their classes, dumping selectors of session-request classes, plus each
/// framework's Info.plist version and XPCService/extension entries. Answers "does
/// iOS 15.6 ship the session-request logic carplayd would run".
+ (NSString *)frameworkClassSummary;
/// Raw net.inet.tcp.pcblist snapshot: record count plus leading raw bytes,
/// because socket structs differ per OS version and hex can be decoded offline.
+ (NSString *)tcpSocketTableSummary;
/// Record count only, cheap enough to poll every few seconds: a daemon that
/// starts connecting out leaves a record behind even if the attempt fails.
+ (NSInteger)tcpSocketRecordCount;
/// Same for net.inet.udp.pcblist: mDNS/AirPlay discovery and AirPlay media are UDP,
/// and a UDP listener is invisible to the TCP table.
+ (NSString *)udpSocketTableSummary;
/// Keychain items in the accessory-related access groups (attributes only).
+ (NSString *)keychainSummary;
/// E7: data bodies of the apple-isc-keychain identity items (length + first 32
/// bytes hex), plus an equality comparison between ours and the reference PoC's
/// identity — same blob means shared identity material, different means each
/// app registered its own.
+ (NSString *)keychainIdentityDump;
/// E6: read-only ACCCarPlay oracles (isCarPlayPairedWithCertSerial: etc.) called
/// with the bundled leaf cert serial, plus a dump of com.apple.carplay.plist
/// pairings — separates "eligibility refused" from "message never reached the
/// decision layer" after the silent 0x4301.
+ (void)logACCCarPlayOracles:(void (^)(NSString *message))log;
/// E9: code-signing entitlements of the reference PoC (SameDeviceCarPlayPoC)
/// located under /var/containers/Bundle/Application — the entitlement diff
/// against ours is the candidate admission key.
+ (void)logReferencePoCEntitlements:(void (^)(NSString *message))log;
/// E10/E11: protocol surfaces of the two live CoreAccessories XPC connections —
/// sharedClient's serverConnection (accessoryd, transport-server, the one
/// daemon channel proven to listen to us) and ACCCarPlay's xpcConnection
/// (ACCCarPlayService). The service_* method lists are the daemons' full
/// entry-point inventories; accessoryd swallows 0x4301, but its protocol may
/// carry a direct session entry.
+ (void)logCoreAccessoriesXPCInterfaces:(void (^)(NSString *message))log;
/// E16 (instance, build 45 runs it alone at +30s): call the never-tried direct
/// session entry carPlayStartSessionForConnectionID:properties: on the ACCCarPlay
/// instance (the channel E6 proved live and replying). systemIdentifier is the
/// 0x4300 system-generated identifier (MAC style preferred) added to the second
/// round's properties dictionary. The old E20 6-call battery on the shared
/// serverConnection is retired: the four-run ACK differential (build 40 ×2 / 43 /
/// 44) proved it kills the transport-server link the moment it runs.
- (void)attemptDirectCarPlaySessionStart:(nullable NSString *)systemIdentifier log:(void (^)(NSString *message))log;
/// E20 successor (instance, +40s): ONE transport-server readback,
/// propertiesForConnectionWithUUID:withReply:, with a real NSUUID argument —
/// the single-variable test of the NSString-UUID-decode-failure kill hypothesis.
/// At +40s every 0x4301/0x4302 is already sent, so even if it still kills the
/// link nothing of value is lost; a reply means the hypothesis is confirmed AND
/// we finally see accessoryd's own view of our connection.
- (void)attemptTransportServerReadback:(void (^)(NSString *message))log;
/// E22: entitlements of the legitimate CarPlay clients that are actually running
/// (SpringBoard etc.), located via proc_pidpath from the live process table.
/// The Car/Play-related keys they hold and we lack are candidate admission keys
/// for carkitd/accessoryd (testable by adding them to the TrollStore injection).
+ (void)logCarPlayClientEntitlements:(void (^)(NSString *message))log;
/// E12: write the missing CarKit-side pairing record. CoreAccessories'
/// carplay.plist already archives us as a paired vehicle; CarKit's side is
/// empty (allVehicles nil, plists absent) — likely the eligibility gate
/// carkitd enforces. Dumps the 4 never-read plists, queries
/// vehicleForBluetoothAddress:/vehicleForCertificateSerial:, fetches, then
/// constructs a CRVehicle copied from the carplay.plist record and calls
/// saveVehicle:/saveVehicle:completion:, re-reading everything after.
+ (void)attemptVehiclePairingWrite:(void (^)(NSString *message))log;
/// E13: advertise this phone as a CarPlay vehicle: _carplay-ctrl._tcp with pk=/deviceid=
/// TXT (the key forms this ecosystem uses, NativeReceiver.swift:203) plus a bait TCP
/// listener on the advertised port. The registration is hosted by mDNSResponder, so it
/// survives app backgrounding — the user can dwell on Settings > General > CarPlay
/// while the kernel backlog holds any incoming connection for the log.
+ (void)startCarPlayControlAdvertisement:(void (^)(NSString *message))log;
/// E14: restart carkitd. CoreAccessories wrote our pairing record into carplay.plist
/// DURING the session — after carkitd had started with an empty table. kill() (clean)
/// with task_terminate fallback; launchd respawns it and it re-reads its stores.
/// The phase-2 mirror write is retired (build 45): the pairings.plist survived 20
/// days and a fresh carkitd start, and was still ignored.
+ (void)restartCarkitdAndReprobe:(void (^)(NSString *message))log;
/// E15/E21: daemon binary archaeology. (1) the carkitd binary read straight off
/// disk, (2) the dyld shared cache streamed for CarKit key names — where the
/// daemons' read/write code lives and which keys sit next to it, (3) E21: the
/// accessoryd and ACCCarPlayService binaries scanned for session-layer keywords —
/// the transport-server side that swallows 0x4301. The live-memory heap scan is
/// retired (build 45): vm_region_recurse_64 returns 268435459 on first call, the
/// kernel refuses memory introspection on the task port.
+ (void)daemonBinaryArchaeology:(void (^)(NSString *message))log;
/// Create and destroy connections with types 0–5 to map which types this
/// CoreAccessories build accepts; the accepted type decides how sessions see us.
- (void)sweepConnectionTypes;
@end
NS_ASSUME_NONNULL_END
