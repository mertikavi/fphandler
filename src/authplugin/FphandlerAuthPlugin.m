/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * FphandlerAuth.bundle: Native macOS Sonoma Security.framework AuthorizationPlugin.
 *
 * Uses a standalone Cocoa NSWindow directly inside SecurityAgentHelper-x86_64.xpc
 * (avoiding legacy SFAuthorizationPluginView which stalls under Sonoma's out-of-process
 * SecurityAgentHelper architecture).
 *
 * Exports two mechanisms:
 *   - FphandlerAuth:ui                 (unprivileged, runs inside SecurityAgentHelper)
 *       Displays a native Touch ID + Password authentication window, polls fphandlerd
 *       in the background, and allows instant password fallback via Return / OK.
 *   - FphandlerAuth:verify,privileged  (root, runs inside authorizationhost)
 *       Verifies either a root-only one-shot biometric token from fphandlerd
 *       (FP_OP_CHECK_TOKEN) OR verifies the typed password via OpenDirectory.
 */

#import <Cocoa/Cocoa.h>
#import <OpenDirectory/OpenDirectory.h>
#import <QuartzCore/QuartzCore.h>
#import <Security/AuthorizationPlugin.h>
#import <Security/AuthorizationTags.h>
#import <SystemConfiguration/SystemConfiguration.h>

#include <os/log.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "ipc/fp_ipc.h"

#define kBioUserHintKey        "com.fphandler.bio-user"
#define kAuthErrorHintKey      "com.fphandler.auth-error"
#define kNonInteractiveHintKey "com.fphandler.non-interactive"

static os_log_t fpLog(void) {
    static os_log_t log = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        log = os_log_create("com.fphandler.authplugin", "auth");
    });
    return log;
}

/* ==================== Helpers ==================== */

static NSString *currentConsoleUser(void) {
    uid_t uid = 0;
    gid_t gid = 0;
    CFStringRef cfUser = SCDynamicStoreCopyConsoleUser(NULL, &uid, &gid);
    if (cfUser) {
        NSString *u = [(__bridge_transfer NSString *)cfUser copy];
        if (u.length > 0 && ![u isEqualToString:@"loginwindow"]) {
            return u;
        }
    }
    return @"";
}

static void setContextString(const AuthorizationCallbacks *cb, AuthorizationEngineRef eng,
                             const char *key, const char *val, AuthorizationContextFlags flags) {
    AuthorizationValue av = {
        .length = val ? strlen(val) : 0,
        .data = (void *)(val ? val : ""),
    };
    cb->SetContextValue(eng, key, flags, &av);
}

static void setHintString(const AuthorizationCallbacks *cb, AuthorizationEngineRef eng,
                          const char *key, const char *val) {
    AuthorizationValue av = {
        .length = val ? strlen(val) : 0,
        .data = (void *)(val ? val : ""),
    };
    cb->SetHintValue(eng, key, &av);
}

static NSString *getContextString(const AuthorizationCallbacks *cb, AuthorizationEngineRef eng,
                                  const char *key) {
    AuthorizationContextFlags flags = 0;
    const AuthorizationValue *val = NULL;
    if (cb->GetContextValue(eng, key, &flags, &val) != errAuthorizationSuccess ||
        !val || !val->data || val->length == 0) {
        return nil;
    }
    size_t len = val->length;
    const char *bytes = (const char *)val->data;
    while (len > 0 && bytes[len - 1] == '\0') len--;
    return [[NSString alloc] initWithBytes:bytes length:len encoding:NSUTF8StringEncoding];
}

static NSString *getHintString(const AuthorizationCallbacks *cb, AuthorizationEngineRef eng,
                               const char *key) {
    const AuthorizationValue *val = NULL;
    if (cb->GetHintValue(eng, key, &val) != errAuthorizationSuccess ||
        !val || !val->data || val->length == 0) {
        return nil;
    }
    size_t len = val->length;
    const char *bytes = (const char *)val->data;
    while (len > 0 && bytes[len - 1] == '\0') len--;
    return [[NSString alloc] initWithBytes:bytes length:len encoding:NSUTF8StringEncoding];
}

static BOOL populateUserContext(const AuthorizationCallbacks *cb, AuthorizationEngineRef eng,
                                const char *username) {
    if (!username || !*username) return NO;
    struct passwd *pw = getpwnam(username);
    if (!pw) return NO;

    setContextString(cb, eng, kAuthorizationEnvironmentUsername, pw->pw_name,
                     kAuthorizationContextFlagExtractable);

    uid_t uid = pw->pw_uid;
    AuthorizationValue uidVal = { .length = sizeof(uid), .data = &uid };
    cb->SetContextValue(eng, "uid", kAuthorizationContextFlagExtractable, &uidVal);

    gid_t gid = pw->pw_gid;
    AuthorizationValue gidVal = { .length = sizeof(gid), .data = &gid };
    cb->SetContextValue(eng, "gid", kAuthorizationContextFlagExtractable, &gidVal);

    if (pw->pw_gecos && *pw->pw_gecos) {
        setContextString(cb, eng, "longname", pw->pw_gecos,
                         kAuthorizationContextFlagExtractable);
    }
    return YES;
}

/* ==================== Native Touch ID + Password Dialog ==================== */

@interface FphandlerAuthPanel : NSPanel
@end
@implementation FphandlerAuthPanel
- (BOOL)canBecomeKeyWindow { return YES; }
- (BOOL)canBecomeMainWindow { return YES; }
@end

@interface FphandlerAuthController : NSObject <NSWindowDelegate> {
    const AuthorizationCallbacks *_cb;
    AuthorizationEngineRef _eng;
    FphandlerAuthPanel *_window;
    NSImageView *_iconView;
    NSTextField *_titleLabel;
    NSTextField *_statusLabel;
    NSTextField *_userField;
    NSSecureTextField *_passField;
    NSButton *_okBtn;
    NSButton *_cancelBtn;
    volatile sig_atomic_t _cancelBio;
    BOOL _bioRunning;
    BOOL _completed;
    pthread_t _bioThread;
}
- (instancetype)initWithCallbacks:(const AuthorizationCallbacks *)cb
                           engine:(AuthorizationEngineRef)eng;
- (void)presentDialog;
- (void)teardown;
@end

static void *bioWorkerMain(void *arg) {
    @autoreleasepool {
        FphandlerAuthController *ctrl = (__bridge FphandlerAuthController *)arg;
        [ctrl performSelector:@selector(runBioLoop)];
    }
    return NULL;
}

@implementation FphandlerAuthController

- (instancetype)initWithCallbacks:(const AuthorizationCallbacks *)cb
                           engine:(AuthorizationEngineRef)eng {
    self = [super init];
    if (self) {
        _cb = cb;
        _eng = eng;
    }
    return self;
}

- (void)setSymbol:(NSString *)name color:(NSColor *)color {
    NSImageSymbolConfiguration *cfg =
        [NSImageSymbolConfiguration configurationWithPointSize:44 weight:NSFontWeightRegular];
    NSImage *img = [[NSImage imageWithSystemSymbolName:name
                              accessibilityDescription:@"Touch ID"]
                    imageWithSymbolConfiguration:cfg];
    if (img) {
        _iconView.image = img;
        _iconView.contentTintColor = color;
    }
}

- (void)startPulse {
    _iconView.wantsLayer = YES;
    [_iconView.layer removeAllAnimations];
    CABasicAnimation *anim = [CABasicAnimation animationWithKeyPath:@"opacity"];
    anim.fromValue = @(1.0);
    anim.toValue = @(0.45);
    anim.duration = 0.95;
    anim.autoreverses = YES;
    anim.repeatCount = HUGE_VALF;
    anim.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseInEaseOut];
    [_iconView.layer addAnimation:anim forKey:@"pulse"];
}

- (void)shakeWindow {
    NSRect frame = _window.frame;
    CAKeyframeAnimation *shake = [CAKeyframeAnimation animation];
    CGMutablePathRef path = CGPathCreateMutable();
    CGPathMoveToPoint(path, NULL, NSMinX(frame), NSMinY(frame));
    const CGFloat offsets[] = { -12, 12, -9, 9, -5, 5, 0 };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        CGPathAddLineToPoint(path, NULL, NSMinX(frame) + offsets[i], NSMinY(frame));
    }
    shake.path = path;
    CGPathRelease(path);
    shake.duration = 0.38;
    _window.animations = @{ @"frameOrigin": shake };
    [_window.animator setFrameOrigin:frame.origin];
}

- (void)presentDialog {
    os_log(fpLog(), "FphandlerAuth: presenting native Touch ID + Password window");

    const CGFloat w = 368.0;
    const CGFloat h = 282.0;

    NSRect rect = NSMakeRect(0, 0, w, h);
    _window = [[FphandlerAuthPanel alloc]
               initWithContentRect:rect
                         styleMask:(NSWindowStyleMaskTitled |
                                    NSWindowStyleMaskFullSizeContentView)
                           backing:NSBackingStoreBuffered
                             defer:NO];
    _window.titlebarAppearsTransparent = YES;
    _window.titleVisibility = NSWindowTitleHidden;
    _window.movableByWindowBackground = YES;
    _window.level = NSScreenSaverWindowLevel;
    _window.collectionBehavior = (NSWindowCollectionBehaviorCanJoinAllSpaces |
                                  NSWindowCollectionBehaviorFullScreenAuxiliary);
    _window.delegate = self;

    NSVisualEffectView *bg = [[NSVisualEffectView alloc] initWithFrame:rect];
    bg.material = NSVisualEffectMaterialPopover;
    bg.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    bg.state = NSVisualEffectStateActive;
    bg.wantsLayer = YES;
    _window.contentView = bg;

    _iconView = [[NSImageView alloc] initWithFrame:NSMakeRect((w - 54) / 2.0, h - 78, 54, 54)];
    _iconView.imageScaling = NSImageScaleProportionallyUpOrDown;
    _iconView.wantsLayer = YES;
    [self setSymbol:@"touchid" color:[NSColor systemBlueColor]];
    [bg addSubview:_iconView];

    NSString *prompt = getHintString(_cb, _eng, "prompt");
    if (prompt.length == 0) prompt = getContextString(_cb, _eng, kAuthorizationEnvironmentPrompt);

    _titleLabel = [NSTextField labelWithString:@"Authenticate with Touch ID or Password"];
    _titleLabel.frame = NSMakeRect(20, h - 108, w - 40, 22);
    _titleLabel.alignment = NSTextAlignmentCenter;
    _titleLabel.font = [NSFont systemFontOfSize:14.5 weight:NSFontWeightSemibold];
    [bg addSubview:_titleLabel];

    NSString *sub = (prompt.length > 0)
        ? prompt
        : @"Touch the power button sensor or enter your password.";
    _statusLabel = [NSTextField wrappingLabelWithString:sub];
    _statusLabel.frame = NSMakeRect(24, h - 146, w - 48, 34);
    _statusLabel.alignment = NSTextAlignmentCenter;
    _statusLabel.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightRegular];
    _statusLabel.textColor = [NSColor secondaryLabelColor];
    [bg addSubview:_statusLabel];

    NSTextField *uLbl = [NSTextField labelWithString:@"User Name:"];
    uLbl.frame = NSMakeRect(16, 102, 74, 20);
    uLbl.alignment = NSTextAlignmentRight;
    uLbl.font = [NSFont systemFontOfSize:12.5];
    [bg addSubview:uLbl];

    _userField = [[NSTextField alloc] initWithFrame:NSMakeRect(98, 99, w - 122, 24)];
    _userField.bezelStyle = NSTextFieldRoundedBezel;
    NSString *ctxUser = getContextString(_cb, _eng, kAuthorizationEnvironmentUsername);
    _userField.stringValue = ctxUser.length > 0 ? ctxUser : currentConsoleUser();
    [bg addSubview:_userField];

    NSTextField *pLbl = [NSTextField labelWithString:@"Password:"];
    pLbl.frame = NSMakeRect(16, 68, 74, 20);
    pLbl.alignment = NSTextAlignmentRight;
    pLbl.font = [NSFont systemFontOfSize:12.5];
    [bg addSubview:pLbl];

    _passField = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(98, 65, w - 122, 24)];
    _passField.bezelStyle = NSTextFieldRoundedBezel;
    _passField.placeholderString = @"macOS account password";
    _passField.target = self;
    _passField.action = @selector(onOK:);
    [bg addSubview:_passField];

    _userField.nextKeyView = _passField;
    _passField.nextKeyView = _userField;

    _cancelBtn = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(onCancel:)];
    _cancelBtn.frame = NSMakeRect(w - 208, 18, 88, 30);
    _cancelBtn.bezelStyle = NSBezelStyleRounded;
    _cancelBtn.keyEquivalent = @"\033";
    [bg addSubview:_cancelBtn];

    _okBtn = [NSButton buttonWithTitle:@"OK" target:self action:@selector(onOK:)];
    _okBtn.frame = NSMakeRect(w - 112, 18, 88, 30);
    _okBtn.bezelStyle = NSBezelStyleRounded;
    _okBtn.keyEquivalent = @"\r";
    [bg addSubview:_okBtn];

    NSString *errFlag = getHintString(_cb, _eng, kAuthErrorHintKey);
    if (errFlag.length > 0) {
        setHintString(_cb, _eng, kAuthErrorHintKey, "");
        _statusLabel.stringValue = @"Incorrect password. Try again or use your fingerprint.";
        _statusLabel.textColor = [NSColor systemRedColor];
    }

    [_window center];
    [[NSApplication sharedApplication] activateIgnoringOtherApps:YES];
    [_window makeKeyAndOrderFront:nil];
    [_window makeFirstResponder:_passField];
    [self startPulse];

    if (errFlag.length > 0) {
        [self shakeWindow];
    }

    _completed = NO;
    _cancelBio = 0;
    if (!_bioRunning) {
        _bioRunning = YES;
        pthread_create(&_bioThread, NULL, bioWorkerMain, (__bridge void *)self);
    }
}

- (void)stopBio {
    _cancelBio = 1;
    if (_bioRunning) {
        pthread_join(_bioThread, NULL);
        _bioRunning = NO;
    }
}

- (void)teardown {
    [self stopBio];
    if (_window) {
        if ([NSThread isMainThread]) {
            [_window orderOut:nil];
            _window = nil;
        } else {
            dispatch_sync(dispatch_get_main_queue(), ^{
                [self->_window orderOut:nil];
                self->_window = nil;
            });
        }
    }
}

- (void)finishWithResult:(AuthorizationResult)res {
    if (_completed) return;
    _completed = YES;
    _cancelBio = 1;
    [_window orderOut:nil];
    os_log(fpLog(), "FphandlerAuth: finishing UI with result=%d", (int)res);
    _cb->SetResult(_eng, res);
}

- (void)onOK:(id)sender {
    (void)sender;
    if (_completed) return;
    NSString *user = _userField.stringValue ?: @"";
    NSString *pass = _passField.stringValue ?: @"";
    setHintString(_cb, _eng, kBioUserHintKey, "");
    setContextString(_cb, _eng, kAuthorizationEnvironmentUsername,
                     user.UTF8String, kAuthorizationContextFlagExtractable);
    setContextString(_cb, _eng, kAuthorizationEnvironmentPassword,
                     pass.UTF8String, kAuthorizationContextFlagExtractable);
    [self finishWithResult:kAuthorizationResultAllow];
}

- (void)onCancel:(id)sender {
    (void)sender;
    if (_completed) return;
    setHintString(_cb, _eng, kBioUserHintKey, "");
    [self finishWithResult:kAuthorizationResultUserCanceled];
}

- (void)runBioLoop {
    __block NSString *user = nil;
    dispatch_sync(dispatch_get_main_queue(), ^{
        user = [self->_userField.stringValue copy];
    });
    if (user.length == 0) user = currentConsoleUser();
    if (user.length == 0) return;

    const char *cuser = user.UTF8String;
    fp_status_t st0 = fp_client_call(FP_SOCKET_PATH, FP_OP_STATUS, cuser, 1000, &_cancelBio, NULL);
    os_log(fpLog(), "FphandlerAuth: daemon status for user=%{public}s -> %d", cuser, (int)st0);
    if (st0 != FP_OK) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!self->_completed) {
                [self->_iconView.layer removeAllAnimations];
                [self setSymbol:@"lock.fill" color:[NSColor secondaryLabelColor]];
                self->_statusLabel.stringValue = @"Fingerprint sensor unavailable. Please enter your password.";
                self->_statusLabel.textColor = [NSColor secondaryLabelColor];
            }
        });
        return;
    }

    while (!_cancelBio) {
        char finger[64] = {0};
        uint32_t tmo = 15000u | FP_VERIFY_FLAG_LED;
        fp_status_t st = fp_client_call(FP_SOCKET_PATH, FP_OP_VERIFY, cuser, tmo,
                                        &_cancelBio, finger);
        if (_cancelBio) break;
        os_log(fpLog(), "FphandlerAuth: verify status=%d finger=%{public}s", (int)st, finger);

        if (st == FP_OK) {
            NSString *fStr = [NSString stringWithUTF8String:finger];
            dispatch_async(dispatch_get_main_queue(), ^{
                if (self->_completed) return;
                [self->_iconView.layer removeAllAnimations];
                [self setSymbol:@"checkmark.circle.fill" color:[NSColor systemGreenColor]];
                self->_statusLabel.stringValue =
                    [NSString stringWithFormat:@"Authenticated (%@)",
                     fStr.length ? fStr : @"OK"];
                self->_statusLabel.textColor = [NSColor systemGreenColor];
                self->_userField.enabled = NO;
                self->_passField.enabled = NO;
                self->_okBtn.enabled = NO;

                setHintString(self->_cb, self->_eng, kBioUserHintKey, cuser);
                setContextString(self->_cb, self->_eng, kAuthorizationEnvironmentUsername, cuser,
                                 kAuthorizationContextFlagExtractable);
                setContextString(self->_cb, self->_eng, kAuthorizationEnvironmentPassword, "",
                                 kAuthorizationContextFlagExtractable);

                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(160 * NSEC_PER_MSEC)),
                               dispatch_get_main_queue(), ^{
                    [self finishWithResult:kAuthorizationResultAllow];
                });
            });
            break;
        } else if (st == FP_NO_MATCH) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!self->_completed) {
                    [self setSymbol:@"touchid" color:[NSColor systemRedColor]];
                    self->_statusLabel.stringValue = @"Not recognized. Try again or enter your password.";
                    self->_statusLabel.textColor = [NSColor systemRedColor];
                    [self shakeWindow];
                }
            });
            usleep(250000);
        } else if (st == FP_LOCKED_OUT) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!self->_completed) {
                    [self->_iconView.layer removeAllAnimations];
                    [self setSymbol:@"lock.fill" color:[NSColor systemOrangeColor]];
                    self->_statusLabel.stringValue = @"Sensor temporarily locked. Please enter your password.";
                    self->_statusLabel.textColor = [NSColor systemOrangeColor];
                    [self shakeWindow];
                }
            });
            break;
        } else if (st == FP_TIMEOUT) {
            continue;
        } else {
            break;
        }
    }
}

@end

/* ==================== Plugin & Mechanism Boilerplate ==================== */

typedef struct {
    AuthorizationPluginRef plugin;
    const AuthorizationCallbacks *callbacks;
} FpPluginRecord;

typedef struct {
    FpPluginRecord *plugin;
    AuthorizationEngineRef engine;
    BOOL isUI;
    CFTypeRef ctrlRef;
} FpMechRecord;

static OSStatus verifyPrivileged(FpMechRecord *m) {
    const AuthorizationCallbacks *cb = m->plugin->callbacks;
    AuthorizationEngineRef eng = m->engine;

    /* Path A: Biometric one-shot token verification (root-only IPC to fphandlerd) */
    NSString *bioUser = getHintString(cb, eng, kBioUserHintKey);
    if (bioUser.length > 0) {
        setHintString(cb, eng, kBioUserHintKey, "");
        char finger[64] = {0};
        fp_status_t st = fp_client_call(FP_SOCKET_PATH, FP_OP_CHECK_TOKEN,
                                        bioUser.UTF8String, 2000, NULL, finger);
        os_log(fpLog(), "FphandlerAuth: privileged check_token user=%{public}s -> %d",
               bioUser.UTF8String, (int)st);
        if (st == FP_OK && populateUserContext(cb, eng, bioUser.UTF8String)) {
            return cb->SetResult(eng, kAuthorizationResultAllow);
        }
        setHintString(cb, eng, kAuthErrorHintKey, "1");
        return cb->SetResult(eng, kAuthorizationResultDeny);
    }

    /* Path B: Native OpenDirectory password verification (100% standard fallback) */
    NSString *nonInter = getHintString(cb, eng, kNonInteractiveHintKey);
    BOOL isNonInteractive = (nonInter.length > 0);
    setHintString(cb, eng, kNonInteractiveHintKey, "");

    NSString *user = getContextString(cb, eng, kAuthorizationEnvironmentUsername);
    NSString *pass = getContextString(cb, eng, kAuthorizationEnvironmentPassword);
    if (user.length == 0 || pass.length == 0) {
        if (isNonInteractive) {
            return cb->SetResult(eng, kAuthorizationResultUserCanceled);
        }
        setHintString(cb, eng, kAuthErrorHintKey, "1");
        return cb->SetResult(eng, kAuthorizationResultDeny);
    }

    NSError *err = nil;
    ODNode *node = [ODNode nodeWithSession:[ODSession defaultSession]
                                      type:kODNodeTypeAuthentication
                                     error:&err];
    ODRecord *rec = [node recordWithRecordType:kODRecordTypeUsers
                                          name:user
                                    attributes:nil
                                         error:&err];
    BOOL ok = (rec != nil) && [rec verifyPassword:pass error:&err];
    os_log(fpLog(), "FphandlerAuth: privileged OpenDirectory verify user=%{public}s nonInter=%d -> %d",
           user.UTF8String, (int)isNonInteractive, (int)ok);
    if (ok && populateUserContext(cb, eng, user.UTF8String)) {
        setHintString(cb, eng, kAuthErrorHintKey, "");
        return cb->SetResult(eng, kAuthorizationResultAllow);
    }

    /* Clear invalid password so interactive retries re-open UI instead of looping */
    setContextString(cb, eng, kAuthorizationEnvironmentPassword, "",
                     kAuthorizationContextFlagExtractable);
    if (isNonInteractive) {
        /* Lock Screen / loginwindow supplied wrong password: fail cleanly without spawning UI */
        return cb->SetResult(eng, kAuthorizationResultUserCanceled);
    }
    setHintString(cb, eng, kAuthErrorHintKey, "1");
    return cb->SetResult(eng, kAuthorizationResultDeny);
}

static OSStatus mechCreate(AuthorizationPluginRef inPlugin,
                           AuthorizationEngineRef inEngine,
                           AuthorizationMechanismId mechanismId,
                           AuthorizationMechanismRef *outMechanism) {
    FpPluginRecord *plugin = (FpPluginRecord *)inPlugin;
    FpMechRecord *m = (FpMechRecord *)calloc(1, sizeof(FpMechRecord));
    if (!m) return errAuthorizationInternal;
    m->plugin = plugin;
    m->engine = inEngine;
    m->isUI = (mechanismId != NULL && strcmp(mechanismId, "ui") == 0);
    os_log(fpLog(), "FphandlerAuth: mechCreate id=%{public}s isUI=%d",
           mechanismId ?: "(null)", (int)m->isUI);
    *outMechanism = m;
    return errAuthorizationSuccess;
}

static OSStatus mechInvoke(AuthorizationMechanismRef inMechanism) {
    @autoreleasepool {
        FpMechRecord *m = (FpMechRecord *)inMechanism;
        if (!m) return errAuthorizationInternal;
        os_log(fpLog(), "FphandlerAuth: mechInvoke isUI=%d", (int)m->isUI);

        if (m->isUI) {
            /* If the caller (e.g. Lock Screen / loginwindow) already supplied both
             * username and password in the authorization context, NEVER display a UI
             * window (which would sit hidden behind Lock Screen and hang the spinner).
             * Pass straight through to FphandlerAuth:verify,privileged! */
            const AuthorizationCallbacks *cb = m->plugin->callbacks;
            NSString *preUser = getContextString(cb, m->engine, kAuthorizationEnvironmentUsername);
            NSString *prePass = getContextString(cb, m->engine, kAuthorizationEnvironmentPassword);
            if (preUser.length > 0 && prePass.length > 0) {
                os_log(fpLog(), "FphandlerAuth: pre-supplied credentials for user=%{public}s, skipping UI",
                       preUser.UTF8String);
                setHintString(cb, m->engine, kBioUserHintKey, "");
                setHintString(cb, m->engine, kNonInteractiveHintKey, "1");
                return cb->SetResult(m->engine, kAuthorizationResultAllow);
            }

            dispatch_async(dispatch_get_main_queue(), ^{
                FphandlerAuthController *c = [[FphandlerAuthController alloc]
                                              initWithCallbacks:m->plugin->callbacks
                                                         engine:m->engine];
                m->ctrlRef = (__bridge_retained CFTypeRef)c;
                [c presentDialog];
            });
            return errAuthorizationSuccess;
        }
        return verifyPrivileged(m);
    }
}

static OSStatus mechDeactivate(AuthorizationMechanismRef inMechanism) {
    @autoreleasepool {
        FpMechRecord *m = (FpMechRecord *)inMechanism;
        if (m && m->ctrlRef) {
            FphandlerAuthController *c = (__bridge FphandlerAuthController *)m->ctrlRef;
            [c teardown];
        }
        if (m && m->plugin && m->plugin->callbacks) {
            return m->plugin->callbacks->DidDeactivate(m->engine);
        }
        return errAuthorizationSuccess;
    }
}

static OSStatus mechDestroy(AuthorizationMechanismRef inMechanism) {
    @autoreleasepool {
        FpMechRecord *m = (FpMechRecord *)inMechanism;
        if (m) {
            if (m->ctrlRef) {
                FphandlerAuthController *c = (__bridge_transfer FphandlerAuthController *)m->ctrlRef;
                m->ctrlRef = NULL;
                [c teardown];
            }
            free(m);
        }
        return errAuthorizationSuccess;
    }
}

static OSStatus pluginDestroy(AuthorizationPluginRef inPlugin) {
    free(inPlugin);
    return errAuthorizationSuccess;
}

static AuthorizationPluginInterface gPluginInterface = {
    .version = kAuthorizationPluginInterfaceVersion,
    .PluginDestroy = pluginDestroy,
    .MechanismCreate = mechCreate,
    .MechanismInvoke = mechInvoke,
    .MechanismDeactivate = mechDeactivate,
    .MechanismDestroy = mechDestroy,
};

OSStatus AuthorizationPluginCreate(const AuthorizationCallbacks *callbacks,
                                   AuthorizationPluginRef *outPlugin,
                                   const AuthorizationPluginInterface **outPluginInterface) {
    os_log(fpLog(), "FphandlerAuth: AuthorizationPluginCreate called");
    if (!callbacks || !outPlugin || !outPluginInterface) {
        return errAuthorizationInternal;
    }
    FpPluginRecord *p = (FpPluginRecord *)calloc(1, sizeof(FpPluginRecord));
    if (!p) return errAuthorizationInternal;
    p->callbacks = callbacks;
    *outPlugin = p;
    *outPluginInterface = &gPluginInterface;
    return errAuthorizationSuccess;
}
