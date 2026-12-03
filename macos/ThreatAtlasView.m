#import <ScreenSaver/ScreenSaver.h>
#include <pwd.h>
#include <unistd.h>
extern void *ta_saver_new(void);
extern const unsigned char *ta_saver_frame(void *session);
extern void ta_saver_drop(void *session);
extern uint32_t ta_saver_fit_window(void *session, uint32_t width, uint32_t height);

extern void ta_saver_set_intel(void *, void *);
typedef size_t (*AtlasKeyFn)(const char *, unsigned char *, size_t, void *);
extern void *ta_saver_worker_start(const char *, const char *, AtlasKeyFn, void *);
extern void ta_saver_worker_reload(void *);
extern void *ta_saver_worker_osint(void *);
extern void ta_saver_worker_stop(void *);

// #92 (WP5): update line and Update button in the settings sheet. The core checks the signed feed through
// update_check::check, and after the user's click downloads the offered package and checks size and SHA-256.
// Nothing is installed here: Finder shows the verified file and the user installs it.
extern void *ta_saver_update_new(void);
extern int ta_saver_update_check(void *, const char *, const char *, unsigned char *, size_t);
extern int ta_saver_update_download(void *, const char *, unsigned char *, size_t);
extern void ta_saver_update_free(void *);

// The saver never reads the Keychain: it runs inside Apple's shared screen saver host, where an access prompt
// would appear over the saver and an "Always Allow" would extend to other savers. Keyed sources stay off here.

// One OSINT worker per host process, shared by every screen's view. Separate workers would double the provider
// requests and race on the same cache files (the core's temporary file name is per process). Main thread only.
static void *sharedWorker=NULL;
static NSUInteger sharedWorkerUsers=0;
static void *AtlasWorkerAcquire(void) {
    if (!sharedWorker) {
        NSURL *support=[NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject;
        if (!support) return NULL;
        // Separate writable cache: the app and saver never write each other's OSINT state.
        NSURL *cache=[support URLByAppendingPathComponent:@"ThreatAtlasSaver/osint" isDirectory:YES];
        // AtlasSOC writes settings.json in the real home folder. The sandboxed legacyScreenSaver host maps
        // Application Support into its container, but may read any path, so build the real one.
        struct passwd *user=getpwuid(getuid());
        if (!user || !user->pw_dir) return NULL;
        NSString *home=[NSFileManager.defaultManager stringWithFileSystemRepresentation:user->pw_dir length:strlen(user->pw_dir)];
        NSURL *settings=[NSURL fileURLWithPath:[home stringByAppendingPathComponent:@"Library/Application Support/ThreatAtlasPrivateRadar/settings.json"]];
        sharedWorker=ta_saver_worker_start(cache.fileSystemRepresentation,settings.fileSystemRepresentation,NULL,NULL);
        if (!sharedWorker) return NULL;
    }
    sharedWorkerUsers++;
    return sharedWorker;
}
static void AtlasWorkerRelease(void *worker) {
    if (!worker || worker!=sharedWorker || sharedWorkerUsers==0) return;
    if (--sharedWorkerUsers==0) {ta_saver_worker_stop(sharedWorker);sharedWorker=NULL;}
}

@interface ThreatAtlasSOCView : ScreenSaverView
@property(nonatomic) void *session;
@property(nonatomic) void *worker;
@property(nonatomic) NSTimeInterval lastIntel;
@property(nonatomic) NSTimeInterval lastReload;
@property(nonatomic, strong) NSPanel *options;
@property(nonatomic, strong) NSTimer *fallbackTimer;
@property(nonatomic) void *update;
@property(nonatomic, strong) NSTextField *updateLine;
@property(nonatomic, strong) NSButton *updateButton;
@end
@implementation ThreatAtlasSOCView
- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)preview {
    self=[super initWithFrame:frame isPreview:preview];
    if (self) {
        self.animationTimeInterval=preview ? 1.0/10.0 : 1.0/20.0;
        // Layer-backed: Core Animation scales the 900-px-high frame to the screen on the GPU. Scaling it on the CPU
        // at Retina size cost about half a core in build 19.
        self.wantsLayer=YES;
        self.layerContentsRedrawPolicy=NSViewLayerContentsRedrawOnSetNeedsDisplay;
        [self openSession];
    }
    return self;
}
- (void)dealloc {[_fallbackTimer invalidate];if (_update) ta_saver_update_free(_update);if (_worker) AtlasWorkerRelease(_worker);if (_session) ta_saver_drop(_session);}
- (void)openSession {
    if (self.session) return;
    self.session=ta_saver_new();
    if (!self.session) return;
    if (!self.worker) self.worker=AtlasWorkerAcquire();
    self.lastIntel=0;self.lastReload=0;
}
- (void)ensureRendering {
    if (!self.session) [self openSession];
    else if (!self.worker) self.worker=AtlasWorkerAcquire();
    if (!self.fallbackTimer && self.window) {
        __weak ThreatAtlasSOCView *weakSelf=self;
        self.fallbackTimer=[NSTimer timerWithTimeInterval:self.animationTimeInterval repeats:YES block:^(NSTimer *timer){
            ThreatAtlasSOCView *view=weakSelf;
            if (!view || !view.window) {[timer invalidate];return;}
            // A preview in a System Settings window that is hidden or covered stays attached; skip its frames.
            // Only the preview: legacyScreenSaver does not report the full-screen saver window as visible, and
            // skipping there left about one frame every few seconds, so 3 s arcs never showed.
            if (view.isPreview && !(view.window.occlusionState & NSWindowOcclusionStateVisible)) return;
            [view setNeedsDisplay:YES];
        }];
        [NSRunLoop.mainRunLoop addTimer:self.fallbackTimer forMode:NSRunLoopCommonModes];
    }
    [self setNeedsDisplay:YES];
}
- (void)viewDidMoveToWindow {
    [super viewDidMoveToWindow];
    // Some macOS Settings/legacy hosts attach the view without calling startAnimation.
    if (self.window) {[self ensureRendering];}
    else {[self stopAnimation];}
}
- (void)startAnimation {[super startAnimation];[self ensureRendering];}
- (void)stopAnimation {[self.fallbackTimer invalidate];self.fallbackTimer=nil;if (self.worker) {AtlasWorkerRelease(self.worker);self.worker=NULL;}if (self.session) {ta_saver_drop(self.session);self.session=NULL;}[super stopAnimation];}
- (void)animateOneFrame {if (self.isPreview && self.window && !(self.window.occlusionState & NSWindowOcclusionStateVisible)) return;[self setNeedsDisplay:YES];}
- (BOOL)wantsUpdateLayer {return YES;}
- (void)updateLayer {
    CALayer *layer=self.layer;
    layer.backgroundColor=[NSColor colorWithCalibratedRed:6.0/255 green:12.0/255 blue:20.0/255 alpha:1].CGColor;
    layer.contentsGravity=kCAGravityResizeAspect;
    layer.magnificationFilter=kCAFilterLinear;
    layer.minificationFilter=kCAFilterLinear;
    layer.opaque=YES;
    if (!self.session) return;
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    if (self.worker && now-self.lastReload>=10) {ta_saver_worker_reload(self.worker);self.lastReload=now;}
    if (self.worker && now-self.lastIntel>=1) {ta_saver_set_intel(self.session,ta_saver_worker_osint(self.worker));self.lastIntel=now;}
    NSRect pixels=[self convertRectToBacking:self.bounds];
    if (pixels.size.width<=0 || pixels.size.height<=0) return;
    size_t w=ta_saver_fit_window(self.session,(uint32_t)MIN(pixels.size.width,UINT32_MAX),(uint32_t)MIN(pixels.size.height,UINT32_MAX)),h=900;
    if (!w) return;
    const unsigned char *bytes=ta_saver_frame(self.session);if (!bytes) return;
    // The layer keeps the image after this call returns and the core reuses its buffer for the next frame, so the
    // image owns a copy of the pixels.
    CFDataRef data=CFDataCreate(NULL,bytes,(CFIndex)(w*h*4));if (!data) return;
    CGDataProviderRef provider=CGDataProviderCreateWithCFData(data);CFRelease(data);
    // Tag the frame with the display's own colour space and mark it opaque (the frame has no transparency). With a
    // generic RGB space, macOS colour-matched every pixel of every frame on the CPU (vImage), the largest single cost
    // in build 20's profile.
    CGColorSpaceRef space=CGColorSpaceRetain(self.window.screen.colorSpace.CGColorSpace ?: self.window.colorSpace.CGColorSpace);
    if (!space) space=CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    CGImageRef image=CGImageCreate(w,h,8,32,w*4,space,kCGImageAlphaNoneSkipLast|kCGBitmapByteOrder32Big,provider,NULL,false,kCGRenderingIntentDefault);
    CGColorSpaceRelease(space);CGDataProviderRelease(provider);
    if (!image) return;
    layer.contents=(__bridge id)image;
    CGImageRelease(image);
}
- (BOOL)hasConfigureSheet {return YES;}
- (NSWindow *)configureSheet {
    self.options=[[NSPanel alloc] initWithContentRect:NSMakeRect(0,0,520,360) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    self.options.title=[NSString stringWithFormat:@"Threat Atlas SOC %@", [NSBundle bundleForClass:self.class].infoDictionary[@"CFBundleShortVersionString"]];
    NSTextField *text=[NSTextField wrappingLabelWithString:@"Threat Atlas screensaver • shared AtlasSOC view\n\nGreyNoise records and rotating country focus. Optional OSINT sources are off unless the screensaver can read your AtlasSOC Settings. Sources that need an API key stay off, and the screensaver never reads your Keychain.\n\nLIVE means records arrived within 10 seconds. Source cards show their own freshness. Cloudflare Radar is not included in the screensaver. Disconnections trigger automatic retry. The header shows UTC and system local time. Observation times are receipt times in UTC; the provider supplies no event timestamps.\n\nUse macOS settings for idle time and password requirements."];
    text.frame=NSMakeRect(20,105,480,240);[self.options.contentView addSubview:text];
    self.updateLine=[NSTextField wrappingLabelWithString:@"Checking for updates…"];
    self.updateLine.frame=NSMakeRect(20,55,480,40);[self.options.contentView addSubview:self.updateLine];
    self.updateButton=[NSButton buttonWithTitle:@"Update…" target:self action:@selector(downloadUpdate:)];
    self.updateButton.frame=NSMakeRect(290,15,105,32);self.updateButton.hidden=YES;[self.options.contentView addSubview:self.updateButton];
    NSButton *done=[NSButton buttonWithTitle:@"Done" target:self action:@selector(closeOptions:)];done.frame=NSMakeRect(405,15,95,32);[self.options.contentView addSubview:done];
    [self checkForUpdate];
    return self.options;
}
- (NSURL *)saverFolder {
    NSURL *support=[NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject;
    return [support URLByAppendingPathComponent:@"ThreatAtlasSaver" isDirectory:YES];
}
// One check per opening of the sheet, never while the screensaver runs. The network call runs off the main
// thread; every call on the handle goes through one serial queue, so a check and a download never overlap.
- (dispatch_queue_t)updateQueue {
    static dispatch_queue_t queue;static dispatch_once_t once;
    dispatch_once(&once,^{queue=dispatch_queue_create("se.ibert.threatatlas.saver-update",DISPATCH_QUEUE_SERIAL);});
    return queue;
}
- (void)checkForUpdate {
    NSURL *folder=[self saverFolder];
    if (!folder) {self.updateLine.stringValue=@"Update checks are not available here.";return;}
    if (!self.update) self.update=ta_saver_update_new();
    void *handle=self.update;
    NSString *state=[folder URLByAppendingPathComponent:@"update-check.json"].path;
    self.updateButton.hidden=YES;
    dispatch_async([self updateQueue],^{
        unsigned char line[512]={0};
        int offered=ta_saver_update_check(handle,state.fileSystemRepresentation,"macos-universal",line,sizeof line);
        NSString *text=[NSString stringWithUTF8String:(const char *)line] ?: @"The update check failed; your version is unchanged.";
        dispatch_async(dispatch_get_main_queue(),^{
            self.updateLine.stringValue=text;
            self.updateButton.hidden=(offered!=1);self.updateButton.enabled=YES;
        });
    });
}
- (void)downloadUpdate:(id)sender {
    NSURL *folder=[self saverFolder];
    if (!folder || !self.update) return;
    void *handle=self.update;
    NSString *updates=[folder URLByAppendingPathComponent:@"updates" isDirectory:YES].path;
    self.updateButton.enabled=NO;
    self.updateLine.stringValue=@"Downloading and checking against the signed update list…";
    dispatch_async([self updateQueue],^{
        unsigned char out[2048]={0};
        int ok=ta_saver_update_download(handle,updates.fileSystemRepresentation,out,sizeof out);
        NSString *text=[NSString stringWithUTF8String:(const char *)out] ?: @"";
        dispatch_async(dispatch_get_main_queue(),^{
            if (ok==1 && text.length) {
                NSURL *file=[NSURL fileURLWithPath:text];
                self.updateLine.stringValue=@"Downloaded and checked (size and SHA-256 match the signed update list). Finder shows the file; open it to install. macOS asks before anything changes.";
                [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[file]];
            } else {
                self.updateLine.stringValue=[NSString stringWithFormat:@"The update was not downloaded: %@.",text.length ? text : @"unknown error"];
                self.updateButton.enabled=YES;
            }
        });
    });
}
- (void)closeOptions:(id)sender {[self.options.sheetParent endSheet:self.options];}
@end
