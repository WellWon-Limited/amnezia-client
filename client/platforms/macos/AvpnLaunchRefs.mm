// AVPN (macOS self-update, 11.12.2026): see AvpnLaunchRefs.h. Written to compile with and without ARC.

#import <Foundation/Foundation.h>
#import <CoreServices/CoreServices.h>
#import <Security/Security.h>

#include "AvpnLaunchRefs.h"

namespace {

NSString *cleanPath(NSString *path)
{
    NSString *s = [path stringByStandardizingPath];
    while (s.length > 1 && [s hasSuffix:@"/"])
        s = [s substringToIndex:s.length - 1];
    return s;
}

bool isInside(NSString *path, NSString *dir)
{
    if (path.length == 0 || dir.length == 0)
        return false;
    return [[cleanPath(path) stringByAppendingString:@"/"] hasPrefix:[cleanPath(dir) stringByAppendingString:@"/"]];
}

NSString *pathOfUrlString(id value)
{
    if (![value isKindOfClass:[NSString class]])
        return nil;
    NSURL *url = [NSURL URLWithString:(NSString *)value];
    if (url.isFileURL)
        return url.path; // percent escapes decoded, trailing slash dropped
    return [(NSString *)value hasPrefix:@"/"] ? (NSString *)value : nil;
}

NSString *pathOfBookmark(id value)
{
    if (![value isKindOfClass:[NSData class]])
        return nil;
    BOOL stale = NO;
    NSURL *url = [NSURL URLByResolvingBookmarkData:(NSData *)value
                                           options:NSURLBookmarkResolutionWithoutUI | NSURLBookmarkResolutionWithoutMounting
                                     relativeToURL:nil
                               bookmarkDataIsStale:&stale
                                             error:nil];
    return url.isFileURL ? url.path : nil;
}

NSDictionary *dictValue(id value)
{
    return [value isKindOfClass:[NSDictionary class]] ? (NSDictionary *)value : nil;
}

// The path a Dock tile opens, and whether either its URL string or its bookmark is inside the state dir.
bool tileIntoState(id tile, NSString *state, NSString **urlPath)
{
    NSDictionary *td = dictValue(dictValue(tile)[@"tile-data"]);
    NSString *p = pathOfUrlString(dictValue(td[@"file-data"])[@"_CFURLString"]);
    if (urlPath)
        *urlPath = p;
    if (isInside(p, state))
        return true;
    return isInside(pathOfBookmark(td[@"book"]), state);
}

void healDock(NSString *state, NSString *app, const avpn::launchrefs::HealOptions &opts,
              avpn::launchrefs::HealResult &r)
{
    CFStringRef domain = (__bridge CFStringRef)[NSString stringWithUTF8String:opts.dockDomain.c_str()];
    bool changed = false;

    id persistent = CFBridgingRelease(CFPreferencesCopyAppValue(CFSTR("persistent-apps"), domain));
    if ([persistent isKindOfClass:[NSArray class]]) {
        bool hasInstalled = false;
        for (id tile in (NSArray *)persistent) {
            NSString *p = nil;
            if (!tileIntoState(tile, state, &p) && p && [cleanPath(p) isEqualToString:app])
                hasInstalled = true;
        }
        NSMutableArray *out = [NSMutableArray array];
        bool touched = false;
        for (id tile in (NSArray *)persistent) {
            if (!tileIntoState(tile, state, nil)) {
                [out addObject:tile];
                continue;
            }
            touched = true;
            if (hasInstalled) { // the installed app has its own tile already: drop the one into the state dir
                ++r.dockRemoved;
                continue;
            }
            NSMutableDictionary *newTile = [NSMutableDictionary dictionaryWithDictionary:(NSDictionary *)tile];
            NSMutableDictionary *td = [NSMutableDictionary dictionaryWithDictionary:dictValue(newTile[@"tile-data"])];
            NSMutableDictionary *fd = [NSMutableDictionary dictionaryWithDictionary:dictValue(td[@"file-data"]) ?: @{}];
            fd[@"_CFURLString"] = [NSURL fileURLWithPath:app isDirectory:YES].absoluteString;
            fd[@"_CFURLStringType"] = @15;
            td[@"file-data"] = fd;
            [td removeObjectForKey:@"book"]; // resolved to the kept copy; the Dock makes a new one from the URL
            td[@"file-label"] = [[app lastPathComponent] stringByDeletingPathExtension];
            newTile[@"tile-data"] = td;
            [out addObject:newTile];
            hasInstalled = true;
            ++r.dockRepointed;
        }
        if (touched) {
            CFPreferencesSetAppValue(CFSTR("persistent-apps"), (__bridge CFArrayRef)out, domain);
            changed = true;
        }
    }

    id recent = CFBridgingRelease(CFPreferencesCopyAppValue(CFSTR("recent-apps"), domain));
    if ([recent isKindOfClass:[NSArray class]]) {
        NSMutableArray *out = [NSMutableArray array];
        bool touched = false;
        for (id tile in (NSArray *)recent) {
            if (tileIntoState(tile, state, nil)) {
                ++r.dockRemoved;
                touched = true;
                continue;
            }
            [out addObject:tile];
        }
        if (touched) {
            CFPreferencesSetAppValue(CFSTR("recent-apps"), (__bridge CFArrayRef)out, domain);
            changed = true;
        }
    }

    if (!changed)
        return;
    CFPreferencesAppSynchronize(domain);
    if (opts.restartDock) {
        // The Dock reads its tiles only at start; launchd starts it again at once.
        NSTask *task = [NSTask launchedTaskWithExecutableURL:[NSURL fileURLWithPath:@"/usr/bin/killall"]
                                                   arguments:@[ @"Dock" ]
                                                       error:nil
                                          terminationHandler:nil];
        r.dockRestarted = task != nil;
    }
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
// Session login items: what "Open at Login" in the Dock menu, System Settings "+" and the app's own autostart
// option (System Events "make login item") create. Deprecated API, still the one that lists and edits them.
class SharedFileListLoginItems : public avpn::launchrefs::LoginItemsBackend
{
public:
    SharedFileListLoginItems() : m_list(LSSharedFileListCreate(NULL, kLSSharedFileListSessionLoginItems, NULL)) {}
    ~SharedFileListLoginItems() override
    {
        if (m_items)
            CFRelease(m_items);
        if (m_list)
            CFRelease(m_list);
    }
    bool available() const { return m_list != NULL; }

    bool snapshot(std::vector<avpn::launchrefs::LoginItem> &out) override
    {
        out.clear();
        if (!m_list)
            return false;
        if (m_items)
            CFRelease(m_items);
        UInt32 seed = 0;
        m_items = LSSharedFileListCopySnapshot(m_list, &seed);
        if (!m_items)
            return false;
        for (CFIndex i = 0; i < CFArrayGetCount(m_items); ++i) {
            LSSharedFileListItemRef item = (LSSharedFileListItemRef)CFArrayGetValueAtIndex(m_items, i);
            avpn::launchrefs::LoginItem li;
            CFURLRef url = LSSharedFileListItemCopyResolvedURL(
                item, kLSSharedFileListNoUserInteraction | kLSSharedFileListDoNotMountVolumes, NULL);
            if (url) {
                NSString *p = [(__bridge NSURL *)url path];
                if (p)
                    li.path = p.UTF8String;
                CFRelease(url);
            }
            id h = CFBridgingRelease(LSSharedFileListItemCopyProperty(item, kLSSharedFileListLoginItemHidden));
            li.hidden = [h isKindOfClass:[NSNumber class]] && [(NSNumber *)h boolValue];
            out.push_back(li);
        }
        return true;
    }

    bool insert(const std::string &path, bool hidden) override
    {
        if (!m_list)
            return false;
        NSDictionary *props = hidden ? @{ (__bridge id)kLSSharedFileListLoginItemHidden : @YES } : nil;
        NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:path.c_str()] isDirectory:YES];
        LSSharedFileListItemRef added = LSSharedFileListInsertItemURL(
            m_list, kLSSharedFileListItemLast, NULL, NULL, (__bridge CFURLRef)url, (__bridge CFDictionaryRef)props, NULL);
        if (!added)
            return false;
        CFRelease(added);
        return true;
    }

    bool remove(std::size_t index) override
    {
        if (!m_list || !m_items || CFIndex(index) >= CFArrayGetCount(m_items))
            return false;
        return LSSharedFileListItemRemove(m_list, (LSSharedFileListItemRef)CFArrayGetValueAtIndex(m_items, index))
               == noErr;
    }

private:
    LSSharedFileListRef m_list = NULL;
    CFArrayRef m_items = NULL;
};
#pragma clang diagnostic pop

bool releaseRequirement(SecRequirementRef *req)
{
    // Developer ID Application (the Developer ID CA intermediate + the Developer ID leaf marker), our team, our app,
    // and notarized: what we ship. A dev build is Developer ID signed too (CMake signs the build tree), but not
    // notarized unless someone notarized that very tree.
    static NSString *const kReq =
        @"anchor apple generic and identifier \"hk.wellwon.vpn\" and certificate 1[field.1.2.840.113635.100.6.2.6] "
        @"exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "
        @"\"Q7DVH5MCWF\" and notarized";
    return SecRequirementCreateWithString((__bridge CFStringRef)kReq, kSecCSDefaultFlags, req) == errSecSuccess;
}
} // namespace

namespace avpn {
namespace launchrefs {

HealResult heal(const std::string &stateDir, const std::string &installedApp, const HealOptions &opts)
{
    HealResult r;
    @autoreleasepool {
        NSString *state = cleanPath([NSString stringWithUTF8String:stateDir.c_str()]);
        NSString *app = cleanPath([NSString stringWithUTF8String:installedApp.c_str()]);
        // Never "heal" towards a kept copy or with an empty state dir (every path would be inside "/").
        if (state.length < 2 || app.length < 2 || isInside(app, state))
            return r;
        healDock(state, app, opts, r);
        if (opts.loginItems) {
            SharedFileListLoginItems items;
            r.loginItemsRead = items.available();
            r.loginItemsIntoState = !r.loginItemsRead; // the list cannot be read: assume an item may point there
            if (r.loginItemsRead)
                healLoginItems(items, state.UTF8String, app.UTF8String, r,
                               [[state stringByAppendingPathComponent:@"loginitem.pending"] UTF8String]);
        }
    }
    return r;
}

static void healLoginItemsOnce(LoginItemsBackend &backend, const std::string &stateDir, const std::string &installedApp,
                               HealResult &r, const std::string &pendingFile)
{
    @autoreleasepool {
        NSString *state = cleanPath([NSString stringWithUTF8String:stateDir.c_str()]);
        NSString *app = cleanPath([NSString stringWithUTF8String:installedApp.c_str()]);
        if (state.length < 2 || app.length < 2 || isInside(app, state))
            return;
        NSString *pendingPath = pendingFile.empty() ? nil : [NSString stringWithUTF8String:pendingFile.c_str()];

        struct Scan
        {
            std::vector<std::size_t> stale; // indices in this snapshot
            std::vector<LoginItem> items;
            bool hasInstalled = false;
            bool staleHidden = false;
        };
        auto scan = [&](Scan &s) -> bool {
            s = Scan();
            if (!backend.snapshot(s.items))
                return false;
            for (std::size_t i = 0; i < s.items.size(); ++i) {
                NSString *p = [NSString stringWithUTF8String:s.items[i].path.c_str()];
                if (isInside(p, state)) {
                    s.stale.push_back(i);
                    s.staleHidden = s.staleHidden || s.items[i].hidden;
                } else if (p.length && [cleanPath(p) isEqualToString:app]) {
                    s.hasInstalled = true;
                }
            }
            return true;
        };
        // The intended autostart (the installed app + its hidden flag), written BEFORE anything is removed and cleared
        // only when a fresh snapshot shows a working item again (review F3 follow-up): if both the insert and the
        // restore fail, the next start still knows the person had autostart and puts it back.
        auto writePending = [&](bool hidden) -> bool {
            if (!pendingPath)
                return true;
            NSString *body = [NSString stringWithFormat:@"%@\n%d\n", app, hidden ? 1 : 0];
            return [body writeToFile:pendingPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        };
        auto clearPending = [&]() {
            if (pendingPath)
                [[NSFileManager defaultManager] removeItemAtPath:pendingPath error:nil];
        };
        bool pending = false, pendingHidden = false;
        if (pendingPath) {
            NSString *body = [NSString stringWithContentsOfFile:pendingPath encoding:NSUTF8StringEncoding error:nil];
            if (body) {
                pending = true;
                NSArray *lines = [body componentsSeparatedByString:@"\n"];
                pendingHidden = lines.count > 1 && [lines[1] isEqualToString:@"1"];
            }
        }
        auto insertInstalled = [&](bool hidden) -> bool {
            if (!backend.insert(installedApp, hidden))
                return false;
            Scan again;
            return scan(again) && again.hasInstalled;
        };

        Scan s;
        if (!scan(s))
            return;
        if (s.stale.empty()) {
            if (!pending)
                return;
            if (s.hasInstalled || insertInstalled(pendingHidden)) { // the last start lost both: put autostart back
                if (!s.hasInstalled)
                    ++r.loginItemsRepointed;
                clearPending();
            }
            return;
        }
        // Stale items are removed from THIS snapshot by identity (review R1: the live list may have changed since).
        auto removeStale = [&](std::vector<LoginItem> &removed) {
            for (auto it = s.stale.rbegin(); it != s.stale.rend(); ++it)
                if (backend.remove(*it))
                    removed.push_back(s.items[*it]);
        };
        std::vector<LoginItem> removed;
        if (s.hasInstalled) { // the installed app already starts at login: the stale ones just go
            removeStale(removed);
            r.loginItemsRepointed += int(removed.size());
            clearPending();
            return;
        }
        // macOS keeps one login item per app: inserting the installed copy while an item for the kept copy (same
        // bundle id) is listed is accepted and silently dropped (seen on macOS 26.6.2). So: record the intent, remove
        // the stale items, insert the installed one and see it in a fresh snapshot; otherwise put the removed items back.
        if (!writePending(s.staleHidden))
            return; // without the record a double failure could lose autostart: do not start
        removeStale(removed);
        if (insertInstalled(s.staleHidden)) {
            r.loginItemsRepointed += int(removed.size());
            clearPending();
            return;
        }
        for (auto it = removed.rbegin(); it != removed.rend(); ++it)
            backend.insert(it->path, it->hidden);
        // The pending record stays either way (review R2): it is cleared only when a fresh snapshot shows the
        // INSTALLED app, so the next start repairs even if this launch's disarm moves what the restored item opens.
    }
}

void healLoginItems(LoginItemsBackend &backend, const std::string &stateDir, const std::string &installedApp,
                    HealResult &r, const std::string &pendingFile)
{
    healLoginItemsOnce(backend, stateDir, installedApp, r, pendingFile);
    // Does a login item still point into the state dir (or is a repair pending)? Then disarm must not delete kept
    // copies this launch - it parks them as stale.kept so the item still resolves there next time (review R2).
    @autoreleasepool {
        NSString *state = cleanPath([NSString stringWithUTF8String:stateDir.c_str()]);
        bool into = !pendingFile.empty()
                    && [[NSFileManager defaultManager] fileExistsAtPath:[NSString stringWithUTF8String:pendingFile.c_str()]];
        std::vector<LoginItem> items;
        if (!backend.snapshot(items))
            into = true; // unknown: be careful
        for (const LoginItem &i : items)
            into = into || isInside([NSString stringWithUTF8String:i.path.c_str()], state);
        r.loginItemsIntoState = into;
    }
}

bool bundleIsReleaseSigned(const std::string &appPath)
{
    SecStaticCodeRef code = NULL;
    SecRequirementRef req = NULL;
    bool ok = false;
    @autoreleasepool {
        NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:appPath.c_str()]];
        // Identity only, offline: no resource/executable hashing (the running copy is the one being checked), the
        // stapled ticket answers "notarized" without the network.
        const SecCSFlags flags = kSecCSDoNotValidateResources | kSecCSDoNotValidateExecutable | kSecCSNoNetworkAccess;
        if (SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &code) == errSecSuccess
            && releaseRequirement(&req))
            ok = SecStaticCodeCheckValidity(code, flags, req) == errSecSuccess;
    }
    if (req)
        CFRelease(req);
    if (code)
        CFRelease(code);
    return ok;
}

bool selfIsReleaseSigned()
{
    std::string path;
    @autoreleasepool {
        NSString *p = [[NSBundle mainBundle] bundlePath];
        if ([p hasSuffix:@".app"])
            path = p.UTF8String;
    }
    return !path.empty() && bundleIsReleaseSigned(path);
}

} // namespace launchrefs
} // namespace avpn
