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
            if (r.loginItemsRead)
                healLoginItems(items, state.UTF8String, app.UTF8String, r);
        }
    }
    return r;
}

void healLoginItems(LoginItemsBackend &backend, const std::string &stateDir, const std::string &installedApp,
                    HealResult &r)
{
    @autoreleasepool {
        NSString *state = cleanPath([NSString stringWithUTF8String:stateDir.c_str()]);
        NSString *app = cleanPath([NSString stringWithUTF8String:installedApp.c_str()]);
        if (state.length < 2 || app.length < 2 || isInside(app, state))
            return;
        auto scan = [&](std::vector<std::size_t> &stale, bool &hasInstalled, bool &hidden) -> bool {
            std::vector<LoginItem> items;
            stale.clear();
            hasInstalled = false;
            hidden = false;
            if (!backend.snapshot(items))
                return false;
            for (std::size_t i = 0; i < items.size(); ++i) {
                NSString *p = [NSString stringWithUTF8String:items[i].path.c_str()];
                if (isInside(p, state)) {
                    stale.push_back(i);
                    hidden = hidden || items[i].hidden;
                } else if (p.length && [cleanPath(p) isEqualToString:app]) {
                    hasInstalled = true;
                }
            }
            return true;
        };
        std::vector<std::size_t> stale;
        bool hasInstalled = false, hidden = false;
        if (!scan(stale, hasInstalled, hidden) || stale.empty())
            return;
        // macOS keeps one login item per app: inserting the installed copy while an item for the kept copy (same
        // bundle id) is listed is accepted and silently dropped (seen on macOS 26.6.2). So the stale items go first,
        // then the installed one is inserted and must show up in a fresh snapshot; otherwise the removed items are
        // put back as they were (review F3: a failed replace must not leave the person without autostart).
        std::vector<LoginItem> removed;
        {
            std::vector<LoginItem> items;
            backend.snapshot(items);
            for (auto it = stale.rbegin(); it != stale.rend(); ++it) // from the end: earlier indices stay valid
                if (*it < items.size() && backend.remove(*it))
                    removed.push_back(items[*it]);
        }
        if (hasInstalled) {
            r.loginItemsRepointed += int(removed.size());
            return;
        }
        bool listed = false;
        if (backend.insert(installedApp, hidden)) {
            std::vector<std::size_t> again;
            bool present = false, hiddenAgain = false;
            listed = scan(again, present, hiddenAgain) && present;
        }
        if (listed) {
            r.loginItemsRepointed += int(removed.size());
            return;
        }
        for (auto it = removed.rbegin(); it != removed.rend(); ++it)
            backend.insert(it->path, it->hidden); // restore: the next start tries again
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
