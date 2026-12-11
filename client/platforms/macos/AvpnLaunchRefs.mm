// AVPN (macOS self-update, 11.12.2026): see AvpnLaunchRefs.h. Written to compile with and without ARC.

#import <Foundation/Foundation.h>
#import <CoreServices/CoreServices.h>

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
void healLoginItems(NSString *state, NSString *app, avpn::launchrefs::HealResult &r)
{
    LSSharedFileListRef list = LSSharedFileListCreate(NULL, kLSSharedFileListSessionLoginItems, NULL);
    if (!list)
        return;
    r.loginItemsRead = true;
    UInt32 seed = 0;
    NSArray *items = (NSArray *)CFBridgingRelease(LSSharedFileListCopySnapshot(list, &seed));
    NSMutableArray *stale = [NSMutableArray array];
    bool hasInstalled = false;
    bool hidden = false;
    for (id obj in items) {
        LSSharedFileListItemRef item = (__bridge LSSharedFileListItemRef)obj;
        CFURLRef url = LSSharedFileListItemCopyResolvedURL(
            item, kLSSharedFileListNoUserInteraction | kLSSharedFileListDoNotMountVolumes, NULL);
        NSString *p = url ? [(__bridge NSURL *)url path] : nil;
        if (url)
            CFRelease(url);
        if (!p)
            continue;
        if (isInside(p, state)) {
            [stale addObject:obj];
            id h = CFBridgingRelease(LSSharedFileListItemCopyProperty(item, kLSSharedFileListLoginItemHidden));
            hidden = hidden || ([h isKindOfClass:[NSNumber class]] && [(NSNumber *)h boolValue]);
        } else if ([cleanPath(p) isEqualToString:app]) {
            hasInstalled = true;
        }
    }
    for (id obj in stale) {
        if (LSSharedFileListItemRemove(list, (__bridge LSSharedFileListItemRef)obj) == noErr)
            ++r.loginItemsRepointed;
    }
    if (stale.count > 0 && !hasInstalled) {
        NSDictionary *props = hidden ? @{ (__bridge id)kLSSharedFileListLoginItemHidden : @YES } : nil;
        LSSharedFileListItemRef added = LSSharedFileListInsertItemURL(
            list, kLSSharedFileListItemLast, NULL, NULL, (__bridge CFURLRef)[NSURL fileURLWithPath:app isDirectory:YES],
            (__bridge CFDictionaryRef)props, NULL);
        if (added)
            CFRelease(added);
    }
    CFRelease(list);
}
#pragma clang diagnostic pop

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
        if (opts.loginItems)
            healLoginItems(state, app, r);
    }
    return r;
}

} // namespace launchrefs
} // namespace avpn
