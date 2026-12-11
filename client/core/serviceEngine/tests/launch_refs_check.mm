// AVPN (11.12.2026): unit check of platforms/macos/AvpnLaunchRefs.mm - Dock tiles that point into the self-update
// state dir are repointed at the installed app (persistent) or removed (recent / duplicate). Runs on a scratch
// preferences domain, never the real Dock, and never restarts the Dock. Build+run: tests/build_launch_refs.sh.
// "login <state> <installed>" heals the REAL session login items; "heal <state> <installed>" runs heal() exactly as
// LaunchGuard does (real Dock, Dock restart, login items) - both for the Mac mini repro only.
#import <Foundation/Foundation.h>

#include "platforms/macos/AvpnLaunchRefs.h"

#include <cstdio>
#include <cstring>

static int g_fail = 0;
#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) { std::printf("FAIL: %s\n", msg); ++g_fail; }         \
        else         { std::printf("ok:   %s\n", msg); }                   \
    } while (0)

static NSDictionary *tile(NSString *url, NSString *label, NSData *book)
{
    NSMutableDictionary *td = [NSMutableDictionary dictionaryWithDictionary:@{
        @"file-data" : @{ @"_CFURLString" : url, @"_CFURLStringType" : @15 },
        @"file-label" : label,
        @"bundle-identifier" : @"hk.wellwon.vpn",
    }];
    if (book)
        td[@"book"] = book;
    return @{ @"tile-data" : td, @"tile-type" : @"file-tile" };
}

static NSString *tileUrl(id t)
{
    return t[@"tile-data"][@"file-data"][@"_CFURLString"];
}

int main(int argc, char **argv)
{
    @autoreleasepool {
        if (argc == 4 && !std::strcmp(argv[1], "heal")) {
            const auto r = avpn::launchrefs::heal(argv[2], argv[3]);
            std::printf("heal dock_repointed=%d dock_removed=%d dock_restarted=%d login_read=%d login_repointed=%d\n",
                        r.dockRepointed, r.dockRemoved, r.dockRestarted, r.loginItemsRead, r.loginItemsRepointed);
            return 0;
        }
        if (argc == 4 && !std::strcmp(argv[1], "login")) {
            avpn::launchrefs::HealOptions o;
            o.dockDomain = "hk.wellwon.test.launchrefs.none"; // no tiles there: login items only
            o.restartDock = false;
            const auto r = avpn::launchrefs::heal(argv[2], argv[3], o);
            std::printf("login items read=%d repointed=%d\n", r.loginItemsRead, r.loginItemsRepointed);
            [[NSFileManager defaultManager] removeItemAtPath:[NSHomeDirectory() stringByAppendingPathComponent:
                @"Library/Preferences/hk.wellwon.test.launchrefs.none.plist"] error:nil];
            return r.loginItemsRead ? 0 : 1;
        }

        NSString *root = [NSTemporaryDirectory() stringByAppendingPathComponent:
            [NSString stringWithFormat:@"tribe-launchrefs-%d", getpid()]];
        NSString *state = [root stringByAppendingPathComponent:@"Application Support/AVPN.ORG/AVPN/update"];
        NSString *installed = [root stringByAppendingPathComponent:@"Applications/Tribe VPN.app"];
        NSString *kept = [state stringByAppendingPathComponent:@"previous.app"];
        NSString *other = [root stringByAppendingPathComponent:@"Applications/Other.app"];
        NSFileManager *fm = [NSFileManager defaultManager];
        for (NSString *p in @[ installed, kept, other ])
            [fm createDirectoryAtPath:[p stringByAppendingPathComponent:@"Contents"] withIntermediateDirectories:YES
                           attributes:nil error:nil];
        // A tile whose URL string names /Applications but whose bookmark resolves into the state dir.
        NSData *keptBook = [[NSURL fileURLWithPath:kept] bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil
                                                                   relativeToURL:nil error:nil];
        NSString *keptUrl = [NSURL fileURLWithPath:kept isDirectory:YES].absoluteString;
        NSString *installedUrl = [NSURL fileURLWithPath:installed isDirectory:YES].absoluteString;
        NSString *otherUrl = [NSURL fileURLWithPath:other isDirectory:YES].absoluteString;
        CHECK([keptUrl containsString:@"%20"], "fixture URL is percent-encoded like the Dock's");

        NSString *domainName = [NSString stringWithFormat:@"hk.wellwon.test.launchrefs.%d", getpid()];
        CFStringRef domain = (__bridge CFStringRef)domainName;
        avpn::launchrefs::HealOptions opts;
        opts.dockDomain = domainName.UTF8String;
        opts.restartDock = false;
        opts.loginItems = false;
        auto put = [&](NSArray *persistent, NSArray *recent) {
            CFPreferencesSetAppValue(CFSTR("persistent-apps"), (__bridge CFArrayRef)persistent, domain);
            CFPreferencesSetAppValue(CFSTR("recent-apps"), (__bridge CFArrayRef)recent, domain);
            CFPreferencesAppSynchronize(domain);
        };
        auto get = [&](CFStringRef key) -> NSArray * {
            CFPreferencesAppSynchronize(domain);
            return (NSArray *)CFBridgingRelease(CFPreferencesCopyAppValue(key, domain));
        };

        // 1. The kept copy pinned to the Dock (it ran, "Keep in Dock"), no tile for the installed app.
        put(@[ tile(otherUrl, @"Other", nil), tile(keptUrl, @"previous", keptBook) ],
            @[ tile(keptUrl, @"previous", nil), tile(otherUrl, @"Other", nil) ]);
        auto r = avpn::launchrefs::heal(state.UTF8String, installed.UTF8String, opts);
        NSArray *p = get(CFSTR("persistent-apps"));
        NSArray *rc = get(CFSTR("recent-apps"));
        CHECK(r.dockRepointed == 1 && r.dockRemoved == 1 && !r.dockRestarted, "1 tile repointed, 1 recent tile removed");
        CHECK(p.count == 2 && [tileUrl(p[0]) isEqualToString:otherUrl], "other tiles untouched, order kept");
        CHECK([tileUrl(p[1]) isEqualToString:installedUrl], "the pinned tile now opens the installed app");
        CHECK(p[1][@"tile-data"][@"book"] == nil, "the bookmark to the kept copy is dropped");
        CHECK([p[1][@"tile-data"][@"file-label"] isEqualToString:@"Tribe VPN"], "label of the installed app");
        CHECK([p[1][@"tile-type"] isEqualToString:@"file-tile"], "the rest of the tile is kept");
        CHECK(rc.count == 1 && [tileUrl(rc[0]) isEqualToString:otherUrl], "recent tile into the state dir removed");

        // 2. Both pinned: the duplicate into the state dir goes, the installed tile stays.
        put(@[ tile(installedUrl, @"Tribe VPN", nil), tile(keptUrl, @"previous", nil) ], @[]);
        r = avpn::launchrefs::heal(state.UTF8String, installed.UTF8String, opts);
        p = get(CFSTR("persistent-apps"));
        CHECK(r.dockRepointed == 0 && r.dockRemoved == 1 && p.count == 1 && [tileUrl(p[0]) isEqualToString:installedUrl],
              "duplicate tile into the state dir removed");

        // 3. URL string fine, bookmark resolves into the state dir: repointed (bookmark dropped).
        put(@[ tile(otherUrl, @"Other", keptBook) ], @[]);
        r = avpn::launchrefs::heal(state.UTF8String, installed.UTF8String, opts);
        p = get(CFSTR("persistent-apps"));
        CHECK(r.dockRepointed == 1 && [tileUrl(p[0]) isEqualToString:installedUrl], "a bookmark into the state dir counts");

        // 4. Nothing into the state dir: no write at all.
        put(@[ tile(installedUrl, @"Tribe VPN", nil) ], @[ tile(otherUrl, @"Other", nil) ]);
        r = avpn::launchrefs::heal(state.UTF8String, installed.UTF8String, opts);
        CHECK(r.dockRepointed == 0 && r.dockRemoved == 0, "clean Dock untouched");

        // 5. Guards: never heal towards a kept copy, never with an empty state dir.
        put(@[ tile(keptUrl, @"previous", nil) ], @[]);
        r = avpn::launchrefs::heal(state.UTF8String, kept.UTF8String, opts);
        CHECK(r.dockRepointed == 0 && r.dockRemoved == 0, "installed app inside the state dir: refused");
        r = avpn::launchrefs::heal("", installed.UTF8String, opts);
        CHECK(r.dockRepointed == 0 && r.dockRemoved == 0, "empty state dir: refused");
        r = avpn::launchrefs::heal("/", installed.UTF8String, opts);
        CHECK(r.dockRepointed == 0 && r.dockRemoved == 0, "state dir \"/\": refused");

        CFPreferencesSetAppValue(CFSTR("persistent-apps"), NULL, domain);
        CFPreferencesSetAppValue(CFSTR("recent-apps"), NULL, domain);
        CFPreferencesAppSynchronize(domain);
        [fm removeItemAtPath:[NSHomeDirectory() stringByAppendingPathComponent:
            [NSString stringWithFormat:@"Library/Preferences/%@.plist", domainName]] error:nil];
        [fm removeItemAtPath:root error:nil];
    }
    std::printf(g_fail ? "launchrefs: %d FAILED\n" : "launchrefs: OK\n", g_fail);
    return g_fail ? 1 : 0;
}
