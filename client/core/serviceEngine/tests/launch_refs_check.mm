// AVPN (11.12.2026): unit check of platforms/macos/AvpnLaunchRefs.mm - Dock tiles that point into the self-update
// state dir are repointed at the installed app (persistent) or removed (recent / duplicate). Runs on a scratch
// preferences domain, never the real Dock, and never restarts the Dock. Build+run: tests/build_launch_refs.sh.
// "login <state> <installed>" heals the REAL session login items; "heal <state> <installed>" runs heal() exactly as
// LaunchGuard does (real Dock, Dock restart, login items) - both for the Mac mini repro only.
#import <Foundation/Foundation.h>

#include "platforms/macos/AvpnLaunchRefs.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// In-memory login items: the order of operations is what review F3 is about. Like macOS (26.6.2, seen on the Mac
// mini), the list keeps one item per app: inserting the installed app while an item for the kept copy (same bundle
// id) is listed is accepted and dropped. remove(i) removes item i of the LAST snapshot by identity (here: its path).
struct FakeLoginItems : avpn::launchrefs::LoginItemsBackend
{
    std::vector<avpn::launchrefs::LoginItem> items, last;
    std::string stateDir;            // items under it count as "the same app" as the installed one
    bool failInsertInstalled = false; // inserting the installed app fails (NULL)
    bool failInsertAll = false;       // every insert fails, the restore too
    bool insertInvisible = false;     // inserting the installed app "succeeds" but it never shows up
    std::string prependAfterSnapshot; // another app adds an item at the top right after the next snapshot (R1)
    std::vector<std::string> log;
    bool inState(const std::string &p) const { return p.rfind(stateDir + "/", 0) == 0; }
    bool snapshot(std::vector<avpn::launchrefs::LoginItem> &out) override
    {
        out = last = items;
        if (!prependAfterSnapshot.empty()) {
            items.insert(items.begin(), { prependAfterSnapshot, false });
            prependAfterSnapshot.clear();
        }
        return true;
    }
    bool insert(const std::string &path, bool hidden) override
    {
        log.push_back("insert " + path + (hidden ? " hidden" : ""));
        if (failInsertAll || (failInsertInstalled && !inState(path)))
            return false;
        if (!inState(path)) {
            for (const auto &i : items)
                if (inState(i.path))
                    return true; // one item per app: dropped
            if (insertInvisible)
                return true;
        }
        items.push_back({ path, hidden });
        return true;
    }
    bool remove(std::size_t i) override
    {
        if (i >= last.size())
            return false;
        for (auto it = items.begin(); it != items.end(); ++it)
            if (it->path == last[i].path) {
                log.push_back("remove " + it->path);
                items.erase(it);
                return true;
            }
        return false;
    }
};

static bool fileExists(const std::string &p)
{
    return [[NSFileManager defaultManager] fileExistsAtPath:[NSString stringWithUTF8String:p.c_str()]];
}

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
        if (argc == 3 && !std::strcmp(argv[1], "signed")) { // the release-identity gate on a bundle (repro)
            const bool ok = avpn::launchrefs::bundleIsReleaseSigned(argv[2]);
            std::printf("release_signed=%d %s\n", ok, argv[2]);
            return ok ? 0 : 1;
        }
        if (argc == 4 && !std::strcmp(argv[1], "heal")) {
            const auto r = avpn::launchrefs::heal(argv[2], argv[3]);
            std::printf("heal dock_repointed=%d dock_removed=%d dock_restarted=%d login_read=%d login_repointed=%d "
                        "refs=%s\n", r.dockRepointed, r.dockRemoved, r.dockRestarted, r.loginItemsRead,
                        r.loginItemsRepointed, r.loginItemsIntoState ? "refs-open" : "refs-clear");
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

        // 6. Login items (review F3): insert and see the installed item BEFORE removing the stale one.
        {
            const std::string st = state.UTF8String, app = installed.UTF8String, keptS = kept.UTF8String;
            const std::string keptStore = st + "/previous.kept", drive = "/Applications/Google Drive.app";
            const std::string pend = st + "/loginitem.pending";
            [fm createDirectoryAtPath:state withIntermediateDirectories:YES attributes:nil error:nil];
            auto heal = [&](FakeLoginItems &b, avpn::launchrefs::HealResult &res) {
                avpn::launchrefs::healLoginItems(b, st, app, res, pend);
            };
            auto resetPend = [&] { [fm removeItemAtPath:[NSString stringWithUTF8String:pend.c_str()] error:nil]; };

            FakeLoginItems ok;
            ok.stateDir = st;
            ok.items = { { drive, false }, { keptS, true } };
            avpn::launchrefs::HealResult lr;
            heal(ok, lr);
            CHECK(ok.log.size() == 2 && ok.log[0] == "remove " + keptS && ok.log[1] == "insert " + app + " hidden",
                  "login item: stale one out first (one item per app), installed in (hidden kept)");
            CHECK(lr.loginItemsRepointed == 1 && ok.items.size() == 2 && ok.items[0].path == drive
                      && ok.items[1].path == app && !fileExists(pend),
                  "login item now opens the installed app, others untouched, no pending record left");

            FakeLoginItems fail;
            fail.stateDir = st;
            fail.items = { { drive, false }, { keptS, true } };
            fail.failInsertInstalled = true;
            avpn::launchrefs::HealResult lf;
            heal(fail, lf);
            CHECK(lf.loginItemsRepointed == 0 && fail.items.size() == 2 && fail.items[1].path == keptS
                      && fail.items[1].hidden,
                  "insert fails -> the removed item is put back as it was, nothing counted");
            CHECK(fileExists(pend) && lf.loginItemsIntoState,
                  "...and loginitem.pending stays until the INSTALLED app is listed (R2); disarm is told so");
            resetPend();

            FakeLoginItems ghost;
            ghost.stateDir = st;
            ghost.items = { { keptS, false } };
            ghost.insertInvisible = true;
            avpn::launchrefs::HealResult lg;
            heal(ghost, lg);
            CHECK(lg.loginItemsRepointed == 0 && ghost.items.size() == 1 && ghost.items[0].path == keptS
                      && fileExists(pend),
                  "insert not visible -> the removed item is put back, pending stays");
            resetPend();

            // F3 follow-up: insert AND restore fail -> nothing at login now, but the intent survives to the next start.
            FakeLoginItems twice;
            twice.stateDir = st;
            twice.items = { { drive, false }, { keptS, true } };
            twice.failInsertAll = true;
            avpn::launchrefs::HealResult l1;
            heal(twice, l1);
            CHECK(l1.loginItemsRepointed == 0 && twice.items.size() == 1 && fileExists(pend),
                  "double failure: the person's autostart is gone for now, loginitem.pending kept");
            twice.failInsertAll = false; // next start, the list works again
            twice.log.clear();
            avpn::launchrefs::HealResult l2;
            heal(twice, l2);
            CHECK(l2.loginItemsRepointed == 1 && twice.items.size() == 2 && twice.items[1].path == app
                      && twice.items[1].hidden && !fileExists(pend),
                  "next start: the installed app is put back (hidden kept), pending cleared");
            avpn::launchrefs::HealResult l3;
            heal(twice, l3);
            CHECK(l3.loginItemsRepointed == 0 && !l3.loginItemsIntoState, "third start: nothing left to do, refs clear");
            resetPend();

            // R1: another app adds a login item right after the snapshot - only the stale Tribe item goes.
            FakeLoginItems race;
            race.stateDir = st;
            race.items = { { drive, false }, { keptS, false } };
            race.prependAfterSnapshot = "/Applications/Other.app";
            avpn::launchrefs::HealResult lrc;
            heal(race, lrc);
            bool otherKept = false, driveKept = false;
            for (const auto &i : race.items) {
                otherKept = otherKept || i.path == "/Applications/Other.app";
                driveKept = driveKept || i.path == drive;
            }
            CHECK(lrc.loginItemsRepointed == 1 && otherKept && driveKept && race.items.back().path == app,
                  "list changed between snapshot and removal: unrelated items survive (R1)");

            FakeLoginItems both;
            both.stateDir = st;
            both.items = { { keptStore, false }, { app, false }, { keptS, false } };
            avpn::launchrefs::HealResult lb;
            heal(both, lb);
            CHECK(lb.loginItemsRepointed == 2 && both.items.size() == 1 && both.items[0].path == app
                      && both.log.size() == 2 && both.log[0].rfind("remove", 0) == 0,
                  "installed item already there -> stale ones removed, no insert");

            // R2, the exact sequence across two launches with the real disarm.sh: the insert fails, the old item (into
            // previous.app) is restored, the same launch's disarm runs -> it must not delete what the item opens; the
            // next launch repairs, and only then the parked copy goes.
            if (const char *lgCpp = getenv("AVPN_LAUNCHGUARD_CPP")) {
                NSString *src = [NSString stringWithContentsOfFile:@(lgCpp) encoding:NSUTF8StringEncoding error:nil];
                NSRegularExpression *re = [NSRegularExpression
                    regularExpressionWithPattern:@"R\"DISARM\\(([\\s\\S]*?)\\)DISARM\";" options:0 error:nil];
                NSTextCheckingResult *mt = src ? [re firstMatchInString:src options:0 range:NSMakeRange(0, src.length)] : nil;
                NSString *seqRoot = [root stringByAppendingPathComponent:@"seq"];
                NSString *st2 = [seqRoot stringByAppendingPathComponent:@"update"];
                NSString *disarm = [seqRoot stringByAppendingPathComponent:@"disarm.sh"];
                [fm createDirectoryAtPath:st2 withIntermediateDirectories:YES attributes:nil error:nil];
                [[src substringWithRange:[mt rangeAtIndex:1]] writeToFile:disarm atomically:YES
                                                                  encoding:NSUTF8StringEncoding error:nil];
                auto mkKept = [&](NSString *name, int build) {
                    NSString *p = [st2 stringByAppendingPathComponent:name];
                    [fm createDirectoryAtPath:[p stringByAppendingPathComponent:@"Contents"]
                        withIntermediateDirectories:YES attributes:nil error:nil];
                    [@{ @"CFBundleIdentifier" : @"hk.wellwon.vpn", @"CFBundleVersion" : [@(build) stringValue] }
                        writeToFile:[p stringByAppendingPathComponent:@"Contents/Info.plist"] atomically:YES];
                };
                mkKept(@"previous.kept", 151); // the rollback source (selected)
                mkKept(@"previous.app", 150);  // the older copy a login item opens
                const std::string s2 = st2.UTF8String, oldApp = s2 + "/previous.app", pend2 = s2 + "/loginitem.pending";
                auto runDisarm = [&](bool refsClear) {
                    NSTask *t = [[NSTask alloc] init];
                    t.executableURL = [NSURL fileURLWithPath:@"/bin/bash"];
                    t.arguments = @[ disarm, st2, installed, [seqRoot stringByAppendingPathComponent:@"logs"],
                                     [st2 stringByAppendingPathComponent:@"previous.kept"],
                                     refsClear ? @"refs-clear" : @"refs-open" ];
                    NSMutableDictionary *env = [NSMutableDictionary dictionaryWithDictionary:NSProcessInfo.processInfo.environment];
                    env[@"AVPN_LSREGISTER"] = @"/usr/bin/true";
                    t.environment = env;
                    [t launchAndReturnError:nil];
                    [t waitUntilExit];
#if !__has_feature(objc_arc)
                    [t release];
#endif
                };
                FakeLoginItems seq;
                seq.stateDir = s2;
                seq.items = { { oldApp, true } };
                seq.failInsertInstalled = true;
                avpn::launchrefs::HealResult s1;
                avpn::launchrefs::healLoginItems(seq, s2, app, s1, pend2);
                CHECK(s1.loginItemsRepointed == 0 && seq.items.size() == 1 && seq.items[0].path == oldApp
                          && fileExists(pend2) && s1.loginItemsIntoState,
                      "R2 launch 1: insert fails, old item restored, pending kept, refs open");
                runDisarm(!s1.loginItemsIntoState);
                const std::string parked = s2 + "/stale.kept";
                CHECK(!fileExists(oldApp) && fileExists(parked) && fileExists(s2 + "/previous.kept/Contents/Info.plist"),
                      "R2 launch 1 disarm: the copy the item opens is parked as stale.kept, not deleted");
                seq.items[0].path = parked; // the item's bookmark follows the rename (file ID), as on the Mac mini
                seq.failInsertInstalled = false;
                avpn::launchrefs::HealResult s2r;
                avpn::launchrefs::healLoginItems(seq, s2, app, s2r, pend2);
                CHECK(s2r.loginItemsRepointed == 1 && seq.items.size() == 1 && seq.items[0].path == app
                          && seq.items[0].hidden && !fileExists(pend2) && !s2r.loginItemsIntoState,
                      "R2 launch 2: the item now opens the installed app (hidden kept), pending cleared");
                runDisarm(!s2r.loginItemsIntoState);
                CHECK(!fileExists(parked) && fileExists(s2 + "/previous.kept/Contents/Info.plist"),
                      "R2 launch 2 disarm: refs clear -> stale.kept removed, the rollback source kept");
            } else {
                std::printf("skip: R2 sequence (AVPN_LAUNCHGUARD_CPP not set)\n");
            }

            FakeLoginItems clean;
            clean.items = { { drive, false }, { app, false } };
            avpn::launchrefs::HealResult lc;
            avpn::launchrefs::healLoginItems(clean, st, app, lc, pend);
            CHECK(clean.log.empty() && lc.loginItemsRepointed == 0, "nothing into the state dir -> no change");

            FakeLoginItems guard;
            guard.items = { { keptS, false } };
            avpn::launchrefs::HealResult lgd;
            avpn::launchrefs::healLoginItems(guard, st, keptStore, lgd, pend);
            CHECK(guard.log.empty(), "never repoint towards a kept copy");
        }

        // 7. Release identity (review F2): this unsigned test binary is not a release; the real installed app is.
        CHECK(!avpn::launchrefs::selfIsReleaseSigned(), "a test/dev binary is not our release");
        CHECK(!avpn::launchrefs::bundleIsReleaseSigned(installed.UTF8String), "an unsigned bundle is not our release");
        if (const char *rel = getenv("AVPN_RELEASE_APP"))
            CHECK(avpn::launchrefs::bundleIsReleaseSigned(rel), "the notarized release app is our release");
        if (const char *dev = getenv("AVPN_DEV_APP"))
            CHECK(!avpn::launchrefs::bundleIsReleaseSigned(dev), "a Developer ID but not notarized dev build is not");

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
