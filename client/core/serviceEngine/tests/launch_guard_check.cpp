// AVPN (macOS self-update v2): юнит ЧИСТОЙ логики LaunchGuard.h (namespace launchguard) —
// pending round-trip, решение на старте (attempts / crash-loop / стейл-запись), отчёт отката.
// Собирается standalone (только QtCore), как crash_guard_check. Запуск: tests/build_launch_guard.sh.
#define LAUNCHGUARD_PURE_LOGIC_ONLY
#include "../LaunchGuard.h"

#include <QCoreApplication>
#include <cstdio>

static int g_fail = 0;
#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) { std::printf("FAIL: %s\n", msg); ++g_fail; }           \
        else         { std::printf("ok:   %s\n", msg); }                     \
    } while (0)

int main()
{
    using namespace avpn::launchguard;

    // ── pending round-trip ─────────────────────────────────────────────────────────────────
    {
        Pending p; p.from = "5.1.84"; p.to = "5.1.85"; p.app = "/Applications/Tribe VPN.app";
        p.mode = "auto"; p.attempts = 1; p.installedAt = 1758540000;
        const Pending q = parsePending(serializePending(p));
        CHECK(q.valid && q.from == "5.1.84" && q.to == "5.1.85" && q.app == p.app, "pending round-trip fields");
        CHECK(q.mode == "auto" && q.attempts == 1 && q.installedAt == 1758540000, "pending round-trip meta");
        CHECK(!parsePending("").valid && !parsePending("{not json").valid, "empty/broken pending invalid");
        CHECK(!parsePending(R"({"from":"5.1.84"})").valid, "pending without 'to' invalid");
        CHECK(parsePending(R"({"to":"5.1.85"})").mode == "manual", "mode defaults to manual");
    }

    // ── decideOnStart ──────────────────────────────────────────────────────────────────────
    {
        Pending none;
        CHECK(decideOnStart(none, "5.1.85", "").verdict == StartVerdict::NotPending, "no pending => NotPending");

        Pending p; p.valid = true; p.to = "5.1.85"; p.app = "/Applications/Tribe VPN.app"; p.attempts = 0;
        StartDecision d1 = decideOnStart(p, "5.1.85", p.app);
        CHECK(d1.verdict == StartVerdict::Continue && d1.pending.attempts == 1, "first start => Continue, attempts 1");
        StartDecision d2 = decideOnStart(d1.pending, "5.1.85", p.app);
        CHECK(d2.verdict == StartVerdict::Continue && d2.pending.attempts == 2, "second start => Continue, attempts 2");
        StartDecision d3 = decideOnStart(d2.pending, "5.1.85", p.app);
        CHECK(d3.verdict == StartVerdict::Rollback && d3.pending.attempts == 3, "third start => Rollback (crash-loop)");
        CHECK(decideOnStart(p, "5.1.85", p.app, 1).verdict == StartVerdict::Rollback, "maxAttempts=1 => immediate Rollback");

        StartDecision stale = decideOnStart(p, "5.1.84", p.app);
        CHECK(stale.verdict == StartVerdict::NotPending && stale.clearPending, "other running version => stale, clear");
        StartDecision other = decideOnStart(p, "5.1.85", "/Users/dev/build/TribeVPN.app");
        CHECK(other.verdict == StartVerdict::NotPending && other.clearPending, "other bundle path => stale, clear");
        Pending noApp = p; noApp.app.clear();
        CHECK(decideOnStart(noApp, "5.1.85", "/Applications/Tribe VPN.app").verdict == StartVerdict::Continue,
              "pending without app path still applies");
        CHECK(decideOnStart(p, "5.1.85", "").verdict == StartVerdict::Continue, "empty appPath skips path check");
        CHECK(decideOnStart(p, "5.1.85.114", p.app).verdict == StartVerdict::Continue,
              "4-part APP_VERSION matches 3-part pending.to");
        CHECK(marketingVersion("5.1.85.114") == "5.1.85" && marketingVersion("5.1.85") == "5.1.85", "marketingVersion");
    }

    // ── kept copies stored unlaunchable (11.12.2026) ─────────────────────────────────────────
    {
        const QString state = "/Users/a/Library/Application Support/AVPN.ORG/AVPN/update";
        const QString kept = state + "/previous.kept";
        const QString legacy = state + "/previous.app";
        CHECK(keptStorePath(state + "/", "previous") == kept && keptStorePath(state, "failed") == state + "/failed.kept",
              "kept store is <name>.kept, never an .app");
        CHECK(legacyKeptPath(state, "previous") == legacy, "legacy kept copy is <name>.app");
        // One selection rule (review F1 + follow-up), also in rollback.sh / disarm.sh (cross-checked in
        // test_launch_guard.py PreviousSelectionCrossCheck).
        auto facts = [](const char *rec, bool k, bool l, int kb = 0, int lb = 0) {
            PreviousFacts f; f.recordedName = rec; f.keptExists = k; f.legacyExists = l; f.keptBuild = kb; f.legacyBuild = lb;
            return f;
        };
        CHECK(selectPreviousCopy(state, facts("previous.app", true, true, 151, 150)) == legacy,
              "both, record names previous.app -> previous.app even if older (the record decides)");
        CHECK(selectPreviousCopy(state, facts("previous.kept", true, true, 149, 150)) == kept,
              "both, record names previous.kept -> .kept");
        CHECK(selectPreviousCopy(state, facts("", true, true, 149, 150)) == legacy,
              "both, no record -> the higher build (the last good version)");
        CHECK(selectPreviousCopy(state, facts("", true, true, 150, 149)) == kept, "both, no record, .kept newer -> .kept");
        CHECK(selectPreviousCopy(state, facts("", true, true, 150, 150)) == kept, "both, no record, tie -> .kept");
        CHECK(selectPreviousCopy(state, facts("previous.app", true, false)) == kept, "recorded copy missing -> the other");
        CHECK(selectPreviousCopy(state, facts("previous.kept", false, true)) == legacy, "recorded .kept missing -> .app");
        CHECK(selectPreviousCopy(state, facts("", false, false)).isEmpty(), "nothing kept -> no rollback source");
        {
            // recordedNameInState resolves ".." and symlinks on both sides (the shell uses pwd -P).
            const QString root = QDir::tempPath() + "/avpn-lg-" + QString::number(QCoreApplication::applicationPid());
            QDir().mkpath(root + "/update/previous.kept");
            QFile::link(root + "/update", root + "/link");
            CHECK(recordedNameInState(root + "/update/../update/previous.app", root + "/update") == "previous.app",
                  "record with \"..\" counts");
            CHECK(recordedNameInState(root + "/link/previous.kept", root + "/update") == "previous.kept",
                  "record through a symlink counts");
            CHECK(recordedNameInState(root + "/previous.kept", root + "/update").isEmpty(), "record outside the dir ignored");
            CHECK(recordedNameInState(root + "/update/other.app", root + "/update").isEmpty(), "other names ignored");
            CHECK(recordedNameInState("/Applications/Tribe VPN.app", root + "/update").isEmpty(), "install path ignored");
            QDir(root).removeRecursively();
        }

        // Who repairs (review F2, F4).
        const QString inst = "/Applications/Tribe VPN.app";
        CHECK(shouldDisarmKeptCopies(inst, state, inst, true, true), "release app at the recorded path repairs");
        CHECK(shouldDisarmKeptCopies(inst, state, "", true, true), "release app, no record (147/149 finisher) repairs");
        CHECK(shouldDisarmKeptCopies("/Volumes/Data/Apps/Tribe VPN.app", state, "", true, true),
              "custom writable location without a record repairs (F4: 147/149 -> 151 direct)");
        CHECK(!shouldDisarmKeptCopies("/Applications/TribeVPN.app", state, "", false, true),
              "dev build copied to /Applications/TribeVPN.app (BUILD-MACOS 4e, not notarized) never repairs");
        CHECK(!shouldDisarmKeptCopies("/Applications/TribeVPN.app", state, inst, true, true),
              "a copy other than the recorded install path never repairs");
        CHECK(!shouldDisarmKeptCopies("/Volumes/Tribe VPN/Tribe VPN.app", state, "", true, false),
              "run from the mounted DMG (read-only) never repairs");
        CHECK(!shouldDisarmKeptCopies("/private/var/folders/x/AppTranslocation/y/d/Tribe VPN.app", state, "", true, true),
              "App-Translocated copy never repairs");
        CHECK(!shouldDisarmKeptCopies(legacy, state, inst, true, true), "a kept copy never repairs");
        CHECK(!shouldDisarmKeptCopies(kept, state, "", true, true), "a .kept path never repairs");
        CHECK(!shouldDisarmKeptCopies("", state, "", true, true) && !shouldDisarmKeptCopies(inst, "", "", true, true),
              "empty app or state dir never repairs");

        CHECK(pointsIntoStateDir("file:///Users/a/Library/Application%20Support/AVPN.ORG/AVPN/update/previous.app/", state),
              "Dock tile URL into the state dir");
        CHECK(pointsIntoStateDir(kept, state), "plain path to the .kept store");
        CHECK(!pointsIntoStateDir("file:///Applications/Tribe%20VPN.app/", state), "Dock tile to /Applications is fine");
        CHECK(!pointsIntoStateDir("file:///Users/a/Library/Application%20Support/AVPN.ORG/AVPN/update2/x.app/", state),
              "a sibling dir with the same prefix is not inside");
        CHECK(!pointsIntoStateDir("https://tribevpn.com/update/previous.app", state) && !pointsIntoStateDir("", state),
              "non-file URLs and empty values are not inside");
    }

    // ── a copy started from the state dir (diagnosis 11.12.2026) ─────────────────────────────
    {
        const QString state = "/Users/a/Library/Application Support/AVPN.ORG/AVPN/update";
        const QString kept = state + "/previous.app";
        const QString installed = "/Applications/Tribe VPN.app";
        CHECK(isKeptCopy(kept, state) && isKeptCopy(state + "/failed.app", state), "previous/failed.app are kept copies");
        CHECK(isKeptCopy(kept, state + "/"), "trailing slash on the state dir");
        CHECK(!isKeptCopy(installed, state), "the installed app is not a kept copy");
        CHECK(!isKeptCopy(state + "-other/Tribe VPN.app", state), "a sibling dir with the same prefix is not inside");
        CHECK(!isKeptCopy(kept, "") && !isKeptCopy("", state), "empty paths are never kept copies");

        CHECK(installTargetFor(installed, state, "") == installed, "installed copy updates itself");
        CHECK(installTargetFor(kept, state, "/Users/a/Applications/Tribe VPN.app") == "/Users/a/Applications/Tribe VPN.app",
              "kept copy -> the recorded installed path");
        CHECK(installTargetFor(kept, state, "") == installed, "kept copy without a record -> /Applications");
        CHECK(installTargetFor(kept, state, kept) == installed, "a record pointing into the state dir is ignored");

        CHECK(keptCopyStep(false, "", "5.1.119") == KeptCopyStep::UpdateSelf, "not kept -> usual update");
        CHECK(keptCopyStep(true, "5.1.119", "5.1.119") == KeptCopyStep::OpenInstalled,
              "11.12 case: 5.1.117 kept copy, 5.1.119 installed, rec 5.1.119 -> open the installed one");
        CHECK(keptCopyStep(true, "5.1.120", "5.1.119") == KeptCopyStep::OpenInstalled, "installed newer -> open it");
        CHECK(keptCopyStep(true, "5.1.118", "5.1.119") == KeptCopyStep::UpdateInstalled, "installed older -> update it");
        CHECK(keptCopyStep(true, "", "5.1.119") == KeptCopyStep::NoInstalled, "nothing installed -> refuse");
        CHECK(keptCopyStep(true, "5.1.118", "") == KeptCopyStep::OpenInstalled, "no target -> open the installed one");
    }

    // ── rollback report ────────────────────────────────────────────────────────────────────
    {
        const RollbackReport r = parseRollbackReport(
            R"({"from":"5.1.85","to":"5.1.84","reason":"watchdog","attempts":0,"mode":"auto","at":1758540100})");
        CHECK(r.valid && r.from == "5.1.85" && r.to == "5.1.84" && r.reason == "watchdog", "rollback report parses");
        CHECK(r.mode == "auto" && r.attempts == 0 && r.at == 1758540100, "rollback report meta");
        CHECK(!parseRollbackReport(R"({"to":"5.1.84"})").valid, "report without reason invalid");
        CHECK(!parseRollbackReport("").valid, "empty report invalid");

        const QJsonObject o = rollbackReportJson(r, "5.1.84.113", "macos", "27.0");
        CHECK(o.value("type").toString() == "crash" && o.value("subtype").toString() == "update_rollback",
              "server report is a crash/update_rollback");
        CHECK(o.value("schema").toInt() == 1 && o.value("phase").toString() == "launch", "server report schema/phase");
        CHECK(o.value("build").toString() == "5.1.84.113" && o.value("platform").toString() == "macos", "server report build/platform");
        CHECK(o.value("from").toString() == "5.1.85" && o.value("to").toString() == "5.1.84"
              && o.value("reason").toString() == "watchdog", "server report carries from/to/reason");

        CHECK(rollbackNoticeText(r).contains("5.1.85") && rollbackNoticeText(r).contains("5.1.84")
              && rollbackNoticeText(r).contains("не запустилась"), "notice names both versions");
        RollbackReport b = r; b.reason = "blocked";
        CHECK(rollbackNoticeText(b).contains("отозвана"), "blocked notice wording");
        CHECK(rollbackNoticeText(RollbackReport()).isEmpty(), "invalid report => no notice");
    }

    std::printf(g_fail ? "launchguard: %d FAIL\n" : "launchguard: OK\n", g_fail);
    return g_fail ? 1 : 0;
}
