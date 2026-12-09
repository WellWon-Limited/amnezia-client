// service/server/tribe_update_win.h
// AVPN (release 148): Windows silent self-update - the privileged half inside Tribe-service (LocalSystem).
// Design: ~/avpn-build/rel-147/plans/windows-selfupdate.md §3.3-§3.5; pure decisions and their tests:
// client/core/serviceEngine/WinUpdatePolicy.h (tests/build_win_update_policy.sh); the runner it starts:
// deploy/tribe/tribe-update-runner.ps1 (compiled in as :/tribe/tribe-update-runner.ps1).
//
// updateStage() is the only trust boundary (the IPC socket is open to every local user):
//   1. the Ed25519 signature of the caller's config body with the compiled-in PRODUCTION key
//      (ConfigPubKey.h; the dev key is never accepted here), the offer taken from that body only,
//      strictly newer than this service's own APP_VERSION and not blocked;
//   2. the caller's file is read once into a SYSTEM-only directory (protected DACL: SYSTEM +
//      Administrators) and the COPY is hashed against the signed sha256; mismatch = deleted;
//   3. stage.json, the runner script and two Task Scheduler definitions are written there, and the
//      one-shot SYSTEM task "\TribeVPN\Update" is registered and started. Nothing the caller sends is
//      ever executed or used as a path to execute; guiPid only names whose session gets the app back.
// The service never installs anything itself: the installer stops this service first thing.
#pragma once

#include "rep_ipc_update_interface_source.h"

#include <QString>

namespace avpn {

class TribeUpdateHost : public IpcUpdateInterfaceSimpleSource
{
public:
    explicit TribeUpdateHost(QObject *parent = nullptr);

    int updateStage(const QString &installerPath, const QByteArray &signedBody, const QByteArray &sigB64,
                    qint64 guiPid) override;

    // %SystemRoot%\System32\config\systemprofile\AppData\Local\TribeVPN\update (SYSTEM's own profile:
    // no unprivileged user can create, rename or read anything on that path).
    static QString stageRoot();
};

} // namespace avpn
