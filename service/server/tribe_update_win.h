// service/server/tribe_update_win.h
// AVPN (release 148): Windows silent self-update - the privileged half inside Tribe-service (LocalSystem).
// Design: ~/avpn-build/rel-147/plans/windows-selfupdate.md §3.3-§3.5; pure decisions and their tests:
// client/core/serviceEngine/WinUpdatePolicy.h (tests/build_win_update_policy.sh); the runner it starts:
// deploy/tribe/tribe-update-runner.ps1 (compiled in as :/tribe/tribe-update-runner.ps1).
//
// The endpoint is a named pipe of its own (\\.\pipe\TribeUpdateV1, WinUpdatePolicy.h "the wire"), open to
// every local user like the main IPC socket, one request per connection. It is NOT a QtRO source: QtRO
// does not say which connection called, and this service must know who is on the other end.
//   1. WHO: the impersonation token of the connected pipe client (ImpersonateNamedPipeClient) gives the
//      person's SID and session; the client's process id comes from the pipe too. Nothing in the request
//      names the caller.
//   2. WHAT: the Ed25519 signature of the caller's config body with the compiled-in PRODUCTION key
//      (ConfigPubKey.h; the dev key is never accepted here), the offer taken from that body only,
//      strictly newer than this service's own APP_VERSION, not blocked, and SIGNED RECENTLY: a body
//      older than WinUpdate::kOfferMaxAgeSecs by this machine's clock is refused, checked on arrival
//      and again right before the task starts. A switched-off or recalled offer cannot be replayed.
//   3. THE FILE: opened as the caller (their rights and links, never SYSTEM's), without following a
//      reparse point, proven on the handle to be a plain file on a local drive, read once by that
//      handle into a SYSTEM-only directory (protected DACL: SYSTEM + Administrators); the COPY is
//      hashed against the signed sha256; mismatch = deleted.
//   4. COMMIT: stage.json (with the request id), the runner script and the Task Scheduler definitions
//      are written there and the one-shot SYSTEM task "\TribeVPN\Update" is registered and started.
//      From stage.json on the request is committed; its status is answered from the files at the
//      moment of the question. A status question about an id that is not committed burns that id.
// The service never installs anything itself: the installer stops this service first thing.
#pragma once

#include <QJsonObject>
#include <QObject>
#include <QString>
#include <QStringList>

#include "../../client/core/serviceEngine/WinUpdatePolicy.h"

QT_BEGIN_NAMESPACE
class QLocalServer;
class QLocalSocket;
QT_END_NAMESPACE

namespace avpn {

class TribeUpdateHost : public QObject
{
public:
    explicit TribeUpdateHost(QObject *parent = nullptr);

    // Starts listening on the update pipe. false = no update endpoint (the app keeps the download link).
    bool listen();

    // %SystemRoot%\System32\config\systemprofile\AppData\Local\TribeVPN\update (SYSTEM's own profile:
    // no unprivileged user can create, rename or read anything on that path).
    static QString stageRoot();

private:
    void onNewConnection();
    QJsonObject serve(QLocalSocket *socket, const QJsonObject &message);
    WinUpdate::Code stage(const WinUpdate::Request &rq, QLocalSocket *socket);
    WinUpdate::Status statusOf(const QString &requestId) const;
    void burn(const QString &requestId);

    QLocalServer *m_server = nullptr;
    int m_connections = 0;
    QStringList m_burned; // ids the caller gave up on before they were committed (newest last)
};

} // namespace avpn
