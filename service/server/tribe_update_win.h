// service/server/tribe_update_win.h
// AVPN (release 148): Windows silent self-update - the privileged half inside Tribe-service (LocalSystem).
// Design: ~/avpn-build/rel-147/plans/windows-selfupdate.md §3.3-§3.5; pure decisions and their tests:
// client/core/serviceEngine/WinUpdatePolicy.h (tests/build_win_update_policy.sh); the runner it starts:
// deploy/tribe/tribe-update-runner.ps1 (compiled in as :/tribe/tribe-update-runner.ps1).
//
// The endpoint is a named pipe of its own (\\.\pipe\TribeUpdateV1, WinUpdatePolicy.h "the wire"), one
// request per connection. It is NOT a QtRO source (QtRO does not say which connection called) and NOT a
// QLocalServer: the service creates the pipe itself, so that
//   0. THE PIPE IS OURS: the first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE - a name that
//      another process already holds means no update endpoint at all, never a shared one - and every
//      later instance is created while this process still holds one. The DACL (WinUpdate::kPipeSddl)
//      lets SYSTEM do everything and interactive users connect, read and write; nobody else gets in,
//      and nobody but SYSTEM can add an instance of the name.
//   1. WHO: the impersonation token of the connected pipe client (ImpersonateNamedPipeClient) gives the
//      person's SID and session; the client's process id comes from the pipe too. Nothing in the request
//      names the caller.
//   2. WHAT: the Ed25519 signature of the caller's config body with the compiled-in PRODUCTION key
//      (ConfigPubKey.h; the dev key is never accepted here), the offer taken from that body only,
//      strictly newer than this service's own APP_VERSION, not blocked.
//   3. OVER WHAT: nothing is staged over an installation that is not proven healthy (its files, and the
//      app on disk being the build of this running service), whatever the last update's result was.
//   4. THE FILE: opened as the caller (their rights and links, never SYSTEM's), without following a
//      reparse point, proven on the handle to be a plain file on a local drive, read once by that
//      handle into a SYSTEM-only directory (protected DACL: SYSTEM + Administrators); the COPY is
//      hashed against the signed sha256 and must carry a valid Authenticode signature of our company
//      (WinVerifyTrust + WinUpdate::publisherTrusted); anything else = deleted.
//   5. WHEN: a stage request commits nothing. It ends with a one-time challenge; the commit request must
//      bring /v1/config asked with that challenge - signed by the production key, repeating the
//      challenge, still offering the copied file - within WinUpdate::kChallengeMaxAgeMs of monotonic time
//      and from the same caller. So the task starts on the server's word of seconds ago: a recalled or
//      switched-off offer cannot be replayed, and the PC's clock is not asked.
//   6. COMMIT: stage.json (with the request id; written beside and renamed in, flushed) and the one-shot
//      SYSTEM task "\TribeVPN\Update". From stage.json on the request is committed; its status is answered
//      from the files at the moment of the question. There is one pending challenge at most; a status
//      question about its id, the next stage request and a service restart end it - "not committed"
//      cannot turn into "committed" later. A background commit is refused while a tunnel is up. The
//      answer "committed" waits until the runner has claimed the request (one rename); if it does not
//      start, the service takes the permission back by the same rename and nothing happened.
// The service never installs anything itself: the installer stops this service first thing.
#pragma once

#include <QJsonObject>
#include <QObject>
#include <QString>

#include "../../client/core/serviceEngine/WinUpdatePolicy.h"

QT_BEGIN_NAMESPACE
class QLocalSocket;
QT_END_NAMESPACE

namespace avpn {

// Asked by the service right before it starts any tunnel (AmneziaWG or Xray). true = start it; an update that
// is still preparing has given way and will install nothing (WinUpdatePolicy.h kYieldedFile). false = the
// installer is at work and would end the session in a moment.
bool updateLetsTunnelStart();

class TribeUpdateHost : public QObject
{
public:
    explicit TribeUpdateHost(QObject *parent = nullptr);
    ~TribeUpdateHost() override;

    // Creates the update pipe and waits for clients. false = no update endpoint (the name is taken by
    // another process, or the pipe cannot be made): the app keeps the download link.
    bool listen();

    // %SystemRoot%\System32\config\systemprofile\AppData\Local\TribeVPN\update (SYSTEM's own profile:
    // no unprivileged user can create, rename or read anything on that path).
    static QString stageRoot();

private:
    struct Pipe; // the Win32 side of the listener (tribe_update_win.cpp)

    bool openListener(bool holdingInstance);
    void onPipeEvent();
    void adopt(void *connectedPipe);
    QJsonObject serve(QLocalSocket *socket, const QJsonObject &message);
    WinUpdate::Code stage(const WinUpdate::Request &rq, QLocalSocket *socket, QString *nonce);
    WinUpdate::Code commit(const WinUpdate::Request &rq, QLocalSocket *socket);
    WinUpdate::Status statusOf(const QString &requestId) const;
    void endChallenge(const QString &why);

    Pipe *m_pipe = nullptr;
    int m_connections = 0;
    WinUpdate::Challenge m_challenge; // the one pending challenge (WinUpdatePolicy.h "the challenge")
    QJsonObject m_pendingStage;       // what stage.json says once m_challenge is committed
};

} // namespace avpn
