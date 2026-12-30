// AVPN (release 148): Windows silent self-update, the app half (user privileges).
// Download the versioned installer named by the signed /v1/config (urls.windows_exe_url), check its
// sha256 while downloading (UX only: the service checks its own copy again), then hand it to
// Tribe-service over its update pipe (WinUpdatePolicy.h "the wire") in two steps:
//   stage  - the file and the app's signed config; the service verifies and copies, commits NOTHING and
//            answers with a one-time challenge;
//   commit - /v1/config asked with that challenge (the server's word of this moment); only then the
//            service starts the one-shot SYSTEM runner. The app then quits and the runner relaunches it.
// Before a byte is written the app checks that the pipe is served by the Tribe service the service
// manager runs from THIS installation (never by a process that merely took the pipe's name), and every
// answer must name the request it was asked about.
// A commit request that got no answer is asked by id and each state has its own outcome: the app quits
// only while the runner still has the update to do; the download link is offered only when the service
// said the id was NOT committed.
// Pure decisions: core/serviceEngine/WinUpdatePolicy.h. Driven by AvpnEngineQml under Q_OS_WIN only.
#pragma once

#include <QByteArray>
#include <QCryptographicHash>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QUrl>

#include <functional>

#include "core/serviceEngine/WinUpdatePolicy.h"

QT_BEGIN_NAMESPACE
class QFile;
class QNetworkAccessManager;
class QNetworkReply;
QT_END_NAMESPACE

namespace avpn {

class WinSelfUpdate : public QObject
{
    Q_OBJECT
public:
    static WinSelfUpdate *instance();
    ~WinSelfUpdate() override;

    // body + X-Tribe-Sig of a /v1/config answer; both empty = none came in time.
    using ConfigAnswer = std::function<void(const QByteArray &body, const QByteArray &signature)>;

    struct Request
    {
        WinUpdate::Offer offer;      // from the fresh signed config (judgeOffer == Staged)
        QString ownVersion;          // APP_VERSION of this app
        // Last gate before the stage request and again before the commit (background: the tunnel is
        // still off). false = deferred.
        std::function<bool()> mayCommit;
        // The person asked for this install (read at the commit: a tap joins a running background one).
        // Without it the service refuses while a tunnel is up.
        std::function<bool()> asked;
        // The app's fresh signed config as it is now (what the service is shown as the offer).
        std::function<void(QByteArray *body, QByteArray *signature)> currentConfig;
        // Asks /v1/config with the service's challenge and answers with exactly that body.
        std::function<void(const QString &nonce, ConfigAnswer)> authorize;
        // The request id, right before the COMMIT leaves the app: the engine writes its durable record.
        std::function<void(const QString &requestId)> aboutToCommit;
    };

    bool running() const { return m_running; }
    // The last failed() was a deferral (gate, cancel, network), not a refusal: a background attempt
    // is not counted.
    bool lastFailureDeferred() const { return m_deferred; }
    void start(const Request &rq);
    // Stops a download. Once the commit left for the service there is nothing to cancel: no-op.
    void cancel();

    // The service's durable status of a request ("" = its last one). answered = false: no service, an
    // older service, a pipe that is not the Tribe service's, or no answer in time. Asking about an id
    // the service has not committed ends that request for good, so State::Unknown is a final "nothing
    // will be installed".
    void queryStatus(const QString &requestId, std::function<void(bool answered, const WinUpdate::Status &)> done,
                     int timeoutMs = 20000);

signals:
    void progress(const QString &text);
    void downloadProgress(int percent);
    void failed(const QString &reason, int code); // code = WinUpdate::Code
    // Committed by the service and the runner still has the update to do: the app must quit now (the
    // runner waits for it, installs and starts it again).
    void committed();
    // The runner's last word on the request reached this very process (state = WinUpdate::stateName):
    // nothing quits; the engine shows the same outcome the next start would.
    void settled(const QString &state, const QString &version, const QString &detail);

private:
    explicit WinSelfUpdate(QObject *parent = nullptr);
    void call(const QJsonObject &request, const QString &askedId, int timeoutMs,
              std::function<void(bool, const WinUpdate::Answer &)> done);
    void beginDownload();
    void onDownloadFinished();
    void handOff(const QString &path);
    void stage(const QString &path, const QByteArray &body, const QByteArray &signature);
    void authorize(const QString &requestId, const QString &nonce);
    void commit(const QString &requestId, const QByteArray &body, const QByteArray &signature);
    void reconcile(const QString &requestId, int round);
    void drop(const QString &requestId);
    void fail(WinUpdate::Code code, bool deferred = false);
    QString workDir() const;

    QNetworkAccessManager *m_nam = nullptr;
    QPointer<QNetworkReply> m_reply;
    QFile *m_file = nullptr;
    QCryptographicHash m_hash{QCryptographicHash::Sha256};
    Request m_rq;
    int m_attempt = 0;
    bool m_running = false;
    bool m_deferred = false;
    bool m_commitSent = false; // the commit request left: the outcome is the service's, not ours
    quint64 m_generation = 0;  // a cancel/fail makes late callbacks of the previous attempt no-ops
};

} // namespace avpn
