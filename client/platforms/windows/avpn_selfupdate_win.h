// AVPN (release 148): Windows silent self-update, the app half (user privileges).
// Download the versioned installer named by the signed /v1/config (urls.windows_exe_url), check its
// sha256 while downloading (UX only: the service checks its own copy again), ask the config AGAIN (the
// service accepts only a body signed minutes ago), then hand the file plus that signed body to
// Tribe-service over its update pipe (WinUpdatePolicy.h "the wire"). The service finds out by itself who
// is connected, verifies everything and starts the one-shot SYSTEM runner; the app then quits and the
// runner relaunches it in the person's session.
// Every hand-off has a request id and a durable record on both sides: a request that got no answer is
// asked by id, and the download link is offered only when the service said the id was NOT committed.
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

    // body + X-Tribe-Sig of a config applied from the network; both empty = none came in time.
    using ConfigAnswer = std::function<void(const QByteArray &body, const QByteArray &signature)>;

    struct Request
    {
        WinUpdate::Offer offer;      // from the fresh signed config (judgeOffer == Staged)
        QString ownVersion;          // APP_VERSION of this app
        // Last gate right before the hand-off (background: the tunnel is still off). false = deferred.
        std::function<bool()> mayCommit;
        // Asks /v1/config again and answers with the body applied after this call.
        std::function<void(ConfigAnswer)> freshConfig;
        // The request id, right before the request leaves the app: the engine writes its durable record.
        std::function<void(const QString &requestId)> aboutToStage;
    };

    bool running() const { return m_running; }
    // The last failed() was a deferral (gate, cancel, network), not a refusal: a background attempt
    // is not counted.
    bool lastFailureDeferred() const { return m_deferred; }
    void start(const Request &rq);
    // Stops a download. Once the request left for the service there is nothing to cancel: no-op.
    void cancel();

    // The service's durable status of a request ("" = its last one). answered = false: no service, an
    // older service, or no answer in time. Asking about an id the service has not committed makes the
    // service refuse that id for good, so State::Unknown is a final "nothing will be installed".
    void queryStatus(const QString &requestId, std::function<void(bool answered, const WinUpdate::Status &)> done,
                     int timeoutMs = 20000);

signals:
    void progress(const QString &text);
    void downloadProgress(int percent);
    void failed(const QString &reason, int code); // code = WinUpdate::Code
    void installed();                             // committed by the service: the app must quit now

private:
    explicit WinSelfUpdate(QObject *parent = nullptr);
    void call(const QJsonObject &request, int timeoutMs, std::function<void(bool, const WinUpdate::Answer &)> done);
    void beginDownload();
    void onDownloadFinished();
    void handOff(const QString &path);
    void stage(const QString &path, const QByteArray &body, const QByteArray &signature);
    void reconcile(const QString &requestId, const QString &path, int round);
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
    bool m_handedOff = false; // the stage request left: the outcome is the service's, not ours
    quint64 m_generation = 0; // a cancel/fail makes late callbacks of the previous attempt no-ops
};

} // namespace avpn
