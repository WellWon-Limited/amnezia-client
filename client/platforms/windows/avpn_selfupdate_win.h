// AVPN (release 148): Windows silent self-update, the app half (user privileges).
// Download the versioned installer named by the signed /v1/config (urls.windows_exe_url), check its
// sha256 while downloading (UX only: the service checks its own copy again), then hand the file plus
// the signed config body to Tribe-service over IpcUpdateInterface (ipc/ipc_update_interface.rep). The
// service verifies everything itself and starts the one-shot SYSTEM runner; the app then quits and the
// runner relaunches it in the person's session. Any failure before the hand-off leaves everything as it
// was; the engine falls back to the download link (AvpnEngineQml::startWindowsSelfUpdate).
// Pure decisions: core/serviceEngine/WinUpdatePolicy.h. Driven by AvpnEngineQml under Q_OS_WIN only.
#pragma once

#include <QByteArray>
#include <QCryptographicHash>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QUrl>

#include <functional>
#include <memory>

#include "core/serviceEngine/WinUpdatePolicy.h"

QT_BEGIN_NAMESPACE
class QFile;
class QNetworkAccessManager;
class QNetworkReply;
class QRemoteObjectNode;
class QTimer;
QT_END_NAMESPACE
class IpcUpdateInterfaceReplica;

namespace avpn {

class WinSelfUpdate : public QObject
{
    Q_OBJECT
public:
    static WinSelfUpdate *instance();
    ~WinSelfUpdate() override;

    struct Request
    {
        WinUpdate::Offer offer;      // from the fresh signed config (judgeOffer == Staged)
        QByteArray signedBody;       // its exact bytes
        QByteArray signature;        // its X-Tribe-Sig
        // Last gate right before the hand-off (background: the tunnel is still off). false = deferred.
        std::function<bool()> mayCommit;
    };

    bool running() const { return m_running; }
    // The last failed() was a deferral (gate, cancel, network), not a refusal: a background attempt
    // is not counted.
    bool lastFailureDeferred() const { return m_deferred; }
    void start(const Request &rq);
    void cancel();

    // The service's last runner result line (WinUpdatePolicy.h parseRunResult); "" = none or no service.
    void fetchLastResult(std::function<void(const QString &)> done);

signals:
    void progress(const QString &text);
    void downloadProgress(int percent);
    void failed(const QString &reason, int code); // code = WinUpdate::Code
    void installed();                             // staged: the app must quit now

private:
    explicit WinSelfUpdate(QObject *parent = nullptr);
    void ensureReplica();
    bool replicaReady() const;
    void whenReplicaReady(std::function<void(bool)> then, int timeoutMs);
    void beginDownload();
    void onDownloadFinished();
    void handOff(const QString &path);
    void fail(WinUpdate::Code code, bool deferred = false);
    QString workDir() const;

    QNetworkAccessManager *m_nam = nullptr;
    QPointer<QNetworkReply> m_reply;
    QFile *m_file = nullptr;
    QCryptographicHash m_hash{QCryptographicHash::Sha256};
    std::unique_ptr<QRemoteObjectNode> m_node;
    std::unique_ptr<IpcUpdateInterfaceReplica> m_rep;
    Request m_rq;
    int m_attempt = 0;
    bool m_running = false;
    bool m_deferred = false;
    quint64 m_generation = 0; // a cancel/fail makes late callbacks of the previous attempt no-ops
};

} // namespace avpn
