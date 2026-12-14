#include "QualityProbe.h"
#include "NetAwait.h"

#include <QDateTime>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrl>
#include <memory>

namespace avpn {

QualityProbe::QualityProbe(QNetworkAccessManager *nam, TribeNetworkAccessManager &xrayNam, QObject *parent)
    : QObject(parent), m_xrayNam(xrayNam), m_nam(nam)
{
    m_timeout = new QTimer(this);
    m_timeout->setSingleShot(true);
    connect(m_timeout, &QTimer::timeout, this, [this]() {
        if (m_reply) m_reply->abort(); // → errorOccurred/finished с OperationCanceled → следующий эндпоинт
    });
}

void QualityProbe::measure(QualityProbeInput input, int timeoutMs)
{
    if (m_inFlight || !m_nam || m_endpoints.isEmpty())
        return;
    ++m_generation;
    m_inFlight = true;
    m_startedWallMs = QDateTime::currentMSecsSinceEpoch(); // AVPN (tribe.18): suspension check of the caller
    m_timeoutMs = timeoutMs > 0 ? timeoutMs : 4000;
    m_curIdx = 0;
    tryEndpoint(0, qualityRound(input, m_startedWallMs, m_lastFreshMs));
}

void QualityProbe::cancel()
{
    ++m_generation; // abort() can synchronously emit finished: invalidate first.
    m_inFlight = false;
    m_lastFreshMs = 0;
    m_timeout->stop();
    if (m_reply) {
        auto *reply = m_reply.data();
        m_reply.clear();
        disconnect(reply, nullptr, this, nullptr);
        reply->abort();
        reply->deleteLater();
    }
}

void QualityProbe::tryEndpoint(int idx, QualityRound round)
{
    if (idx >= m_endpoints.size()) {
        finish(-1, round);
        return;
    }
    m_curIdx = idx;

    QUrl url(m_endpoints.at(idx));
    // cache-bust: ?t=<монотонный счётчик> + no-cache, иначе RTT измерит кэш, а не путь.
    const QString q = url.query();
    url.setQuery(q.isEmpty() ? QStringLiteral("t=%1").arg(++m_bust)
                             : q + QStringLiteral("&t=%1").arg(++m_bust));

    QNetworkRequest req(url);
    req.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
    req.setRawHeader("Cache-Control", "no-cache");
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);

    // A new pool for each fresh HEAD, even a fallback on the same host. NetAwait retires the
    // old pool off the GUI thread. Never rotate the shared API manager for a live probe.
    if (round == QualityRound::Fresh)
        m_xrayNam.beginGeneration(false);
    QNetworkAccessManager *nam = round == QualityRound::Standard ? m_nam : &m_xrayNam;
    m_clock.restart();
    QNetworkReply *reply = nam->head(req);
    m_reply = reply;
    const quint64 generation = m_generation;

    // TTFB: заголовки получены = ~RTT пути. Завершаем по finished (для HEAD тело пустое).
    // AVPN (аудит N10): shared_ptr вместо голого new — при уничтожении реплая без finished
    // (shutdown) память освобождается вместе с лямбдами, ручной delete не нужен.
    auto ttfb = std::make_shared<qint64>(-1);
    connect(reply, &QNetworkReply::metaDataChanged, this, [this, ttfb, generation]() {
        if (generation != m_generation || !m_inFlight) return;
        if (*ttfb < 0) *ttfb = m_clock.elapsed();
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply, ttfb, idx, generation, round]() {
        if (generation != m_generation || !m_inFlight || m_reply != reply) {
            reply->deleteLater();
            return;
        }
        m_timeout->stop();
        const int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const bool ok = (reply->error() == QNetworkReply::NoError
                         || reply->error() == QNetworkReply::ContentOperationNotPermittedError) // HEAD не разрешён, но статус есть
                        && httpStatus >= 200 && httpStatus < 400;
        const int rtt = (*ttfb >= 0) ? int(*ttfb) : int(m_clock.elapsed());
        reply->deleteLater();
        m_reply.clear();
        if (ok)
            finish(rtt, round);
        else
            tryEndpoint(idx + 1, round);
    });

    m_timeout->start(m_timeoutMs);
}

void QualityProbe::finish(int rttMs, QualityRound round)
{
    m_inFlight = false;
    const bool ok = rttMs >= 0;
    if (!ok || round == QualityRound::Standard)
        m_lastFreshMs = 0; // A failed latency sample also forces a fresh check on the next tick.
    else if (round == QualityRound::Fresh)
        m_lastFreshMs = m_startedWallMs;
    // last-good вперёд: если сработал фолбэк (напр. свой /v1/ping ещё не развёрнут → 404), не долбим
    // мёртвый primary на каждом тике — следующий measure() начнёт с рабочего эндпоинта.
    if (ok && m_curIdx > 0 && m_curIdx < m_endpoints.size())
        m_endpoints.move(m_curIdx, 0);
    emit result(rttMs, ok, round);
}

} // namespace avpn
