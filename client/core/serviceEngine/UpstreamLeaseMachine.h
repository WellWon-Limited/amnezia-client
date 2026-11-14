// client/core/serviceEngine/UpstreamLeaseMachine.h
// AVPN serviceEngine - the seat lease of one upstream session as a pure state machine, plus the thin
// I/O interface its owner implements. [header-only, QtCore values; no timers, no I/O, no globals]
//
// Plan provider-pool v2, D6 (seats) and D13 (metering); contract UpstreamLease / UpstreamRenewal /
// UpstreamMeter / UpstreamError. The tunnel owner (iOS NE, macOS daemon or engine process, later
// Android VpnService) owns one machine per upstream session. Events go in - the classified answers of
// its own requests (UpstreamLeaseWire.h), the tunnel byte counters, the clock, the disconnect - and
// actions come out: send acquire / renew / release, "the lease is ready, bring the tunnel up", "leave the
// node now" with a reason code, "try the next candidate", "restart the byte counters", "the profile
// changed / the upstream revision moved". The machine has no timer: every step says when it wants the
// next tick (wakeAtMs), the owner calls tick(now) at or after that moment from a timer it already has.
//
// Rules (each one a test in tests/upstream_lease_check.cpp):
//  - seq starts at the value the server returned and only grows; every renewal reports seq + 1.
//  - A renewal that got no answer (transport, timeout, malformed) is retried with the SAME seq and the
//    SAME deltas; bytes counted meanwhile wait for the next seq. The server is idempotent by
//    (lease, seq), so nothing is lost and nothing is counted twice.
//  - Renewals follow renew_after_s (clamped to 30 s .. ttl/2); probe leases are never renewed.
//  - Transport failures alone never make the machine leave a working node: it keeps retrying (15 s
//    doubling to 120 s, or the server's retry_after_s). The server frees the seat after TTL; that gap
//    is accepted (owner, 13.11). Once the lease's TTL has passed without a successful renewal, the next
//    contact is a fresh acquire, never a renewal of the dead lease.
//  - not_entitled, over_quota, disabled, lease_gone: leave the node at once (LeaveNode + the code).
//    no_seat (and a 429/503/transport failure) before the tunnel is up: try the next candidate; during
//    a session (a re-acquire after expiry) it is retried, the session stays.
//  - rebaseline: zero bytes of the report were charged; the counters restart from now, the new epoch is
//    kept. config_changed: reported once; the running session is never interrupted for it.
//  - The deadline is measured on the device's own clock from the moment the acquire was SENT (+ ttl_s),
//    later renewals move it by the difference of two server times - a wrong device clock cannot make a
//    lease look dead or alive. `now` is milliseconds of a clock that never goes back and keeps running
//    while the device sleeps (Darwin: clock_gettime(CLOCK_MONOTONIC) / mach_continuous_time, not
//    QElapsedTimer; Android: SystemClock.elapsedRealtime); a value earlier than the last one is read as
//    the last one.
//  - A late answer to an older request (another request id) is ignored; a lease granted to an acquire
//    that was cancelled by disconnect() is released at once.
//  - Release on disconnect carries the final deltas: an unanswered report is resent under its own seq
//    with the newer bytes added (if the server had applied it, the duplicate applies nothing and the
//    newer bytes are lost - the only case of under-counting, never double counting).
//
// Upstream Amnezia has no counterpart (no seats, no backend leases).
#pragma once

#include "UpstreamLeaseWire.h"
#include "UpstreamNode.h"

#include <QString>
#include <QVector>

namespace avpn {

struct UpstreamLeaseTiming {
    int maxTtlS = kUpstreamLeaseTtlMaxS;    // a lease is never trusted longer than this after its request
    int minRenewS = kUpstreamRenewMinS;     // floor of renew_after_s (never above ttl/2)
    int defaultRenewS = kUpstreamRenewDefaultS; // a session lease that names no renew_after_s
    int retryBaseS = 15;                    // transport retry: 15, 30, 60, 120, 120, ...
    int retryMaxS = 120;
    int maxRetryAfterS = 900;               // cap of the server's retry_after_s

    static UpstreamLeaseTiming fromTuning()
    {
        UpstreamLeaseTiming t;
        t.defaultRenewS = upstreamRenewIntervalSTuned();
        return t;
    }
};

enum class LeaseActionKind {
    SendAcquire,         // profileId, leaseKind, requestId
    SendRenew,           // leaseId, meter, requestId
    SendRelease,         // leaseId, meter, requestId (fire and forget: the server always answers 204)
    LeaseReady,          // the first grant of this session: the config may go to the core
    LeaveNode,           // terminal: leave the node now (reason = the server's code)
    TryNextCandidate,    // before bring-up only: this candidate is not usable now (reason)
    RestartByteCounters, // counters restart from now (new lease, rebaseline, a new accounting epoch)
    ConfigChanged,       // the profile config changed on the server: applies at the next connect
    RevisionChanged,     // upstreamRevision moved past the known one: refetch the subscription
};

struct LeaseAction {
    LeaseActionKind kind = LeaseActionKind::SendAcquire;
    quint64 requestId = 0;
    QString profileId;
    LeaseKind leaseKind = LeaseKind::Session;
    QString leaseId;
    UpstreamMeter meter;
    QString reason;
    qint64 upstreamRevision = 0;
};

struct LeaseStep {
    QVector<LeaseAction> actions;
    qint64 wakeAtMs = -1; // call tick() at or after this moment; -1 = nothing scheduled

    const LeaseAction *find(LeaseActionKind k) const
    {
        for (const LeaseAction &a : actions)
            if (a.kind == k)
                return &a;
        return nullptr;
    }
    bool has(LeaseActionKind k) const { return find(k) != nullptr; }
};

enum class LeasePhase {
    Idle,      // nothing started
    Acquiring, // the first acquire is in flight
    Active,    // a lease is held (possibly past its TTL, re-acquiring)
    Released,  // disconnect() ended the session
    Left,      // a terminal answer ended the session
    Failed,    // the first acquire did not succeed: the owner tries another candidate
};

// I/O the owner implements (HTTPS through the running tunnel for renewals - D6). Each acquire/renew is
// answered later through the owner: onAcquireReply(requestId, classifyAcquireReply(...)) /
// onRenewReply(requestId, classifyRenewReply(...)); a release needs no answer.
class IUpstreamLeaseIo
{
public:
    virtual ~IUpstreamLeaseIo() = default;
    virtual void acquire(quint64 requestId, const QString &profileId, LeaseKind kind) = 0;
    virtual void renew(quint64 requestId, const QString &leaseId, const UpstreamMeter &meter) = 0;
    virtual void release(quint64 requestId, const QString &leaseId, const UpstreamMeter &meter) = 0;
};

// Sends the Send* actions of a step through io; returns the other actions for the owner to apply.
inline QVector<LeaseAction> dispatchLeaseIo(const LeaseStep &step, IUpstreamLeaseIo &io)
{
    QVector<LeaseAction> rest;
    for (const LeaseAction &a : step.actions) {
        switch (a.kind) {
        case LeaseActionKind::SendAcquire: io.acquire(a.requestId, a.profileId, a.leaseKind); break;
        case LeaseActionKind::SendRenew: io.renew(a.requestId, a.leaseId, a.meter); break;
        case LeaseActionKind::SendRelease: io.release(a.requestId, a.leaseId, a.meter); break;
        default: rest << a; break;
        }
    }
    return rest;
}

class UpstreamLeaseMachine
{
public:
    explicit UpstreamLeaseMachine(const UpstreamLeaseTiming &t = UpstreamLeaseTiming()) : m_t(t) {}

    // A new session on profileId. knownRevision = the subscription's upstream_revision (answers that
    // carry a newer one produce RevisionChanged). Ignored while a session is running (disconnect first).
    LeaseStep start(const QString &profileId, LeaseKind kind, qint64 knownRevision, qint64 nowMs)
    {
        LeaseStep s;
        if (m_phase == LeasePhase::Acquiring || m_phase == LeasePhase::Active)
            return s;
        // Request ids stay unique across sessions (a late answer of the old one is never taken for the
        // new one), and a cancelled acquire's late grant is still given back.
        const quint64 nextId = m_nextId, cancelled = m_cancelledAcquireId;
        const qint64 lastNow = m_lastNow;
        *this = UpstreamLeaseMachine(m_t);
        m_nextId = nextId;
        m_cancelledAcquireId = cancelled;
        m_lastNow = lastNow;
        nowMs = clock(nowMs);
        m_profileId = profileId;
        m_kind = kind;
        m_knownRevision = knownRevision;
        m_phase = LeasePhase::Acquiring;
        sendAcquire(nowMs, s);
        return s;
    }

    LeaseStep onAcquireReply(quint64 requestId, const AcquireReply &r, qint64 nowMs)
    {
        LeaseStep s;
        nowMs = clock(nowMs);
        if (m_inflight != Inflight::Acquire || requestId != m_inflightId) {
            // A lease granted to an acquire cancelled by disconnect(): give the seat back at once.
            if (requestId != 0 && requestId == m_cancelledAcquireId && r.kind == LeaseReplyKind::Granted) {
                m_cancelledAcquireId = 0;
                LeaseAction a;
                a.kind = LeaseActionKind::SendRelease;
                a.requestId = ++m_nextId;
                a.leaseId = r.grant.leaseId;
                a.meter = UpstreamMeter{r.grant.seq + 1, 0, 0};
                s.actions << a;
            }
            return s;
        }
        m_inflight = Inflight::None;
        if (r.kind == LeaseReplyKind::Granted
            && (r.grant.profileId != m_profileId || r.grant.kind != m_kind)) {
            AcquireReply bad;
            bad.why = QStringLiteral("mismatch");
            return onAcquireProblem(bad, nowMs);
        }
        if (r.kind != LeaseReplyKind::Granted)
            return onAcquireProblem(r, nowMs);

        const UpstreamLeaseGrant &g = r.grant;
        noteRevision(g.upstreamRevision, s);
        if (m_ready) {
            // A re-acquire after the TTL passed. An unanswered report of the same lease is kept only
            // when the server's seq shows it was not applied; on another lease it is in doubt: dropped.
            if (m_frozenValid && !(g.leaseId == m_leaseId && g.seq < m_frozen.seq))
                m_frozenValid = false;
            m_lastSeq = (g.leaseId == m_leaseId) ? qMax(m_lastSeq, g.seq) : g.seq;
            if (g.accountingEpoch != m_epoch) {
                m_unRx = m_unTx = 0;
                m_frozenValid = false;
                push(s, LeaseActionKind::RestartByteCounters);
            }
        } else {
            m_lastSeq = g.seq;
            m_frozenValid = false;
            m_unRx = m_unTx = 0;
            m_lastRx = m_lastTx = 0;
            push(s, LeaseActionKind::LeaseReady);
            push(s, LeaseActionKind::RestartByteCounters);
        }
        m_leaseId = g.leaseId;
        m_epoch = g.accountingEpoch;
        m_ttlS = qMin(g.ttlS, m_t.maxTtlS);
        m_anchorLocalMs = m_requestSentMs + qint64(m_ttlS) * 1000;
        m_anchorServerMs = g.expiresAtMs;
        m_deadlineMs = m_anchorLocalMs;
        m_nextRenewMs = (m_kind == LeaseKind::Session) ? nowMs + renewDelayMs(g.renewAfterS) : -1;
        m_retryAtMs = 0;
        m_failures = 0;
        m_phase = LeasePhase::Active;
        m_ready = true;
        s.wakeAtMs = wake(nowMs);
        return s;
    }

    LeaseStep onRenewReply(quint64 requestId, const RenewReply &r, qint64 nowMs)
    {
        LeaseStep s;
        nowMs = clock(nowMs);
        if (m_inflight != Inflight::Renew || requestId != m_inflightId)
            return s;
        m_inflight = Inflight::None;
        noteRevision(r.kind == LeaseReplyKind::Granted ? r.renewal.upstreamRevision : r.error.upstreamRevision, s);
        if (r.kind == LeaseReplyKind::Refused && isTerminalUpstreamError(r.error.code)) {
            leave(s, QLatin1String(upstreamErrorCodeName(r.error.code)));
            return s;
        }
        if (r.kind != LeaseReplyKind::Granted || r.renewal.leaseId != m_leaseId) {
            // No usable answer: the same report is resent later, under the same seq.
            scheduleRetry(nowMs, r.kind == LeaseReplyKind::Refused ? r.error.retryAfterS : -1);
            s.wakeAtMs = wake(nowMs);
            return s;
        }
        const UpstreamRenewal &w = r.renewal;
        m_lastSeq = qMax(m_lastSeq, qMax(m_frozenValid ? m_frozen.seq : 0, w.seq));
        m_frozenValid = false;
        if (w.rebaseline) {
            m_unRx = m_unTx = 0;
            push(s, LeaseActionKind::RestartByteCounters);
        }
        m_epoch = w.accountingEpoch;
        const qint64 moved = m_anchorLocalMs + (w.expiresAtMs - m_anchorServerMs);
        m_deadlineMs = qMin(moved, m_requestSentMs + qint64(m_t.maxTtlS) * 1000);
        m_nextRenewMs = nowMs + renewDelayMs(w.renewAfterS);
        m_retryAtMs = 0;
        m_failures = 0;
        if (w.configChanged && !m_configChangedNoted) {
            m_configChangedNoted = true;
            push(s, LeaseActionKind::ConfigChanged);
        }
        s.wakeAtMs = wake(nowMs);
        return s;
    }

    // Cumulative byte counters of the running tunnel (any moment, any rate). A counter that went back
    // is read as restarted from 0.
    void onTunnelBytes(qint64 rxTotal, qint64 txTotal)
    {
        if (m_phase != LeasePhase::Active)
            return;
        rxTotal = qMax<qint64>(0, rxTotal);
        txTotal = qMax<qint64>(0, txTotal);
        m_unRx += rxTotal >= m_lastRx ? rxTotal - m_lastRx : rxTotal;
        m_unTx += txTotal >= m_lastTx ? txTotal - m_lastTx : txTotal;
        m_lastRx = rxTotal;
        m_lastTx = txTotal;
    }
    // After RestartByteCounters, for an owner whose counters cannot restart: the current totals become
    // the baseline (nothing counted).
    void baselineBytes(qint64 rxTotal, qint64 txTotal)
    {
        m_lastRx = qMax<qint64>(0, rxTotal);
        m_lastTx = qMax<qint64>(0, txTotal);
    }

    LeaseStep tick(qint64 nowMs)
    {
        LeaseStep s;
        nowMs = clock(nowMs);
        if (m_phase == LeasePhase::Active && m_inflight == Inflight::None) {
            if (nowMs >= m_deadlineMs) {
                // The lease is dead: a session re-acquires (never renews a dead lease); a probe ends.
                if (m_kind == LeaseKind::Session && nowMs >= m_retryAtMs)
                    sendAcquire(nowMs, s);
            } else if (m_frozenValid) {
                if (nowMs >= m_retryAtMs)
                    sendRenew(nowMs, s);
            } else if (m_nextRenewMs >= 0 && nowMs >= m_nextRenewMs) { // a probe has no schedule (-1)
                m_frozen = UpstreamMeter{m_lastSeq + 1, m_unRx, m_unTx};
                m_frozenValid = true;
                m_unRx = m_unTx = 0;
                sendRenew(nowMs, s);
            }
        }
        s.wakeAtMs = wake(nowMs);
        return s;
    }

    LeaseStep disconnect(qint64 nowMs)
    {
        LeaseStep s;
        clock(nowMs);
        if (m_phase == LeasePhase::Active && !m_leaseId.isEmpty()) {
            LeaseAction a;
            a.kind = LeaseActionKind::SendRelease;
            a.requestId = ++m_nextId;
            a.leaseId = m_leaseId;
            a.meter = m_frozenValid ? UpstreamMeter{m_frozen.seq, m_frozen.rxDelta + m_unRx, m_frozen.txDelta + m_unTx}
                                    : UpstreamMeter{m_lastSeq + 1, m_unRx, m_unTx};
            s.actions << a;
        } else if (m_phase == LeasePhase::Acquiring && m_inflight == Inflight::Acquire) {
            m_cancelledAcquireId = m_inflightId;
        }
        if (m_phase == LeasePhase::Acquiring || m_phase == LeasePhase::Active)
            m_phase = LeasePhase::Released;
        m_inflight = Inflight::None;
        m_ready = false;
        return s;
    }

    LeasePhase phase() const { return m_phase; }
    const QString &profileId() const { return m_profileId; }
    const QString &leaseId() const { return m_leaseId; }
    LeaseKind kind() const { return m_kind; }
    qint64 lastAcceptedSeq() const { return m_lastSeq; }
    qint64 accountingEpoch() const { return m_epoch; }
    qint64 knownRevision() const { return m_knownRevision; }
    qint64 deadlineMs() const { return m_deadlineMs; }
    bool reportInDoubt() const { return m_frozenValid; }
    qint64 unreportedRx() const { return m_unRx; }
    qint64 unreportedTx() const { return m_unTx; }

private:
    enum class Inflight { None, Acquire, Renew };

    qint64 clock(qint64 nowMs)
    {
        if (nowMs < m_lastNow)
            nowMs = m_lastNow;
        m_lastNow = nowMs;
        return nowMs;
    }

    static void push(LeaseStep &s, LeaseActionKind k, const QString &reason = QString())
    {
        LeaseAction a;
        a.kind = k;
        a.reason = reason;
        s.actions << a;
    }

    void noteRevision(qint64 rev, LeaseStep &s)
    {
        if (rev > m_knownRevision) {
            m_knownRevision = rev;
            LeaseAction a;
            a.kind = LeaseActionKind::RevisionChanged;
            a.upstreamRevision = rev;
            s.actions << a;
        }
    }

    void sendAcquire(qint64 nowMs, LeaseStep &s)
    {
        m_inflight = Inflight::Acquire;
        m_inflightId = ++m_nextId;
        m_requestSentMs = nowMs;
        LeaseAction a;
        a.kind = LeaseActionKind::SendAcquire;
        a.requestId = m_inflightId;
        a.profileId = m_profileId;
        a.leaseKind = m_kind;
        s.actions << a;
    }

    void sendRenew(qint64 nowMs, LeaseStep &s)
    {
        m_inflight = Inflight::Renew;
        m_inflightId = ++m_nextId;
        m_requestSentMs = nowMs;
        LeaseAction a;
        a.kind = LeaseActionKind::SendRenew;
        a.requestId = m_inflightId;
        a.leaseId = m_leaseId;
        a.meter = m_frozen;
        s.actions << a;
    }

    void leave(LeaseStep &s, const QString &reason)
    {
        m_phase = LeasePhase::Left;
        m_inflight = Inflight::None;
        m_ready = false;
        push(s, LeaseActionKind::LeaveNode, reason);
    }

    LeaseStep onAcquireProblem(const AcquireReply &r, qint64 nowMs)
    {
        LeaseStep s;
        noteRevision(r.error.upstreamRevision, s);
        const bool refused = r.kind == LeaseReplyKind::Refused;
        if (refused && isTerminalUpstreamError(r.error.code)) {
            leave(s, QLatin1String(upstreamErrorCodeName(r.error.code)));
            return s;
        }
        if (!m_ready) {
            // Before bring-up nobody waits for a retry: the owner moves on to the next candidate.
            m_phase = LeasePhase::Failed;
            push(s, LeaseActionKind::TryNextCandidate,
                 refused ? QLatin1String(upstreamErrorCodeName(r.error.code))
                         : (r.why == QLatin1String("transport") ? QStringLiteral("transport")
                                                                : QStringLiteral("invalid_answer")));
            return s;
        }
        // A re-acquire during a working session: the session stays, the acquire is retried.
        scheduleRetry(nowMs, refused ? r.error.retryAfterS : -1);
        s.wakeAtMs = wake(nowMs);
        return s;
    }

    void scheduleRetry(qint64 nowMs, int retryAfterS)
    {
        ++m_failures;
        qint64 delayS;
        if (retryAfterS > 0)
            delayS = qBound(1, retryAfterS, m_t.maxRetryAfterS);
        else
            delayS = qMin<qint64>(qint64(m_t.retryBaseS) << qMin(m_failures - 1, 10), m_t.retryMaxS);
        m_retryAtMs = nowMs + delayS * 1000;
    }

    qint64 renewDelayMs(int renewAfterS) const
    {
        const int hi = qMax(1, m_ttlS / 2);
        const int lo = qMin(m_t.minRenewS, hi);
        const int v = renewAfterS > 0 ? renewAfterS : m_t.defaultRenewS;
        return qint64(qBound(lo, v, hi)) * 1000;
    }

    qint64 wake(qint64 nowMs) const
    {
        if (m_phase != LeasePhase::Active || m_inflight != Inflight::None)
            return -1;
        if (nowMs >= m_deadlineMs)
            return m_kind == LeaseKind::Session ? qMax(nowMs, m_retryAtMs) : -1;
        qint64 next = m_deadlineMs;
        if (m_frozenValid)
            next = qMin(next, qMax(nowMs, m_retryAtMs));
        else if (m_nextRenewMs >= 0)
            next = qMin(next, m_nextRenewMs);
        return next;
    }

    UpstreamLeaseTiming m_t;
    LeasePhase m_phase = LeasePhase::Idle;
    QString m_profileId;
    LeaseKind m_kind = LeaseKind::Session;
    qint64 m_knownRevision = 0;
    QString m_leaseId;
    qint64 m_lastSeq = 0;
    qint64 m_epoch = 0;
    UpstreamMeter m_frozen;
    bool m_frozenValid = false;
    qint64 m_unRx = 0, m_unTx = 0, m_lastRx = 0, m_lastTx = 0;
    int m_ttlS = 0;
    qint64 m_anchorLocalMs = 0, m_anchorServerMs = 0, m_deadlineMs = 0;
    qint64 m_nextRenewMs = -1, m_retryAtMs = 0;
    int m_failures = 0;
    Inflight m_inflight = Inflight::None;
    quint64 m_inflightId = 0, m_nextId = 0, m_cancelledAcquireId = 0;
    qint64 m_requestSentMs = 0;
    bool m_ready = false;
    bool m_configChangedNoted = false;
    qint64 m_lastNow = 0;
};

} // namespace avpn
