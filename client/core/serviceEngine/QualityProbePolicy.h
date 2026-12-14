// AVPN: one decision per accepted measurement, including the first after tunnel-up.
#pragma once

#include <QtGlobal>

namespace avpn {

enum class QualityRound { Standard, Fresh, LatencyOnly };

struct QualityProbeInput {
    bool xray;
    bool visible;
    int failStreak;
    int tickMs;
};

constexpr QualityRound qualityRound(QualityProbeInput in, qint64 nowMs, qint64 lastFreshMs)
{
    if (!in.xray)
        return QualityRound::Standard;
    // Do not wait another tick if that would take us past a minute.
    if (!in.visible || in.failStreak > 0 || lastFreshMs <= 0 || nowMs < lastFreshMs
        || nowMs - lastFreshMs >= 60000 || nowMs - lastFreshMs + in.tickMs > 60000)
        return QualityRound::Fresh;
    return QualityRound::LatencyOnly;
}

} // namespace avpn
