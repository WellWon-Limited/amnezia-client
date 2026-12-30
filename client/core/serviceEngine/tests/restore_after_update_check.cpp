#include "RestoreAfterUpdate.h"

#include <cassert>

int main()
{
    using avpn::StartupOwner;
    const auto profile = QStringLiteral("saved");
    assert(avpn::startupOwner(true, profile) == StartupOwner::AutoConnect);
    assert(avpn::startupOwner(false, profile) == StartupOwner::UpdateCheck);
    assert(avpn::startupOwner(true, {}) == StartupOwner::UpdateCheck);
    assert(avpn::startupOwner(false, {}) == StartupOwner::UpdateCheck);
    assert(avpn::startupOwner(true, profile, true) == StartupOwner::UpdateCheck); // the update's restore wins (Sol F2)

    const auto previous = QStringLiteral("5.1.122.9");
    const auto current = QStringLiteral("5.1.122.10");
    for (int mask = 0; mask < 16; ++mask) {
        const auto restore = [&](const QVariant &from, bool hadEngineSettings) {
            return avpn::shouldRestoreAfterUpdate(from, current, hadEngineSettings,
                                                  mask & 1, mask & 2, mask & 4, mask & 8);
        };
        assert(restore(previous, true) == (mask == 7));
        assert(restore(previous, false) == (mask == 7));
        assert(restore(QVariant(), true) == (mask == 7));
        assert(!restore(QVariant(), false));
        assert(!restore(QStringLiteral("invalid"), true));
        assert(!restore(current, true));
        assert(!restore(QStringLiteral("5.1.123.1"), true));
        // The relaunch after an update the app handed over itself: the version does not matter (rolled back, refused).
        for (const auto &from : {previous, current, QStringLiteral("5.1.123.1")})
            assert(avpn::shouldRestoreAfterUpdate(from, current, true, mask & 1, mask & 2, mask & 4, mask & 8, true) == (mask == 7));
    }
}
