#include "RestoreAfterUpdate.h"

#include <cassert>

int main()
{
    const auto previous = QStringLiteral("5.1.122.9");
    const auto current = QStringLiteral("5.1.122.10");
    for (int mask = 0; mask < 16; ++mask) {
        const auto restore = [&](const QString &from) {
            return avpn::shouldRestoreAfterUpdate(from, current, mask & 1, mask & 2, mask & 4, mask & 8);
        };
        assert(restore(previous) == (mask == 7));
        assert(!restore(QString()));
        assert(!restore(current));
        assert(!restore(QStringLiteral("5.1.123.1")));
    }
}
