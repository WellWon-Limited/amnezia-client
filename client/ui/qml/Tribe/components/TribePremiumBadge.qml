import QtQuick

import ".."   // Theme

// AVPN two tiers (lab card «Тарифы — новые элементы дизайн-системы», premium-badge; plan 18.5): the [Premium] mark of our
// own servers - TribeLabelBadge filled with the gold of the renewal button (the app's only gold is the tier and money),
// the text in bg900 (10.2 : 1). Always FIRST in the one badge row under a server's name on every screen:
// [Premium] [protocol] [ONLINE] - the home card, the server panel, the Scanner, the locked rows. small = the rows.
// The word is the tier's name and is not translated.
TribeLabelBadge {
    label: "Premium"
    filled: true
    fill: Theme.color.cta
    fg: Theme.color.bg900
}
