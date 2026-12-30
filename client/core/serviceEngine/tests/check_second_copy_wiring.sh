#!/bin/bash
# AVPN (Windows, 30.12.2026): a second copy of the app that knocks while the first is still starting must not crash it, and
# the installer starts the app once however often "Finish" is clicked. The behaviour itself is seen on a real Windows by the
# release check: an update through the installer's own windows over the running app.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
python3 - "$ROOT" <<'EOF'
import re, sys
root = sys.argv[1]
app = open(root + '/client/amneziaApplication.cpp').read()
server = app[app.index('void AmneziaApplication::startLocalServer()'):]
server = server[:server.index('\n}\n')]
guard = r'if \(m_coreController && m_coreController->pageController\(\)\)\s+emit m_coreController->pageController\(\)->raiseMainWindow\(\);'
assert re.search(guard, server), 'the raise is not guarded against a core that is not ready'
assert server.count('raiseMainWindow') == 1
assert server.index('m_raiseRequested = true;') < server.index('if (m_coreController &&')
init = app[app.index('void AmneziaApplication::init()'):app.index('void AmneziaApplication::startLocalServer()')]
assert init.index('showOnStartup') < init.index('if (m_raiseRequested)'), 'a knock during the start is lost'
js = open(root + '/deploy/installer/qif/componentscript.js').read()
fin = js[js.index('Component.prototype.installationFinished = function()'):]
assert 'if (finishHandled)' in fin, 'the installer can start the app twice'
assert fin.index('if (finishHandled)') < fin.index('finishHandled = true;') < fin.index('installer.executeDetached')
print('second copy wiring: ok')
EOF
