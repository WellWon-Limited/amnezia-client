/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "macosdaemon.h"

#include <QCoreApplication>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLocalSocket>
#include <QProcess>
#include <QSettings>
#include <QTextStream>
#include <QtGlobal>

#include "leakdetector.h"
#include "logger.h"
#include "splitdnsresolverfiles.h" // AVPN (Tribe split-DNS)

#include <QDateTime>

namespace {
Logger logger("MacOSDaemon");
MacOSDaemon* s_daemon = nullptr;
}  // namespace

MacOSDaemon::MacOSDaemon() : Daemon(nullptr) {
  MZ_COUNT_CTOR(MacOSDaemon);

  logger.debug() << "Daemon created";

  // AVPN (Tribe split-DNS): убрать возможных сирот /etc/resolver/* после краша прошлого демона
  SplitDnsResolverFiles::clear();

  m_wgutils = new WireguardUtilsMacos(this);
  m_dnsutils = new DnsUtilsMacos(this);
  m_iputils = new IPUtilsMacos(this);

  // AVPN (31.12.2026): amneziawg-go died under a live session. Upstream connects this on Windows only: here nobody
  // heard it, the kill switch held the Mac without any network and the app went on showing "connected" (measured on two
  // clean Macs). The crash is named before the disconnected of deactivate(), so the app takes it for the loss of our own
  // component and starts a new session at once (TunnelCrashPolicy.h); its lease keeps the block between the two.
  // With no app attached the service brings the same session up itself: nobody else would, and a person who closed the
  // window still has the VPN on. Three times in ten minutes; an install that keeps crashing ends, as in the app.
  connect(m_wgutils, &WireguardUtilsMacos::backendFailure, this, [this]() {
    if (m_wgutils->interfaceExists()) {
      return;  // the signal is queued: a new session has already taken the place of the one that died
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    InterfaceConfig config;
    if (sessionWithoutApp(&config) &&
        avpn::decideTunnelCrash(true, now, m_crashBudget) == avpn::TunnelCrashAction::ComponentLoss) {
      logger.info() << "no app is attached - the service starts the session again";
      deactivate(false);
      if (activate(config)) {
        return;
      }
    }
    emit backendFailure(DaemonError::ERROR_TUNNEL_SERVICE_CRASHED);
    deactivate();
  }, Qt::QueuedConnection);

  Q_ASSERT(s_daemon == nullptr);
  s_daemon = this;
}

MacOSDaemon::~MacOSDaemon() {
  MZ_COUNT_DTOR(MacOSDaemon);

  logger.debug() << "Daemon released";

  Q_ASSERT(s_daemon == this);
  s_daemon = nullptr;
}

// static
MacOSDaemon* MacOSDaemon::instance() {
  Q_ASSERT(s_daemon);
  return s_daemon;
}
