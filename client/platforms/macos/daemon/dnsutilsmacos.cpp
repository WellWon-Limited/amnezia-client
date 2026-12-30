/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "dnsutilsmacos.h"

#include <systemconfiguration/scdynamicstore.h>
#include <systemconfiguration/scpreferences.h>

#include <QScopeGuard>

#include "leakdetector.h"
#include "logger.h"

namespace {
Logger logger("DnsUtilsMacos");
}

DnsUtilsMacos::DnsUtilsMacos(QObject* parent) : DnsUtils(parent) {
  MZ_COUNT_CTOR(DnsUtilsMacos);

  m_scStore = SCDynamicStoreCreate(kCFAllocatorSystemDefault,
                                   CFSTR("amneziavpn"), nullptr, nullptr);
  if (m_scStore == nullptr) {
    logger.error() << "Failed to create system configuration store ref";
  }

  logger.debug() << "DnsUtilsMacos created.";
}

DnsUtilsMacos::~DnsUtilsMacos() {
  MZ_COUNT_DTOR(DnsUtilsMacos);
  restoreResolvers();
  logger.debug() << "DnsUtilsMacos destroyed.";
}

static QString cfParseString(CFTypeRef ref) {
  if (CFGetTypeID(ref) != CFStringGetTypeID()) {
    return QString();
  }

  CFStringRef stringref = (CFStringRef)ref;
  CFRange range;
  range.location = 0;
  range.length = CFStringGetLength(stringref);
  if (range.length <= 0) {
    return QString();
  }

  UniChar* buf = (UniChar*)malloc(range.length * sizeof(UniChar));
  if (!buf) {
    return QString();
  }
  auto guard = qScopeGuard([&] { free(buf); });

  CFStringGetCharacters(stringref, range, buf);
  return QString::fromUtf16(buf, range.length);
}

static QStringList cfParseStringList(CFTypeRef ref) {
  if (CFGetTypeID(ref) != CFArrayGetTypeID()) {
    return QStringList();
  }

  CFArrayRef array = (CFArrayRef)ref;
  QStringList result;
  for (CFIndex i = 0; i < CFArrayGetCount(array); i++) {
    CFTypeRef value = CFArrayGetValueAtIndex(array, i);
    result.append(cfParseString(value));
  }

  return result;
}

static void cfDictSetString(CFMutableDictionaryRef dict, CFStringRef name,
                            const QString& value) {
  if (value.isNull()) {
    return;
  }
  CFStringRef cfValue = CFStringCreateWithCString(
      kCFAllocatorSystemDefault, qUtf8Printable(value), kCFStringEncodingUTF8);
  CFDictionarySetValue(dict, name, cfValue);
  CFRelease(cfValue);
}

static void cfDictSetStringList(CFMutableDictionaryRef dict, CFStringRef name,
                                const QStringList& valueList) {
  if (valueList.isEmpty()) {
    return;
  }

  CFMutableArrayRef array;
  array = CFArrayCreateMutable(kCFAllocatorSystemDefault, 0,
                               &kCFTypeArrayCallBacks);
  if (array == nullptr) {
    return;
  }

  for (const QString& rstring : valueList) {
    CFStringRef cfAddr = CFStringCreateWithCString(kCFAllocatorSystemDefault,
                                                   qUtf8Printable(rstring),
                                                   kCFStringEncodingUTF8);
    CFArrayAppendValue(array, cfAddr);
    CFRelease(cfAddr);
  }
  CFDictionarySetValue(dict, name, array);
  CFRelease(array);
}

bool DnsUtilsMacos::updateResolvers(const QString& ifname,
                                    const QList<QHostAddress>& resolvers) {
  Q_UNUSED(ifname);

  // Get the list of current network services.
  CFArrayRef netServices = SCDynamicStoreCopyKeyList(
      m_scStore, CFSTR("Setup:/Network/Service/[0-9A-F-]+"));
  if (netServices == nullptr) {
    return false;
  }
  auto serviceGuard = qScopeGuard([&] { CFRelease(netServices); });

  // Prepare the DNS configuration.
  CFMutableDictionaryRef dnsConfig = CFDictionaryCreateMutable(
      kCFAllocatorSystemDefault, 0, &kCFCopyStringDictionaryKeyCallBacks,
      &kCFTypeDictionaryValueCallBacks);
  auto configGuard = qScopeGuard([&] { CFRelease(dnsConfig); });
  QStringList list;
  for (const QHostAddress& addr : resolvers) {
    list.append(addr.toString());
  }
  cfDictSetStringList(dnsConfig, kSCPropNetDNSServerAddresses, list);
  cfDictSetString(dnsConfig, kSCPropNetDNSDomainName, "lan");

  // Backup each network service's DNS config, and replace it with ours.
  for (CFIndex i = 0; i < CFArrayGetCount(netServices); i++) {
    QString service = cfParseString(CFArrayGetValueAtIndex(netServices, i));
    QString uuid = service.section('/', 3, 3);
    if (uuid.isEmpty()) {
      continue;
    }
    backupService(uuid);

    logger.debug() << "Setting DNS config for" << uuid;
    CFStringRef dnsPath = CFStringCreateWithFormat(
        kCFAllocatorSystemDefault, nullptr,
        CFSTR("Setup:/Network/Service/%s/DNS"), qPrintable(uuid));
    if (!dnsPath) {
      continue;
    }
    SCDynamicStoreSetValue(m_scStore, dnsPath, dnsConfig);
    CFRelease(dnsPath);
  }
  return true;
}

// AVPN (release 157, macdnsrestore.h): what macOS has on record for a service's DNS
// (System Settings, networksetup, a profile); nullptr when nothing is set by hand.
static CFDictionaryRef copyRecordedDns(SCPreferencesRef prefs,
                                       const QString& uuid) {
  if (prefs == nullptr) {
    return nullptr;
  }
  CFStringRef path = CFStringCreateWithFormat(
      kCFAllocatorSystemDefault, nullptr, CFSTR("/NetworkServices/%s/DNS"),
      qPrintable(uuid));
  CFDictionaryRef dns = SCPreferencesPathGetValue(prefs, path);
  CFRelease(path);
  return dns ? CFDictionaryCreateCopy(kCFAllocatorSystemDefault, dns) : nullptr;
}

static avpn::MacServiceDns parseDns(CFTypeRef ref) {
  avpn::MacServiceDns out;
  if (ref == nullptr || CFGetTypeID(ref) != CFDictionaryGetTypeID()) {
    return out;
  }
  CFDictionaryRef config = (CFDictionaryRef)ref;
  if (CFTypeRef v = CFDictionaryGetValue(config, kSCPropNetDNSDomainName)) {
    out.domain = cfParseString(v);
  }
  if (CFTypeRef v = CFDictionaryGetValue(config, kSCPropNetDNSSearchDomains)) {
    out.search = cfParseStringList(v);
  }
  if (CFTypeRef v =
          CFDictionaryGetValue(config, kSCPropNetDNSServerAddresses)) {
    out.servers = cfParseStringList(v);
  }
  if (CFTypeRef v = CFDictionaryGetValue(config, kSCPropNetDNSSortList)) {
    out.sortlist = cfParseStringList(v);
  }
  return out;
}

// Puts the recorded entry back as it is, or removes ours (DHCP's resolvers apply).
static bool giveBackRecorded(SCDynamicStoreRef store, CFStringRef path,
                             CFDictionaryRef recorded) {
  return recorded ? SCDynamicStoreSetValue(store, path, recorded)
                  : SCDynamicStoreRemoveValue(store, path);
}

bool DnsUtilsMacos::restoreResolvers() {
  if (m_prevServices.isEmpty()) {
    return true;
  }
  SCPreferencesRef prefs = SCPreferencesCreate(
      kCFAllocatorSystemDefault, CFSTR("amneziavpn"), nullptr);
  auto prefsGuard = qScopeGuard([&] {
    if (prefs) CFRelease(prefs);
  });

  for (const QString& uuid : m_prevServices.keys()) {
    CFStringRef path = CFStringCreateWithFormat(
        kCFAllocatorSystemDefault, nullptr,
        CFSTR("Setup:/Network/Service/%s/DNS"), qPrintable(uuid));

    logger.debug() << "Restoring DNS config for" << uuid;
    const DnsBackup& backup = m_prevServices[uuid];
    CFDictionaryRef recorded = copyRecordedDns(prefs, uuid);
    const avpn::MacServiceDns remembered{backup.m_domain, backup.m_search,
                                         backup.m_servers, backup.m_sortlist};
    if (avpn::macDnsGiveBack(remembered, parseDns(recorded)) ==
        avpn::MacDnsGiveBack::Remembered) {
      CFMutableDictionaryRef config;
      config = CFDictionaryCreateMutable(kCFAllocatorSystemDefault, 0,
                                         &kCFCopyStringDictionaryKeyCallBacks,
                                         &kCFTypeDictionaryValueCallBacks);

      cfDictSetString(config, kSCPropNetDNSDomainName, backup.m_domain);
      cfDictSetStringList(config, kSCPropNetDNSSearchDomains, backup.m_search);
      cfDictSetStringList(config, kSCPropNetDNSServerAddresses,
                          backup.m_servers);
      cfDictSetStringList(config, kSCPropNetDNSSortList, backup.m_sortlist);
      SCDynamicStoreSetValue(m_scStore, path, config);
      CFRelease(config);
    } else {
      giveBackRecorded(m_scStore, path, recorded);
    }
    if (recorded) {
      CFRelease(recorded);
    }
    CFRelease(path);
  }

  m_prevServices.clear();
  return true;
}

void DnsUtilsMacos::clearLeftovers() {
  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorSystemDefault, CFSTR("amneziavpn"), nullptr, nullptr);
  SCPreferencesRef prefs = SCPreferencesCreate(
      kCFAllocatorSystemDefault, CFSTR("amneziavpn"), nullptr);
  auto guard = qScopeGuard([&] {
    if (prefs) CFRelease(prefs);
    if (store) CFRelease(store);
  });
  if (!store || !prefs) {
    logger.error() << "DNS leftovers: no system configuration";
    return;
  }
  CFArrayRef keys = SCDynamicStoreCopyKeyList(
      store, CFSTR("Setup:/Network/Service/[0-9A-F-]+/DNS"));
  if (!keys) {
    return;
  }
  int given = 0;
  for (CFIndex i = 0; i < CFArrayGetCount(keys); i++) {
    CFStringRef path = (CFStringRef)CFArrayGetValueAtIndex(keys, i);
    CFPropertyListRef value = SCDynamicStoreCopyValue(store, path);
    if (!value) {
      continue;
    }
    CFDictionaryRef recorded =
        copyRecordedDns(prefs, cfParseString(path).section('/', 3, 3));
    if (avpn::isLeftoverSessionDns(parseDns(value), parseDns(recorded)) &&
        giveBackRecorded(store, path, recorded)) {
      given++;
    }
    if (recorded) {
      CFRelease(recorded);
    }
    CFRelease(value);
  }
  CFRelease(keys);
  if (given > 0) {
    logger.info() << "DNS leftovers of an earlier session given back:" << given;
  }
}

void DnsUtilsMacos::backupService(const QString& uuid) {
  DnsBackup backup;
  CFStringRef path = CFStringCreateWithFormat(
      kCFAllocatorSystemDefault, nullptr,
      CFSTR("Setup:/Network/Service/%s/DNS"), qPrintable(uuid));
  CFDictionaryRef config =
      (CFDictionaryRef)SCDynamicStoreCopyValue(m_scStore, path);
  auto serviceGuard = qScopeGuard([&] {
    if (config) {
      CFRelease(config);
    }
    CFRelease(path);
  });

  // Parse the DNS protocol entry and save it for later.
  if (config) {
    CFTypeRef value;
    value = CFDictionaryGetValue(config, kSCPropNetDNSDomainName);
    if (value) {
      backup.m_domain = cfParseString(value);
    }
    value = CFDictionaryGetValue(config, kSCPropNetDNSServerAddresses);
    if (value) {
      backup.m_servers = cfParseStringList(value);
    }
    value = CFDictionaryGetValue(config, kSCPropNetDNSSearchDomains);
    if (value) {
      backup.m_search = cfParseStringList(value);
    }
    value = CFDictionaryGetValue(config, kSCPropNetDNSSortList);
    if (value) {
      backup.m_sortlist = cfParseStringList(value);
    }
  }

  m_prevServices[uuid] = backup;
}
