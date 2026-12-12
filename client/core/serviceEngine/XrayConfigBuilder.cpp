#include "XrayConfigBuilder.h"

#include "../utils/constants/protocolConstants.h"
#include "TuningStore.h"
#include "UpstreamEngine.h" // AVPN upstream nodes: kUpstreamDisplayHost

#include <QJsonArray>
#include <QJsonDocument>

namespace avpn {

// AVPN parity с AwgConfigBuilder: service-путь обходит ConnectionController::createConnectionConfiguration,
// дефолты — обязанность билдера. iOS XrayConfig.swift терпит отсутствие dns1/dns2 (Optional), но NE
// тогда ставит 1.1.1.1 сам; десктопный XrayProtocol читает dns1/dns2 из корня как строки — держим
// одинаково с AWG (upstream secureAppSettingsRepository 1.1.1.1/1.0.0.1).
static QStringList dnsOrDefault(const QStringList &dns)
{
    return dns.isEmpty() ? QStringList{ QStringLiteral("1.1.1.1"), QStringLiteral("1.0.0.1") } : dns;
}

static int portOrDefault(const QString &endpoint)
{
    const int p = AwgConfigBuilder::port(endpoint);
    return p > 0 ? p : QString::fromLatin1(amnezia::protocols::xray::defaultPort).toInt();
}

// Бюджет рукопожатия ядра (секунды). Клампы: ниже 3с рвём живые, но медленные мобильные сети;
// выше 10с теряется смысл — движок всё равно уйдёт по бюджету верификации.
int XrayConfigBuilder::handshakeSeconds()
{
    const int ms = int(TuningStore::numberOr(QStringLiteral("xray_policy_handshake_ms"), 5000));
    return qBound(3, ms / 1000, 10);
}

// Простой соединения: дефолт xray 300с, ниже 60с рвёт долгие сессии (загрузки, стримы).
int XrayConfigBuilder::connIdleSeconds()
{
    const int s = int(TuningStore::numberOr(QStringLiteral("xray_policy_conn_idle_s"), 300));
    return qBound(60, s, 900);
}

QJsonObject XrayConfigBuilder::coreConfig(const SubscriptionNode &node)
{
    namespace px = amnezia::protocols::xray;
    if (!node.xray.has_value())
        return {};
    const XrayParams &x = *node.xray;

    // users[0] — per-device VLESS credential. flow — только при непустоте (паттерн апстрима).
    QJsonObject user;
    user.insert(QLatin1String(px::id), x.uuid);
    user.insert(QLatin1String(px::encryption), QStringLiteral("none"));
    if (!x.flow.isEmpty())
        user.insert(QLatin1String(px::flow), x.flow);

    QJsonObject vnextEntry;
    vnextEntry.insert(QLatin1String(px::address), AwgConfigBuilder::host(node.endpoint));
    vnextEntry.insert(QLatin1String(px::port), portOrDefault(node.endpoint));
    vnextEntry.insert(QLatin1String(px::users), QJsonArray{ user });

    QJsonObject outboundSettings;
    outboundSettings.insert(QLatin1String(px::vnext), QJsonArray{ vnextEntry });

    // streamSettings — Reality поверх TCP (парсер уже нормализовал network/security/fingerprint).
    QJsonObject reality;
    reality.insert(QLatin1String(px::fingerprint), x.fingerprint);
    reality.insert(QLatin1String(px::serverName), x.serverName);
    reality.insert(QLatin1String(px::publicKey), x.publicKey);
    reality.insert(QLatin1String(px::shortId), x.shortId);
    reality.insert(QLatin1String(px::spiderX), QString());

    QJsonObject stream;
    stream.insert(QLatin1String(px::network), x.network);
    stream.insert(QLatin1String(px::security), x.security);
    stream.insert(QLatin1String(px::realitySettings), reality);

    QJsonObject outbound;
    outbound.insert(QStringLiteral("protocol"), QStringLiteral("vless"));
    outbound.insert(QLatin1String(px::settings), outboundSettings);
    outbound.insert(QLatin1String(px::streamSettings), stream);

    // inbound socks на loopback: десктоп tun2socks / iOS hev-socks5 / Android ходят сюда; логин-пароль
    // и фактический порт (iOS acquireFreeLocalPort) подставляет EnsureInboundAuth апстрима.
    QJsonObject inbound;
    inbound.insert(QStringLiteral("listen"), QString::fromLatin1(px::defaultLocalListenAddr));
    inbound.insert(QLatin1String(px::port), QString::fromLatin1(px::defaultLocalProxyPort).toInt());
    inbound.insert(QStringLiteral("protocol"), QStringLiteral("socks"));
    inbound.insert(QLatin1String(px::settings), QJsonObject{ { QStringLiteral("udp"), true } });

    QJsonObject core;
    core.insert(QStringLiteral("log"),
                QJsonObject{ { QStringLiteral("loglevel"), QStringLiteral("error") } });
    core.insert(QLatin1String(px::inbounds), QJsonArray{ inbound });
    core.insert(QLatin1String(px::outbounds), QJsonArray{ outbound });
    // Бюджет рукопожатия/простоя (девайс-разбор 2026-09-02). Без него дозвон в МЁРТВЫЙ листенер
    // висит на системном таймауте TCP — на устройстве это ~37 секунд «Подключение» на кандидата
    // (замерено по флоу-логу iPhone на недоступном FI:8443). handshake ограничивает дозвон плюс
    // TLS/Reality-рукопожатие, поэтому провал наступает за секунды и движок успевает уйти на
    // следующего кандидата в пределах бюджета верификации. Значения server-driven: пересидеть
    // релиз можно ключами numbers.xray_policy_* (клампы — на точке сева).
    QJsonObject level0;
    level0.insert(QStringLiteral("handshake"), handshakeSeconds());
    level0.insert(QStringLiteral("connIdle"), connIdleSeconds());
    level0.insert(QStringLiteral("uplinkOnly"), 2);
    level0.insert(QStringLiteral("downlinkOnly"), 5);
    core.insert(QStringLiteral("policy"),
                QJsonObject{ { QStringLiteral("levels"), QJsonObject{ { QStringLiteral("0"), level0 } } } });
    return core;
}

QString XrayConfigBuilder::coreConfigText(const SubscriptionNode &node)
{
    const QJsonObject core = coreConfig(node);
    if (core.isEmpty())
        return {};
    return QString::fromUtf8(QJsonDocument(core).toJson(QJsonDocument::Compact));
}

QJsonObject XrayConfigBuilder::buildInner(const Subscription &sub, const SubscriptionNode &node,
                                          const ClientKeys &keys)
{
    Q_UNUSED(sub)
    Q_UNUSED(keys)
    const QString text = coreConfigText(node);
    if (text.isEmpty())
        return {};
    QJsonObject o;
    // configKey::config — единственное, что читают XrayProtocol/setupXray/Xray.kt из обёртки.
    o.insert(QStringLiteral("config"), text);
    o.insert(QStringLiteral("hostName"), AwgConfigBuilder::host(node.endpoint));
    o.insert(QStringLiteral("port"), portOrDefault(node.endpoint));
    return o;
}

QJsonObject XrayConfigBuilder::build(const Subscription &sub, const SubscriptionNode &node,
                                     const ClientKeys &keys)
{
    const QJsonObject inner = buildInner(sub, node, keys);
    if (inner.isEmpty())
        return {};
    QJsonObject root;
    root.insert(QStringLiteral("protocol"), QStringLiteral("xray")); // configKey::vpnProto
    root.insert(QStringLiteral("xray_config_data"), inner);          // key_proto_config_data(Proto::Xray)
    root.insert(QStringLiteral("hostName"), AwgConfigBuilder::host(node.endpoint)); // m_remoteAddress
    const QStringList dns = dnsOrDefault(node.dns);
    root.insert(QStringLiteral("dns1"), dns.value(0));
    root.insert(QStringLiteral("dns2"), dns.value(dns.size() > 1 ? 1 : 0));
    // Как у AwgConfigBuilder: дефолт full-tunnel; appendSplitTunnelingConfig в connectToVpn перепишет
    // routeMode из репозитория (RU-байпас сеет адаптер). iOS setupXray читает splitTunnelType из корня.
    root.insert(QStringLiteral("splitTunnelType"), 0);
    root.insert(QStringLiteral("config_version"), 0);
    return root;
}

QJsonObject XrayConfigBuilder::envelopeDns(const QStringList &dnsIn)
{
    const QStringList dns = dnsOrDefault(dnsIn);
    return QJsonObject{{QStringLiteral("dns1"), dns.value(0)}, {QStringLiteral("dns2"), dns.value(dns.size() > 1 ? 1 : 0)}};
}

QJsonObject XrayConfigBuilder::reportSummary(const Subscription &sub, const SubscriptionNode &node)
{
    Q_UNUSED(sub) // sub.address = client_ip — PII, в отчёт не пишем
    QJsonObject o;
    o.insert(QStringLiteral("proto"), node.proto);
    o.insert(QStringLiteral("port"), portOrDefault(node.endpoint));
    QJsonArray dns;
    for (const QString &d : dnsOrDefault(node.dns))
        dns.append(d);
    o.insert(QStringLiteral("dns"), dns);
    o.insert(QStringLiteral("host_id"), node.hostId);
    o.insert(QStringLiteral("transport_rank"), node.transportRank);
    o.insert(QStringLiteral("has_xray_params"), node.xray.has_value());
    if (node.xray) {
        const XrayParams &x = *node.xray;
        // uuid (credential) и publicKey (идентифицирует ноду) — НЕ пишем; short_id — только длина.
        o.insert(QStringLiteral("network"), x.network);
        o.insert(QStringLiteral("security"), x.security);
        o.insert(QStringLiteral("flow"), x.flow);
        o.insert(QStringLiteral("fingerprint"), x.fingerprint);
        o.insert(QStringLiteral("server_name"), x.serverName);
        o.insert(QStringLiteral("short_id_len"), int(x.shortId.size()));
    }
    return o;
}

// ---- AVPN upstream nodes (contract §1, §3) ----------------------------------------------------------

QJsonObject XrayConfigBuilder::upstreamSessionMetadata(const QString &nodeId, const QString &profileId,
                                                       const QString &configSha256)
{
    return QJsonObject{{QStringLiteral("schema_version"), 1},
                       {QStringLiteral("node_id"), nodeId},
                       {QStringLiteral("proto"), QStringLiteral("xray")},
                       {QStringLiteral("upstream"), 1},
                       {QStringLiteral("profile_id"), profileId},
                       {QStringLiteral("config_sha256"), configSha256}};
}

QJsonObject XrayConfigBuilder::buildUpstream(const UpstreamEnvelopeInput &in)
{
    if (in.coreConfig.isEmpty() || in.nodeId.isEmpty() || in.profileId.isEmpty())
        return {};
    const QString host = QLatin1String(kUpstreamDisplayHost);
    QJsonObject inner;
    inner.insert(QStringLiteral("config"), QString::fromUtf8(in.coreConfig));
    inner.insert(QStringLiteral("hostName"), host);
    inner.insert(QStringLiteral("port"), QString::fromLatin1(amnezia::protocols::xray::defaultPort).toInt());
    QJsonObject root;
    root.insert(QStringLiteral("protocol"), QStringLiteral("xray"));
    root.insert(QStringLiteral("xray_config_data"), inner);
    root.insert(QStringLiteral("hostName"), host);
    const QStringList dns = dnsOrDefault(in.dns);
    root.insert(QStringLiteral("dns1"), dns.value(0));
    root.insert(QStringLiteral("dns2"), dns.value(dns.size() > 1 ? 1 : 0));
    root.insert(QStringLiteral("splitTunnelType"), 0);
    root.insert(QStringLiteral("config_version"), 0);
    root.insert(QStringLiteral("tribeSessionMetadata"), upstreamSessionMetadata(in.nodeId, in.profileId, in.configSha256));
    if (!in.lease.isEmpty())
        root.insert(QStringLiteral("upstream_lease"), in.lease);
    if (!in.tunables.isEmpty())
        root.insert(QStringLiteral("xray_tunables"), in.tunables);
    return root;
}

QJsonObject XrayConfigBuilder::reportSummaryUpstream(const SubscriptionNode &stub, bool provisional,
                                                     const QString &meterScope)
{
    QJsonObject o;
    o.insert(QStringLiteral("proto"), QStringLiteral("xray"));
    o.insert(QStringLiteral("upstream"), true);
    if (stub.upstream) {
        o.insert(QStringLiteral("profile_id"), stub.upstream->profileId);
        o.insert(QStringLiteral("config_sha256"), stub.upstream->configSha256);
        o.insert(QStringLiteral("tier"), stub.upstream->tier);
        o.insert(QStringLiteral("protocols"), QJsonArray::fromStringList(stub.upstream->protocols));
    }
    o.insert(QStringLiteral("provisional"), provisional);
    o.insert(QStringLiteral("meter_scope"), meterScope);
    return o;
}

} // namespace avpn
