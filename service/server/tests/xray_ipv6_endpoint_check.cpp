// AVPN (H-16): which Xray sessions must keep IPv6 routable for the service itself (xrayipv6endpoint.h).
#include "../xrayipv6endpoint.h"
#include <cstdio>

int main()
{
    int fail = 0;
    const auto expect = [&](const char *what, bool want, const char *cfg) {
        if (avpn::xrayDialsIpv6Address(QString::fromUtf8(cfg)) != want) {
            std::printf("FAIL: %s\n", what);
            fail = 1;
        }
    };
    expect("IPv4 server", false, R"({"outbounds":[{"settings":{"vnext":[{"address":"203.0.113.7","port":443}]}}]})");
    expect("named server", false, R"({"outbounds":[{"settings":{"vnext":[{"address":"a.example","port":443}]}}]})");
    expect("IPv6 server", true, R"({"outbounds":[{"settings":{"vnext":[{"address":"2001:db8::1","port":443}]}}]})");
    expect("second of two", true, R"({"outbounds":[{"settings":{"servers":[{"address":"203.0.113.7"}]}},{"settings":{"servers":[{"address":"[2001:db8::1]"}]}}]})");
    expect("flat settings", true, R"({"outbounds":[{"settings":{"address":"2001:db8::1","port":443}}]})");
    expect("WireGuard endpoint", true, R"({"outbounds":[{"settings":{"peers":[{"endpoint":"[2001:db8::1]:51820"}]}}]})");
    expect("WireGuard's own addresses are not a server", false, R"({"outbounds":[{"settings":{"address":["10.0.0.2/32","fd00::2/128"],"peers":[{"endpoint":"203.0.113.7:51820"}]}}]})");
    expect("DNS and inbounds are not servers", false, R"({"dns":{"servers":[{"address":"2001:4860:4860::8888"}]},"inbounds":[{"address":"::1"}],"outbounds":[]})");
    expect("not a config", false, "x");
    std::printf(fail ? "xray_ipv6_endpoint_check: FAIL\n" : "xray_ipv6_endpoint_check: OK\n");
    return fail;
}
