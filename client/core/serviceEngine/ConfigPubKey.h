// client/core/serviceEngine/ConfigPubKey.h
// AVPN: the public Ed25519 keys of the /v1/config signature (X-Tribe-Sig), shared by the app
// (AvpnEngineQml: ConfigService, bypass lists, Scanner manifest) and the Windows service (silent
// self-update, service/server/tribe_update_win.cpp). One place, so the two sides can never drift.
#pragma once

namespace avpn {

// Production key (key id k1).
inline constexpr char kConfigProdPubKeyHex[] = "67bddcb248215a35ee2d8c2145ce415071ba02c5bcf888e35cc4491957aac78f";
// Dev/E2E backend key: the app uses it only while AVPN_API_URL pins a dev control plane. The
// privileged service never accepts it (a dev backend must not be able to stage an installer).
inline constexpr char kConfigDevPubKeyHex[] = "95da1bd9062653d9c185c3ca5cae995516a8e353abccd3cf98cd12cd2f3a075a";

} // namespace avpn
