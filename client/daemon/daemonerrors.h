/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#pragma once

#include <cstdint>

enum class DaemonError : uint8_t {
  ERROR_NONE = 0u,
  ERROR_FATAL = 1u,
  ERROR_SPLIT_TUNNEL_INIT_FAILURE = 2u,
  ERROR_SPLIT_TUNNEL_START_FAILURE = 3u,
  ERROR_SPLIT_TUNNEL_EXCLUDE_FAILURE = 4u,
  // AVPN (F8, 12.12.2026): the Windows tunnel service died with an error under a live session (tunnelserviceend.h).
  // An app that does not know the code logs "invalid backend failure error code" and goes on as before.
  ERROR_TUNNEL_SERVICE_CRASHED = 5u,

  DAEMON_ERROR_MAX = 6u,
};
