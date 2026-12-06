#pragma once
#include "core/bt.h"

#include <chrono>
#include <sstream>
#include <string>
#include <thread>

namespace blueboy::offensive {

/// Query the peer's LMP/HCI version over a temporary ACL link. Shared with
/// the reconnaissance modules so both paths report the same data.
inline std::string remote_version(const std::string &iface,
                                  const std::string &addr) {
  return bt::remote_version(iface, addr);
}

/// True when the peer still answers an SDP browse. Link-level stress modules
/// use it as a before/after check: a refusal during the burst means pressure,
/// while losing SDP entirely means the service became unavailable.
inline bool answers_sdp(const std::string &addr) {
  std::string err;
  return !bt::sdp_services(addr, err).empty();
}

/// Post-test reachability check. A single failed SDP browse already retries
/// internally; one more round after a pause keeps a flaky link from being
/// reported as a service outage caused by the test.
inline bool still_alive(const std::string &addr) {
  if (answers_sdp(addr))
    return true;
  std::this_thread::sleep_for(std::chrono::milliseconds(1000));
  return answers_sdp(addr);
}

/// True when the peer advertises a service whose 16-bit UUID matches `uuid16`.
inline bool has_service(const std::vector<bt::Service> &services,
                        uint16_t uuid16) {
  for (const auto &s : services)
    for (uint16_t c : s.classes)
      if (c == uuid16)
        return true;
  return false;
}

} // namespace blueboy::offensive
