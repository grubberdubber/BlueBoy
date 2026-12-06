#pragma once
#include <string>

namespace blueboy::priv {

/// Effective capabilities of the running process, read from /proc/self/status.
struct Caps {
  bool root = false;
  bool net_raw = false;   // CAP_NET_RAW: SDP, L2CAP, RFCOMM sockets
  bool net_admin = false; // CAP_NET_ADMIN: HCI connect, adapter control
};

Caps current();

/// True when the process can already drive the radio without help.
bool sufficient(const Caps &c);

struct ElevationResult {
  /// The caller may continue in this process.
  bool proceed = true;
  /// A child process ran instead of this one; exit with `code`.
  bool reexeced = false;
  int code = 0;
  /// Human readable reason, always filled for logging.
  std::string message;
};

/// Re-run the same command through sudo when the adapter capabilities are
/// missing. `allowed` is false for non-interactive runs, --no-elevate, or when
/// the process was already elevated once (BLUEBOY_ELEVATED guard) so a broken
/// sudo configuration cannot loop. Silent by design: it only ever asks sudo,
/// never escalates without a password prompt or a cached sudo timestamp.
ElevationResult elevate(int argc, char **argv, bool allowed,
                        const std::string &reason);

} // namespace blueboy::priv
