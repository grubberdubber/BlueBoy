#pragma once
#include "core/advisories.h"
#include "core/bt.h"

#include <string>
#include <vector>

namespace blueboy {

/// Result of evaluating one peer against the advisory database. Shared by
/// `advisory_scan` (one target, full detail) and `advisory_sweep` (every device
/// in range, compact), so both apply exactly the same rules. A sweep that
/// classified differently from the single-target module would be worse than no
/// sweep at all.
struct AdvisoryAssessment {
  bool reachable = false;
  bool sdp = false;
  bool l2cap = false;
  bool rfcomm = false;
  bool fast_pair = false;
  std::string sdp_error;
  std::string vendor;
  std::vector<std::string> platforms;

  /// Entries whose surface and platform both fit; pointers stay valid for as
  /// long as the database vector passed in is alive.
  std::vector<const Advisory *> plausible;
  /// Surface-compatible but belonging to another stack (BlueZ, Windows, ...).
  std::vector<const Advisory *> excluded;
  int ble_only = 0;

  int high = 0; // critical + high within `plausible`
  int medium = 0;
  int low = 0;
};

/// Fingerprint `bdaddr` (SDP + one L2CAP echo) and classify the database.
AdvisoryAssessment assess_advisories(const std::vector<Advisory> &database,
                                     const std::string &bdaddr);

/// OUI and SDP-based platform inference. Only platforms that can be recognized
/// over the air are ever returned: bluez, windows and zephyr are host stacks
/// and must not be guessed from a phone's fingerprint.
std::vector<std::string>
infer_platforms(const std::vector<bt::Service> &services,
                const std::string &vendor);

std::string format_platforms(const std::vector<std::string> &platforms);

} // namespace blueboy
