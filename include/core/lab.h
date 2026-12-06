#pragma once
#include <string>
#include <vector>

namespace blueboy {

/// Result of the pre-flight checks that guard offensive modules.
enum class LabDecision {
  Allowed,
  LabFlagMissing, // --lab not supplied
  OutOfScope,     // scope enforcement is on and the target is not allowlisted
};

/// `in_scope` is true when scope enforcement is off or the target is listed.
LabDecision evaluate_lab(bool lab, bool in_scope);

/// Operator-facing explanation for a denial, including the fix.
std::string lab_denial_reason(LabDecision decision);

/// Result of comparing every radio-visible address with the lab fixtures.
struct ContainmentCount {
  int allowed = 0; // matched an allowlist pattern
  int foreign = 0; // anything else: a device outside the cage
};

/// Split observed addresses into lab fixtures and outsiders. Passive: it only
/// classifies what a scan already returned. A cage that leaks a television or a
/// router makes every offensive run unsafe, so this decision belongs in code,
/// not in the operator's memory.
ContainmentCount classify_containment(
    const std::vector<std::string> &addresses,
    const std::vector<std::string> &allowlist);

} // namespace blueboy
