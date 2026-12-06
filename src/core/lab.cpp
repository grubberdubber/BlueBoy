#include "core/lab.h"
#include "core/roe.h"

#include <algorithm>

namespace blueboy {

LabDecision evaluate_lab(bool lab, bool in_scope) {
  if (!lab)
    return LabDecision::LabFlagMissing;
  if (!in_scope)
    return LabDecision::OutOfScope;
  return LabDecision::Allowed;
}

std::string lab_denial_reason(LabDecision decision) {
  switch (decision) {
  case LabDecision::LabFlagMissing:
    return "This is an offensive module. Re-run with --lab and read its impact "
           "statement first.";
  case LabDecision::OutOfScope:
    return "The target is not in the authorised allowlist. Add it only if the "
           "signed rules of engagement cover that device.";
  case LabDecision::Allowed:
    break;
  }
  return {};
}

ContainmentCount
classify_containment(const std::vector<std::string> &addresses,
                     const std::vector<std::string> &allowlist) {
  ContainmentCount out;
  for (const auto &addr : addresses) {
    const bool known =
        std::any_of(allowlist.begin(), allowlist.end(), [&](const auto &pat) {
          return Scope::glob_match(pat, addr);
        });
    if (known)
      ++out.allowed;
    else
      ++out.foreign;
  }
  return out;
}

} // namespace blueboy
