#include "core/advisory_match.h"
#include "core/oui.h"

#include <cctype>

namespace blueboy {

namespace {

// Fast Pair advertises this 16-bit service UUID.
constexpr uint16_t kFastPairUuid = 0xFE2C;

std::string lower(std::string s) {
  for (char &c : s)
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

} // namespace

std::vector<std::string>
infer_platforms(const std::vector<bt::Service> &services,
                const std::string &vendor) {
  std::vector<std::string> out;
  const std::string v = lower(vendor);

  if (v.find("apple") != std::string::npos)
    out.push_back("apple");

  static const char *kAndroidVendors[] = {
      "samsung",  "motorola", "oppo",  "xiaomi",    "zte",      "google",
      "oneplus",  "huawei",   "vivo",  "realme",    "honor",    "nokia",
      "tcl",      "lenovo",   "nothing", "fairphone", "sony",    "lg "};
  bool android = false;
  for (const char *token : kAndroidVendors)
    if (v.find(token) != std::string::npos)
      android = true;

  for (const auto &s : services) {
    const std::string name = lower(s.name);
    if (name.find("android") != std::string::npos ||
        name.find("sms/mms") != std::string::npos ||
        name.find("nearbysharing") != std::string::npos ||
        name.find("sim access") != std::string::npos)
      android = true;
  }
  if (android)
    out.push_back("android");
  return out;
}

std::string format_platforms(const std::vector<std::string> &platforms) {
  std::string out;
  for (const auto &p : platforms)
    out += (out.empty() ? "" : ", ") + p;
  return out.empty() ? std::string("unknown") : out;
}

AdvisoryAssessment assess_advisories(const std::vector<Advisory> &database,
                                     const std::string &bdaddr) {
  AdvisoryAssessment out;

  const auto services = bt::sdp_services(bdaddr, out.sdp_error);
  const bt::PingStats echo = bt::l2ping(bdaddr, 32, 1, 1500);

  for (const auto &s : services) {
    if (s.rfcomm_channel >= 0)
      out.rfcomm = true;
    for (const uint16_t uuid : s.classes)
      if (uuid == kFastPairUuid)
        out.fast_pair = true;
  }

  out.sdp = !services.empty();
  // SDP itself rides on L2CAP, so a successful SDP query already proves the
  // L2CAP surface is up even when the peer ignores echo requests (many phones
  // do).
  out.l2cap = echo.received > 0 || out.sdp;
  out.reachable = out.sdp || out.l2cap;
  out.vendor = oui::vendor_for(bdaddr);
  out.platforms = infer_platforms(services, out.vendor);

  for (const auto &a : database) {
    // A BLE-only advisory cannot be indicated by a BR/EDR fingerprint; saying
    // otherwise would report SweynTooth on every phone that answers SDP.
    if (a.match == "ble") {
      ++out.ble_only;
      continue;
    }
    if (!advisory_matches(a, out.sdp, out.l2cap, out.rfcomm, out.fast_pair,
                          out.vendor))
      continue;
    if (!platform_matches(a, out.platforms)) {
      out.excluded.push_back(&a);
      continue;
    }
    out.plausible.push_back(&a);
    if (a.severity == "critical" || a.severity == "high")
      ++out.high;
    else if (a.severity == "medium")
      ++out.medium;
    else
      ++out.low;
  }
  return out;
}

} // namespace blueboy
