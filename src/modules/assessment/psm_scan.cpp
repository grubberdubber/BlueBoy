#include "core/bt.h"
#include "core/config.h"
#include "core/module.h"

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace {
using namespace blueboy;

// Bounded on purpose: the classic dynamic PSM range is 1..31 and only odd
// values are used by profiles, so 16 probes cover it.
constexpr int kMinPsm = 1;
constexpr int kMaxPsm = 31;
constexpr int kMaxProbes = 16;

std::string psm_name(int psm) {
  switch (psm) {
  case 0x0001:
    return "SDP";
  case 0x0003:
    return "RFCOMM";
  case 0x0005:
    return "TCS-BIN";
  case 0x0007:
    return "TCS-BIN-CORDLESS";
  case 0x0009:
    return "BNEP";
  case 0x000b:
    return "HID_Control";
  case 0x000d:
    return "HID_Interrupt";
  case 0x000f:
    return "UPnP";
  case 0x0011:
    return "AVCTP";
  case 0x0013:
    return "AVDTP";
  case 0x0015:
    return "AVCTP_Browsing";
  case 0x0017:
    return "AVDTP_Browsing";
  case 0x0019:
    return "UDI_C-Plane";
  case 0x001b:
    return "ATT";
  case 0x001d:
    return "3DSP";
  case 0x001f:
    return "IPSP";
  default:
    return "unknown";
  }
}

class PsmScan : public Module {
public:
  std::string name() const override { return "psm_scan"; }
  std::string category() const override { return "assessment"; }
  std::string description() const override {
    return "Bounded L2CAP PSM discovery on the classic dynamic range";
  }
  std::string cve() const override { return "CWE-1327"; }
  std::string requirements() const override {
    return "none: L2CAP client socket (no CAP_NET_RAW needed)";
  }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    int first = ctx.config->get_int("l2cap", "first_psm", kMinPsm);
    int last = ctx.config->get_int("l2cap", "last_psm", kMaxPsm);
    const int timeout = ctx.config->get_int("l2cap", "timeout_ms", 400);

    if (first < kMinPsm)
      first = kMinPsm;
    if (last > kMaxPsm)
      last = kMaxPsm;
    if (last < first) {
      r.summary = "Empty PSM range: first_psm is above last_psm";
      r.advise("Set [l2cap] first_psm <= last_psm inside 1..31");
      return r;
    }

    // Warm the link on SDP before probing anything: the first connect pays for
    // paging and ACL setup (often over a second), so a per-PSM budget of a few
    // hundred milliseconds would report a reachable peer as filtered.
    const bt::ProbeOutcome warm = bt::l2cap_probe(ctx.target, 0x0001, 3000);
    if (!warm.open) {
      r.summary = "Could not open the SDP channel on " + ctx.target;
      r.add("Link setup failed: " + warm.error);
      r.conclude(Verdict::Inconclusive,
                 "the peer's L2CAP layer never answered the first channel: " +
                     warm.error);
      r.add("No PSM was probed beyond this point, so the range is untested");
      r.advise("Confirm the peer is powered and in range; a link that will not "
               "open SDP cannot be probed for dynamic PSMs");
      return r;
    }
    r.add("SDP channel opened in " + [&warm] {
      std::ostringstream s;
      s << std::fixed << std::setprecision(1) << warm.connect_ms;
      return s.str();
    }() + " ms (link warm, subsequent probes reuse the ACL)");

    struct OpenPsm {
      int psm;
      std::string label;
      double connect_ms;
    };

    const int budget = timeout < 800 ? 800 : timeout;
    std::vector<OpenPsm> open;
    std::string last_error;
    int probes = 0;
    for (int psm = first | 1; psm <= last && probes < kMaxProbes; psm += 2) {
      ++probes;
      const bt::ProbeOutcome res = bt::l2cap_probe(ctx.target, psm, budget);
      if (res.open)
        open.push_back({psm, psm_name(psm), res.connect_ms});
      else if (!res.error.empty())
        last_error = res.error; // the most recent cause is the useful one
    }

    r.add("Probed " + std::to_string(probes) + " PSM(s) in " +
          std::to_string(first) + ".." + std::to_string(last) +
          " with a " + std::to_string(budget) + " ms timeout");

    if (open.empty()) {
      r.summary = "No L2CAP PSM accepted a connection on " + ctx.target;
      if (!last_error.empty())
        r.add("Last probe: " + last_error);

      // Keep the local cause separate from the peer's behaviour: a kernel
      // refusal is not a hardened target.
      if (last_error.find("Operation not permitted") != std::string::npos ||
          last_error.find("Permission denied") != std::string::npos) {
        r.conclude(Verdict::Inconclusive,
                   "the kernel refused the probe locally: " + last_error);
        r.advise("Grant cap_net_raw if the local policy blocks L2CAP sockets");
        return r;
      }
      if (last_error.find("timed out") != std::string::npos) {
        r.conclude(Verdict::Inconclusive,
                   "every probe timed out: the peer is out of range or filters "
                   "dynamic PSMs");
      } else {
        r.conclude(Verdict::Inconclusive,
                   "no PSM answered: peer-side filtering or range");
      }
      r.advise("An empty result on a reachable peer means every dynamic PSM is "
               "closed or filtered; confirm with a known-open PSM first");
      return r;
    }

    double fastest = open.front().connect_ms;
    double slowest = open.front().connect_ms;
    for (const auto &o : open) {
      fastest = std::min(fastest, o.connect_ms);
      slowest = std::max(slowest, o.connect_ms);
    }

    // Cross-check against SDP: a PSM that a record advertises is documented
    // attack surface, while a PSM that answers without any record is a hidden
    // service. Without this split every Android phone (which openly advertises
    // ATT on 0x1f) looked like it ran something undeclared.
    std::string sdp_err;
    const auto services = bt::sdp_services(ctx.target, sdp_err);
    std::vector<int> advertised;
    for (const auto &s : services)
      if (s.l2cap_psm > 0)
        advertised.push_back(s.l2cap_psm);
    const bool sdp_known = !services.empty();

    std::ostringstream summary;
    int undeclared = 0;
    summary << open.size() << " PSM(s) accepted a connection:";
    for (const auto &o : open) {
      const bool documented =
          o.psm == 0x0001 || o.psm == 0x0003 ||
          std::find(advertised.begin(), advertised.end(), o.psm) !=
              advertised.end();
      if (!documented && sdp_known)
        ++undeclared;

      std::ostringstream line;
      line << "PSM 0x" << std::hex << o.psm << std::dec << "  " << o.label
           << "  opened in " << std::fixed << std::setprecision(1)
           << o.connect_ms << " ms  ";
      if (!sdp_known)
        line << "[SDP unreadable: advertised or hidden unknown]";
      else
        line << (documented ? "[advertised in SDP]" : "[NOT in any SDP record]");
      r.add(line.str());
      summary << " 0x" << std::hex << o.psm << std::dec << " (" << o.label
              << ")";
    }
    // A PSM that no record mentions is the only real finding here.
    if (!sdp_known)
      r.add("SDP browsing failed (" +
            (sdp_err.empty() ? std::string("no detail") : sdp_err) +
            "): documented and hidden PSMs cannot be told apart");

    std::ostringstream timing;
    timing << "Connect time: min " << std::fixed << std::setprecision(1)
           << fastest << " ms, max " << slowest << " ms across " << open.size()
           << " channel(s)";
    r.add(timing.str());
    r.success = true;
    r.summary = summary.str();

    if (!sdp_known)
      r.conclude(Verdict::Inconclusive,
                 "channels opened, but SDP was unreadable: hidden PSMs cannot be "
                 "ruled out");
    else if (undeclared == 0)
      r.conclude(Verdict::NotVulnerable,
                 "every open PSM is either profile-defined or advertised in "
                 "SDP; no hidden service answered");
    else
      r.conclude(Verdict::Inconclusive,
                 std::to_string(undeclared) +
                     " PSM(s) accepted a connection without any SDP record: "
                     "identify the owning service before rating");

    r.add("SDP-advertised PSMs are documented surface; a PSM that answers "
          "without a record is the one worth investigating");
    r.advise("Close L2CAP PSMs no profile needs; an exposed dynamic PSM widens "
             "the parser surface reachable without pairing");
    if (undeclared > 0)
      r.advise("A PSM accepting connections with no SDP entry is usually a "
               "hidden service: capture the first bytes it sends to identify it");
    r.advise("Keep the probe budget small during production windows: each probe "
             "opens and closes one channel");
    return r;
  }
};

REGISTER_MODULE(PsmScan);
} // namespace
