#include "core/bt.h"
#include "core/config.h"
#include "core/module.h"
#include "hci_probe.h"

#include <sstream>

namespace {
using namespace blueboy;

/// Rapid connect/disconnect churn. This stresses the peer's link manager and
/// connection state machine without sending malformed LMP PDUs: it measures
/// resilience, it does not reproduce the published BrakTooth crash frames.
class Braktooth : public Module {
public:
  std::string name() const override { return "braktooth"; }
  std::string category() const override { return "offensive"; }
  std::string description() const override {
    return "Connection churn stress (BrakTooth-class resilience check)";
  }
  std::string cve() const override { return "CVE-2021-28139 family (context)"; }
  std::string requirements() const override {
    return "root or CAP_NET_RAW, lab authorisation";
  }
  bool offensive() const override { return true; }
  std::string impact() const override {
    return "Up to 200 connect/disconnect cycles. Tests whether the peer's link "
           "manager leaks state or refuses later connections.";
  }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;
    const int psm = ctx.config->get_int("dos", "churn_psm", 0x0001);
    const int cycles = ctx.config->get_int("dos", "cycles", 40);

    // Baseline: does the peer answer SDP before the churn? Without it, a
    // failed post-check says nothing.
    const bool answers_before = offensive::answers_sdp(ctx.target);

    const int ok = bt::l2cap_connect_cycles(ctx.target,
                                            static_cast<uint16_t>(psm), cycles);

    const bool answers_after = offensive::still_alive(ctx.target);

    std::ostringstream summary;
    summary << "Completed " << ok << "/" << cycles << " connect/disconnect cycle(s)";
    r.summary = summary.str();
    r.success = ok > 0;

    r.add("Each cycle opens PSM 0x" + [&] {
      std::ostringstream s;
      s << std::hex << psm;
      return s.str();
    }() + ", closes it, then pauses 10 ms");
    r.add("No malformed LMP PDU is generated: this is churn, not a BrakTooth "
          "crash reproduction");
    r.add("Cap: 200 cycles (enforced in bt.cpp)");

    r.add(std::string("SDP before churn: ") +
          (answers_before ? "answered" : "no answer"));
    r.add(std::string("SDP after churn: ") +
          (answers_after ? "answered" : "no answer"));

    // Refusing links during churn is ordinary link-manager back-pressure on a
    // busy phone; only losing the service afterwards is evidence of impact.
    if (ok == 0)
      r.conclude(Verdict::Inconclusive,
                 "no connection succeeded, so nothing was stressed");
    else if (answers_before && !answers_after)
      r.conclude(Verdict::Vulnerable,
                 "the peer stopped answering SDP after " + std::to_string(ok) +
                     " of " + std::to_string(cycles) +
                     " cycles: the service became unavailable");
    else if (ok < cycles)
      r.conclude(Verdict::Inconclusive,
                 "peer refused " + std::to_string(cycles - ok) + " of " +
                     std::to_string(cycles) + " cycles but still answers SDP: "
                     "back-pressure, not a crash");
    else
      r.conclude(Verdict::NotVulnerable,
                 "peer accepted all " + std::to_string(cycles) +
                     " cycles and still answers SDP");

    if (ok == 0)
      r.advise("The PSM is closed or the peer is out of range; churn needs at "
               "least one successful connection to be meaningful");
    if (ok > 0 && ok < cycles)
      r.add("The peer started refusing connections after " + std::to_string(ok) +
            " cycle(s)");
    r.advise("A device that stops accepting connections during churn should be "
             "reported against its link manager firmware version");
    r.advise("Reproducing the published crash frames needs a modified "
             "controller; this module deliberately does not do that");
    return r;
  }
};

REGISTER_MODULE(Braktooth);
} // namespace
