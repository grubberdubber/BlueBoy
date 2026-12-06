#include "core/bt.h"
#include "core/module.h"

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <vector>

namespace {
using namespace blueboy;

// Fixed, deliberately small probe budget. These values are compile-time
// constants on purpose: the tool must never be able to become a flood tool.
constexpr int kProbePayload = 48; // bytes
constexpr int kProbeCount = 5;    // total echo requests
constexpr int kProbeTimeoutMs = 1500;

std::string quality(double avg_ms, int loss) {
  if (loss > 0)
    return "degraded (packet loss)";
  if (avg_ms < 30.0)
    return "excellent";
  if (avg_ms < 80.0)
    return "good";
  if (avg_ms < 200.0)
    return "elevated";
  return "poor";
}

class L2capAudit : public Module {
public:
  std::string name() const override { return "l2cap_audit"; }
  std::string category() const override { return "assessment"; }
  std::string description() const override {
    return "Bounded L2CAP echo test: reachability, RTT and packet loss";
  }
  std::string requirements() const override { return "root or CAP_NET_RAW"; }
  bool needs_raw_hci() const override { return true; }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    const bt::PingStats st =
        bt::l2ping(ctx.target, kProbePayload, kProbeCount, kProbeTimeoutMs);

    if (st.sent == 0) {
      // No raw HCI socket: an echo probe needs CAP_NET_RAW, but a plain L2CAP
      // client can still open the SDP channel and time the setup. That is a
      // connect RTT, not an echo RTT, and the report says so.
      std::vector<double> samples;
      std::string why = st.error;
      for (int i = 0; i < kProbeCount; ++i) {
        const bt::ProbeOutcome res = bt::l2cap_probe(ctx.target, 0x0001, 3000);
        if (!res.open) {
          why = res.error;
          break;
        }
        samples.push_back(res.connect_ms);
      }

      if (!samples.empty()) {
        double sum = 0.0;
        for (double s : samples)
          sum += s;
        const double avg = sum / static_cast<double>(samples.size());
        const double mn = *std::min_element(samples.begin(), samples.end());
        const double mx = *std::max_element(samples.begin(), samples.end());

        r.success = true;
        std::ostringstream summary;
        summary << "L2CAP connect RTT: " << samples.size()
                << " channel(s) to PSM 0x0001, avg " << std::fixed
                << std::setprecision(1) << avg << " ms (echo unavailable)";
        r.summary = summary.str();

        r.add("Echo probe needs CAP_NET_RAW, which this process does not hold" +
              (st.error.empty() ? std::string() : " (" + st.error + ")"));
        r.add("Fallback: time to open the SDP L2CAP channel " +
              std::to_string(samples.size()) + " time(s), same radio, no echo");
        std::ostringstream rtt;
        rtt << "Connect RTT min/avg/max = " << std::fixed
            << std::setprecision(1) << mn << " / " << avg << " / " << mx
            << " ms";
        r.add(rtt.str());
        std::ostringstream jitter;
        jitter << "Jitter (max-min) = " << std::fixed << std::setprecision(1)
               << (mx - mn) << " ms across " << samples.size() << " sample(s)";
        r.add(jitter.str());
        r.add("Link quality = " + quality(avg, 0) +
              " (connect setup includes page + ACL establishment)");

        r.conclude(Verdict::NotApplicable,
                   "connect latency baseline measured without raw HCI; not a "
                   "vulnerability test");
        r.advise("Grant cap_net_raw for the full echo path (payload size, "
                 "loss and payload-related jitter)");
        r.advise("Compare this connect RTT across runs: a rising trend points at "
                 "interference, distance or a busy peer");
        return r;
      }

      // The fallback probe did leave the host: do not blame permissions when
      // the channel simply did not open.
      r.summary = "L2CAP channel did not open on " + ctx.target;
      r.conclude(Verdict::Inconclusive,
                 "the SDP channel did not open, so latency is unmeasured: " +
                     (why.empty() ? std::string("no detail") : why));
      if (!why.empty())
        r.add("Connect reason: " + why);
      r.advise("Check that the peer is powered and in range; the echo path was "
               "never reached");
      return r;
    }

    const int loss = st.sent - st.received;
    const double loss_pct = 100.0 * loss / st.sent;

    r.success = st.received > 0;
    std::ostringstream summary;
    summary << "L2CAP echo: " << st.received << "/" << st.sent
            << " replies, avg RTT " << std::fixed << std::setprecision(1)
            << st.avg_ms << " ms";
    r.summary = summary.str();

    r.add("Probe budget: " + std::to_string(kProbeCount) + " x " +
          std::to_string(kProbePayload) + " B echo requests (bounded by design)");
    std::ostringstream rtt;
    rtt << "RTT min/avg/max = " << std::fixed << std::setprecision(1)
        << st.min_ms << " / " << st.avg_ms << " / " << st.max_ms << " ms";
    r.add(rtt.str());
    std::ostringstream loss_line;
    loss_line << "Loss = " << std::fixed << std::setprecision(1) << loss_pct
              << "% (" << loss << " probe(s) unanswered)";
    r.add(loss_line.str());
    std::ostringstream jitter;
    jitter << "Jitter (max-min) = " << std::fixed << std::setprecision(1)
           << (st.max_ms - st.min_ms) << " ms across " << st.received
           << " reply(ies)";
    r.add(jitter.str());
    r.add("Payload 48 B per echo; band 2.4 GHz ISM shared with Wi-Fi/BLE");
    r.add("Link quality = " + quality(st.avg_ms, loss));

    if (st.received == 0)
      r.conclude(Verdict::Inconclusive,
                 "peer ignored every echo; reachability unconfirmed");
    else
      r.conclude(Verdict::NotApplicable,
                 "latency and loss baseline, not a vulnerability test");

    if (st.received == 0) {
      r.advise("Unanswered echo usually means the peer is out of range, "
               "classic-Bluetooth disabled, or blocking L2CAP echo");
    } else if (loss > 0) {
      r.advise("Investigate packet loss in the 2.4 GHz band (Wi-Fi "
               "interference, distance, low-power mode)");
    } else {
      r.advise("Latency alone is not a vulnerability; record it as a baseline "
               "so future assessments can detect regressions");
    }
    r.advise("Availability stress lives in the separate bluesmack module and "
             "requires --lab; it is not part of this read-only probe");
    return r;
  }
};

REGISTER_MODULE(L2capAudit);
} // namespace
