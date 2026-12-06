#include "core/bt.h"
#include "core/config.h"
#include "core/module.h"

#include <algorithm>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace {
using namespace blueboy;

constexpr int kMaxChannel = 30;

std::string join_channels(const std::vector<int> &channels) {
  std::string out;
  for (int ch : channels)
    out += (out.empty() ? "" : ", ") + std::to_string(ch);
  return out;
}

class RfcommScan : public Module {
public:
  std::string name() const override { return "rfcomm_scan"; }
  std::string category() const override { return "reconnaissance"; }
  std::string description() const override {
    return "Probe RFCOMM channels 1-30 for serial services, including ones SDP "
           "does not advertise";
  }
  std::string requirements() const override {
    return "none (RFCOMM client sockets; the adapter must be powered)";
  }
  bool needs_raw_hci() const override { return false; }

  std::vector<std::string> option_help() const override {
    return {"-O first=<1-30>   first RFCOMM channel to probe (default 1)",
            "-O last=<1-30>    last RFCOMM channel to probe (default 30)",
            "-O timeout=<ms>   connect timeout per channel (default 600)"};
  }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    const int first = std::max(
        1, std::min(kMaxChannel,
                    ctx.opt_int("first",
                                ctx.config->get_int("rfcomm", "first", 1))));
    const int last = std::max(
        1, std::min(kMaxChannel,
                    ctx.opt_int("last",
                                ctx.config->get_int("rfcomm", "last", 30))));
    const int timeout =
        ctx.opt_int("timeout", ctx.config->get_int("rfcomm", "timeout_ms", 600));

    if (first > last) {
      r.summary = "Invalid channel range " + std::to_string(first) + ".." +
                  std::to_string(last);
      r.conclude(Verdict::Inconclusive, "nothing was probed: invalid range");
      r.advise("Pass -O first=<n> -O last=<n> with 1 <= first <= last <= 30");
      return r;
    }

    // SDP first, but only to know which channels are *advertised*. A channel
    // that answers while SDP lists none is the interesting case; a failed SDP
    // read is not a reason to skip the probe.
    std::string sdp_err;
    const auto services = bt::sdp_services(ctx.target, sdp_err);
    std::vector<int> advertised;
    for (const auto &s : services)
      if (s.rfcomm_channel > 0)
        advertised.push_back(s.rfcomm_channel);
    std::sort(advertised.begin(), advertised.end());
    advertised.erase(std::unique(advertised.begin(), advertised.end()),
                     advertised.end());

    std::vector<int> open;
    std::string first_error;
    int refused = 0;
    for (int ch = first; ch <= last; ++ch) {
      int sock = -1;
      std::string err;
      if (bt::rfcomm_connect(ctx.target, ch, timeout, sock, &err)) {
        open.push_back(ch);
        ::close(sock);
        r.add("channel " + std::to_string(ch) + ": accepted a connection");
      } else {
        if (first_error.empty())
          first_error = err;
        // Only an explicit refusal proves the peer's stack answered. Timeouts,
        // host-down and permission errors are all compatible with a peer that
        // was never reached.
        if (err.find("refused") != std::string::npos)
          ++refused;
      }
    }

    const int probed = last - first + 1;
    r.success = true;

    // Without a single refusal the peer's RFCOMM stack never proved it was
    // there, so "no channel is open" would be the wrong conclusion.
    const bool local_failure = open.empty() && refused == 0;

    if (local_failure) {
      r.summary = "No RFCOMM channel answered on " + ctx.target;
      r.conclude(Verdict::Inconclusive,
                 "no probe got an answer (" + first_error +
                     "); the peer was never reached, so no channel can be "
                     "called closed");
      r.advise("Power the adapter and confirm it is UP (hciconfig hciX up), "
               "then re-run; do not report this as a closed port");
      if (!sdp_err.empty())
        r.add("SDP also failed: " + sdp_err);
      return r;
    }

    std::vector<int> hidden;
    for (int ch : open)
      if (std::find(advertised.begin(), advertised.end(), ch) ==
          advertised.end())
        hidden.push_back(ch);

    std::ostringstream summary;
    summary << open.size() << " of " << probed << " RFCOMM channel(s) open";
    if (!hidden.empty())
      summary << ", " << hidden.size() << " not advertised in SDP";
    r.summary = summary.str();

    r.add("Channels probed: " + std::to_string(first) + ".." +
          std::to_string(last) + " (" + std::to_string(probed) + ")");
    r.add("Open: " + (open.empty() ? std::string("none") : join_channels(open)));
    r.add("Advertised in SDP: " +
          (advertised.empty() ? std::string("none") : join_channels(advertised)));
    if (!hidden.empty())
      r.add("Open but unadvertised: " + join_channels(hidden));
    r.add("Channels were opened and closed without sending a byte; no service "
          "was exercised");

    if (!sdp_err.empty())
      r.add("SDP unavailable (" + sdp_err +
            "): the advertised/open comparison is incomplete");

    if (open.empty()) {
      r.conclude(Verdict::NotVulnerable,
                 "no RFCOMM channel accepted a connection in the probed range");
    } else if (!hidden.empty()) {
      // Reachability is real, identity is not: nothing was sent, so this is
      // surface, not a confirmed flaw.
      r.conclude(Verdict::Inconclusive,
                 join_channels(hidden) +
                     " open RFCOMM channel(s) are not advertised in SDP; the "
                     "service behind them was not identified or authenticated");
    } else {
      r.conclude(Verdict::NotVulnerable,
                 "every open channel is one SDP already advertises; no hidden "
                 "serial service");
    }

    if (!open.empty())
      r.advise("Disable serial/SPP channels that are not operationally "
               "required and require authentication on the rest");
    if (!hidden.empty())
      r.advise("An unadvertised but reachable channel is often a vendor debug "
               "or test service: identify it from the firmware notes and close "
               "it in production builds");
    r.advise("Repeat after a reboot: a channel that is open only right after "
             "power-on is usually a bring-up service that should not ship");

    for (int ch : hidden)
      r.add("Note: channel " + std::to_string(ch) +
            " answers without an SDP record (vendor/debug service candidate)");
    return r;
  }
};

REGISTER_MODULE(RfcommScan);
} // namespace
