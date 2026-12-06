#include "core/bt.h"
#include "core/module.h"

#include <algorithm>
#include <sstream>
#include <vector>

namespace {
using namespace blueboy;

std::string classes_summary(const std::vector<uint16_t> &classes) {
  if (classes.empty())
    return {};
  std::ostringstream os;
  for (std::size_t i = 0; i < classes.size(); ++i) {
    if (i)
      os << ", ";
    os << bt::profile_name(classes[i]);
  }
  return os.str();
}

class SdpEnum : public Module {
public:
  std::string name() const override { return "sdp_enum"; }
  std::string category() const override { return "reconnaissance"; }
  std::string description() const override {
    return "Enumerate SDP records and the service classes they advertise";
  }
  std::string requirements() const override { return "root or CAP_NET_RAW"; }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    std::string err;
    const auto services = bt::sdp_services(ctx.target, err);

    if (services.empty()) {
      r.summary = "No SDP records could be read from " + ctx.target;
      r.conclude(Verdict::Inconclusive,
                 "SDP browsing failed, so nothing can be said about exposure");
      if (!err.empty())
        r.add(err);
      r.advise("A peer that refuses SDP browsing is usually configured "
               "non-discoverable; that is a good default, not a finding");
      return r;
    }

    r.success = true;
    r.summary = "Enumerated " + std::to_string(services.size()) +
                " SDP record(s) on " + ctx.target;
    r.conclude(Verdict::NotApplicable,
               "enumeration only: this module does not rate exposure");

    std::string hidden;
    int hidden_count = 0;
    for (const auto &s : services) {
      std::ostringstream os;
      os << "handle 0x" << std::hex << s.handle << std::dec << "  " << s.name;
      const auto classes = classes_summary(s.classes);
      if (!classes.empty())
        os << "  [" << classes << "]";
      if (!s.transport.empty())
        os << "  via " << s.transport;
      if (!s.profile_versions.empty()) {
        os << "  | ver ";
        for (std::size_t i = 0; i < s.profile_versions.size(); ++i) {
          const auto &pv = s.profile_versions[i];
          // The version is major.minor in the two bytes of a uint16
          // (0x0108 = 1.8), not a decimal number.
          os << (i ? ", " : "") << bt::profile_name(pv.uuid) << " "
             << ((pv.version >> 8) & 0xff) << "." << (pv.version & 0xff);
        }
      }
      if (!s.provider.empty())
        os << "  | provider: " << s.provider;
      if (!s.description.empty() && s.description != s.name)
        os << "  | desc: " << s.description;
      r.add(os.str());

      if (!s.public_browse) {
        ++hidden_count;
        std::ostringstream h;
        h << "0x" << std::hex << s.handle << std::dec << " (" << s.name << ")";
        hidden += (hidden.empty() ? "" : ", ") + h.str();
      }
    }

    int rfcomm_records = 0, l2cap_records = 0, versioned = 0;
    std::vector<std::string> channels, psms;
    for (const auto &s : services) {
      if (s.rfcomm_channel > 0) {
        ++rfcomm_records;
        const std::string ch = std::to_string(s.rfcomm_channel);
        if (std::find(channels.begin(), channels.end(), ch) == channels.end())
          channels.push_back(ch);
      }
      if (s.l2cap_psm > 0) {
        ++l2cap_records;
        std::ostringstream psm;
        psm << "0x" << std::hex << s.l2cap_psm;
        if (std::find(psms.begin(), psms.end(), psm.str()) == psms.end())
          psms.push_back(psm.str());
      }
      if (!s.profile_versions.empty())
        ++versioned;
    }

    std::ostringstream transports;
    transports << "Transport split: " << rfcomm_records << " RFCOMM, "
               << l2cap_records << " L2CAP";
    r.add(transports.str());

    auto join = [](const std::vector<std::string> &v) {
      std::string out;
      for (const auto &item : v)
        out += (out.empty() ? "" : ", ") + item;
      return out.empty() ? std::string("(none)") : out;
    };
    r.add("RFCOMM channels advertised: " + join(channels));
    r.add("L2CAP PSMs advertised: " + join(psms));
    r.add(std::to_string(versioned) +
          " record(s) publish a profile descriptor list (version discovery)");

    if (hidden_count == 0)
      r.add("Browse group: every record joins the Public Browse Group "
            "(0x1002), so a plain browse lists the whole database");
    else
      r.add("Browse group: " + std::to_string(hidden_count) +
            " record(s) outside the Public Browse Group: " + hidden);

    if (hidden_count > 0)
      r.advise("Records outside 0x1002 are hidden from a plain browse but still "
               "readable by handle: inventory them like any other service");
    r.advise("Publish only the service records the device actually needs; "
             "every record is remotely enumerable");
    r.advise("Re-check the class list against the current Bluetooth assigned "
             "numbers if a service name looks unexpected");
    return r;
  }
};

REGISTER_MODULE(SdpEnum);
} // namespace
