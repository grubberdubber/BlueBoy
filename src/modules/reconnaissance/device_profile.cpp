#include "core/bt.h"
#include "core/module.h"
#include "core/oui.h"

#include <iomanip>
#include <sstream>

namespace {
using namespace blueboy;

std::string version_text(uint16_t version) {
  // Profile versions are encoded as major.minor: 0x0106 => 1.6.
  std::ostringstream os;
  os << (version >> 8) << "." << (version & 0xff);
  return os.str();
}

std::string hex16(uint16_t value) {
  std::ostringstream os;
  os << "0x" << std::hex << std::setw(4) << std::setfill('0') << value;
  return os.str();
}

class DeviceProfile : public Module {
public:
  std::string name() const override { return "device_profile"; }
  std::string category() const override { return "reconnaissance"; }
  std::string description() const override {
    return "Read-only hardware fingerprint: PnP IDs, profile versions, LMP";
  }
  std::string cve() const override { return "-"; }
  std::string requirements() const override {
    return "root or CAP_NET_RAW (the LMP read also needs CAP_NET_ADMIN)";
  }
  /// SDP needs no privilege, but the LMP/HCI version read opens a temporary ACL
  /// link, so the framework has to elevate before this module runs.
  bool needs_raw_hci() const override { return true; }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    std::string err;
    const auto services = bt::sdp_services(ctx.target, err);
    if (services.empty()) {
      r.summary = "No SDP records could be read from " + ctx.target;
      r.conclude(Verdict::Inconclusive,
                 "fingerprint unavailable: the peer did not answer SDP");
      if (!err.empty())
        r.add(err);
      r.advise("Fingerprinting needs the peer to answer SDP; a non-discoverable "
               "device may still be reachable but will not describe itself");
      return r;
    }

    const std::string vendor = oui::vendor_for(ctx.target);
    if (!vendor.empty())
      r.add("OUI vendor (the radio module, not the retail product): " + vendor);
    r.add("SDP records: " + std::to_string(services.size()));

    bool pnp_seen = false;
    int profiles = 0;
    for (const auto &s : services) {
      if (s.has_pnp) {
        pnp_seen = true;
        std::ostringstream pnp;
        pnp << "PnP Device ID: vendor id " << hex16(s.pnp_vendor_id) << " (source "
            << (s.pnp_vendor_id_source == 2 ? "USB-IF" : "Bluetooth SIG")
            << "), product " << hex16(s.pnp_product_id) << ", version "
            << version_text(s.pnp_version);
        r.add(pnp.str());
      }

      for (const auto &pv : s.profile_versions) {
        ++profiles;
        r.add("Profile " + bt::profile_name(pv.uuid) + " v" +
              version_text(pv.version) + "  (" + s.name + ")");
      }
    }

    if (!pnp_seen)
      r.add("No PnP Device ID record: the peer does not publish vendor/model "
            "identifiers over SDP");
    if (profiles == 0)
      r.add("No profile descriptor list: profile versions are not advertised");

    std::string lmp_err;
    const std::string lmp = bt::remote_version(ctx.iface, ctx.target, &lmp_err);
    if (!lmp.empty())
      r.add("Remote LMP: " + lmp + "  (temporary ACL link, no pairing)");
    else
      r.add("Remote LMP: unavailable" +
            (lmp_err.empty() ? std::string() : " - " + lmp_err));

    r.success = true;
    std::ostringstream summary;
    summary << "Fingerprint collected: " << (pnp_seen ? "PnP present" : "no PnP")
            << ", " << profiles << " profile version(s), "
            << (lmp.empty() ? "LMP unknown" : "LMP read");
    r.summary = summary.str();
    r.conclude(Verdict::NotApplicable,
               "fingerprint only: no CVE or weakness is tested");

    r.add("Every value here is self-declared by the peer: a vendor can ship a "
          "stale or generic PnP record");
    r.advise("Use the PnP and profile versions to identify the stack generation, "
             "then confirm the actual build with the device owner");
    r.advise("Bluetooth exposes no operating-system version, battery level, "
             "network or bonded-peer list; do not report those as obtainable");
    r.advise("Keep the PnP record minimal on hardened devices: vendor and model "
             "identifiers help an attacker pick a matching exploit");
    return r;
  }
};

REGISTER_MODULE(DeviceProfile);
} // namespace
