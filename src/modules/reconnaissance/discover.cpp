#include "core/bt.h"
#include "core/config.h"
#include "core/module.h"
#include "core/oui.h"

namespace {
using namespace blueboy;

class Discover : public Module {
public:
  std::string name() const override { return "discover"; }
  std::string category() const override { return "reconnaissance"; }
  std::string description() const override {
    return "BR/EDR inquiry with friendly-name resolution (bounded, passive)";
  }
  std::string requirements() const override { return "root or CAP_NET_RAW"; }
  bool needs_target() const override { return false; }
  bool needs_raw_hci() const override { return true; }
  bool scans_radio() const override { return true; }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    bt::InquiryOptions opt;
    opt.seconds = ctx.config->get_int("scan", "inquiry_seconds", 10);
    opt.max_devices = ctx.config->get_int("scan", "max_devices", 64);

    std::string err;
    const auto devices = bt::inquiry(ctx.iface, opt, err);

    if (devices.empty()) {
      const bool local =
          err.find("local cause") != std::string::npos ||
          err.find("CAP_NET_RAW") != std::string::npos ||
          err.find("not permitted") != std::string::npos;
      r.summary = "Inquiry on " + ctx.iface + " returned no devices";
      r.conclude(
          Verdict::Inconclusive,
          local ? "the inquiry never left this host (" + err +
                      "); the device set and range were not measured"
                : "no device answered the inquiry; range and adapter state "
                  "unconfirmed");
      if (!err.empty())
        r.add(err);
      if (local)
        r.advise("Grant CAP_NET_RAW (sudo, or setcap cap_net_raw+ep) and "
                 "power the adapter on, then re-run: this result says nothing "
                 "about the devices in the cage");
      r.advise("Confirm the adapter is powered (bluetoothctl power on) and "
               "that the area is in scope");
      return r;
    }

    r.success = true;
    r.summary = "Discovered " + std::to_string(devices.size()) +
                " BR/EDR device(s) on " + ctx.iface;
    r.conclude(Verdict::NotApplicable,
               "inventory only: no vulnerability test is performed");
    for (const auto &d : devices) {
      const std::string vendor = blueboy::oui::vendor_for(d.address);
      r.add(d.address + (d.name.empty() ? "  (no friendly name)" : "  " + d.name) +
            (vendor.empty() ? "" : "  [" + vendor + "]"));
    }

    r.advise("Keep the adapter powered off outside audit windows: "
             "discoverable BR/EDR devices are visible to anyone in range");
    r.advise("Inventory the discovered addresses against the approved asset "
             "list before any follow-up assessment");
    return r;
  }
};

REGISTER_MODULE(Discover);
} // namespace
