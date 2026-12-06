#include "core/bt.h"
#include "core/config.h"
#include "core/lab.h"
#include "core/module.h"
#include "core/oui.h"
#include "core/roe.h"

#include <algorithm>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {
using namespace blueboy;

/// Faraday-cage isolation check. It is deliberately passive: an inquiry and an
/// LE listen, then a comparison against the fixtures the engagement letter
/// lists. If a television, a router or a neighbour's speaker answers, the cage
/// is leaking and no offensive module may run in it.
class RfContainment : public Module {
public:
  std::string name() const override { return "rf_containment"; }
  std::string category() const override { return "hardening"; }
  std::string description() const override {
    return "Faraday-cage isolation check: every visible radio must be an "
           "allowlisted lab fixture";
  }
  std::string requirements() const override { return "root or CAP_NET_RAW"; }
  bool needs_target() const override { return false; }
  bool needs_raw_hci() const override { return true; }
  bool scans_radio() const override { return true; }

  std::vector<std::string> option_help() const override {
    return {"-O allowlist=<path>  fixtures inside the cage (default: "
            "[scope] allowlist_file)",
            "-O seconds=<1-30>    listening window per scan (default: scan "
            "section)"};
  }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    const std::string allow_path = ctx.config->resolve_asset_path(
        ctx.opt("allowlist",
                ctx.config->get("scope", "allowlist_file",
                                "config/scope.conf")));
    Scope allow;
    std::string allow_err;
    if (!allow.load_file(allow_path, allow_err) || allow.empty()) {
      r.summary = "No lab fixture list to compare against";
      r.conclude(Verdict::Inconclusive,
                 "without the expected fixtures, a scan cannot prove that the "
                 "cage is closed");
      if (!allow_err.empty())
        r.add(allow_err);
      r.advise("List the devices that are physically inside the cage in " +
               allow_path + " (one BD_ADDR per line), then re-run");
      return r;
    }

    const int seconds =
        ctx.opt_int("seconds",
                    ctx.config->get_int("scan", "inquiry_seconds", 10));

    bt::InquiryOptions io;
    io.seconds = seconds;
    io.max_devices = ctx.config->get_int("scan", "max_devices", 64);
    std::string br_err;
    const auto br = bt::inquiry(ctx.iface, io, br_err);

    bt::LeScanOptions lo;
    lo.seconds = seconds;
    lo.max_devices = io.max_devices;
    std::string le_err;
    const auto le = bt::le_scan(ctx.iface, lo, le_err);

    // A scan that never left the host says nothing about the cage, but an
    // empty scan is a measurement: "no device answered" is not "the radio was
    // never used". Only the errno-style causes count as a local failure.
    const auto local_failure = [](const std::string &e) {
      return e.find("local cause") != std::string::npos ||
             e.find("CAP_NET_RAW") != std::string::npos ||
             e.find("CAP_NET_ADMIN") != std::string::npos ||
             e.find("not permitted") != std::string::npos ||
             e.find("adapter not found") != std::string::npos;
    };
    const bool br_failed = br.empty() && local_failure(br_err);
    const bool le_failed = le.empty() && local_failure(le_err);
    if (br_failed && le_failed) {
      r.summary = "Neither scan could run on " + ctx.iface;
      r.conclude(Verdict::Inconclusive,
                 "the radio never transmitted (" + br_err + " / " + le_err +
                     "); the cage was not measured");
      r.advise("Grant CAP_NET_RAW and power the adapter on, then re-run");
      return r;
    }

    std::set<std::string> seen;
    for (const auto &d : br)
      seen.insert(d.address);
    for (const auto &d : le)
      seen.insert(d.address);

    std::vector<std::string> addresses(seen.begin(), seen.end());
    const ContainmentCount counts = classify_containment(addresses, allow.patterns());

    r.success = true;
    r.add("BR/EDR responses: " + std::to_string(br.size()));
    r.add("BLE advertisers: " + std::to_string(le.size()));
    r.add("Distinct addresses: " + std::to_string(addresses.size()));
    r.add("Allowlisted fixtures: " + std::to_string(counts.allowed));
    r.add("Outside the allowlist: " + std::to_string(counts.foreign));

    for (const auto &d : br) {
      if (allow.allows(d.address))
        continue;
      const std::string vendor = oui::vendor_for(d.address);
      r.add("foreign BR/EDR: " + d.address +
            (d.name.empty() ? "" : " " + d.name) +
            (vendor.empty() ? "" : " [" + vendor + "]"));
    }
    for (const auto &d : le) {
      if (allow.allows(d.address))
        continue;
      const std::string vendor = oui::vendor_for(d.address);
      r.add("foreign BLE: " + d.address +
            (d.name.empty() ? "" : " " + d.name) +
            (vendor.empty() ? "" : " [" + vendor + "]"));
    }

    if (addresses.empty()) {
      r.summary = "No device answered either scan";
      if (le_failed)
        r.conclude(Verdict::Inconclusive,
                   "no BR/EDR device answered and the BLE scan could not run "
                   "(" +
                       le_err + "): the cage was not fully measured");
      else if (br_failed)
        r.conclude(Verdict::Inconclusive,
                   "no BLE advertiser answered and the inquiry could not run "
                   "(" +
                       br_err + "): the cage was not fully measured");
      else
        r.conclude(Verdict::Inconclusive,
                   "an empty radio is indistinguishable from a working cage; "
                   "verify with a known fixture powered on inside it");
      r.advise("Place one allowlisted device inside the cage, powered on and "
               "discoverable, then re-run: it must answer");
    } else if (counts.foreign > 0) {
      r.summary = std::to_string(counts.foreign) +
                  " device(s) outside the allowlist answered the scan";
      r.conclude(Verdict::Vulnerable,
                 "the cage is not isolating the radio: " +
                     std::to_string(counts.foreign) +
                     " device(s) that are not lab fixtures are audible");
      r.advise("Do not run any offensive module while a foreign device is "
               "audible: the rules of engagement stop at the cage boundary");
      r.advise("Close and reseat the lid, check the seams and cable "
               "feedthroughs, and keep the antenna inside the enclosure");
      r.advise("A cage attenuates instead of erasing: place the phone and the "
               "adapter in the same chamber, with no cable passing through an "
               "open port");
      r.advise("Re-run until only the allowlisted fixtures answer, then load "
               "the offensive pack");
    } else {
      r.summary = "Only " + std::to_string(counts.allowed) +
                  " allowlisted fixture(s) answered; the cage is closed";
      r.conclude(Verdict::NotVulnerable,
                 "every audible device matches the lab fixture list");
      r.advise("Record this result at the start of every session: a cage that "
               "was closed yesterday may have been opened since");
    }

    if (!br_err.empty())
      r.add("BR/EDR scan note: " + br_err);
    if (!le_err.empty())
      r.add("BLE scan note: " + le_err);
    return r;
  }
};

REGISTER_MODULE(RfContainment);
} // namespace
