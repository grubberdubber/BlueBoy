#include "core/advisories.h"
#include "core/advisory_match.h"
#include "core/bt.h"
#include "core/config.h"
#include "core/module.h"
#include "core/roe.h"

#include <algorithm>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {
using namespace blueboy;

struct Result {
  std::string address;
  std::string name;
  AdvisoryAssessment assessment;
};

/// Float mode: one inquiry, then the same assessment `advisory_scan` runs,
/// applied to every device that answers. Read-only: SDP and one echo probe per
/// peer, no pairing, no payload.
class AdvisorySweep : public Module {
public:
  std::string name() const override { return "advisory_sweep"; }
  std::string category() const override { return "assessment"; }
  std::string description() const override {
    return "Fleet mode: discover every device in range and match each one "
           "against the advisory database";
  }
  std::string cve() const override { return "same database as advisory_scan"; }
  std::string requirements() const override {
    return "root or CAP_NET_RAW (inquiry); config/advisories.conf";
  }
  bool needs_target() const override { return false; }
  bool needs_raw_hci() const override { return true; }
  bool scans_radio() const override { return true; }

  std::vector<std::string> option_help() const override {
    return {
        "-O limit=<1-64>       stop after N devices (default: scan section)",
        "-O scope=all|allowlist  'allowlist' keeps only config/scope.conf "
        "fixtures",
        "-O detail=brief|full   'full' prints condition and fix per match"};
  }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    const std::string db = ctx.config->resolve_asset_path(
        ctx.config->get("advisories", "file", "config/advisories.conf"));
    std::string db_err;
    const auto advisories = load_advisories(db, db_err);
    if (advisories.empty()) {
      r.summary = "No advisory database loaded";
      r.conclude(Verdict::Inconclusive,
                 "without a database there is nothing to match");
      if (!db_err.empty())
        r.add(db_err);
      r.advise("Ship config/advisories.conf next to the binary or set "
               "[advisories] file");
      return r;
    }
    if (!db_err.empty())
      r.add("Database warnings: " + db_err);

    const std::string scope_mode = ctx.opt("scope", "all");
    Scope allow;
    if (scope_mode == "allowlist") {
      const std::string path = ctx.config->resolve_asset_path(
          ctx.config->get("scope", "allowlist_file", "config/scope.conf"));
      std::string allow_err;
      if (!allow.load_file(path, allow_err) || allow.empty()) {
        r.summary = "No allowlist to restrict the sweep";
        r.conclude(Verdict::Inconclusive,
                   "scope=allowlist needs a non-empty fixture list");
        if (!allow_err.empty())
          r.add(allow_err);
        r.advise("List the lab fixtures in " + path + " or run -O scope=all");
        return r;
      }
    }

    const int configured = ctx.config->get_int("scan", "max_devices", 64);
    const int limit = std::max(1, std::min(64, ctx.opt_int("limit", std::min(configured, 32))));

    bt::InquiryOptions io;
    io.seconds = ctx.config->get_int("scan", "inquiry_seconds", 10);
    io.max_devices = limit;
    std::string inq_err;
    const auto devices = bt::inquiry(ctx.iface, io, inq_err);

    if (devices.empty()) {
      const bool local = inq_err.find("local cause") != std::string::npos ||
                         inq_err.find("CAP_NET_RAW") != std::string::npos ||
                         inq_err.find("not permitted") != std::string::npos;
      r.summary = "No device answered the inquiry";
      r.conclude(Verdict::Inconclusive,
                 local ? "the scan never left this host (" + inq_err +
                             "); nothing was evaluated"
                       : "no device answered; range and discoverability are "
                         "unconfirmed");
      if (!inq_err.empty())
        r.add(inq_err);
      return r;
    }

    std::set<std::string> seen;
    std::vector<Result> results;
    int skipped_by_scope = 0;
    int unreachable = 0;

    for (const auto &d : devices) {
      if (static_cast<int>(results.size()) >= limit)
        break;
      if (!seen.insert(d.address).second)
        continue;
      if (scope_mode == "allowlist" && !allow.allows(d.address)) {
        ++skipped_by_scope;
        continue;
      }

      Result res;
      res.address = d.address;
      res.name = d.name;
      res.assessment = assess_advisories(advisories, d.address);
      if (!res.assessment.reachable) {
        ++unreachable;
        continue;
      }
      results.push_back(std::move(res));
    }

    std::sort(results.begin(), results.end(),
              [](const Result &a, const Result &b) {
                if (a.assessment.high != b.assessment.high)
                  return a.assessment.high > b.assessment.high;
                return a.assessment.plausible.size() >
                       b.assessment.plausible.size();
              });

    if (results.empty() && skipped_by_scope > 0) {
      // Everything in range was a foreign device. Saying "none answered SDP"
      // here would blame the peers for a scope decision this module made.
      r.summary = std::to_string(skipped_by_scope) +
                  " audible device(s) are outside the allowlist";
      r.conclude(Verdict::Inconclusive,
                 "no allowlisted fixture answered: the cage is open, the "
                 "fixtures are off, or the allowlist is stale");
      r.add("Devices seen: " + std::to_string(devices.size()) +
            ", skipped by allowlist: " + std::to_string(skipped_by_scope));
      r.advise("Fix the cage or update config/scope.conf; do not load the "
               "offensive pack until a fixture answers");
      return r;
    }

    if (results.empty()) {
      r.summary = "No device could be fingerprinted";
      r.conclude(Verdict::Inconclusive,
                 "the inquiry found " + std::to_string(devices.size()) +
                     " device(s) but none answered SDP or L2CAP, so no "
                     "advisory was evaluated");
      r.add("Devices seen: " + std::to_string(devices.size()) +
            ", unreachable: " + std::to_string(unreachable));
      r.advise("Non-discoverable or filtered devices still need a targeted "
               "run with -m advisory_scan -t <addr>");
      return r;
    }

    r.success = true;
    const std::string detail = ctx.opt("detail", "brief");
    int matched_devices = 0;
    int total_high = 0;
    int total_plausible = 0;

    for (const auto &res : results) {
      const AdvisoryAssessment &a = res.assessment;
      std::ostringstream head;
      head << res.address;
      if (!res.name.empty())
        head << " \"" << res.name << "\"";
      if (!a.vendor.empty())
        head << " [" << a.vendor << "]";
      head << "  " << format_platforms(a.platforms);
      head << "  |  " << a.plausible.size() << " plausible";
      if (a.high > 0)
        head << " (" << a.high << " high/critical)";
      if (!a.excluded.empty())
        head << ", " << a.excluded.size() << " other-platform";
      r.add(head.str());

      total_plausible += static_cast<int>(a.plausible.size());
      total_high += a.high;
      if (!a.plausible.empty())
        ++matched_devices;

      if (a.plausible.empty()) {
        r.add("    no database entry matches this fingerprint (not a clean "
              "bill of health)");
      }
      for (const Advisory *adv : a.plausible) {
        r.add("    [" + adv->severity + "] " + adv->name + " (" + adv->cves +
              ")");
        if (detail == "full") {
          if (!adv->condition.empty())
            r.add("        when: " + adv->condition);
          if (!adv->fixed.empty())
            r.add("        fixed: " + adv->fixed);
        }
      }
      if (!a.sdp && !a.sdp_error.empty())
        r.add("    SDP: " + a.sdp_error);
    }

    r.summary = std::to_string(results.size()) + " device(s) fingerprinted, " +
                std::to_string(matched_devices) + " with plausible match(es), " +
                std::to_string(total_plausible) + " match(es) total (" +
                std::to_string(total_high) + " high/critical)";

    r.add("Inquiry found " + std::to_string(devices.size()) +
          " device(s); " + std::to_string(unreachable) +
          " did not answer SDP/L2CAP");
    if (skipped_by_scope > 0)
      r.add(std::to_string(skipped_by_scope) +
            " device(s) skipped: not in the lab allowlist");
    if (!inq_err.empty())
      r.add("Inquiry note: " + inq_err);
    r.add("BLE advertisers are not evaluated: SDP is a BR/EDR protocol, so a "
          "BLE-only device cannot be fingerprinted this way");

    r.conclude(Verdict::Inconclusive,
               total_plausible > 0
                   ? std::to_string(total_plausible) +
                         " surface match(es) across " +
                         std::to_string(matched_devices) +
                         " device(s); no build or patch level was verified"
                   : "no database entry matched; the database is not "
                     "exhaustive, so this is not a clean bill of health");

    r.advise("Treat a match as a candidate, not a finding: confirm the stack "
             "version and patch level on the device before reporting");
    r.advise("Keep the sweep inside the Faraday cage (rf_containment) unless "
             "the rules of engagement cover every device in range");
    if (total_high > 0)
      r.advise("Prioritise the devices with high/critical matches, then re-run "
               "-m advisory_scan -t <addr> for the full condition and fix");
    return r;
  }
};

REGISTER_MODULE(AdvisorySweep);
} // namespace
