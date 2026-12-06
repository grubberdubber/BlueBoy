#include "core/advisories.h"
#include "core/advisory_match.h"
#include "core/bt.h"
#include "core/config.h"
#include "core/module.h"

#include <string>
#include <vector>

namespace {
using namespace blueboy;

class AdvisoryScan : public Module {
public:
  std::string name() const override { return "advisory_scan"; }
  std::string category() const override { return "assessment"; }
  std::string description() const override {
    return "Match the peer fingerprint against the local advisory database";
  }
  std::string cve() const override {
    return "CVE-2025-36911, CVE-2026-86919, CVE-2024-45431..45434, "
           "CVE-2025-20700..20702";
  }
  std::string requirements() const override {
    return "reachable peer; config/advisories.conf";
  }
  bool needs_raw_hci() const override { return true; }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    const std::string db = ctx.config->resolve_asset_path(
        ctx.config->get("advisories", "file", "config/advisories.conf"));
    std::string db_err;
    const auto advisories = load_advisories(db, db_err);
    if (advisories.empty()) {
      r.summary = "No advisory database loaded";
      r.add(db_err.empty() ? "advisory database is empty" : db_err);
      r.advise("Ship config/advisories.conf next to the binary or set "
               "[advisories] file");
      return r;
    }
    if (!db_err.empty()) {
      r.add("Database warnings: " + db_err);
      r.advise("Fix the entries flagged above: a broken section is skipped, so "
               "its advisory is silently missing from the report");
    }

    const AdvisoryAssessment a =
        assess_advisories(advisories, ctx.target);

    r.add("Fingerprint: SDP=" + std::string(a.sdp ? "yes" : "no") +
          " L2CAP=" + std::string(a.l2cap ? "yes" : "no") +
          " RFCOMM=" + std::string(a.rfcomm ? "yes" : "no") +
          " FastPair=" + std::string(a.fast_pair ? "yes" : "no"));
    if (!a.vendor.empty())
      r.add("Vendor (OUI): " + a.vendor);

    if (!a.reachable) {
      r.summary = "Peer not reachable; no advisory could be evaluated";
      r.conclude(Verdict::Inconclusive,
                 "peer did not answer: no advisory could be evaluated");
      if (!a.sdp_error.empty())
        r.add("SDP: " + a.sdp_error);
      r.advise("Check range, adapter power and CAP_NET_RAW before drawing "
               "conclusions from an empty result");
      return r;
    }

    r.add("Platform: " + format_platforms(a.platforms) +
          " (inferred from OUI and SDP records)");

    for (const Advisory *adv : a.plausible) {
      r.add("[" + adv->severity + "] " + adv->name + " (" + adv->cves + ", " +
            adv->cls + ")");
      if (!adv->condition.empty())
        r.add("    when: " + adv->condition);
      if (!adv->fixed.empty())
        r.add("    fixed: " + adv->fixed);
      if (!adv->refs.empty())
        r.add("    refs: " + adv->refs);
    }

    const int plausible = static_cast<int>(a.plausible.size());
    const int excluded = static_cast<int>(a.excluded.size());
    const int evaluable = static_cast<int>(advisories.size()) - a.ble_only -
                          excluded;

    r.success = true;
    r.summary = std::to_string(plausible) + " of " +
                std::to_string(evaluable) +
                " platform-plausible advisory(ies) consistent with the "
                "fingerprint (surface match only, build not verified)";

    // One line per exclusion: a single semicolon-joined line was unreadable
    // once the database passed twenty entries.
    if (!a.excluded.empty())
      r.add(std::to_string(excluded) +
            " surface-compatible entry(ies) excluded as another platform");
    for (const Advisory *adv : a.excluded)
      r.add("excluded: " + adv->name + " (" + adv->cves + ", " + adv->platform +
            ")");

    r.conclude(Verdict::Inconclusive,
               plausible > 0
                   ? std::to_string(plausible) +
                         " advisory(ies) match the exposed surface, but the "
                         "peer build was not verified"
                   : "no database entry matched; the database is not "
                     "exhaustive, so this is not a clean bill of health");

    if (a.ble_only > 0)
      r.add(std::to_string(a.ble_only) +
            " BLE-only advisory(ies) not evaluable from a BR/EDR fingerprint");

    if (plausible > 0) {
      r.add("Match severity: " + std::to_string(a.high) + " high/critical, " +
            std::to_string(a.medium) + " medium, " + std::to_string(a.low) +
            " low");
      r.add("Database: " + std::to_string(advisories.size()) + " entries, " +
            std::to_string(advisories.size() - a.ble_only) +
            " evaluable over BR/EDR");
    }

    if (plausible == 0)
      r.add("No entry in the database matches this fingerprint; that is not a "
            "clean bill of health, only an absence of matching rules");
    else
      r.advise("Confirm the peer's build before rating these: an advisory is "
               "applicable when the surface is reachable AND the version is "
               "unpatched");

    r.advise("Update " + db + " as new advisories are published; the module "
                               "reads it at runtime, no rebuild needed");
    r.advise("Treat high/critical matches as patch-pending findings until the "
             "vendor build is confirmed");
    return r;
  }
};

REGISTER_MODULE(AdvisoryScan);
} // namespace
