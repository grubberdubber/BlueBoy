#include "core/advisories.h"
#include "core/config.h"
#include "core/module.h"

#include <algorithm>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace {
using namespace blueboy;

/// Local inventory of the advisory database. It touches no radio, so it can be
/// reviewed before an engagement window, and it is the fastest way to notice a
/// broken entry that would otherwise be skipped silently at scan time.
class AdvisoryDb : public Module {
public:
  std::string name() const override { return "advisory_db"; }
  std::string category() const override { return "reconnaissance"; }
  std::string description() const override {
    return "Inspect and validate the local advisory database (no radio)";
  }
  std::string requirements() const override { return "config/advisories.conf"; }
  bool needs_target() const override { return false; }
  bool uses_adapter() const override { return false; }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    const std::string db = ctx.config->resolve_asset_path(
        ctx.config->get("advisories", "file", "config/advisories.conf"));
    std::string err;
    const auto advisories = load_advisories(db, err);

    if (advisories.empty()) {
      r.summary = "No advisory database loaded from " + db;
      r.add(err.empty() ? "the file is empty or missing" : err);
      r.conclude(Verdict::Inconclusive,
                 "without a database no advisory can be matched later");
      r.advise("Ship config/advisories.conf next to the binary or set "
               "[advisories] file");
      return r;
    }

    if (!err.empty())
      r.add("Loader warnings: " + err);

    int critical = 0, high = 0, medium = 0, low = 0, other = 0;
    int ble_only = 0;
    std::map<std::string, int> by_class;
    std::vector<const Advisory *> sorted;
    for (const auto &a : advisories) {
      sorted.push_back(&a);
      if (a.match == "ble")
        ++ble_only;
      ++by_class[a.cls];
      switch (severity_rank(a.severity)) {
      case 0:
        ++critical;
        break;
      case 1:
        ++high;
        break;
      case 2:
        ++medium;
        break;
      case 3:
        ++low;
        break;
      default:
        ++other;
        break;
      }
    }

    std::sort(sorted.begin(), sorted.end(),
              [](const Advisory *a, const Advisory *b) {
                const int ra = severity_rank(a->severity);
                const int rb = severity_rank(b->severity);
                if (ra != rb)
                  return ra < rb;
                return a->name < b->name;
              });

    for (const Advisory *a : sorted) {
      std::ostringstream line;
      line << "[" << a->severity << "] " << a->name << "  (" << a->cves
           << "; " << a->cls << "; match=" << a->match
           << "; platform=" << a->platform;
      if (!a->vendors.empty()) {
        line << "; vendors=";
        for (std::size_t i = 0; i < a->vendors.size(); ++i)
          line << (i ? "|" : "") << a->vendors[i];
      }
      line << ")";
      r.add(line.str());
      if (!a->fixed.empty())
        r.add("    fixed: " + a->fixed);
    }

    // Loading succeeded: the inventory did run, whatever it found.
    r.success = true;

    std::ostringstream summary;
    summary << advisories.size() << " advisory(ies) in " << db << ": "
            << critical << " critical, " << high << " high, " << medium
            << " medium, " << low << " low";
    if (other > 0)
      summary << ", " << other << " unclassified";
    r.summary = summary.str();

    r.conclude(Verdict::NotApplicable,
               "database inventory only: nothing was sent to any peer");

    std::string classes;
    for (const auto &[cls, count] : by_class)
      classes += (classes.empty() ? "" : ", ") + cls + " " +
                 std::to_string(count);
    r.add("By class: " + classes);
    r.add(std::to_string(advisories.size() - ble_only) +
          " evaluable from a BR/EDR fingerprint, " + std::to_string(ble_only) +
          " BLE-only");

    // Data quality: an entry without a condition cannot be judged by the
    // operator, and one without references cannot be verified.
    int no_condition = 0, no_refs = 0, no_fix = 0;
    for (const auto &a : advisories) {
      if (a.condition.empty())
        ++no_condition;
      if (a.refs.empty())
        ++no_refs;
      if (a.fixed.empty())
        ++no_fix;
    }
    if (no_condition + no_refs + no_fix > 0)
      r.add("Incomplete entries: " + std::to_string(no_condition) +
            " without condition, " + std::to_string(no_fix) + " without fix, " +
            std::to_string(no_refs) + " without references");
    else
      r.add("Every entry has a condition, a fix and references");

    if (ble_only > 0)
      r.advise("BLE-only entries are never matched by advisory_scan: use an LE "
               "fingerprint before rating them");
    r.advise("Re-read NVD and the vendor bulletins before each engagement; this "
             "file is loaded at runtime, so no rebuild is needed");
    return r;
  }
};

REGISTER_MODULE(AdvisoryDb);
} // namespace
