#include "core/advisories.h"
#include "core/config.h"
#include "core/module.h"

#include <algorithm>
#include <cctype>
#include <string>
#include <vector>

namespace {
using namespace blueboy;

std::string lower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return s;
}

bool has_ci(const std::string &haystack, const std::string &needle) {
  return lower(haystack).find(lower(needle)) != std::string::npos;
}

class AdvisoryQuery : public Module {
public:
  std::string name() const override { return "advisory_query"; }
  std::string category() const override { return "reconnaissance"; }
  std::string description() const override {
    return "Search the advisory database offline by keyword, severity, "
           "platform or class";
  }
  std::string requirements() const override {
    return "none (reads config/advisories.conf, no radio)";
  }
  bool needs_target() const override { return false; }
  bool uses_adapter() const override { return false; }

  std::vector<std::string> option_help() const override {
    return {"-O query=<text>     match name, CVE, key, condition or reference",
            "-O severity=<level> critical|high|medium|low|info (that level or "
            "worse)",
            "-O platform=<name>  any|android|apple|bluez|windows|zephyr|"
            "accessory",
            "-O class=<name>     rce|info-leak|auth-bypass|hijack|tracking|dos"};
  }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    const std::string path =
        ctx.config ? ctx.config->resolve_asset_path(ctx.config->get(
                         "advisories", "file", "config/advisories.conf"))
                   : "config/advisories.conf";

    std::string err;
    auto advisories = load_advisories(path, err);
    if (advisories.empty()) {
      r.summary = "No advisory could be loaded from " + path;
      r.conclude(Verdict::Inconclusive,
                 "the database is empty or unreadable, so nothing can be "
                 "queried");
      if (!err.empty())
        r.add(err);
      r.advise("Check [advisories] file in the config and run advisory_db to "
               "validate the entries");
      return r;
    }
    const std::size_t total = advisories.size();

    const std::string query = ctx.opt("query", ctx.opt("cve"));
    const std::string severity = lower(ctx.opt("severity"));
    const std::string platform = lower(ctx.opt("platform"));
    const std::string cls = lower(ctx.opt("class"));

    if (!severity.empty() && severity_rank(severity) == 4 &&
        severity != "info") {
      r.summary = "Unknown severity filter: " + severity;
      r.conclude(Verdict::Inconclusive, "the filter is invalid, nothing listed");
      r.advise("Use critical, high, medium, low or info");
      return r;
    }

    std::vector<const Advisory *> hits;
    for (const auto &a : advisories) {
      if (!query.empty() && !(has_ci(a.name, query) || has_ci(a.cves, query) ||
                              has_ci(a.key, query) ||
                              has_ci(a.condition, query) ||
                              has_ci(a.refs, query)))
        continue;
      if (!severity.empty() && severity_rank(a.severity) > severity_rank(severity))
        continue;
      if (!platform.empty() && lower(a.platform) != platform &&
          lower(a.platform) != "any")
        continue;
      if (!cls.empty() && lower(a.cls) != cls)
        continue;
      hits.push_back(&a);
    }

    std::sort(hits.begin(), hits.end(), [](const Advisory *a, const Advisory *b) {
      const int ra = severity_rank(a->severity), rb = severity_rank(b->severity);
      return ra != rb ? ra < rb : a->name < b->name;
    });

    for (const Advisory *a : hits) {
      r.add(a->name + "  [" + a->severity + ", " + a->cls + ", " + a->platform +
            "]");
      if (!a->cves.empty())
        r.add("    CVEs: " + a->cves);
      if (!a->condition.empty())
        r.add("    Condition: " + a->condition);
      if (!a->fixed.empty())
        r.add("    Fixed: " + a->fixed);
      if (!a->refs.empty())
        r.add("    Refs: " + a->refs);
    }

    r.success = true;
    std::string filters;
    if (!query.empty())
      filters += " query=\"" + query + "\"";
    if (!severity.empty())
      filters += " severity>=" + severity;
    if (!platform.empty())
      filters += " platform=" + platform;
    if (!cls.empty())
      filters += " class=" + cls;

    r.summary = std::to_string(hits.size()) + " of " + std::to_string(total) +
                " advisory(ies) match" + (filters.empty() ? " (no filter)" : filters);

    r.conclude(Verdict::NotApplicable,
               "database query only: no device was involved");

    if (hits.empty()) {
      r.advise("Relax the filter or extend config/advisories.conf; an empty "
               "result is not proof that no relevant CVE exists");
    } else {
      r.advise("Use the listed CVEs as candidates for advisory_scan against a "
               "fingerprinted target, then confirm the build level");
    }
    if (!err.empty())
      r.add("Loader notes: " + err);
    return r;
  }
};

REGISTER_MODULE(AdvisoryQuery);
} // namespace
