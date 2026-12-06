#pragma once
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace blueboy {

class Config;

struct ModuleContext {
  std::string target; // remote BD_ADDR, empty when the module is local only
  std::string iface;  // hciX
  std::string output_dir;
  bool verbose = false;
  bool debug = false;
  Config *config = nullptr;
  /// Per-run knobs from the command line (-O key=value and the dedicated
  /// flags such as --script or --channel). Command line always wins over the
  /// config file, so a single run can be tuned without editing the profile.
  std::map<std::string, std::string> options;

  std::string opt(const std::string &key,
                  const std::string &def = std::string()) const {
    const auto it = options.find(key);
    return it == options.end() || it->second.empty() ? def : it->second;
  }
  int opt_int(const std::string &key, int def) const {
    const auto it = options.find(key);
    if (it == options.end() || it->second.empty())
      return def;
    try {
      return std::stoi(it->second);
    } catch (...) {
      return def;
    }
  }
};

/// What a module decided about the target, independent of whether the run
/// itself worked. Kept separate from `success` on purpose: a module can run
/// cleanly and still be unable to conclude anything.
enum class Verdict {
  NotApplicable, // the module does not test a vulnerability (enumeration)
  Inconclusive,  // the test ran but the evidence does not settle it
  NotVulnerable, // the conditions for the issue are demonstrably absent
  Vulnerable,    // the weakness was exercised and observed
};

/// "VULNERABLE", "NOT VULNERABLE", "INCONCLUSIVE", "N/A".
const char *verdict_label(Verdict v);

struct ModuleResult {
  bool success = false;
  std::string summary;
  Verdict verdict = Verdict::NotApplicable;
  std::string verdict_reason;               // one line: the evidence
  long elapsed_ms = 0;                      // set by the framework, probe time
  std::vector<std::string> details;         // observations
  std::vector<std::string> recommendations; // hardening guidance

  void add(const std::string &d) { details.push_back(d); }
  void advise(const std::string &r) { recommendations.push_back(r); }
  void conclude(Verdict v, const std::string &why) {
    verdict = v;
    verdict_reason = why;
  }
};

class Module {
public:
  virtual ~Module() = default;

  virtual std::string name() const = 0;
  virtual std::string category() const = 0;
  virtual std::string description() const = 0;
  virtual std::string cve() const { return "-"; }
  virtual std::string requirements() const { return "-"; }

  /// Local-only modules (e.g. adapter posture) do not need -t.
  virtual bool needs_target() const { return true; }

  /// False for modules that read only local state (a database file, a capture,
  /// the bond store). The result header then stops naming an antenna that never
  /// carried the evidence.
  virtual bool uses_adapter() const { return true; }

  /// Active modules that can disrupt or alter a peer. They are gated behind
  /// --lab, a mandatory allowlist and explicit per-target confirmation.
  virtual bool offensive() const { return false; }

  /// One-line statement of the real-world effect, shown before execution.
  virtual std::string impact() const { return {}; }

  /// Command-line options this module understands, one "--flag <arg>  what it
  /// does" line each. Listed by -l so the operator does not have to read the
  /// source to find out that a payload or a channel can be supplied.
  virtual std::vector<std::string> option_help() const { return {}; }

  /// True when the module needs an authenticated link for this target. The
  /// framework then bonds automatically (BlueZ agent + [pairing] pins) instead
  /// of asking the operator to pair by hand in another terminal. Modules answer
  /// from the peer's advertised services so a device without the relevant
  /// profile is never sent an unsolicited pairing request.
  virtual bool needs_bond(const ModuleContext &ctx) const {
    (void)ctx;
    return false;
  }

  /// True for modules whose run is a radio sweep (inquiry, LE scan). The
  /// framework prints the antenna before they start, so it is known while the
  /// sweep is running and not only when the results come back.
  virtual bool scans_radio() const { return false; }

  /// True when the module opens raw HCI sockets (inquiry, LE scan, l2ping,
  /// adapter reads), which need CAP_NET_RAW. Modules that only use L2CAP /
  /// RFCOMM client sockets stay unprivileged.
  virtual bool needs_raw_hci() const { return false; }

  virtual ModuleResult run(const ModuleContext &ctx) = 0;
};

class ModuleRegistry {
public:
  static ModuleRegistry &instance();

  void add(std::unique_ptr<Module> m);
  Module *get(const std::string &name);
  std::vector<Module *> all();
  std::vector<Module *> by_category(const std::string &cat);
  std::vector<std::string> categories();

private:
  ModuleRegistry() = default;
  std::vector<std::unique_ptr<Module>> modules_;
};

} // namespace blueboy

#define REGISTER_MODULE(TYPE)                                                  \
  static const bool _bb_reg_##TYPE = []() {                                    \
    ::blueboy::ModuleRegistry::instance().add(std::make_unique<TYPE>());       \
    return true;                                                               \
  }()
