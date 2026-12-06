#include "core/framework.h"
#include "core/advisories.h"
#include "core/bluez_dbus.h"
#include "core/bluez_pair.h"
#include "core/bt.h"
#include "core/lab.h"
#include "core/logger.h"
#include "core/oui.h"
#include "core/privilege.h"
#include "core/style.h"
#include "core/version.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <getopt.h>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <unistd.h>

namespace blueboy {

namespace {

enum ExitCode {
  kOk = 0,
  kUsage = 1,
  kModuleFailed = 2,
  kScopeDenied = 3,
  kConsentRequired = 4,
  kLabDenied = 5,
};

const char *kBanner =
    R"(
        ____  __           ____
       / __ )/ /_  _____  / __ )____  __  __
      / __  / / / / / _ \/ __  / __ \/ / / /
     / /_/ / / /_/ /  __/ /_/ / /_/ / /_/ /
    /_____/_/\__,_/\___/_____/\____/\__, /
                                   /____/
)";

std::string resolve_config(const std::string &explicit_path) {
  if (!explicit_path.empty())
    return explicit_path;
  if (const char *env = std::getenv("BLUEBOY_CONFIG"); env && *env)
    return env;
  if (std::filesystem::exists("config/default.conf"))
    return "config/default.conf";
  return "/usr/share/blueboy/default.conf";
}

/// Console wrap width. Long enough for a normal terminal, short enough that a
/// verdict reason does not scroll off the screen on a laptop.
constexpr std::size_t kConsoleWidth = 96;

void print_section(const std::string &title) {
  std::cout << "\n"
            << style::green("[+]") << " " << style::bold(title) << "\n\n";
}

} // namespace

void Framework::print_banner() const {
  if (no_banner_ || quiet_)
    return;
  // The sudo re-exec must not print the header a second time: the parent
  // already showed it before asking for the password.
  if (std::getenv("BLUEBOY_BANNER_SHOWN"))
    return;
  std::cout << style::cyan(kBanner);
  std::cout << "    " << style::bold("BlueBoy")
            << " Security Assessment Framework " << style::dim(kVersion)
            << "\n";
  std::cout << "    "
            << style::dim(
                   "Read-only audits by default - offensive pack behind ")
            << style::yellow("--lab") << "\n\n";
}

void Framework::print_disclaimer() const {
  std::cout
      << "  Default modules are read-only: discovery, service enumeration and\n"
      << "  local adapter review. The offensive pack (floods, connect storms,\n"
      << "  AT command access, HID injection, link-key tests) is disabled "
         "unless\n"
      << "  you pass --lab. Nothing else is required, but scope enforcement "
         "stays\n"
      << "  active when configured.\n\n"
      << "  Offensive modules can crash controllers, drop links and alter "
         "peer\n"
      << "  state. Running them against hardware you do not own or administer "
         "is\n"
      << "  unlawful in most jurisdictions. You must hold prior written\n"
      << "  authorisation for every device you assess, accept full liability "
         "for\n"
      << "  the impact, and respect the agreed rules of engagement. The "
         "authors\n"
      << "  accept no responsibility for misuse or damage.\n\n";
}

void Framework::print_usage() const {
  std::cout << R"(Usage: blueboy [options]

Discovery:
  -s, --scan                  Discover BR/EDR devices
      --le-scan               Discover BLE advertisers
  -m, --module <name>         Run a module
      --category <name>       Run every module in a category
  -t, --target <BD_ADDR>      Target device address

Targets:
  -L, --targets <file>        Run the module against every address in a file
      --exclude <pattern>     Skip matching targets (glob, repeatable)
      --scope-check <BD_ADDR> Check one address against the allowlist and exit

Module options (pass with -m; see the module's own list in -l):
      --script <path>         DuckyScript payload for blueducky
      --channel <n>           RFCOMM channel override (bluesnarf, bluejacking,
                              bluebug)
      --folder <path>         OBEX folder to browse (bluesnarf)
      --object <path>         OBEX object to fetch (bluesnarf)
      --name <text>           Contact name in the generated vCard (bluejacking)
      --number <text>         Contact number in the generated vCard
      --message <text>        Note pushed inside the vCard
  -O, --option <key=value>    Any other module knob, without a dedicated flag

Environment:
  -i, --interface <hciX>      Local adapter (default: hci0)
      --config <path>         Configuration file
  -o, --output <dir>          Report directory (default: output)
      --scope <path>          Allowlist file, enforced when [scope] enforce=1
      --lab                   Enable the offensive modules (prompts once)
      --no-elevate            Never re-exec through sudo for adapter access
      --dry-run               Show what would run, send nothing
      --check-config          Validate config, allowlist and registry, then exit
      --accept-terms          Record consent without prompting
      --show-consent          Show the stored consent token
      --revoke-consent        Delete the stored consent token
      --interactive           Shell for repeated runs
  -l, --list-modules          List modules
  -c, --list-categories       List categories
  -q, --quiet                 No banner, warnings and errors only
      --no-banner             Suppress the banner only
      --color / --no-color    Force colour on or off (default: only on a tty;
                              NO_COLOR and TERM=dumb also disable it)
  -v, --verbose               Verbose output
  -d, --debug                 Debug output
  -h, --help                  Show this help
      --version               Show version

Examples:
  blueboy -s
  blueboy --le-scan -i hci0
  blueboy -m sdp_enum -t AA:BB:CC:DD:EE:FF
  blueboy --category hardening
  blueboy --lab -m l2cap_flood -t AA:BB:CC:DD:EE:FF
  blueboy --dry-run -m sdp_enum -t AA:BB:CC:DD:EE:FF
  blueboy -m service_audit -L hosts.txt --exclude 'AA:BB:*'
  blueboy --scope-check AA:BB:CC:DD:EE:FF
)";
}

void Framework::list_modules() const {
  auto all = ModuleRegistry::instance().all();
  const auto cats = ModuleRegistry::instance().categories();
  print_section(std::to_string(all.size()) + " module(s) in " +
                std::to_string(cats.size()) + " categories");

  for (const auto &cat : cats) {
    auto mods = ModuleRegistry::instance().by_category(cat);
    std::sort(mods.begin(), mods.end(), [](Module *a, Module *b) {
      return a->name() < b->name();
    });

    std::cout << "  " << style::green("+") << " " << style::bold(cat)
              << style::dim("  (" + std::to_string(mods.size()) + ")") << "\n";
    for (auto *m : mods) {
      std::cout << "    " << style::bold(m->name());
      if (!m->needs_target())
        std::cout << " " << style::dim("[local]");
      if (m->needs_raw_hci())
        std::cout << " " << style::dim("[raw HCI]");
      if (m->scans_radio())
        std::cout << " " << style::dim("[radio sweep]");
      if (m->offensive())
        std::cout << " " << style::yellow("[offensive: --lab]");
      std::cout << "\n";
      for (const auto &line : style::wrap(m->description(), kConsoleWidth - 8))
        std::cout << "        " << line << "\n";
      std::cout << "        " << style::dim("Reference: ") << m->cve()
                << style::dim("  |  Requires: ") << m->requirements() << "\n";
      if (m->offensive())
        for (const auto &line : style::wrap("Impact: " + m->impact(),
                                            kConsoleWidth - 8))
          std::cout << "        " << style::dim(line) << "\n";
      for (const auto &line : m->option_help())
        std::cout << "        " << style::dim("Option: ") << line << "\n";
      std::cout << "\n";
    }
  }
}

void Framework::list_categories() const {
  auto cats = ModuleRegistry::instance().categories();
  print_section(std::to_string(cats.size()) + " category(ies)");
  for (const auto &c : cats) {
    auto mods = ModuleRegistry::instance().by_category(c);
    std::cout << "  " << style::green("*") << " " << style::bold(c) << " ("
              << style::dim(std::to_string(mods.size()) + " modules") << ")\n";
    for (auto *m : mods)
      std::cout << "      - " << m->name() << "\n";
  }
  std::cout << "\n";
}

std::string &Framework::adapter_label() {
  if (adapter_label_.empty())
    adapter_label_ = bt::adapter_label(iface_);
  return adapter_label_;
}

std::string Framework::peer_label(const ModuleContext &ctx) {
  if (ctx.target.empty())
    return "(local host)";

  std::string out = ctx.target;
  const std::string vendor = oui::vendor_for(ctx.target);
  if (!vendor.empty())
    out += "  [" + vendor + "]";

  bool bonded = false;
  std::string name, err;
  if (bluedbus::device_bonded(ctx.iface, ctx.target, bonded, &name, err)) {
    if (!name.empty())
      out += "  \"" + name + "\"";
    out += bonded ? "  | bonded" : "  | not bonded";
  }
  return out;
}

namespace {

/// "  label     : value", with the value wrapped and continuation lines
/// aligned under the value. The label is padded in plain text first so colour
/// never changes the alignment.
void emit_field(const char *label, const std::string &value) {
  const std::string prefix = std::string("  ") + label + " : ";
  const std::size_t avail =
      kConsoleWidth > prefix.size() ? kConsoleWidth - prefix.size() : 40;
  const auto lines = style::wrap(value, avail);
  std::cout << "  " << style::dim(label) << style::dim(" : ") << lines.front()
            << "\n";
  const std::string pad(prefix.size(), ' ');
  for (std::size_t i = 1; i < lines.size(); ++i)
    std::cout << pad << lines[i] << "\n";
}

/// Bullet list that wraps and preserves intentional line breaks inside an
/// item (service_audit and device_profile emit multi-line observations).
void emit_bullets(const std::vector<std::string> &items) {
  for (const auto &item : items) {
    std::istringstream stream(item);
    std::string part;
    bool first = true;
    while (std::getline(stream, part)) {
      // Leading spaces are intentional hierarchy ("    when: ..." under a
      // match). Wrap used to eat them, which flattened per-device blocks in
      // advisory_sweep into one undifferentiated list.
      const std::size_t lead = part.find_first_not_of(' ');
      const std::string body =
          lead == std::string::npos ? std::string() : part.substr(lead);
      const auto lines = style::wrap(body, kConsoleWidth - 8);
      if (lead != std::string::npos && lead > 0) {
        // Sub-line ("when:", "fixed:", per-channel note): indent under the
        // finding instead of pretending it is another finding.
        for (const auto &l : lines)
          std::cout << "        " << l << "\n";
      } else {
        std::cout << (first ? "    " + style::dim("-") + " " : "      ")
                  << lines.front() << "\n";
        for (std::size_t i = 1; i < lines.size(); ++i)
          std::cout << "      " << lines[i] << "\n";
      }
      first = false;
    }
  }
}

std::string human_duration(long ms) {
  if (ms <= 0)
    return {};
  std::ostringstream out;
  if (ms < 1000)
    out << ms << " ms";
  else
    out << std::fixed << std::setprecision(1) << (ms / 1000.0) << " s";
  return out.str();
}

} // namespace

void Framework::emit_result(Module *m, const ModuleContext &ctx,
                            const ModuleResult &r) {
  // One rule, one identity line. The state (OK/FAILED) is about the run; the
  // verdict below is about the target. Keeping them apart stops a failed run
  // from reading like a clean device.
  std::cout << "\n" << style::dim(std::string(kConsoleWidth, '-')) << "\n";
  std::cout << "  " << style::bold(m->name()) << style::dim("  [") 
            << style::cyan(m->category()) << style::dim("]  ")
            << (r.success ? style::green("OK") : style::red("FAILED"))
            << "\n" << style::dim(std::string(kConsoleWidth, '-')) << "\n";

  // A module that never touches the radio should not name an antenna: it
  // implies the result came from that adapter.
  emit_field("adapter   ", m->uses_adapter()
                               ? adapter_label()
                               : std::string("(not used: local module)"));
  emit_field("peer      ", peer_label(ctx));
  if (m->cve() != "-")
    emit_field("reference ", m->cve());
  if (!ctx.options.empty()) {
    std::string opts;
    for (const auto &kv : ctx.options)
      opts += (opts.empty() ? "" : ", ") + kv.first + "=" + kv.second;
    emit_field("options   ", opts);
  }
  if (const std::string took = human_duration(r.elapsed_ms); !took.empty())
    emit_field("elapsed   ", took);

  std::cout << "  " << style::dim("verdict   ") << style::dim(" : ")
            << "[" << style::verdict(r.verdict) << "]\n";
  if (!r.verdict_reason.empty())
    emit_field("reason    ", r.verdict_reason);

  std::cout << "\n  " << style::bold("Result") << "\n";
  emit_bullets({r.summary});

  if (!r.details.empty()) {
    std::cout << "\n  " << style::bold("Observations")
              << style::dim("  (" + std::to_string(r.details.size()) + ")")
              << "\n";
    emit_bullets(r.details);
  }
  if (!r.recommendations.empty()) {
    std::cout << "\n  " << style::bold("Recommendations")
              << style::dim("  (" + std::to_string(r.recommendations.size()) +
                            ")")
              << "\n";
    emit_bullets(r.recommendations);
  }
  std::cout << "\n";
}

void Framework::print_session_summary() {
  if (session_.size() < 2)
    return;

  std::size_t module_w = 6, verdict_w = 7, target_w = 7;
  for (const auto &e : session_) {
    module_w = std::max(module_w, e.module.size());
    verdict_w = std::max(verdict_w, e.verdict.size());
    target_w = std::max(target_w, e.target.empty() ? 7 : e.target.size());
  }

  // Left-align before any setw(): the default is right, which ate the module
  // padding and printed "advisory_scanINCONCLUSIVE".
  std::cout << std::left;

  std::cout << "\n"
            << style::green("[+]") << " "
            << style::bold("Session summary") << style::dim(
                   "  " + std::to_string(session_.size()) + " module(s)  |  " +
                   adapter_label())
            << "\n\n";
  std::cout << "  " << style::dim(std::string(module_w + verdict_w + target_w + 4,
                                             '-'))
            << "\n";
  // Pad before painting: setw() measures the SGR bytes when colour is on.
  std::string head = "module";
  head.resize(module_w + 2, ' ');
  std::string vhead = "verdict";
  vhead.resize(verdict_w + 2, ' ');
  std::cout << "  " << style::dim(head) << style::dim(vhead)
            << style::dim("target") << "\n";
  for (const auto &e : session_) {
    std::cout << "  " << std::setw(static_cast<int>(module_w) + 2) << e.module;
    const std::string cell = e.verdict.empty() ? "-" : e.verdict;
    // The padding has to be plain text: an SGR sequence has no width, so it is
    // added after the column is sized or the table skews when colour is on.
    const std::size_t pad =
        verdict_w + 2 > cell.size() ? verdict_w + 2 - cell.size() : 0;
    const std::string target = e.target.empty() ? "(local)" : e.target;
    std::cout << style::paint(cell, cell == "VULNERABLE"       ? "\033[1;31m"
                                    : cell == "NOT VULNERABLE" ? "\033[1;32m"
                                    : cell == "INCONCLUSIVE"   ? "\033[1;33m"
                                                               : "\033[2m")
              << std::string(pad, ' ') << std::left
              << std::setw(static_cast<int>(target_w)) << target << "\n";
  }

  int vuln = 0, clean = 0, unknown = 0, na = 0;
  for (const auto &e : session_) {
    if (e.verdict == "VULNERABLE")
      ++vuln;
    else if (e.verdict == "NOT VULNERABLE")
      ++clean;
    else if (e.verdict == "INCONCLUSIVE")
      ++unknown;
    else
      ++na;
  }
  std::cout << "  " << style::dim(std::string(module_w + verdict_w + target_w + 4,
                                             '-'))
            << "\n  " << style::bold("totals") << "    "
            << style::verdict(Verdict::Vulnerable) << " " << vuln
            << style::dim("  |  ") << style::verdict(Verdict::NotVulnerable)
            << " " << clean << style::dim("  |  ")
            << style::verdict(Verdict::Inconclusive) << " " << unknown
            << style::dim("  |  ") << style::verdict(Verdict::NotApplicable)
            << " " << na << "\n";
  std::cout << std::right << "\n";
}

void Framework::record(Module *m, const ModuleContext &ctx,
                       const ModuleResult &r) {
  ReportEntry e;
  e.module = m->name();
  e.category = m->category();
  e.cve = m->cve();
  e.target = ctx.target;
  e.summary = r.summary;
  e.success = r.success;
  e.iface = ctx.iface;
  e.adapter = adapter_label();
  e.verdict = verdict_label(r.verdict);
  e.verdict_reason = r.verdict_reason;
  e.peer = peer_label(ctx);
  e.duration_ms = r.elapsed_ms;
  e.details = r.details;
  e.recommendations = r.recommendations;
  e.timestamp = timestamp_compact();

  if (writer_.write_module(e))
    session_.push_back(std::move(e));
  else
    LOG_ERROR("Could not write the report for " << m->name() << ": "
                                                << writer_.last_error());
}

int Framework::do_scan() {
  if (!bt::iface_exists(iface_)) {
    LOG_ERROR("Adapter not found: " << iface_);
    return kUsage;
  }

  bt::InquiryOptions opt;
  opt.seconds = config_.get_int("scan", "inquiry_seconds", 10);
  opt.max_devices = config_.get_int("scan", "max_devices", 64);

  // State the radio before the sweep starts, not after it: the operator has to
  // know which antenna is actually scanning while it scans.
  std::cout << "\n"
            << style::green("[+] Antenna:") << " "
            << style::bold(adapter_label()) << "\n";
  std::cout << style::green("[+] Scanning:") << " BR/EDR inquiry, "
            << opt.seconds << "s, passive listening\n";
  std::cout.flush();

  LOG_INFO("BR/EDR inquiry on " << adapter_label() << " for " << opt.seconds
                                << "s (bounded, passive listening)");

  std::string err;
  auto devices = bt::inquiry(iface_, opt, err);

  std::cout << "\n"
            << style::green("[+] Found") << " "
            << style::bold(std::to_string(devices.size())) << " device(s):\n\n";
  for (const auto &d : devices) {
    std::cout << "  " << style::cyan(d.address) << "  "
              << (d.name.empty() ? style::dim("(unknown)") : d.name) << "\n";
  }
  if (!err.empty())
    std::cout << "\n    " << style::yellow("note: " + err) << "\n";
  std::cout << "\n";

  audit_log("scan.br_edr", iface_ + " found=" + std::to_string(devices.size()));
  return kOk;
}

/// Bring the local adapter up before radio work so a cold host does not fail
/// every module. Failures are logged, never fatal: the module reports the real
/// error with more context.
bool Framework::ensure_adapter_ready() {
  if (adapter_checked_)
    return true;
  adapter_checked_ = true;

  if (!config_.get_bool("general", "auto_power", true))
    return true;

  bool powered = false;
  std::string err;
  if (!bluedbus::adapter_powered(iface_, powered, err)) {
    LOG_DEBUG("adapter state unavailable: " << err);
    return false;
  }
  if (powered)
    return true;

  if (!bluedbus::set_adapter_powered(iface_, true, err)) {
    LOG_WARN("Adapter " << iface_
                        << " is off and could not be powered on: " << err);
    return false;
  }
  LOG_INFO("Adapter " << iface_ << " was off; powered it on");
  audit_log("adapter.power", iface_ + " powered=on");
  return true;
}

/// Bond with the target when a module needs an authenticated link. The agent
/// answers Just Works / numeric comparison and the configured PIN list, so the
/// operator no longer has to pair by hand before running an offensive module.
/// A phone that asks its user to confirm still needs that one tap: pairing is a
/// two-sided protocol and no host-side tool can answer for the peer.
std::vector<std::string> Framework::prepare_bond(Module *m,
                                                 const std::string &target) {
  std::vector<std::string> notes;
  if (target.empty())
    return notes;

  ModuleContext probe;
  probe.target = target;
  probe.iface = iface_;
  probe.config = &config_;
  if (!m->needs_bond(probe))
    return notes;

  if (!config_.get_bool("pairing", "auto_pair", true)) {
    notes.emplace_back("[pairing] auto_pair is off: the module needs a bond "
                       "created beforehand");
    return notes;
  }
  if (!bluedbus::available()) {
    notes.emplace_back("Pairing automation unavailable (no sd-bus): pair the "
                       "device with bluetoothctl before this module");
    return notes;
  }

  bluedbus::PairOptions opt;
  opt.pins = bluedbus::parse_pins(
      config_.get("pairing", "pins", "0000,1234,1111,8888"));
  opt.timeout_ms = config_.get_int("pairing", "timeout_ms", 30000);
  opt.trust = config_.get_bool("pairing", "trust", false);

  LOG_INFO("Bonding with " << target << " automatically (agent: "
                           << (opt.pins.empty()
                                   ? std::string("Just Works")
                                   : std::to_string(opt.pins.size()) +
                                         " PIN(s) configured")
                           << ")");
  audit_log("pair.attempt", target + " iface=" + iface_);

  const bluedbus::PairResult pr = bluedbus::pair_device(iface_, target, opt);
  if (!pr.note.empty())
    notes.push_back("Pairing: " + pr.note);

  if (pr.bonded) {
    notes.push_back(
        "Bond established" +
        (pr.device_name.empty() ? std::string() : " with " + pr.device_name) +
        (pr.paired_now ? " during this run"
                       : " (already present in the key store)"));
    audit_log("pair.bonded", target);
  } else {
    notes.push_back("Pairing did not complete: " +
                    (pr.error.empty() ? "no link key was stored" : pr.error));
    notes.emplace_back("If the peer shows a confirmation dialog, accept it: "
                       "pairing is two-sided and cannot be accepted remotely");
    audit_log("pair.failed", target + " " + pr.error);
  }
  return notes;
}

int Framework::verify_adapter() const {
  if (bt::iface_exists(iface_))
    return 0;

  // Without this check every module blamed the peer for a stale index:
  // "no device answered the inquiry" when hci2 had simply become hci0.
  LOG_ERROR("Adapter '" << iface_ << "' does not exist on this host");
  std::cout << style::yellow("[!]")
            << " HCI indexes are renumbered on every reboot or USB "
               "re-enumeration.\n"
            << style::yellow("[!]")
            << " Present now: " << bt::adapter_inventory() << "\n"
            << style::yellow("[!]")
            << " Re-run with the matching -i hciN, or omit -i to use the "
               "default controller.\n";
  return kUsage;
}

int Framework::run_module(const std::string &name, const std::string &target) {
  Module *m = ModuleRegistry::instance().get(name);
  if (!m) {
    LOG_ERROR("Unknown module: " << name);
    return kUsage;
  }

  if (const int rc = verify_adapter(); rc != 0)
    return rc;

  ModuleContext ctx;
  ctx.iface = iface_;
  ctx.output_dir = output_dir_;
  ctx.verbose = verbose_;
  ctx.debug = debug_;
  ctx.config = &config_;
  ctx.options = cli_options_;

  // Silently dropping --script on a module that never reads it would look like
  // the option worked. Say so instead.
  if (!ctx.options.empty() && m->option_help().empty()) {
    std::string keys;
    for (const auto &kv : ctx.options)
      keys += (keys.empty() ? "" : ", ") + kv.first;
    LOG_WARN("'" << m->name() << "' does not take per-module options; ignoring "
                 << keys);
  }

  if (m->needs_target()) {
    if (target.empty()) {
      LOG_ERROR("Module '" << name << "' requires -t <BD_ADDR>");
      return kUsage;
    }
    ctx.target = bt::normalize_addr(target);
    if (!bt::is_valid_addr(ctx.target)) {
      LOG_ERROR("Invalid BD_ADDR: " << target
                                    << " (expected AA:BB:CC:DD:EE:FF)");
      return kUsage;
    }
    if (!target_allowed(ctx.target))
      return kScopeDenied;
  }

  if (dry_run_) {
    std::cout << "[dry-run] " << m->name() << " [" << m->category() << "]";
    if (!ctx.target.empty())
      std::cout << " -> " << ctx.target;
    if (m->offensive()) {
      const bool in_scope = !scope_enforced_ || scope_.allows(ctx.target);
      const LabDecision d = evaluate_lab(lab_, in_scope);
      std::cout << " | offensive "
                << (d == LabDecision::Allowed
                        ? "(gate satisfied)"
                        : "(blocked: " + lab_denial_reason(d) + ")");
    }
    if (m->needs_target() && !scope_enforced_)
      std::cout << " | scope enforcement off";
    std::cout << "\n";
    if (m->offensive())
      std::cout << "    impact: " << m->impact() << "\n";
    audit_log("module.plan", m->name() + " " + ctx.target);
    return kOk;
  }

  if (m->offensive() && !offensive_gate(m, ctx.target))
    return kLabDenied;

  if (m->needs_target())
    ensure_adapter_ready();

  const std::vector<std::string> bond_notes = prepare_bond(m, ctx.target);

  if (m->scans_radio()) {
    std::cout << "\n[+] Antenna: " << adapter_label() << "\n";
    std::cout << "[+] Scanning now; results follow when the sweep ends\n";
    std::cout.flush();
  }

  LOG_INFO("Running module '"
           << m->name() << "' via " << adapter_label()
           << (ctx.target.empty() ? "" : " against " + ctx.target));
  audit_log("module.run",
            m->name() + " " + (ctx.target.empty() ? "(local)" : ctx.target));

  const auto started = std::chrono::steady_clock::now();
  ModuleResult r = m->run(ctx);
  r.elapsed_ms =
      static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - started)
                            .count());
  for (auto it = bond_notes.rbegin(); it != bond_notes.rend(); ++it)
    r.details.insert(r.details.begin(), *it);
  emit_result(m, ctx, r);
  record(m, ctx, r);
  return r.success ? kOk : kModuleFailed;
}

int Framework::run_category(const std::string &cat, const std::string &target) {
  if (const int rc = verify_adapter(); rc != 0)
    return rc;

  auto mods = ModuleRegistry::instance().by_category(cat);
  if (mods.empty()) {
    LOG_ERROR("Unknown category: " << cat);
    return kUsage;
  }

  // Fail once, before any radio work, instead of repeating the same denial for
  // every offensive module in the category.
  if (!lab_) {
    for (auto *m : mods) {
      if (m->offensive()) {
        LOG_ERROR("Category '" << cat
                               << "' contains offensive modules. Re-run with "
                                  "--lab.");
        audit_log("offensive.denied", "category=" + cat + " reason=no-lab");
        return kLabDenied;
      }
    }
  }

  int rc = kOk;
  for (auto *m : mods) {
    const int r = run_module(m->name(), m->needs_target() ? target : "");
    if (r != kOk)
      rc = (r == kScopeDenied) ? kScopeDenied : kModuleFailed;
  }
  return rc;
}

bool Framework::target_allowed(const std::string &target) {
  // Hard denylist, checked before anything else and independent of the scope
  // allowlist: a device that must never be touched stays untouched even when a
  // broad allowlist or a copy-pasted command would otherwise reach it.
  const std::string denied = config_.get("safety", "denied_macs", "");
  std::istringstream denied_stream(denied);
  std::string entry;
  while (std::getline(denied_stream, entry, ',')) {
    const auto first = entry.find_first_not_of(" \t");
    const auto last = entry.find_last_not_of(" \t");
    if (first == std::string::npos)
      continue;
    entry = entry.substr(first, last - first + 1);
    if (Scope::glob_match(entry, target)) {
      LOG_ERROR("Target " << target
                          << " is in the hard denylist ([safety] denied_macs) "
                             "and will never be touched");
      audit_log("safety.denied", target + " pattern=" + entry);
      return false;
    }
  }

  for (const auto &pattern : excludes_) {
    if (Scope::glob_match(pattern, target)) {
      LOG_INFO("Target " << target << " matches --exclude '" << pattern
                         << "', skipping");
      audit_log("scope.excluded", target + " pattern=" + pattern);
      return false;
    }
  }

  if (!scope_enforced_)
    return true;

  if (scope_.allows(target)) {
    audit_log("scope.allowed", target);
    return true;
  }

  LOG_ERROR("Target " << target
                      << " is outside the authorised scope allowlist");
  LOG_ERROR(
      "Add it to the scope file only if the rules of engagement cover it");
  audit_log("scope.denied", target);
  return false;
}

int Framework::check_config() const {
  std::cout << style::green("[+]") << " " << style::dim("Config: ")
            << (config_path_.empty() ? "(built-in defaults)" : config_path_)
            << "\n"
            << "    interface   : " << iface_ << "\n"
            << "    output_dir  : " << output_dir_ << "\n"
            << "    modules     : " << ModuleRegistry::instance().all().size()
            << "\n"
            << "    bluez dbus  : "
            << (bluedbus::available() ? "available (sd-bus)" : "unavailable")
            << "\n";

  const std::string db = config_.resolve_asset_path(
      config_.get("advisories", "file", "config/advisories.conf"));
  std::string db_err;
  const auto advisories = load_advisories(db, db_err);
  std::cout << "    advisories  : " << advisories.size() << " entr"
            << (advisories.size() == 1 ? "y" : "ies") << " from " << db << "\n";
  if (!db_err.empty())
    std::cout << "    [!] " << db_err << "\n";

  if (!scope_enforced_) {
    std::cout << "    scope       : not enforced (allowlist ignored)\n"
              << style::green("[+]") << " " << style::bold("Config OK") << "\n";
    return kOk;
  }

  std::cout << "    scope       : enforced, " << scope_.patterns().size()
            << " pattern(s)\n";
  if (scope_.patterns().empty()) {
    std::cout << style::yellow("[!]")
              << " Allowlist is empty: every target would be denied\n";
    return kUsage;
  }
  std::cout << style::green("[+]") << " " << style::bold("Config OK") << "\n";
  return kOk;
}

int Framework::check_scope(const std::string &target) const {
  const std::string addr = bt::normalize_addr(target);
  if (!bt::is_valid_addr(addr)) {
    LOG_ERROR("Invalid BD_ADDR: " << target << " (expected AA:BB:CC:DD:EE:FF)");
    return kUsage;
  }

  for (const auto &pattern : excludes_)
    if (Scope::glob_match(pattern, addr)) {
      std::cout << style::red("[-]") << " " << addr
                << " is excluded by --exclude '" << pattern << "'\n";
      return kScopeDenied;
    }

  if (!scope_enforced_) {
    std::cout
        << style::yellow("[!]") << " Scope is not enforced, so " << addr
        << " would be allowed. Enable [scope] enforce for a real check.\n";
    return kOk;
  }

  if (scope_.allows(addr)) {
    std::cout << style::green("[+]") << " " << addr
              << " is inside the authorised scope\n";
    return kOk;
  }

  std::cout << style::red("[-]") << " " << addr << " is "
            << style::red("OUTSIDE") << " the authorised scope\n";
  return kScopeDenied;
}

std::vector<std::string>
Framework::load_targets(const std::string &path) const {
  std::vector<std::string> out;
  std::ifstream in(path);
  if (!in) {
    LOG_ERROR("Cannot read target file: " << path);
    return out;
  }

  std::string line;
  int lineno = 0;
  while (std::getline(in, line)) {
    ++lineno;
    const auto start = line.find_first_not_of(" \t\r");
    if (start == std::string::npos)
      continue;
    line = line.substr(start);
    if (line[0] == '#')
      continue;
    const std::string addr = bt::normalize_addr(line);
    if (!bt::is_valid_addr(addr)) {
      LOG_WARN("Skipping invalid address on line " << lineno << ": " << line);
      continue;
    }
    out.push_back(addr);
  }
  return out;
}

int Framework::run_targets(const std::string &module,
                           const std::string &category,
                           const std::vector<std::string> &targets) {
  // In a batch, a target that is excluded or outside the allowlist is skipped
  // with a warning instead of aborting the whole run: one stale entry in a
  // fleet list must not hide the other results.
  std::vector<std::string> runnable;
  for (const auto &target : targets) {
    bool skipped = false;
    for (const auto &pattern : excludes_)
      if (Scope::glob_match(pattern, target)) {
        LOG_WARN("Skipping " << target << " (--exclude '" << pattern << "')");
        audit_log("scope.excluded", target + " pattern=" + pattern);
        skipped = true;
      }
    if (!skipped && scope_enforced_ && !scope_.allows(target)) {
      LOG_WARN("Skipping " << target << " (outside the allowlist)");
      audit_log("scope.skipped", target);
      skipped = true;
    }
    if (!skipped)
      runnable.push_back(target);
  }

  if (runnable.empty()) {
    LOG_ERROR("Every target was skipped (excluded or out of scope)");
    return kScopeDenied;
  }

  int rc = kOk;
  size_t index = 0;
  for (const auto &target : runnable) {
    ++index;
    if (!quiet_)
      std::cout << "\n[+] Target " << index << "/" << runnable.size() << ": "
                << target << "\n";
    const int r = !module.empty() ? run_module(module, target)
                                  : run_category(category, target);
    if (r != kOk && rc == kOk)
      rc = r;
  }
  return rc;
}

bool Framework::offensive_gate(Module *m, const std::string &target) {
  const bool in_scope = !scope_enforced_ || scope_.allows(target);
  const LabDecision decision = evaluate_lab(lab_, in_scope);

  if (decision != LabDecision::Allowed) {
    LOG_ERROR("'" << m->name() << "': " << lab_denial_reason(decision));
    audit_log("offensive.denied",
              m->name() + " " + target +
                  " reason=" + std::to_string(static_cast<int>(decision)));
    return false;
  }

  std::cout << "\n[!] OFFENSIVE MODULE: " << m->name() << "\n"
            << "    Target : " << target << "\n"
            << "    Impact : " << m->impact() << "\n"
            << "    The authors accept no liability for damage or misuse.\n\n";

  // One keystroke, only when a human is actually watching. With --lab and no
  // terminal the flag itself is the acknowledgement (scripts, CI, lab rigs).
  if (isatty(STDIN_FILENO) && !offensive_ack_) {
    std::cout << "Proceed? [y/N] " << std::flush;
    std::string answer;
    if (!std::getline(std::cin, answer))
      return false;
    if (answer.empty() || (answer[0] != 'y' && answer[0] != 'Y')) {
      std::cout << "Aborted. Nothing was sent.\n";
      audit_log("offensive.denied",
                m->name() + " " + target + " reason=operator-declined");
      return false;
    }
    offensive_ack_ = true;
  }

  audit_log("offensive.run", m->name() + " " + target);
  return true;
}

bool Framework::ensure_consent(bool accept_flag) {
  std::string detail;
  if (consent_recorded(&detail)) {
    LOG_DEBUG("Consent token found: " << detail);
    return true;
  }

  if (accept_flag) {
    std::string err;
    if (!write_consent(err)) {
      LOG_ERROR(err);
      return false;
    }
    audit_log("consent.record", "non-interactive via --accept-terms");
    LOG_INFO("Consent recorded in " << consent_token_path());
    return true;
  }

  print_disclaimer();

  if (!isatty(STDIN_FILENO)) {
    LOG_ERROR("No consent token and no terminal to prompt on.");
    LOG_ERROR("Re-run with --accept-terms once you have read the disclaimer.");
    return false;
  }

  std::cout << "Type 'I ACCEPT' to record consent in " << consent_token_path()
            << ", or 'no' to abort: " << std::flush;

  std::string answer;
  if (!std::getline(std::cin, answer))
    return false;

  if (answer != "I ACCEPT") {
    std::cout << "Consent not recorded. No radio operation was performed.\n";
    return false;
  }

  std::string err;
  if (!write_consent(err)) {
    LOG_ERROR(err);
    return false;
  }
  audit_log("consent.record", "interactive acknowledgement");
  std::cout << "[+] Consent recorded. Thank you.\n\n";
  return true;
}

bool Framework::bootstrap_environment(const std::string &cfg_path) {
  if (debug_)
    Logger::instance().set_level(LogLevel::DEBUG);
  else if (verbose_)
    Logger::instance().set_level(LogLevel::TRACE);
  else if (quiet_)
    Logger::instance().set_level(LogLevel::WARN);

  std::error_code ec;
  std::filesystem::create_directories("logs", ec);
  Logger::instance().set_file("logs/blueboy.log");

  if (config_.load(cfg_path)) {
    config_path_ = cfg_path;
    LOG_DEBUG("Configuration loaded: " << cfg_path);
    // Command-line choices must survive the config load, otherwise -i/-o look
    // like they work and reports silently land somewhere else.
    if (!iface_set_)
      iface_ = config_.get("general", "interface", iface_);
    if (!output_set_)
      output_dir_ = config_.get("general", "output_dir", output_dir_);
  } else {
    LOG_WARN("Config not found (" << cfg_path << "), using defaults");
  }

  writer_ = ReportWriter(output_dir_);
  return true;
}

int Framework::interactive() {
  std::cout << "Interactive mode. Type 'help' for commands, 'exit' to leave.\n";
  std::string line;

  while (true) {
    std::cout << "blueboy> " << std::flush;
    if (!std::getline(std::cin, line))
      break;

    std::istringstream is(line);
    std::string cmd, a1, a2;
    is >> cmd >> a1 >> a2;

    if (cmd.empty())
      continue;
    if (cmd == "exit" || cmd == "quit")
      break;
    if (cmd == "help") {
      std::cout << "  list | categories | scan | lescan\n"
                << "  run <module> <target> | category <cat> <target>\n"
                << "  consent | exit\n";
    } else if (cmd == "list") {
      list_modules();
    } else if (cmd == "categories") {
      list_categories();
    } else if (cmd == "scan") {
      do_scan();
    } else if (cmd == "lescan") {
      std::string err;
      bt::LeScanOptions opt;
      opt.seconds = config_.get_int("scan", "le_seconds", 8);
      auto devices = bt::le_scan(iface_, opt, err);
      for (const auto &d : devices)
        std::cout << "  " << d.address << "  " << d.name << "\n";
      if (!err.empty())
        std::cout << "  note: " << err << "\n";
    } else if (cmd == "run") {
      run_module(a1, a2);
    } else if (cmd == "category") {
      run_category(a1, a2);
    } else if (cmd == "consent") {
      std::string detail;
      if (consent_recorded(&detail))
        std::cout << "  stored: " << detail << "\n";
      else
        std::cout << "  no consent token on this host\n";
    } else {
      std::cout << "Unknown command '" << cmd << "'.\n";
    }
  }
  return kOk;
}

int Framework::run(int argc, char **argv) {
  static const option long_opts[] = {
      {"help", no_argument, nullptr, 'h'},
      {"version", no_argument, nullptr, 1007},
      {"list-modules", no_argument, nullptr, 'l'},
      {"list-categories", no_argument, nullptr, 'c'},
      {"interactive", no_argument, nullptr, 1006},
      {"module", required_argument, nullptr, 'm'},
      {"target", required_argument, nullptr, 't'},
      {"category", required_argument, nullptr, 1000},
      {"config", required_argument, nullptr, 1001},
      {"interface", required_argument, nullptr, 'i'},
      {"output", required_argument, nullptr, 'o'},
      {"scope", required_argument, nullptr, 1002},
      {"lab", no_argument, nullptr, 1009},
      {"accept-terms", no_argument, nullptr, 1003},
      {"show-consent", no_argument, nullptr, 1004},
      {"revoke-consent", no_argument, nullptr, 1005},
      {"scan", no_argument, nullptr, 's'},
      {"le-scan", no_argument, nullptr, 1008},
      {"quiet", no_argument, nullptr, 'q'},
      {"no-banner", no_argument, nullptr, 1011},
      {"dry-run", no_argument, nullptr, 1012},
      {"check-config", no_argument, nullptr, 1013},
      {"scope-check", required_argument, nullptr, 1014},
      {"targets", required_argument, nullptr, 'L'},
      {"exclude", required_argument, nullptr, 1015},
      {"no-elevate", no_argument, nullptr, 1016},
      {"script", required_argument, nullptr, 1017},
      {"channel", required_argument, nullptr, 1018},
      {"object", required_argument, nullptr, 1019},
      {"folder", required_argument, nullptr, 1020},
      {"name", required_argument, nullptr, 1021},
      {"number", required_argument, nullptr, 1022},
      {"message", required_argument, nullptr, 1023},
      {"option", required_argument, nullptr, 1024},
      {"verbose", no_argument, nullptr, 'v'},
      {"debug", no_argument, nullptr, 'd'},
      {"color", no_argument, nullptr, 1025},
      {"no-color", no_argument, nullptr, 1026},
      {nullptr, 0, nullptr, 0}};

  std::string cfg_path;
  std::string scope_path;
  std::string module;
  std::string target;
  std::string category;
  std::string targets_file;
  std::string scope_check;
  bool check_cfg = false;
  bool scan = false;
  bool le_scan = false;
  bool interactive_mode = false;
  bool accept_terms = false;
  bool show_consent = false;
  bool revoke = false;

  int c;
  while ((c = getopt_long(argc, argv, "hlcsm:t:i:o:L:qvdO:", long_opts,
                          nullptr)) != -1) {
    switch (c) {
    case 'h':
      print_banner();
      print_usage();
      return kOk;
    case 1007:
      std::cout << kToolName << " " << kVersion << "\n";
      return kOk;
    case 'l':
      list_modules();
      return kOk;
    case 'c':
      list_categories();
      return kOk;
    case 1006:
      interactive_mode = true;
      break;
    case 'm':
      module = optarg;
      break;
    case 't':
      target = optarg;
      break;
    case 'i':
      iface_ = optarg;
      iface_set_ = true;
      break;
    case 'o':
      output_dir_ = optarg;
      output_set_ = true;
      break;
    case 's':
      scan = true;
      break;
    case 1008:
      le_scan = true;
      break;
    case 'q':
      quiet_ = true;
      break;
    case 1011:
      no_banner_ = true;
      break;
    case 1012:
      dry_run_ = true;
      break;
    case 1013:
      check_cfg = true;
      break;
    case 1014:
      scope_check = optarg;
      break;
    case 'L':
      targets_file = optarg;
      break;
    case 1015:
      excludes_.emplace_back(optarg);
      break;
    case 1016:
      no_elevate_ = true;
      break;
    case 1017:
      cli_options_["script"] = optarg;
      break;
    case 1018:
      cli_options_["channel"] = optarg;
      break;
    case 1019:
      cli_options_["object"] = optarg;
      break;
    case 1020:
      cli_options_["folder"] = optarg;
      break;
    case 1021:
      cli_options_["name"] = optarg;
      break;
    case 1022:
      cli_options_["number"] = optarg;
      break;
    case 1023:
      cli_options_["message"] = optarg;
      break;
    case 'O':
    case 1024: {
      const std::string kv = optarg;
      const auto eq = kv.find('=');
      if (eq == std::string::npos || eq == 0 || eq + 1 == kv.size()) {
        LOG_ERROR("Bad --option '" << kv << "': expected key=value");
        return kUsage;
      }
      cli_options_[kv.substr(0, eq)] = kv.substr(eq + 1);
      break;
    }
    case 'v':
      verbose_ = true;
      break;
    case 'd':
      debug_ = true;
      break;
    case 1025:
      style::set_enabled(true);
      break;
    case 1026:
      style::set_enabled(false);
      break;
    case 1000:
      category = optarg;
      break;
    case 1001:
      cfg_path = optarg;
      break;
    case 1002:
      scope_path = optarg;
      break;
    case 1009:
      lab_ = true;
      break;
    case 1003:
      accept_terms = true;
      break;
    case 1004:
      show_consent = true;
      break;
    case 1005:
      revoke = true;
      break;
    default:
      print_usage();
      return kUsage;
    }
  }

  print_banner();

  if (revoke) {
    if (revoke_consent()) {
      audit_log("consent.revoke", "token removed by operator");
      std::cout << "[+] Consent token removed.\n";
      return kOk;
    }
    std::cout << "[!] No consent token to remove.\n";
    return kOk;
  }

  if (show_consent) {
    std::string detail;
    if (consent_recorded(&detail))
      std::cout << "[+] " << consent_token_path() << "\n    " << detail << "\n";
    else
      std::cout << "[!] No consent token recorded on this host.\n";
    return kOk;
  }

  // An explicit --config that cannot be read must not silently fall back to
  // defaults: that would drop the scope allowlist without telling the operator.
  const std::string cfg = resolve_config(cfg_path);
  if (!cfg_path.empty() && !std::filesystem::exists(cfg)) {
    LOG_ERROR("Config not found: " << cfg);
    LOG_ERROR("Refusing to run with defaults after an explicit --config");
    return kUsage;
  }
  bootstrap_environment(cfg);

  scope_enforced_ = config_.get_bool("scope", "enforce", false);
  if (scope_enforced_) {
    const std::string file =
        scope_path.empty()
            ? config_.resolve_asset_path(
                  config_.get("scope", "allowlist_file", ""))
            : scope_path;
    if (file.empty()) {
      LOG_ERROR("[scope] enforce is on but no allowlist_file is configured");
      return kScopeDenied;
    }
    std::string err;
    if (!scope_.load_file(file, err)) {
      LOG_ERROR("Scope is enforced and cannot be loaded: " << err);
      LOG_ERROR(
          "Refusing to run. Fix the allowlist or disable [scope] enforce");
      return kScopeDenied;
    }
    LOG_INFO("Scope enforcement active (" << scope_.patterns().size()
                                          << " pattern(s), source: " << file
                                          << ")");
  } else if (!scope_path.empty()) {
    LOG_WARN("--scope supplied but [scope] enforce is off in the config");
  }

  // Offline or planning modes: no consent needed, nothing touches radio.
  if (check_cfg)
    return check_config();
  if (!scope_check.empty())
    return check_scope(scope_check);

  if (!targets_file.empty() && module.empty() && category.empty()) {
    LOG_ERROR("-L/--targets needs -m <module> or --category <name>");
    return kUsage;
  }

  if (!cli_options_.empty() && module.empty() && category.empty()) {
    LOG_ERROR("--script/--channel/--object/--folder/--name/--number/--message/"
              "-O tune one module: add -m <module>");
    return kUsage;
  }

  std::vector<std::string> targets;
  if (!targets_file.empty()) {
    targets = load_targets(targets_file);
    if (targets.empty()) {
      LOG_ERROR("No usable target in " << targets_file);
      return kUsage;
    }
    if (!target.empty())
      LOG_WARN("-t is ignored because -L was supplied (" << targets.size()
                                                         << " target(s))");
  }

  // Everything below touches radio hardware or third-party devices.
  if (!dry_run_ && (scan || le_scan || interactive_mode || !module.empty() ||
                    !category.empty())) {
    if (!ensure_consent(accept_terms))
      return kConsentRequired;
  }

  // Radio work needs CAP_NET_RAW (sockets) and CAP_NET_ADMIN (HCI connect,
  // pairing, adapter power). Ask sudo once instead of making the operator
  // re-run the command by hand; the child does the actual work.
  // Only modules that genuinely open raw HCI sockets or bonding need this;
  // SDP, L2CAP and RFCOMM client sockets are unprivileged, so a plain
  // enumeration run must not trigger a password prompt.
  bool wants_privileges = scan || le_scan;
  if (!module.empty()) {
    if (Module *m = ModuleRegistry::instance().get(module))
      wants_privileges =
          wants_privileges || m->offensive() || m->needs_raw_hci();
  }
  if (!category.empty()) {
    for (Module *m : ModuleRegistry::instance().by_category(category))
      if (m->offensive() || m->needs_raw_hci())
        wants_privileges = true;
  }

  if (!dry_run_ && wants_privileges) {
    const bool allowed = !no_elevate_ &&
                         config_.get_bool("runtime", "auto_elevate", true) &&
                         ::isatty(STDIN_FILENO);
    const std::string reason =
        module.empty() ? std::string("adapter access") : "module " + module;
    const priv::ElevationResult el = priv::elevate(argc, argv, allowed, reason);
    if (el.reexeced) {
      // 127 means sudo itself never ran (not installed, or refused); report it
      // as a usage problem instead of leaking an unrelated exit code.
      const int code = el.code == 127 ? kUsage : el.code;
      if (code != 0)
        LOG_ERROR(el.message);
      return code;
    }
    if (priv::sufficient(priv::current()))
      LOG_DEBUG(el.message);
    else
      LOG_WARN(el.message);
  }

  LOG_INFO("Loaded " << ModuleRegistry::instance().all().size()
                     << " module(s)");
  audit_log("session.start",
            "iface=" + iface_ + " output=" + output_dir_ +
                (module.empty() ? "" : " module=" + module) +
                (category.empty() ? "" : " category=" + category));

  int rc = kOk;
  if (scan) {
    if (dry_run_) {
      std::cout << "[dry-run] BR/EDR inquiry on " << iface_ << " for "
                << config_.get_int("scan", "inquiry_seconds", 10) << "s\n";
      return kOk;
    }
    ensure_adapter_ready();
    rc = do_scan();
  } else if (le_scan) {
    if (dry_run_) {
      std::cout << "[dry-run] BLE advertising scan on " << iface_ << " for "
                << config_.get_int("scan", "le_seconds", 8) << "s\n";
      return kOk;
    }
    bt::LeScanOptions opt;
    opt.seconds = config_.get_int("scan", "le_seconds", 8);
    opt.max_devices = config_.get_int("scan", "max_devices", 64);
    std::cout << "\n[+] Antenna: " << adapter_label() << "\n";
    std::cout << "[+] Scanning: BLE advertising, " << opt.seconds
              << "s, no connections\n";
    std::cout.flush();

    std::string err;
    auto devices = bt::le_scan(iface_, opt, err);
    std::cout << "\n[+] Found " << devices.size() << " BLE advertiser(s):\n\n";
    for (const auto &d : devices) {
      std::cout << "  " << d.address << "  " << d.name << "  (RSSI "
                << static_cast<int>(d.rssi) << ")\n";
    }
    std::cout << "\n";
    if (!err.empty())
      std::cout << "    note: " << err << "\n\n";
    audit_log("scan.le", iface_ + " found=" + std::to_string(devices.size()));
    rc = err.empty() ? kOk : kModuleFailed;
  } else if (!module.empty()) {
    rc = targets.empty() ? run_module(module, target)
                         : run_targets(module, "", targets);
  } else if (!category.empty()) {
    rc = targets.empty() ? run_category(category, target)
                         : run_targets("", category, targets);
  } else if (interactive_mode)
    rc = interactive();
  else
    print_usage();

  print_session_summary();

  if (!session_.empty() && writer_.write_session(session_, adapter_label()))
    std::cout << "[+] Session report: " << writer_.session_path() << "\n";

  audit_log("session.end", "rc=" + std::to_string(rc));
  return rc;
}

} // namespace blueboy
