// Minimal dependency-free test runner: returns non-zero when any check fails.
#include "core/advisories.h"
#include "core/bluez_pair.h"
#include "core/bluez_store.h"
#include "core/bt.h"
#include "core/config.h"
#include "core/lab.h"
#include "core/module.h"
#include "core/oui.h"
#include "core/report.h"
#include "core/style.h"
#include "core/roe.h"

#include <cerrno>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool cond, const std::string &what) {
  ++g_checks;
  if (!cond) {
    ++g_failures;
    std::printf("FAIL: %s\n", what.c_str());
  }
}

std::string temp_file(const std::string &name, const std::string &body) {
  const auto path = std::filesystem::temp_directory_path() / name;
  std::ofstream f(path);
  f << body;
  return path.string();
}

void test_config() {
  const std::string path = temp_file(
      "blueboy_test.conf",
      "# comment\n"
      "[general]\n"
      "interface = hci1\n"
      "timeout = 12\n"
      "\n"
      "[scope]\n"
      "enforce = yes\n"
      "ratio = 0.75\n");

  blueboy::Config cfg;
  check(cfg.load(path), "config loads from disk");
  check(cfg.get("general", "interface") == "hci1", "string value parsed");
  check(cfg.get_int("general", "timeout", 0) == 12, "int value parsed");
  check(cfg.get_int("general", "missing", 7) == 7, "int default used");
  check(cfg.get_bool("scope", "enforce", false), "bool value parsed");
  check(cfg.get_bool("scope", "absent", true), "bool default used");
  check(cfg.get_double("scope", "ratio", 0.0) == 0.75, "double value parsed");

  blueboy::Config missing;
  check(!missing.load("/nonexistent/blueboy.conf"), "missing config rejected");
  check(missing.get("general", "interface", "hci0") == "hci0",
        "defaults apply without a config");

  std::filesystem::remove(path);
}

void test_scope() {
  using blueboy::Scope;

  check(Scope::glob_match("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
        "scope match is case-insensitive");
  check(Scope::glob_match("AA:BB:CC:*", "AA:BB:CC:11:22:33"),
        "scope prefix wildcard matches");
  check(!Scope::glob_match("AA:BB:CC:*", "AA:BB:DD:11:22:33"),
        "scope prefix wildcard rejects other prefixes");
  check(Scope::glob_match("*", "AA:BB:CC:DD:EE:FF"), "scope star matches all");
  check(Scope::glob_match("AA:BB:CC:DD:EE:F?", "AA:BB:CC:DD:EE:FF"),
        "scope question mark matches one character");
  check(!Scope::glob_match("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE"),
        "scope rejects shorter address");

  Scope scope;
  check(!scope.allows("AA:BB:CC:DD:EE:FF"), "empty scope denies by default");
  scope.add_pattern("AA:BB:CC:*");
  check(scope.allows("AA:BB:CC:DD:EE:FF"), "added pattern allows target");
  check(!scope.allows("11:22:33:44:55:66"), "unlisted target is denied");

  const std::string path =
      temp_file("blueboy_scope.conf",
                "# authorised lab\n"
                "AA:BB:CC:DD:EE:FF\n"
                "\n"
                "11:22:33:*\n");
  Scope loaded;
  std::string err;
  check(loaded.load_file(path, err), "scope file loads");
  check(loaded.patterns().size() == 2, "comments and blank lines skipped");
  check(loaded.allows("AA:BB:CC:DD:EE:FF"), "exact entry allowed");
  check(loaded.allows("11:22:33:AA:BB:CC"), "wildcard entry allowed");
  check(!loaded.allows("99:99:99:99:99:99"), "unknown entry denied");

  std::filesystem::remove(path);

  std::string load_err;
  Scope bad;
  check(!bad.load_file("/nonexistent/scope.conf", load_err),
        "missing scope file fails closed");
}

void test_json_escape() {
  using blueboy::ReportWriter;

  check(ReportWriter::json_escape("plain") == "plain", "plain text unchanged");
  check(ReportWriter::json_escape("a\"b") == "a\\\"b", "quote escaped");
  check(ReportWriter::json_escape("a\\b") == "a\\\\b", "backslash escaped");
  check(ReportWriter::json_escape("a\nb") == "a\\nb", "newline escaped");
  check(ReportWriter::json_escape("a\tb") == "a\\tb", "tab escaped");
  check(ReportWriter::json_escape(std::string("\x01")) == "\\u0001",
        "control byte escaped as unicode");
  check(ReportWriter::json_escape("ñandú") == "ñandú", "utf-8 preserved");
}

void test_address() {
  check(blueboy::bt::is_valid_addr("AA:BB:CC:DD:EE:FF"),
        "valid address accepted");
  check(!blueboy::bt::is_valid_addr("not-an-address"),
        "garbage address rejected");
  check(!blueboy::bt::is_valid_addr("AA:BB:CC:DD:EE"),
        "short address rejected");
  check(blueboy::bt::normalize_addr("aa:bb:cc:dd:ee:ff") ==
            "AA:BB:CC:DD:EE:FF",
        "address normalised");
}

void test_report_writer() {
  namespace fs = std::filesystem;
  const fs::path dir = fs::temp_directory_path() / "blueboy_test_reports";
  fs::remove_all(dir);

  blueboy::ReportWriter writer(dir.string());
  blueboy::ReportEntry entry;
  entry.module = "sdp_enum";
  entry.category = "reconnaissance";
  entry.target = "AA:BB:CC:DD:EE:FF";
  entry.summary = "found \"2\" records";
  entry.success = true;
  entry.details.push_back("line one");
  entry.recommendations.push_back("disable unused services");
  entry.timestamp = blueboy::timestamp_compact();

  check(writer.write_module(entry), "module report written");
  check(fs::exists(dir / ("sdp_enum_" + entry.timestamp + ".json")),
        "json report exists");

  std::ifstream js(dir / ("sdp_enum_" + entry.timestamp + ".json"));
  std::string body((std::istreambuf_iterator<char>(js)),
                   std::istreambuf_iterator<char>());
  check(body.find("\"summary\": \"found \\\"2\\\" records\"") !=
            std::string::npos,
        "summary is escaped in json output");

  check(writer.write_session({entry}, "hci0"), "session report written");
  check(fs::exists(writer.session_path()), "session file exists");

  fs::remove_all(dir);
}

void test_lab_gate() {
  using blueboy::LabDecision;
  using blueboy::evaluate_lab;

  check(evaluate_lab(true, true) == LabDecision::Allowed,
        "lab gate allows an in-scope target with --lab");
  check(evaluate_lab(false, true) == LabDecision::LabFlagMissing,
        "lab gate needs --lab");
  check(evaluate_lab(false, false) == LabDecision::LabFlagMissing,
        "missing --lab is reported before scope");
  check(evaluate_lab(true, false) == LabDecision::OutOfScope,
        "lab gate rejects out-of-scope targets");
  check(!blueboy::lab_denial_reason(LabDecision::LabFlagMissing).empty(),
        "denial reason explains the missing flag");
  check(!blueboy::lab_denial_reason(LabDecision::OutOfScope).empty(),
        "denial reason explains the allowlist");
}

void test_oui() {
  using namespace blueboy::oui;

  check(prefix_key("00-1A-7D") == "001A7D", "IEEE prefix normalised");
  check(prefix_key("00:1a:7d") == "001A7D", "colon prefix normalised");
  check(prefix_key("not-a-prefix").empty(), "garbage prefix rejected");

  std::string prefix, vendor;
  check(parse_oui_line("00-1A-7D   (hex)\t\tcyber-blue(HK)Ltd", prefix,
                       vendor) &&
            prefix == "001A7D" && vendor == "cyber-blue(HK)Ltd",
        "IEEE line parsed");
  check(parse_oui_line("001A7D cyber-blue(HK)Ltd", prefix, vendor) &&
            prefix == "001A7D" && vendor == "cyber-blue(HK)Ltd",
        "nmap line parsed");
  check(!parse_oui_line("OUI/MA-L  Organization", prefix, vendor),
        "header line ignored");
  check(!parse_oui_line("# comment", prefix, vendor), "comment ignored");

  const std::string path = temp_file(
      "blueboy_oui.txt",
      "OUI/MA-L    Organization\n"
      "00-1A-7D   (hex)\t\tcyber-blue(HK)Ltd\n"
      "001122 some-vendor\n");
  check(vendor_from_file(path, "00:1A:7D:11:22:33") == "cyber-blue(HK)Ltd",
        "vendor resolved from file");
  check(vendor_from_file(path, "00:11:22:33:44:55") == "some-vendor",
        "nmap entry resolved from file");
  check(vendor_from_file(path, "AA:BB:CC:DD:EE:FF").empty(),
        "unknown prefix returns empty");
  std::filesystem::remove(path);
}

void test_pairing_helpers() {
  using namespace blueboy::bluedbus;

  check(device_path("hci1", "ec:08:e5:5c:59:4d") ==
            "/org/bluez/hci1/dev_EC_08_E5_5C_59_4D",
        "device path is uppercased and colon-free");

  const auto pins = parse_pins(" 0000, 1234 ,, 1111 ");
  check(pins.size() == 3 && pins[0] == "0000" && pins[1] == "1234" &&
            pins[2] == "1111",
        "pin list ignores blanks and spaces");

  check(pin_to_passkey("1234") == 1234u, "numeric pin becomes a passkey");
  check(pin_to_passkey("12ab") == 0u, "non-numeric pin falls back to 0");
  check(pin_to_passkey("9999999") <= 999999u, "passkey is clamped");
}

void test_verdicts() {
  using namespace blueboy;

  check(std::string(verdict_label(Verdict::Vulnerable)) == "VULNERABLE",
        "vulnerable verdict labelled");
  check(std::string(verdict_label(Verdict::NotVulnerable)) == "NOT VULNERABLE",
        "not-vulnerable verdict labelled");
  check(std::string(verdict_label(Verdict::Inconclusive)) == "INCONCLUSIVE",
        "inconclusive verdict labelled");
  check(std::string(verdict_label(Verdict::NotApplicable)) == "N/A",
        "not-applicable verdict labelled");

  ModuleResult r;
  check(r.verdict == Verdict::NotApplicable,
        "a module that says nothing makes no claim");
  r.conclude(Verdict::Vulnerable, "evidence");
  check(r.verdict == Verdict::Vulnerable && r.verdict_reason == "evidence",
        "conclude records verdict and reason");
}

void test_module_options() {
  using namespace blueboy;

  ModuleContext ctx;
  check(ctx.opt("script", "none") == "none",
        "missing option falls back to its default");
  check(ctx.opt_int("channel", 7) == 7,
        "missing integer option falls back to its default");

  ctx.options["script"] = "/tmp/poc.duck";
  ctx.options["channel"] = "12";
  check(ctx.opt("script") == "/tmp/poc.duck",
        "option value reaches the module");
  check(ctx.opt_int("channel", 0) == 12, "integer option is parsed");
  check(ctx.opt("channel") == "12", "integer option keeps its text form");

  ctx.options["channel"] = "not-a-number";
  check(ctx.opt_int("channel", 3) == 3,
        "a malformed integer option falls back instead of throwing");
  ctx.options["channel"].clear();
  check(ctx.opt_int("channel", 3) == 3, "empty option is treated as unset");
}

void test_bluez_store() {
  using blueboy::bluez::Bond;

  Bond bond;
  check(blueboy::bluez::parse_settings_text("[General]\nName=Test Phone\n\n"
                                            "[LinkKey]\nKey=0A1B2C\nType=4\n",
                                            bond),
        "settings text parsed");
  check(bond.name == "Test Phone", "bond name parsed");
  check(bond.has_link_key, "link key presence detected");
  check(bond.key_type == "legacy PIN", "legacy key type labelled");

  Bond modern;
  check(blueboy::bluez::parse_settings_text("[LinkKey]\nKey=AA\nType=8\n", modern),
        "modern key parsed");
  check(modern.key_type == "Secure Connections", "SC key type labelled");

  Bond empty;
  check(!blueboy::bluez::parse_settings_text("# nothing here\n", empty),
        "unrelated text rejected");

  std::string err;
  const auto none = blueboy::bluez::read_bonds("/nonexistent/bluez", err);
  check(none.empty() && !err.empty(), "missing bond store reported");
}

void test_advisories() {
  using blueboy::Advisory;
  using blueboy::advisory_matches;
  using blueboy::load_advisories;
  using blueboy::severity_rank;

  const std::string path = temp_file(
      "blueboy_advisories.conf",
      "# test database\n"
      "[low_one]\n"
      "name = Low one\n"
      "cves = CVE-0000-0001\n"
      "class = info-leak\n"
      "severity = low\n"
      "match = any\n"
      "fixed = 1.0\n"
      "\n"
      "[fast_pair_one]\n"
      "name = Fast Pair one\n"
      "cves = CVE-2025-36911\n"
      "class = hijack\n"
      "severity = critical\n"
      "match = fast_pair\n"
      "vendors = Sony, JBL\n"
      "condition = advertised\n");

  std::string err;
  const auto advisories = load_advisories(path, err);
  check(advisories.size() == 2, "both advisories loaded");
  check(err.empty(), "clean database reports no error");
  check(!advisories.empty() && advisories.front().severity == "critical",
        "entries sorted by severity");
  check(severity_rank("critical") < severity_rank("low"),
        "severity ranking ordered");

  Advisory fast;
  for (const auto &a : advisories)
    if (a.key == "fast_pair_one")
      fast = a;
  check(fast.vendors.size() == 2, "vendor list split");

  check(advisory_matches(fast, true, true, true, true, "Sony Corporation"),
        "fast pair match with vendor");
  check(!advisory_matches(fast, true, true, true, true, "Earda Technologies"),
        "vendor filter rejects other vendors");
  check(!advisory_matches(fast, true, true, true, false, "Sony"),
        "fast pair surface missing");

  Advisory any;
  for (const auto &a : advisories)
    if (a.key == "low_one")
      any = a;
  check(advisory_matches(any, false, true, false, false, ""),
        "any-match needs one reachable surface");
  check(!advisory_matches(any, false, false, false, false, ""),
        "any-match fails without a surface");

  Advisory ble;
  ble.name = "BLE only";
  ble.match = "ble";
  check(!advisory_matches(ble, true, true, true, true, "Motorola"),
        "BLE-only advisory never matches a BR/EDR fingerprint");

  const std::string broken = temp_file(
      "blueboy_advisories_broken.conf",
      "[incomplete]\nseverity = high\n");
  std::string broken_err;
  const auto none = load_advisories(broken, broken_err);
  check(none.empty() && !broken_err.empty(), "incomplete entry reported");

  std::string missing_err;
  check(load_advisories("/nonexistent/advisories.conf", missing_err).empty() &&
            !missing_err.empty(),
        "missing database reported");

  std::filesystem::remove(path);
  std::filesystem::remove(broken);
}

void test_platform_and_style() {
  using blueboy::Advisory;
  using blueboy::platform_matches;
  using blueboy::known_platform;

  Advisory bluez_only;
  bluez_only.platform = "bluez";
  check(!platform_matches(bluez_only, {"android"}),
        "bluez advisory rejected on an android peer");
  check(platform_matches(bluez_only, {"bluez"}),
        "bluez advisory accepted on a bluez peer");
  check(!platform_matches(bluez_only, {}),
        "unknown platform cannot satisfy a specific one");

  Advisory any;
  any.platform = "any";
  check(platform_matches(any, {}), "any-platform advisory is always plausible");
  check(known_platform("zephyr") && !known_platform("symbian"),
        "platform tokens validated");

  // Colour is cosmetic: disabling it must return the text byte for byte.
  blueboy::style::set_enabled(false);
  check(blueboy::style::paint("x", "\033[31m") == "x",
        "paint is a no-op when colour is off");
  check(std::string(blueboy::style::verdict(blueboy::Verdict::Vulnerable)) ==
            "VULNERABLE",
        "verdict label unchanged without colour");

  blueboy::style::set_enabled(true);
  const std::string painted = blueboy::style::paint("x", "\033[31m");
  check(painted == "\033[31mx\033[0m", "paint wraps when colour is on");
  check(blueboy::style::verdict(blueboy::Verdict::NotVulnerable).find(
            "NOT VULNERABLE") != std::string::npos,
        "verdict keeps its label when colour is on");
  blueboy::style::set_enabled(false);
}

} // namespace

void test_containment() {
  // A cage that leaks a television makes every offensive run unsafe, so the
  // classification has to be right more than it has to be clever.
  const std::vector<std::string> fixtures = {"AA:BB:CC:*", "11:22:33:44:55:66"};
  const auto mixed = blueboy::classify_containment(
      {"AA:BB:CC:11:22:33", "11:22:33:44:55:66", "DE:AD:BE:EF:00:01"},
      fixtures);
  check(mixed.allowed == 2 && mixed.foreign == 1,
        "containment separates fixtures from foreign devices");

  const auto only_fixtures = blueboy::classify_containment(
      {"aa:bb:cc:99:88:77"}, fixtures);
  check(only_fixtures.allowed == 1 && only_fixtures.foreign == 0,
        "containment matching is case-insensitive");

  const auto empty = blueboy::classify_containment({}, fixtures);
  check(empty.allowed == 0 && empty.foreign == 0,
        "an empty scan classifies nothing (not a clean cage)");
}

void test_bt_helpers() {
  // Adapter presence must not depend on CAP_NET_RAW: sysfs answers for any
  // user, while hci_devid() needs an HCI socket. Trusting the socket made an
  // unprivileged run report "no adapters present" on a host with two.
  const bool sysfs_hci0 = std::filesystem::exists("/sys/class/bluetooth/hci0");
  check(blueboy::bt::iface_exists("hci0") == sysfs_hci0,
        "adapter presence follows sysfs, not an HCI socket");
  check(!blueboy::bt::iface_exists("hci99"),
        "a bogus adapter is reported absent");

  const std::string unreachable =
      blueboy::bt::socket_error_text(EHOSTUNREACH, "connect");
  check(unreachable.find("local cause") != std::string::npos,
        "host-unreachable is labelled as a local cause");
  check(blueboy::bt::socket_error_text(EPERM, "bind").find("CAP_NET_RAW") !=
            std::string::npos,
        "permission failure names the missing capability");
  check(blueboy::bt::socket_error_text(ECONNREFUSED, "connect").find(
            "local cause") == std::string::npos,
        "a peer refusal is not labelled as a local cause");
}

void test_asset_paths() {
  // A packaged install keeps config next to advisories.conf under
  // /usr/share/blueboy, while the binary runs from /usr/bin. Relative asset
  // paths must resolve against the config file, not the cwd.
  const auto dir = std::filesystem::temp_directory_path() / "blueboy_assets";
  std::filesystem::create_directories(dir);
  // Deliberately not "advisories.conf": this test runs from the repo root,
  // where config/advisories.conf exists and the cwd-first rule would win.
  std::ofstream(dir / "probe.conf") << "[x]\nname = x\n";
  const std::string cfg = (dir / "default.conf").string();
  std::ofstream(cfg) << "[advisories]\nfile = config/probe.conf\n";

  blueboy::Config c;
  check(c.load(cfg), "packaged config loads");
  const std::string rel = c.get("advisories", "file", "");
  check(c.resolve_asset_path(rel).find("blueboy_assets") != std::string::npos,
        "relative asset path resolves beside the config file");
  check(c.resolve_asset_path("/etc/hostname") == "/etc/hostname",
        "absolute asset paths are left untouched");
}

void test_wrap() {
  // Console wrapping must never break an address or a CVE id mid-token: a
  // split BD_ADDR is unreadable and a split CVE cannot be pasted anywhere.
  const auto lines = blueboy::style::wrap(
      "the cage is not isolating the radio: 2 device(s) are audible", 24);
  check(lines.size() >= 2, "long prose wraps onto several lines");
  for (const auto &l : lines)
    check(l.size() <= 24, "no wrapped line exceeds the requested width");

  const auto token = blueboy::style::wrap("AA:BB:CC:DD:EE:FF", 8);
  check(token.size() == 1 && token.front() == "AA:BB:CC:DD:EE:FF",
        "an address wider than the column is kept whole");

  const auto empty = blueboy::style::wrap("", 40);
  check(empty.size() == 1 && empty.front().empty(),
        "wrapping empty text yields one empty line");
}

int main() {
  test_config();
  test_scope();
  test_json_escape();
  test_address();
  test_report_writer();
  test_lab_gate();
  test_oui();
  test_bluez_store();
  test_pairing_helpers();
  test_verdicts();
  test_module_options();
  test_advisories();
  test_platform_and_style();
  test_bt_helpers();
  test_containment();
  test_wrap();
  test_asset_paths();

  std::printf("%d checks, %d failure(s)\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
