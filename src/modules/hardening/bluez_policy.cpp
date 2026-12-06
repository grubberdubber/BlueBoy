#include "core/config.h"
#include "core/module.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <map>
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

std::string trim(const std::string &s) {
  const auto first = s.find_first_not_of(" \t\r\n");
  if (first == std::string::npos)
    return {};
  const auto last = s.find_last_not_of(" \t\r\n");
  return s.substr(first, last - first + 1);
}

struct Rule {
  const char *section;
  const char *key;
  const char *bad_value;
  const char *why;
  const char *advice;
};

// Only explicit, unambiguous values are flagged. BlueZ's compiled-in defaults
// are already conservative for these keys, so an absent file is not a finding.
const Rule kRules[] = {
    {"Policy", "JustWorksRepairing", "always",
     "a bonded peer can re-pair without any user confirmation, which re-opens "
     "the window an attacker needs to swap keys",
     "Set JustWorksRepairing = never (or confirm) in [Policy]"},
    {"General", "FastConnectable", "true",
     "page scan runs at full duty cycle, so the adapter is reachable faster "
     "and consumes more power while pairing windows are closed",
     "Set FastConnectable = false outside deliberate pairing windows"},
    {"General", "DiscoverableTimeout", "0",
     "a timeout of 0 means the adapter never stops being discoverable",
     "Use DiscoverableTimeout = 180 or less and start discoverability only "
     "when pairing"},
    {"General", "Privacy", "off",
     "BLE traffic uses a stable address, so a listener can follow the device "
     "across the room and over time",
     "Set Privacy = device when the adapter uses BLE"},
};

class BluezPolicy : public Module {
public:
  std::string name() const override { return "bluez_policy"; }
  std::string category() const override { return "hardening"; }
  std::string description() const override {
    return "Audit /etc/bluetooth/main.conf for insecure BlueZ policy values";
  }
  std::string requirements() const override {
    return "read access to the BlueZ configuration (no radio, no privilege)";
  }
  bool needs_target() const override { return false; }
  bool uses_adapter() const override { return false; }

  std::vector<std::string> option_help() const override {
    return {"-O main_conf=<path>  audit another main.conf (default: "
            "[bluez] main_conf)"};
  }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    const std::string path =
        ctx.opt("main_conf",
                ctx.config ? ctx.config->get("bluez", "main_conf",
                                             "/etc/bluetooth/main.conf")
                           : "/etc/bluetooth/main.conf");

    std::ifstream in(path);
    if (!in.is_open()) {
      r.summary = "BlueZ configuration is not readable: " + path;
      r.conclude(Verdict::Inconclusive,
                 "no policy file to audit; BlueZ defaults apply but cannot be "
                 "verified");
      r.add("Expected file: " + path);
      r.add("BlueZ ships conservative defaults for these keys, so a missing "
            "file is not itself a weakness");
      r.advise("Install the BlueZ configuration or point the module at it with "
               "-O main_conf=<path>");
      return r;
    }

    // section -> key -> value, both lower-cased for comparison.
    std::map<std::string, std::map<std::string, std::string>> values;
    std::string section;
    std::string line;
    while (std::getline(in, line)) {
      const auto hash = line.find_first_of("#;");
      if (hash != std::string::npos)
        line.erase(hash);
      const std::string text = trim(line);
      if (text.empty())
        continue;
      if (text.front() == '[' && text.back() == ']') {
        section = lower(trim(text.substr(1, text.size() - 2)));
        continue;
      }
      const auto eq = text.find('=');
      if (eq == std::string::npos)
        continue;
      values[section][lower(trim(text.substr(0, eq)))] =
          trim(text.substr(eq + 1));
    }

    int findings = 0;
    int reviewed = 0;
    r.add("Configuration: " + path);
    for (const auto &rule : kRules) {
      const auto sec = values.find(lower(rule.section));
      if (sec == values.end())
        continue;
      const auto key = sec->second.find(lower(rule.key));
      if (key == sec->second.end())
        continue;
      ++reviewed;

      if (lower(key->second) == lower(rule.bad_value)) {
        ++findings;
        r.add(std::string("[") + rule.section + "] " + rule.key + " = " +
              key->second + "  (insecure)");
        r.add(std::string("    why: ") + rule.why);
      } else {
        r.add(std::string("[") + rule.section + "] " + rule.key + " = " +
              key->second + "  (ok)");
      }
    }

    r.add("Explicitly reviewed keys: " + std::to_string(reviewed) + " of " +
          std::to_string(sizeof(kRules) / sizeof(kRules[0])));
    r.add("Keys left at the built-in default: the file does not mention them, "
          "so BlueZ's compiled-in value applies");

    r.success = true;
    if (findings > 0) {
      r.summary = std::to_string(findings) +
                  " insecure BlueZ policy value(s) in " + path;
      r.conclude(Verdict::Vulnerable,
                 std::to_string(findings) +
                     " explicitly insecure [General]/[Policy] value(s)");
      for (const auto &rule : kRules) {
        const auto sec = values.find(lower(rule.section));
        if (sec == values.end())
          continue;
        const auto key = sec->second.find(lower(rule.key));
        if (key != sec->second.end() && lower(key->second) == lower(rule.bad_value))
          r.advise(rule.advice);
      }
    } else {
      r.summary = reviewed == 0
                      ? "No auditable policy keys set in " + path
                      : std::to_string(reviewed) +
                            " policy key(s) set, none insecure";
      r.conclude(reviewed == 0
                     ? Verdict::Inconclusive
                     : Verdict::NotVulnerable,
                 reviewed == 0
                     ? "the file sets none of the audited keys; the defaults "
                       "apply and cannot be checked here"
                     : "every audited key is set to a safe value");
      if (reviewed > 0)
        r.advise("Keep the policy file under configuration management so a "
                 "hardened value is not lost on the next BlueZ update");
    }

    r.advise("Distribute the same policy to every host in the fleet: one "
             "outlier with FastConnectable or JustWorksRepairing widens the "
             "attack surface of the whole estate");
    return r;
  }
};

REGISTER_MODULE(BluezPolicy);
} // namespace
