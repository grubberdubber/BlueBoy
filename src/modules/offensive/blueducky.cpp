#include "core/bt.h"
#include "core/config.h"
#include "core/module.h"
#include "hci_probe.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>

namespace {
using namespace blueboy;

constexpr std::size_t kMaxScriptBytes = 64 * 1024;

/// What a DuckyScript file will actually do, so the operator sees the cost of
/// the payload before it is typed anywhere: how many keystrokes it injects and
/// how long the target sits there being driven.
struct ScriptStats {
  int lines = 0;
  int commands = 0;
  int keystrokes = 0;
  int delays_ms = 0;
  int repeats = 0;
  std::map<std::string, int> by_command;
  std::vector<std::string> risky;
};

std::string upper(std::string s) {
  for (char &c : s)
    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return s;
}

std::string trim(const std::string &s) {
  const auto a = s.find_first_not_of(" \t\r\n");
  if (a == std::string::npos)
    return {};
  const auto b = s.find_last_not_of(" \t\r\n");
  return s.substr(a, b - a + 1);
}

/// Commands that type something the target cannot undo. They are legal in a
/// lab payload but the report has to flag them, because a keystroke that
/// formats a disk is the difference between a demo and an incident.
bool is_destructive(const std::string &text) {
  static const char *kBad[] = {"FORMAT ",  "DEL ",     "DELTREE ",
                               "RD /S",   "RM -RF",   "SHUTDOWN",
                               "STOP-PROCESS", "REMOVE-ITEM", "DISKPART",
                               "MKFS",    "DD IF=",   "CLEAR-DISK"};
  const std::string u = " " + upper(text);
  for (const char *b : kBad)
    if (u.find(" " + std::string(b)) != std::string::npos)
      return true;
  return false;
}

ScriptStats analyse(const std::string &script) {
  ScriptStats st;
  std::istringstream in(script);
  std::string raw;
  while (std::getline(in, raw)) {
    ++st.lines;
    const std::string line = trim(raw);
    if (line.empty())
      continue;
    if (upper(line).rfind("REM", 0) == 0)
      continue;

    const auto sep = line.find(' ');
    const std::string cmd = upper(line.substr(0, sep));
    const std::string arg =
        sep == std::string::npos ? std::string() : trim(line.substr(sep + 1));

    ++st.commands;
    ++st.by_command[cmd];

    if (cmd == "STRING" || cmd == "STRINGLN") {
      st.keystrokes += static_cast<int>(arg.size());
      if (cmd == "STRINGLN")
        ++st.keystrokes;
    } else if (cmd == "DELAY") {
      st.delays_ms += std::atoi(arg.c_str());
    } else if (cmd == "REPEAT") {
      st.repeats += std::atoi(arg.c_str());
    } else {
      ++st.keystrokes; // single key: ENTER, TAB, GUI, F5, arrows...
    }

    if (is_destructive(line) && st.risky.size() < 4)
      st.risky.push_back(cmd + (arg.empty() ? "" : " " + arg));
  }
  return st;
}

std::string join_commands(const ScriptStats &st) {
  std::string out;
  for (const auto &kv : st.by_command)
    out += (out.empty() ? "" : ", ") + kv.first + " x" +
           std::to_string(kv.second);
  return out;
}

/// BlueDucky: HID keystroke injection needs the attacker to present itself as a
/// Bluetooth keyboard. BlueZ cannot switch a normal adapter into HID-device
/// mode, so the module verifies that the peer exposes HID and emits a
/// ready-to-run DuckyScript payload (the operator's own, with --script, or a
/// non-destructive template) for an HID-capable rig.
class Blueducky : public Module {
public:
  std::string name() const override { return "blueducky"; }
  std::string category() const override { return "offensive"; }
  std::string description() const override {
    return "HID injection readiness: HID exposure check and DuckyScript payload";
  }
  std::string cve() const override { return "CVE-2023-45866 (context)"; }
  std::string requirements() const override {
    return "peer exposing HID (0x1124), an HID-capable injection rig";
  }
  std::vector<std::string> option_help() const override {
    return {"--script <path>  DuckyScript to emit instead of the built-in "
            "template (validated, analysed, copied to the report dir)"};
  }
  bool offensive() const override { return true; }
  std::string impact() const override {
    return "Generates a keystroke payload and checks HID exposure. It does not "
           "pair or type on the peer from a standard adapter.";
  }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    std::string err;
    const auto services = bt::sdp_services(ctx.target, err);
    const bool hid = offensive::has_service(services, 0x1124) ||
                     offensive::has_service(services, 0x1812);

    r.add("SDP records: " + std::to_string(services.size()));
    r.add(std::string("HID service (0x1124 / 0x1812): ") +
          (hid ? "advertised" : "not advertised"));
    if (!err.empty())
      r.add("SDP: " + err);

    // --- payload ---------------------------------------------------------
    const std::string script_path = ctx.opt("script");
    std::string payload_text;
    std::string origin;

    if (!script_path.empty()) {
      std::ifstream in(script_path, std::ios::binary);
      if (!in) {
        r.summary = "Cannot read DuckyScript: " + script_path;
        r.conclude(Verdict::Inconclusive,
                   "the payload file could not be opened, so no injection "
                   "material was produced");
        r.add("Check the path and permissions of " + script_path);
        r.advise("Pass an absolute path to --script; nothing was typed and "
                 "nothing was written");
        return r;
      }
      std::ostringstream buf;
      buf << in.rdbuf();
      payload_text = buf.str();

      if (payload_text.empty()) {
        r.summary = "DuckyScript is empty: " + script_path;
        r.conclude(Verdict::Inconclusive,
                   "an empty payload cannot demonstrate anything");
        r.advise("A PoC needs at least one STRING or key command");
        return r;
      }
      if (payload_text.size() > kMaxScriptBytes) {
        r.add("Payload truncated to " + std::to_string(kMaxScriptBytes) +
              " bytes (source was " + std::to_string(payload_text.size()) +
              "); keep payloads small and reviewable");
        payload_text.resize(kMaxScriptBytes);
      }
      origin = script_path;
    } else {
      payload_text =
          "REM Authorised BlueBoy HID injection test\n"
          "REM Verify the target window before running this payload\n"
          "DELAY 1500\n"
          "STRING echo blueboy-hid-test\n"
          "ENTER\n";
      origin = "built-in template";
      r.advise("Pass --script <file> to run your own PoC instead of the "
               "template; the template only types a marker");
    }

    const ScriptStats st = analyse(payload_text);
    const int typing_ms = st.keystrokes * 30 + st.commands * 40;
    const int total_ms = typing_ms + st.delays_ms;

    std::error_code ec;
    std::filesystem::create_directories(ctx.output_dir, ec);
    const auto payload = std::filesystem::path(ctx.output_dir) / "ducky.txt";

    {
      std::ofstream out(payload, std::ios::binary | std::ios::trunc);
      if (!out) {
        r.summary = "Could not write " + payload.string();
        r.conclude(Verdict::Inconclusive,
                   "the payload could not be staged for the injection rig");
        r.advise("Check write permissions on " + ctx.output_dir);
        return r;
      }
      out << payload_text;
    }

    r.add("Payload source: " + origin);
    r.add("Payload staged: " + payload.string() + " (" +
          std::to_string(payload_text.size()) + " bytes, " +
          std::to_string(st.lines) + " line(s), " +
          std::to_string(st.commands) + " command(s))");
    r.add("Commands: " + (st.by_command.empty() ? std::string("(none)")
                                               : join_commands(st)));
    r.add("Injection size: " + std::to_string(st.keystrokes) +
          " keystroke(s), " + std::to_string(st.delays_ms) +
          " ms of DELAY, ~" + std::to_string(total_ms) +
          " ms on the target (typing estimated at 30 ms/char)");
    if (st.repeats > 0)
      r.add("REPEAT blocks: " + std::to_string(st.repeats) +
            " (repeat count is not expanded in the estimate)");

    for (const auto &risk : st.risky)
      r.add("[!] Destructive command in payload: " + risk);
    if (!st.risky.empty())
      r.advise("Trim destructive commands before using this payload on any "
               "device you are not allowed to lose");

    // HID exposure is read from SDP. If SDP never answered, "HID is not
    // advertised" is not an observation, it is a missing measurement.
    if (services.empty() && !err.empty()) {
      r.summary =
          "SDP unreadable on " + ctx.target + "; HID exposure unknown";
      r.conclude(Verdict::Inconclusive,
                 "the SDP database could not be read (" + err +
                     "), so HID exposure was not measured");
      r.advise("Confirm the peer answers SDP (powered, in range) before "
               "concluding it lacks HID");
      return r;
    }

    r.success = hid;
    r.conclude(hid ? Verdict::Inconclusive : Verdict::NotVulnerable,
               hid ? "HID is exposed and a " + std::to_string(st.keystrokes) +
                         "-keystroke payload is ready, but injection needs a "
                         "HID-capable rig; nothing was typed"
                   : "HID is not advertised, so keyboard injection over "
                     "Bluetooth does not apply");
    r.summary = hid ? "Peer exposes HID; payload ready at " + payload.string()
                    : "Peer does not advertise HID";

    r.add("Injection requires a controller or dongle that can present a HID "
          "device; BlueZ hosts cannot do it with a stock adapter");

    if (hid) {
      r.advise("Use a dedicated HID-capable rig and pair it in the lab, never "
               "on a production device");
      r.advise("Keep the payload non-destructive: open a document, type a "
               "marker, stop there");
    } else {
      r.advise("A device that does not advertise HID cannot be keyboard-"
               "injected over Bluetooth");
    }
    r.advise("Require confirmation for new HID devices and disable 'Allow "
             "Bluetooth keyboard' on unattended hosts");
    return r;
  }
};

REGISTER_MODULE(Blueducky);
} // namespace
