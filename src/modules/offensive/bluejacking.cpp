#include "core/bt.h"
#include "core/config.h"
#include "core/module.h"

#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace {
using namespace blueboy;

std::string lower(std::string s) {
  for (char &c : s)
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

/// Why the push did not land. obexftp prints progress and keeps retrying, so
/// the exit code alone cannot tell a closed Object Push service from a peer
/// that opened the session and then refused the object.
std::string push_diagnosis(const bt::ToolResult &tr) {
  if (tr.exit_code == -2)
    return "the OBEX push timed out: the peer is waiting for its user to accept "
           "the transfer";
  const std::string out = lower(tr.output);
  if (out.find("failed: connect") != std::string::npos)
    return "the peer closed the OBEX connect request: Object Push is off or "
           "the link needs an authenticated bond";
  if (out.find("sending") != std::string::npos)
    return "the OBEX session opened but the peer refused the object (user "
           "confirmation or an authenticated link required)";
  return "the OBEX push did not complete";
}

/// One line of vCard text: control characters would break the record, and a
/// newline in a contact name is exactly how a push becomes unparseable.
std::string vcard_text(const std::string &in, const std::string &def) {
  std::string s = in.empty() ? def : in;
  for (char &c : s)
    if (c == '\r' || c == '\n' || c == '\t')
      c = ' ';
  return s;
}

/// Bluejacking: push an unsolicited vCard to the peer through OBEX Object Push.
/// The card is generated in the report directory so the content is auditable,
/// and the push goes to the channel the peer actually advertises instead of
/// obexftp's default.
class Bluejacking : public Module {
public:
  std::string name() const override { return "bluejacking"; }
  std::string category() const override { return "offensive"; }
  std::string description() const override {
    return "OBEX Object Push of a vCard (unsolicited message test)";
  }
  std::string requirements() const override {
    return "obexftp or ussp-push, Object Push profile, lab authorisation";
  }
  std::vector<std::string> option_help() const override {
    return {"--name <text>     Contact name in the vCard",
            "--number <text>   Contact number in the vCard",
            "--message <text>  NOTE pushed with the card",
            "--channel <n>     Object Push channel (default: from SDP)"};
  }
  bool offensive() const override { return true; }
  std::string impact() const override {
    return "Delivers one unsolicited vCard to the peer. The user sees a contact "
           "prompt; nothing is stored unless they accept it.";
  }

  ModuleResult run(const ModuleContext &ctx) override {
    ModuleResult r;

    std::error_code ec;
    std::filesystem::create_directories(ctx.output_dir, ec);

    const std::string name = vcard_text(
        ctx.opt("name", ctx.config->get("bluejacking", "contact_name", "")),
        "BlueBoy Lab Test");
    const std::string number = vcard_text(
        ctx.opt("number", ctx.config->get("bluejacking", "contact_number", "")),
        "+10000000000");
    const std::string note = vcard_text(
        ctx.opt("message", ctx.config->get("bluejacking", "message", "")),
        "Authorised BlueBoy lab test");

    // --- which channel does Object Push live on? -------------------------
    int channel = ctx.opt_int("channel", 0);
    std::string err;
    const auto services = bt::sdp_services(ctx.target, err);

    if (channel == 0) {
      for (const auto &svc : services) {
        if (svc.rfcomm_channel <= 0)
          continue;
        for (const uint16_t uuid : svc.classes) {
          if (uuid == 0x1105) { // OBEX Object Push
            channel = svc.rfcomm_channel;
            break;
          }
        }
        if (channel > 0)
          break;
      }
    }

    if (channel > 0) {
      r.add("Object Push (0x1105) channel: " + std::to_string(channel) +
            (ctx.opt("channel").empty() ? " (from SDP)"
                                        : " (from --channel)"));
    } else if (!err.empty()) {
      r.summary = "SDP did not answer, so the Object Push channel is unknown";
      r.conclude(Verdict::Inconclusive,
                 "the peer's service record could not be read, so the push was "
                 "not attempted on a guessed channel");
      r.add("SDP: " + err);
      r.advise("Re-run when the peer is discoverable, or pass --channel with "
               "the Object Push channel found in an earlier scan");
      return r;
    } else {
      r.summary = "No OBEX Object Push service advertised by " + ctx.target;
      r.conclude(Verdict::NotVulnerable,
                 "the peer does not advertise Object Push, so an unsolicited "
                 "vCard has nowhere to go");
      r.advise("Devices that do not need 'Receive files' should keep Object "
               "Push off; this peer already does");
      return r;
    }

    const auto card = std::filesystem::path(ctx.output_dir) / "bluejack.vcf";
    {
      std::ofstream out(card);
      if (!out) {
        r.summary = "Could not write " + card.string();
        r.advise("Check write permissions on the output directory");
        return r;
      }
      out << "BEGIN:VCARD\nVERSION:3.0\nFN:" << name << "\nTEL;TYPE=CELL:"
          << number << "\nNOTE:" << note << "\nEND:VCARD\n";
    }
    r.add("Generated card: " + card.string());
    r.add("Card content: FN=" + name + ", TEL=" + number + ", NOTE=" + note);

    // obexftp's -d takes an HCI index, not an address: passing a MAC makes it
    // pick a device that does not exist and every connect fails.
    const int devid = bt::devid_from_iface(ctx.iface);
    const int timeout_ms = ctx.config->get_int("bluejacking", "timeout_ms",
                                              20000);

    std::string diagnosis;
    if (bt::tool_exists("obexftp")) {
      // -U none keeps obexftp from sending the FBS target UUID: Object Push
      // rejects it before the session even starts.
      std::vector<std::string> argv = {"obexftp", "-U", "none", "-b",
                                       ctx.target, "-B",
                                       std::to_string(channel)};
      if (devid >= 0)
        argv.insert(argv.end(), {"-d", std::to_string(devid)});
      argv.insert(argv.end(), {"-p", card.string()});

      const bt::ToolResult tr = bt::run_tool(argv, timeout_ms);
      r.add("obexftp exit code " + std::to_string(tr.exit_code) +
            (tr.exit_code == -2 ? " (timed out)"
                                : tr.exit_code == -1 ? " (not run)" : ""));
      r.success = tr.exit_code == 0;
      diagnosis = push_diagnosis(tr);
      if (!r.success)
        r.add("Diagnosis: " + diagnosis);
      if (!tr.output.empty()) {
        std::string out = tr.output;
        if (out.size() > 240)
          out = out.substr(0, 240) + "...";
        r.add("Tool output: " + out);
      }
    } else if (bt::tool_exists("ussp-push")) {
      const std::string dest = ctx.target + "@" + std::to_string(channel);
      const bt::ToolResult tr =
          bt::run_tool({"ussp-push", dest, card.string(), "bluejack.vcf"},
                       timeout_ms);
      r.add("ussp-push exit code " + std::to_string(tr.exit_code));
      r.success = tr.exit_code == 0;
      if (!tr.output.empty())
        r.add("Tool output: " + tr.output.substr(0, 200));
    } else {
      r.summary = "No OBEX push tool available";
      r.conclude(Verdict::Inconclusive,
                 "no OBEX push tool is installed, so delivery was not tried");
      r.add("Install obexftp or ussp-push to deliver the card");
      r.advise("The generated vCard is kept for inspection even without a tool");
      return r;
    }

    r.summary = r.success
                    ? "vCard pushed to " + ctx.target + " on channel " +
                          std::to_string(channel)
                    : "OBEX push on channel " + std::to_string(channel) +
                          " was refused or did not complete";
    std::string why;
    if (r.success)
      why = "the peer accepted an unsolicited object without asking the "
            "operator for authorisation";
    else if (!diagnosis.empty())
      why = diagnosis;
    else
      why = "the push did not complete: Object Push may be filtered or waiting "
            "for an authenticated link";

    r.conclude(r.success ? Verdict::Vulnerable : Verdict::Inconclusive, why);
    if (!r.success)
      r.advise("Object Push usually requires the peer to be in discoverable "
               "mode and to accept the transfer; a refusal is the expected "
               "secure behaviour");
    r.advise("Disable 'Receive files' / Object Push on devices that do not "
             "need it");
    return r;
  }
};

REGISTER_MODULE(Bluejacking);
} // namespace
