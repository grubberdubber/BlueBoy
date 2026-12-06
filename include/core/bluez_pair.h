#pragma once
#include <string>
#include <vector>

namespace blueboy::bluedbus {

/// Automatic bonding through the BlueZ D-Bus API.
///
/// Modules call this instead of asking the operator to pair by hand in another
/// terminal. What can be automated: powering the adapter, registering an
/// agent, answering Just Works / numeric-comparison prompts, supplying a PIN
/// list for legacy devices, and waiting for the bond to land. What cannot: the
/// confirmation a phone or head unit shows on its own screen, and keyboards
/// that only accept pairing initiated from their side.
struct PairOptions {
  std::vector<std::string> pins; // tried in order for legacy PIN pairing
  int timeout_ms = 30000;
  bool trust = false; // mark the device trusted after bonding
};

struct PairResult {
  bool bonded = false;     // a link key exists at the end of the call
  bool paired_now = false; // this call created the bond
  bool agent_registered = false;
  std::string device_name;
  std::string note;  // what happened, for the report
  std::string error; // set when pairing could not even be attempted
};

PairResult pair_device(const std::string &iface, const std::string &addr,
                       const PairOptions &opt);

bool set_adapter_powered(const std::string &iface, bool powered,
                         std::string &err);

/// Read org.bluez.Device1.Paired for a peer already known to BlueZ.
bool device_bonded(const std::string &iface, const std::string &addr,
                   bool &bonded, std::string *name, std::string &err);

/// "/org/bluez/hci1/dev_EC_08_E5_5C_59_4D"
std::string device_path(const std::string &iface, const std::string &addr);

/// "1234" -> 1234, clamped to the 20-bit passkey range.
unsigned pin_to_passkey(const std::string &pin);

/// "0000, 1234 ,1111" -> {"0000","1234","1111"}
std::vector<std::string> parse_pins(const std::string &csv);

} // namespace blueboy::bluedbus
