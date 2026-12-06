#include "core/bluez_pair.h"
#include "core/logger.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <thread>

#ifdef BLUEBOY_HAVE_SDBUS
#include <systemd/sd-bus.h>
#include <unistd.h>
#endif

namespace blueboy::bluedbus {

namespace {

#ifdef BLUEBOY_HAVE_SDBUS

constexpr const char *kBlueZ = "org.bluez";
constexpr const char *kAgentPath = "/blueboy/agent";
constexpr const char *kAgentIface = "org.bluez.Agent1";
constexpr const char *kAgentManagerPath = "/org/bluez";

/// Pins are consumed in order, so a device that rejects the first one gets the
/// next on the retry instead of the same wrong PIN forever.
struct AgentState {
  std::vector<std::string> pins;
  std::size_t next = 0;

  std::string take_pin() {
    if (pins.empty())
      return "0000";
    const std::string pin = pins[std::min(next, pins.size() - 1)];
    ++next;
    return pin;
  }
};

int reply_empty(sd_bus_message *m) { return sd_bus_reply_method_return(m, ""); }

int agent_release(sd_bus_message *m, void *, sd_bus_error *) {
  return reply_empty(m);
}

int agent_request_pin(sd_bus_message *m, void *userdata, sd_bus_error *) {
  const char *path = nullptr;
  if (sd_bus_message_read(m, "o", &path) < 0)
    return -EINVAL;
  auto *state = static_cast<AgentState *>(userdata);
  const std::string pin = state ? state->take_pin() : std::string("0000");
  LOG_DEBUG("pairing agent: RequestPinCode from "
            << (path ? path : "?") << " answered with the configured pin");
  return sd_bus_reply_method_return(m, "s", pin.c_str());
}

int agent_request_passkey(sd_bus_message *m, void *userdata, sd_bus_error *) {
  const char *path = nullptr;
  if (sd_bus_message_read(m, "o", &path) < 0)
    return -EINVAL;
  auto *state = static_cast<AgentState *>(userdata);
  const std::string pin = state ? state->take_pin() : std::string("0000");
  const unsigned passkey = pin_to_passkey(pin);
  LOG_DEBUG("pairing agent: RequestPasskey answered with a configured pin");
  return sd_bus_reply_method_return(m, "u", passkey);
}

int agent_display_pin(sd_bus_message *m, void *, sd_bus_error *) {
  const char *path = nullptr;
  const char *pin = nullptr;
  if (sd_bus_message_read(m, "os", &path, &pin) < 0)
    return -EINVAL;
  return reply_empty(m);
}

int agent_display_passkey(sd_bus_message *m, void *, sd_bus_error *) {
  const char *path = nullptr;
  uint32_t passkey = 0;
  uint16_t entered = 0;
  if (sd_bus_message_read(m, "ouq", &path, &passkey, &entered) < 0)
    return -EINVAL;
  return reply_empty(m);
}

/// Just Works and numeric comparison: accept on our side. A phone or head unit
/// that asks its own user still needs that confirmation; nothing here can
/// answer for the peer.
int agent_confirm(sd_bus_message *m, void *, sd_bus_error *) {
  const char *path = nullptr;
  uint32_t passkey = 0;
  if (sd_bus_message_read(m, "ou", &path, &passkey) < 0)
    return -EINVAL;
  LOG_DEBUG("pairing agent: RequestConfirmation for passkey "
            << passkey << " accepted on this side");
  return reply_empty(m);
}

int agent_authorize(sd_bus_message *m, void *, sd_bus_error *) {
  const char *path = nullptr;
  if (sd_bus_message_read(m, "o", &path) < 0)
    return -EINVAL;
  return reply_empty(m);
}

int agent_authorize_service(sd_bus_message *m, void *, sd_bus_error *) {
  const char *path = nullptr;
  const char *uuid = nullptr;
  if (sd_bus_message_read(m, "os", &path, &uuid) < 0)
    return -EINVAL;
  return reply_empty(m);
}

int agent_cancel(sd_bus_message *m, void *, sd_bus_error *) {
  return reply_empty(m);
}

const sd_bus_vtable kAgentVtable[] = {
    SD_BUS_VTABLE_START(0),
    SD_BUS_METHOD("Release", "", "", agent_release,
                  SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("RequestPinCode", "o", "s", agent_request_pin,
                  SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("DisplayPinCode", "os", "", agent_display_pin,
                  SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("RequestPasskey", "o", "u", agent_request_passkey,
                  SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("DisplayPasskey", "ouq", "", agent_display_passkey,
                  SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("RequestConfirmation", "ou", "", agent_confirm,
                  SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("RequestAuthorization", "o", "", agent_authorize,
                  SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("AuthorizeService", "os", "", agent_authorize_service,
                  SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("Cancel", "", "", agent_cancel, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_VTABLE_END};

/// The agent needs its own bus connection and its own dispatch thread:
/// bluetoothd sends RequestConfirmation as a method call to the registering
/// connection, and a thread that is blocked inside its own Pair call cannot
/// answer it. Without this, pairing hangs until the timeout.
class AgentHost {
public:
  explicit AgentHost(std::vector<std::string> pins) { state_.pins = pins; }

  ~AgentHost() { stop(); }

  bool start(std::string &note) {
    const int open = sd_bus_open_system(&bus_);
    if (open < 0) {
      note = std::string("agent bus: ") + std::strerror(-open);
      return false;
    }

    const int obj = sd_bus_add_object_vtable(bus_, &slot_, kAgentPath,
                                             kAgentIface, kAgentVtable,
                                             &state_);
    if (obj < 0) {
      note = std::string("agent object: ") + std::strerror(-obj);
      return false;
    }

    sd_bus_error error = SD_BUS_ERROR_NULL;
    int rc = sd_bus_call_method(bus_, kBlueZ, kAgentManagerPath,
                                "org.bluez.AgentManager1", "RegisterAgent",
                                &error, nullptr, "os", kAgentPath,
                                "NoInputNoOutput");
    if (rc < 0) {
      // Another agent (bluetoothctl, gnome-bluetooth) may already own pairing.
      note = std::string("agent not registered: ") +
             (error.message ? error.message : std::strerror(-rc));
      sd_bus_error_free(&error);
      return false;
    }
    sd_bus_error_free(&error);
    registered_ = true;

    sd_bus_error default_error = SD_BUS_ERROR_NULL;
    rc = sd_bus_call_method(bus_, kBlueZ, kAgentManagerPath,
                            "org.bluez.AgentManager1", "RequestDefaultAgent",
                            &default_error, nullptr, "o", kAgentPath);
    if (rc < 0)
      note = "agent registered but another agent is the default; that agent "
             "decides the pairing prompts";
    sd_bus_error_free(&default_error);

    thread_ = std::thread([this] { loop(); });
    return true;
  }

  void stop() {
    if (thread_.joinable()) {
      stop_.store(true);
      thread_.join();
    }
    if (registered_ && bus_) {
      sd_bus_error error = SD_BUS_ERROR_NULL;
      sd_bus_call_method(bus_, kBlueZ, kAgentManagerPath,
                         "org.bluez.AgentManager1", "UnregisterAgent", &error,
                         nullptr, "o", kAgentPath);
      sd_bus_error_free(&error);
      registered_ = false;
    }
    if (slot_) {
      sd_bus_slot_unref(slot_);
      slot_ = nullptr;
    }
    if (bus_) {
      sd_bus_flush_close_unref(bus_);
      bus_ = nullptr;
    }
  }

  bool registered() const { return registered_; }

private:
  void loop() {
    while (!stop_.load()) {
      const int rc = sd_bus_process(bus_, nullptr);
      if (rc < 0)
        return;
      if (rc > 0)
        continue;
      sd_bus_wait(bus_, 50 * 1000);
    }
  }

  sd_bus *bus_ = nullptr;
  sd_bus_slot *slot_ = nullptr;
  AgentState state_;
  std::atomic<bool> stop_{false};
  std::thread thread_;
  bool registered_ = false;
};

struct Bus {
  sd_bus *bus = nullptr;
  ~Bus() {
    if (bus)
      sd_bus_flush_close_unref(bus);
  }
};

bool open_bus(Bus &b, std::string &err) {
  const int rc = sd_bus_open_system(&b.bus);
  if (rc < 0) {
    err = std::string("cannot reach the system bus: ") + std::strerror(-rc);
    return false;
  }
  return true;
}

bool get_bool(sd_bus *bus, const char *path, const char *iface,
              const char *name, bool &value, std::string *err = nullptr) {
  int v = 0;
  const int rc = sd_bus_get_property_trivial(bus, kBlueZ, path, iface, name,
                                             nullptr, 'b', &v);
  if (rc < 0) {
    if (err)
      *err = std::string(name) + ": " + std::strerror(-rc);
    return false;
  }
  value = v != 0;
  return true;
}

bool get_string(sd_bus *bus, const char *path, const char *iface,
                const char *name, std::string &value) {
  char *s = nullptr;
  const int rc = sd_bus_get_property_string(bus, kBlueZ, path, iface, name,
                                           nullptr, &s);
  if (rc < 0)
    return false;
  value = s ? s : "";
  std::free(s);
  return true;
}

std::string adapter_path(const std::string &iface) {
  return "/org/bluez/" + iface;
}

/// Wait until BlueZ exposes the peer as a Device1 object. Discovery is what
/// populates that cache for a peer we have not talked to yet.
bool wait_for_device(sd_bus *bus, const std::string &iface,
                     const std::string &dev_path, int timeout_ms,
                     std::string &err) {
  const std::string adapter = adapter_path(iface);
  sd_bus_error error = SD_BUS_ERROR_NULL;
  const int rc = sd_bus_call_method(bus, kBlueZ, adapter.c_str(),
                                    "org.bluez.Adapter1", "StartDiscovery",
                                    &error, nullptr, "");
  const bool started = rc >= 0;
  sd_bus_error_free(&error);

  const int step_ms = 250;
  bool found = false;
  for (int waited = 0; waited < timeout_ms; waited += step_ms) {
    std::string probe;
    if (get_string(bus, dev_path.c_str(), "org.bluez.Device1", "Address",
                   probe)) {
      found = true;
      break;
    }
    ::usleep(step_ms * 1000);
  }

  if (started) {
    sd_bus_error stop_error = SD_BUS_ERROR_NULL;
    sd_bus_call_method(bus, kBlueZ, adapter.c_str(), "org.bluez.Adapter1",
                       "StopDiscovery", &stop_error, nullptr, "");
    sd_bus_error_free(&stop_error);
  }
  if (!found)
    err = "BlueZ never listed the peer; put it in discoverable mode or connect "
          "to it once so the device object exists";
  return found;
}

#endif // BLUEBOY_HAVE_SDBUS

} // namespace

std::string device_path(const std::string &iface, const std::string &addr) {
  std::string out = "/org/bluez/" + iface + "/dev_";
  for (char c : addr) {
    if (c == ':')
      out += '_';
    else
      out += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return out;
}

unsigned pin_to_passkey(const std::string &pin) {
  unsigned long value = 0;
  for (char c : pin) {
    if (!std::isdigit(static_cast<unsigned char>(c)))
      return 0;
    value = value * 10 + static_cast<unsigned>(c - '0');
    if (value > 999999)
      break;
  }
  return static_cast<unsigned>(std::min<unsigned long>(value, 999999));
}

std::vector<std::string> parse_pins(const std::string &csv) {
  std::vector<std::string> pins;
  std::string current;
  auto flush = [&] {
    const auto begin = current.find_first_not_of(" \t");
    const auto end = current.find_last_not_of(" \t");
    if (begin != std::string::npos)
      pins.push_back(current.substr(begin, end - begin + 1));
    current.clear();
  };
  for (char c : csv) {
    if (c == ',')
      flush();
    else
      current += c;
  }
  flush();
  return pins;
}

bool set_adapter_powered(const std::string &iface, bool powered,
                         std::string &err) {
#ifdef BLUEBOY_HAVE_SDBUS
  Bus b;
  if (!open_bus(b, err))
    return false;
  int value = powered ? 1 : 0;
  sd_bus_error error = SD_BUS_ERROR_NULL;
  const int rc = sd_bus_set_property(b.bus, kBlueZ, adapter_path(iface).c_str(),
                                     "org.bluez.Adapter1", "Powered", &error,
                                     "b", &value);
  if (rc < 0) {
    err = std::string("Powered ") + (powered ? "on" : "off") + ": " +
          (error.message ? error.message : std::strerror(-rc));
    sd_bus_error_free(&error);
    return false;
  }
  sd_bus_error_free(&error);
  return true;
#else
  (void)iface;
  (void)powered;
  err = "built without sd-bus support";
  return false;
#endif
}

bool device_bonded(const std::string &iface, const std::string &addr,
                   bool &bonded, std::string *name, std::string &err) {
#ifdef BLUEBOY_HAVE_SDBUS
  Bus b;
  if (!open_bus(b, err))
    return false;
  const std::string path = device_path(iface, addr);
  if (!get_bool(b.bus, path.c_str(), "org.bluez.Device1", "Paired", bonded,
                &err))
    return false;
  if (name)
    get_string(b.bus, path.c_str(), "org.bluez.Device1", "Name", *name);
  return true;
#else
  (void)iface;
  (void)addr;
  (void)bonded;
  (void)name;
  err = "built without sd-bus support";
  return false;
#endif
}

PairResult pair_device(const std::string &iface, const std::string &addr,
                       const PairOptions &opt) {
  PairResult out;
#ifdef BLUEBOY_HAVE_SDBUS
  Bus b;
  if (!open_bus(b, out.error))
    return out;

  bool powered = false;
  std::string err;
  if (get_bool(b.bus, adapter_path(iface).c_str(), "org.bluez.Adapter1",
               "Powered", powered, &err) &&
      !powered) {
    if (!set_adapter_powered(iface, true, err)) {
      out.error = "adapter is powered off and cannot be switched on: " + err;
      return out;
    }
    out.note = "adapter was powered off and has been switched on; ";
  }

  const std::string dev = device_path(iface, addr);
  bool paired = false;
  if (get_bool(b.bus, dev.c_str(), "org.bluez.Device1", "Paired", paired)) {
    get_string(b.bus, dev.c_str(), "org.bluez.Device1", "Name", out.device_name);
  } else if (!wait_for_device(b.bus, iface, dev, 6000, err)) {
    out.error = err;
    return out;
  }

  if (paired) {
    out.bonded = true;
    out.note += "already bonded";
    return out;
  }

  AgentHost agent(opt.pins);
  std::string agent_note;
  if (!agent.start(agent_note) && !agent_note.empty())
    out.note += agent_note + "; ";
  out.agent_registered = agent.registered();

  sd_bus_set_method_call_timeout(
      b.bus, static_cast<uint64_t>(std::max(opt.timeout_ms, 5000)) * 1000);

  sd_bus_error error = SD_BUS_ERROR_NULL;
  const int rc = sd_bus_call_method(b.bus, kBlueZ, dev.c_str(),
                                    "org.bluez.Device1", "Pair", &error,
                                    nullptr, "");
  if (rc < 0) {
    out.error = std::string("Pair: ") +
                (error.message ? error.message : std::strerror(-rc));
    sd_bus_error_free(&error);
    agent.stop();
    return out;
  }
  sd_bus_error_free(&error);

  if (get_bool(b.bus, dev.c_str(), "org.bluez.Device1", "Paired", paired) &&
      paired) {
    out.bonded = true;
    out.paired_now = true;
  }
  get_string(b.bus, dev.c_str(), "org.bluez.Device1", "Name", out.device_name);

  if (opt.trust && out.bonded) {
    sd_bus_error trust_error = SD_BUS_ERROR_NULL;
    int trusted = 1;
    sd_bus_set_property(b.bus, kBlueZ, dev.c_str(), "org.bluez.Device1",
                        "Trusted", &trust_error, "b", &trusted);
    sd_bus_error_free(&trust_error);
  }

  agent.stop();

  if (!out.bonded)
    out.note += "the peer accepted the link but never stored a key (pairing "
                "was cancelled on its side)";
  return out;
#else
  (void)iface;
  (void)addr;
  (void)opt;
  out.error = "built without sd-bus support; install libsystemd to automate "
              "pairing";
  return out;
#endif
}

} // namespace blueboy::bluedbus
