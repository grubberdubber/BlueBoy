#pragma once
#include <map>
#include <string>

namespace blueboy {

class Config {
public:
  bool load(const std::string &path);

  std::string get(const std::string &section, const std::string &key,
                  const std::string &def = "") const;
  int get_int(const std::string &section, const std::string &key,
              int def = 0) const;
  bool get_bool(const std::string &section, const std::string &key,
                bool def = false) const;
  double get_double(const std::string &section, const std::string &key,
                    double def = 0.0) const;

  void set(const std::string &section, const std::string &key,
           const std::string &val);
  const std::string &path() const { return path_; }

  /// Resolve an asset path from the config as if it were relative to the config
  /// file itself. A packaged install at /usr/share/blueboy/default.conf says
  /// "config/advisories.conf", which is wrong when the binary runs from /usr/bin.
  /// A path that already exists relative to the cwd wins, so a source checkout
  /// keeps working exactly as before.
  std::string resolve_asset_path(const std::string &value) const;

private:
  static std::string trim(const std::string &s);
  std::map<std::string, std::map<std::string, std::string>> data_;
  std::string path_;
};

} // namespace blueboy
