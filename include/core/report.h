#pragma once
#include <string>
#include <vector>

namespace blueboy {

/// Everything needed to render one module finding.
struct ReportEntry {
  std::string module;
  std::string category;
  std::string cve;
  std::string target;
  std::string summary;
  std::string timestamp;
  std::string iface;          // hciX used for the run
  std::string adapter;        // human readable radio description
  std::string verdict;        // VULNERABLE / NOT VULNERABLE / INCONCLUSIVE / N/A
  std::string verdict_reason; // the evidence behind the verdict
  std::string peer;           // target with OUI vendor and bond state
  long duration_ms = 0;       // probe time
  bool success = false;
  std::vector<std::string> details;
  std::vector<std::string> recommendations;
};

/// Writes per-module JSON/Markdown reports plus one consolidated session report.
class ReportWriter {
public:
  explicit ReportWriter(std::string dir);

  bool write_module(const ReportEntry &e);
  bool write_session(const std::vector<ReportEntry> &entries,
                     const std::string &adapter);

  const std::string &last_path() const { return last_; }
  std::string session_path() const { return session_; }

  /// Why the last write failed: path plus the underlying errno text.
  const std::string &last_error() const { return last_error_; }

  /// RFC 8259 compliant string escaping.
  static std::string json_escape(const std::string &in);

private:
  bool ensure_dir(std::string &err) const;
  std::string dir_;
  std::string last_;
  std::string session_;
  mutable std::string last_error_;
};

std::string timestamp_compact(); // YYYYMMDD_HHMMSS
std::string timestamp_iso();     // ISO-8601 with local offset

} // namespace blueboy
