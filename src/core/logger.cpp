#include "core/logger.h"
#include "core/style.h"
#include <chrono>
#include <ctime>
#include <iomanip>

namespace blueboy {

Logger &Logger::instance() {
  static Logger l;
  return l;
}

const char *Logger::tag(LogLevel lvl) {
  switch (lvl) {
  case LogLevel::TRACE:
    return "TRACE";
  case LogLevel::DEBUG:
    return "DEBUG";
  case LogLevel::INFO:
    return "INFO";
  case LogLevel::WARN:
    return "WARN";
  case LogLevel::ERROR:
    return "ERROR";
  case LogLevel::FATAL:
    return "FATAL";
  }
  return "?";
}

void Logger::set_level(LogLevel lvl) {
  std::lock_guard<std::mutex> g(mtx_);
  level_ = lvl;
}

void Logger::set_file(const std::string &path) {
  std::lock_guard<std::mutex> g(mtx_);
  file_.open(path, std::ios::app);
}

void Logger::log(LogLevel lvl, const std::string &msg) {
  std::lock_guard<std::mutex> g(mtx_);
  if (static_cast<int>(lvl) < static_cast<int>(level_))
    return;

  auto now = std::chrono::system_clock::now();
  std::time_t t = std::chrono::system_clock::to_time_t(now);
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()) %
            1000;

  std::tm tm{};
  localtime_r(&t, &tm);
  std::ostringstream ts;
  ts << std::put_time(&tm, "%Y-%m-%d %H:%M:%S") << '.' << std::setfill('0')
     << std::setw(3) << ms.count();

  // The file always gets plain text: ANSI escapes in a log file or a report
  // are noise for grep and diff. Only the console is styled.
  std::ostringstream line;
  line << "[" << ts.str() << "] [" << tag(lvl) << "] " << msg;

  if (console_) {
    const std::string label = tag(lvl);
    std::string coloured = label;
    switch (lvl) {
    case LogLevel::WARN:
      coloured = style::yellow(label);
      break;
    case LogLevel::ERROR:
    case LogLevel::FATAL:
      coloured = style::red(label);
      break;
    case LogLevel::DEBUG:
    case LogLevel::TRACE:
      coloured = style::dim(label);
      break;
    case LogLevel::INFO:
      coloured = style::cyan(label);
      break;
    }
    std::cout << style::dim("[" + ts.str() + "]") << " [" << coloured << "] "
              << msg << "\n"
              << std::flush;
  }
  if (file_.is_open())
    file_ << line.str() << "\n" << std::flush;
}

} // namespace blueboy
