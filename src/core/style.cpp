#include "core/style.h"

#include <cstdlib>
#include <cstring>
#include <unistd.h>

namespace blueboy::style {

namespace {

constexpr const char *kReset = "\033[0m";
constexpr const char *kBold = "\033[1m";
constexpr const char *kDim = "\033[2m";
constexpr const char *kRed = "\033[31m";
constexpr const char *kGreen = "\033[32m";
constexpr const char *kYellow = "\033[33m";
constexpr const char *kBlue = "\033[34m";
constexpr const char *kMagenta = "\033[35m";
constexpr const char *kCyan = "\033[36m";

bool g_enabled = false;
bool g_decided = false;

bool env_flag_set(const char *name) {
  const char *v = std::getenv(name);
  return v != nullptr && *v != '\0';
}

} // namespace

void init() {
  if (g_decided)
    return;
  g_decided = true;

  if (env_flag_set("NO_COLOR")) {
    g_enabled = false;
    return;
  }
  const char *term = std::getenv("TERM");
  if (term != nullptr && std::strcmp(term, "dumb") == 0) {
    g_enabled = false;
    return;
  }
  g_enabled = ::isatty(STDOUT_FILENO) != 0;
}

void set_enabled(bool on) {
  g_decided = true;
  g_enabled = on;
}

bool enabled() {
  init();
  return g_enabled;
}

std::string paint(const std::string &text, const char *code) {
  if (!enabled() || text.empty())
    return text;
  return std::string(code) + text + kReset;
}

std::string bold(const std::string &t) { return paint(t, kBold); }
std::string dim(const std::string &t) { return paint(t, kDim); }
std::string red(const std::string &t) { return paint(t, kRed); }
std::string green(const std::string &t) { return paint(t, kGreen); }
std::string yellow(const std::string &t) { return paint(t, kYellow); }
std::string blue(const std::string &t) { return paint(t, kBlue); }
std::string magenta(const std::string &t) { return paint(t, kMagenta); }
std::string cyan(const std::string &t) { return paint(t, kCyan); }

std::string verdict(Verdict v) {
  const std::string label = verdict_label(v);
  switch (v) {
  case Verdict::Vulnerable:
    return bold(red(label));
  case Verdict::NotVulnerable:
    return bold(green(label));
  case Verdict::Inconclusive:
    return bold(yellow(label));
  case Verdict::NotApplicable:
    return dim(label);
  }
  return label;
}

std::vector<std::string> wrap(const std::string &text, std::size_t width) {
  std::vector<std::string> out;
  if (text.empty()) {
    out.emplace_back();
    return out;
  }
  if (width < 8)
    width = 8;

  std::size_t i = 0;
  while (i < text.size()) {
    while (i < text.size() && text[i] == ' ')
      ++i;
    if (i >= text.size())
      break;

    std::size_t end = i;
    std::size_t last_space = std::string::npos;
    while (end < text.size() && end - i < width) {
      if (text[end] == ' ')
        last_space = end;
      ++end;
    }
    // Break at the last space that still fits; if the token itself is wider
    // than the column, keep it whole and let it overflow one line.
    if (end < text.size() && text[end] != ' ') {
      if (last_space != std::string::npos && last_space > i) {
        end = last_space;
      } else {
        while (end < text.size() && text[end] != ' ')
          ++end;
      }
    }

    std::size_t stop = end;
    while (stop > i && text[stop - 1] == ' ')
      --stop;
    out.push_back(text.substr(i, stop - i));
    i = end;
  }

  if (out.empty())
    out.emplace_back();
  return out;
}

std::string severity(const std::string &name) {
  if (name == "critical")
    return bold(red(name));
  if (name == "high")
    return red(name);
  if (name == "medium")
    return yellow(name);
  if (name == "low")
    return blue(name);
  return dim(name);
}

} // namespace blueboy::style
