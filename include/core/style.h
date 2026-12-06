#pragma once
#include "core/module.h"

#include <string>
#include <vector>

/// Terminal styling. Colour is cosmetic only: it never changes a verdict, and
/// it is off whenever stdout is not a terminal, `NO_COLOR` is set or TERM is
/// "dumb". The reports keep plain text so they stay greppable and diff-able.
namespace blueboy::style {

/// Decide once from the environment: terminal? NO_COLOR? TERM=dumb?
void init();
/// Force colour on (--color) or off (--no-color / NO_COLOR).
void set_enabled(bool on);
bool enabled();

/// Wrap text in an SGR sequence when colour is on, otherwise return it as is.
std::string paint(const std::string &text, const char *code);

std::string bold(const std::string &text);
std::string dim(const std::string &text);
std::string red(const std::string &text);
std::string green(const std::string &text);
std::string yellow(const std::string &text);
std::string blue(const std::string &text);
std::string magenta(const std::string &text);
std::string cyan(const std::string &text);

/// Green when the finding is absent, red when it is present, yellow when the
/// evidence does not settle it, dim when the module does not test for one.
std::string verdict(Verdict v);
/// critical/high in red, medium in yellow, low in blue, info dim.
std::string severity(const std::string &name);

/// Greedy word wrap for console output. Returns at least one line. A token
/// longer than `width` (a BD_ADDR, a CVE id) is kept whole instead of being
/// broken mid-value, because a wrapped address is unreadable and unclickable.
std::vector<std::string> wrap(const std::string &text, std::size_t width);

} // namespace blueboy::style
