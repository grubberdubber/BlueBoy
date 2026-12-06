#include "core/privilege.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace blueboy::priv {

namespace {

constexpr unsigned kCapNetAdmin = 12;
constexpr unsigned kCapNetRaw = 13;

/// The parent already printed the banner before sudo asked for the password.
/// The elevated child inherits this marker so the header is shown once, not
/// once per process in the chain.
constexpr const char *kBannerShownEnv = "BLUEBOY_BANNER_SHOWN";

std::string self_path() {
  char buf[4096];
  const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n <= 0)
    return {};
  buf[n] = '\0';
  return buf;
}

bool already_elevated() { return ::getenv("BLUEBOY_ELEVATED") != nullptr; }

} // namespace

Caps current() {
  Caps c;
  c.root = ::geteuid() == 0;
  if (c.root) {
    c.net_raw = c.net_admin = true;
    return c;
  }

  std::ifstream in("/proc/self/status");
  std::string line;
  while (std::getline(in, line)) {
    if (line.rfind("CapEff:", 0) != 0)
      continue;
    const std::string hex = line.substr(7);
    const unsigned long long eff = std::strtoull(hex.c_str(), nullptr, 16);
    c.net_raw = (eff & (1ULL << kCapNetRaw)) != 0;
    c.net_admin = (eff & (1ULL << kCapNetAdmin)) != 0;
    break;
  }
  return c;
}

bool sufficient(const Caps &c) { return c.net_raw && c.net_admin; }

ElevationResult elevate(int argc, char **argv, bool allowed,
                        const std::string &reason) {
  ElevationResult r;
  const Caps caps = current();
  if (sufficient(caps)) {
    r.message = caps.root ? "running as root"
                          : "adapter capabilities present (CAP_NET_RAW, "
                            "CAP_NET_ADMIN)";
    return r;
  }

  std::string missing;
  if (!caps.net_raw)
    missing = "CAP_NET_RAW";
  if (!caps.net_admin)
    missing += (missing.empty() ? "" : ", ") + std::string("CAP_NET_ADMIN");

  if (!allowed) {
    r.message = "missing " + missing +
                "; automatic elevation is off (use sudo, or grant the "
                "capabilities with setcap)";
    return r;
  }
  if (already_elevated()) {
    r.message = "still missing " + missing + " after sudo; run as root";
    return r;
  }

  const std::string self = self_path();
  if (self.empty()) {
    r.message = "cannot resolve /proc/self/exe; run with sudo";
    return r;
  }

  // The banner (and the consent token path) were already handled by the
  // parent, so tell the child not to repeat them.
  ::setenv(kBannerShownEnv, "1", 1);

  // Build: sudo --preserve-env=HOME,BLUEBOY_ELEVATED,BLUEBOY_BANNER_SHOWN --
  // <self> <args...>
  std::vector<std::string> cmd = {
      "sudo",
      "--preserve-env=HOME,BLUEBOY_ELEVATED,BLUEBOY_BANNER_SHOWN",
      "--",
      self};
  for (int i = 1; i < argc; ++i)
    cmd.emplace_back(argv[i]);

  std::vector<char *> cargv;
  cargv.reserve(cmd.size() + 1);
  for (auto &s : cmd)
    cargv.push_back(const_cast<char *>(s.c_str()));
  cargv.push_back(nullptr);

  r.message = "granting adapter access through sudo (" + reason + ")";

  const pid_t pid = ::fork();
  if (pid < 0) {
    r.message = std::string("fork failed: ") + std::strerror(errno);
    return r;
  }
  if (pid == 0) {
    ::setenv("BLUEBOY_ELEVATED", "1", 1);
    ::execvp(cargv[0], cargv.data());
    const int e = errno;
    std::fprintf(stderr, "blueboy: cannot run sudo: %s\n", std::strerror(e));
    ::_exit(127);
  }

  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }

  r.proceed = false;
  r.reexeced = true;
  if (WIFEXITED(status)) {
    r.code = WEXITSTATUS(status);
  } else {
    r.code = 1;
  }
  if (r.code == 127)
    r.message = "sudo is not installed; install it or run as root";
  else if (r.code != 0)
    r.message = "elevated run exited with code " + std::to_string(r.code);
  else
    r.message = "elevated run completed";
  return r;
}

} // namespace blueboy::priv
