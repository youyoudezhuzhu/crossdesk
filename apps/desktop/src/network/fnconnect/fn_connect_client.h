/*
 * CrossDesk x FN Connect Extension
 * Copyright (c) 2026 CrossDesk-FNConnect Contributors
 * Licensed under GPL-3.0-only (matching upstream kunkundi/crossdesk).
 */

#ifndef CROSSDESK_NETWORK_FNCONNECT_CLIENT_H_
#define CROSSDESK_NETWORK_FNCONNECT_CLIENT_H_

#include "fn_connect_config.h"
#include "fn_connect_runtime.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace crossdesk::fnconnect {

struct FnAuthResult {
  bool ok = false;
  DiagnosticCode code = DiagnosticCode::kFnConnectUnavailable;
  std::string message;
  FnSessionTokens tokens;
  std::string server_fingerprint;
};

// Built-in Desktop FN Connect authentication client (OpenSSL 3 + websocketpp/asio).
// Strict system CA + hostname verification; never persists plaintext passwords.
class FnConnectAuthClient {
 public:
  static FnAuthResult Login(const std::string& fn_id,
                            const std::string& username,
                            const std::string& password,
                            const std::string& access_code,
                            const std::string& totp_code,
                            const std::string& existing_device_id);

  static FnAuthResult RefreshWithLongToken(const std::string& fn_id,
                                           const FnSessionTokens& existing);

  static FnAuthResult ProbeCrossDeskIdentity(const std::string& fn_id,
                                             const std::string& cookie_header,
                                             const std::string& expected_fingerprint);
};

// In-process loopback TURN-over-TCP to FN-Connect-WSS tunnel on 127.0.0.1:13478.
// Eliminates the need for an external fnconnect-bridge process on Windows/Linux/macOS
// while letting MiniRTC's libnice seamlessly relay DTLS-SRTP media through the NAS
// when direct P2P hole-punching fails between two off-LAN peers.
class FnTurnTunnel {
 public:
  static constexpr uint16_t kLocalTurnPort = 13478;

  FnTurnTunnel();
  ~FnTurnTunnel();

  bool Start(const std::string& fn_host, const std::string& cookie_header);
  void Stop();
  bool IsRunning() const;

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};

}  // namespace crossdesk::fnconnect

#endif  // CROSSDESK_NETWORK_FNCONNECT_CLIENT_H_
