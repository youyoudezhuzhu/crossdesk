/*
 * CrossDesk x FN Connect Extension
 * Copyright (c) 2026 CrossDesk-FNConnect Contributors
 * Licensed under GPL-3.0-only (matching upstream kunkundi/crossdesk).
 */

#ifndef CROSSDESK_NETWORK_FNCONNECT_RUNTIME_H_
#define CROSSDESK_NETWORK_FNCONNECT_RUNTIME_H_

#include "fn_connect_config.h"
#include "fn_credential_store.h"

#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace crossdesk::fnconnect {

// Non-password FN Connect session tokens persisted encrypted via FnCredentialStore
// (Windows DPAPI or owner-only 0600 storage). Plaintext passwords are NEVER stored.
struct FnSessionTokens {
  std::string username;
  std::string device_id;
  std::string token;
  std::string long_token;
  std::string secret_b64;
  std::string access_code_sess;

  bool HasToken() const { return !token.empty(); }
};

// SignalingTarget represents the resolved host/port/cookie passed to MiniRTC's signaling client.
// When FN Connect is disabled or strategy == UPSTREAM_ORIGINAL, ResolveSignalingTarget()
// returns the unmodified upstream host/port with an empty cookie.
struct SignalingTarget {
  std::string host;
  int port = 9099;
  bool via_fn_connect_bridge = false;
  std::string active_path_label;
  std::string ws_cookie;
};

// Normalizes a bare FN ID ("mynas") or host ("mynas.fnos.net") to a clean TLS hostname.
std::string NormalizeFnHost(const std::string& fn_id);

// FnConnectRuntime coordinates the FN Connect adapter configuration, encrypted session tokens,
// strategy evaluation, active-session route locking, and unattended service health state
// without mutating MiniRTC's ICE/DTLS/media core or Windows Session 0 service core logic.
class FnConnectRuntime {
 public:
  explicit FnConnectRuntime(std::string config_path);

  bool Reload();
  bool UpdateConfig(const NasBindingConfig& cfg);
  NasBindingConfig GetConfig() const;

  bool SaveSessionTokens(const FnSessionTokens& tokens);
  FnSessionTokens GetSessionTokens() const;
  bool HasActiveSession() const;
  std::string GatewayCookieHeader(bool use_relay_mode = true) const;
  bool ClearSessionAndDisable();

  // Resolves the signaling endpoint for CrossDesk Desktop / --unattended-host:
  //  - If FN Connect is OFF or UPSTREAM_ORIGINAL: returns upstream_host/upstream_port unchanged.
  //  - If logged into FN Connect: returns direct native WSS URL
  //    "https://<fn_id>.fnos.net/app/crossdesk/signal/ws" (port 443) + gateway Cookie header
  //    (uses real publicly trusted *.fnos.net TLS certs — works from ANY LAN or WAN network!).
  //  - Otherwise falls back to configured local bridge host/port.
  SignalingTarget ResolveSignalingTarget(const std::string& upstream_host,
                                         int upstream_port) const;

  // Ordered media fallback list consistent with Section 5.1.
  std::vector<std::string> AllowedMediaPaths() const;

  // True when the built-in loopback TURN-over-WSS tunnel (127.0.0.1:13478) should be active.
  bool ShouldRunLocalTurnTunnel() const;

  // Locks the active route during a live remote desktop session so background probes
  // cannot cause spurious disconnects (Section 7).
  void SetActiveSessionLocked(bool locked);
  bool IsActiveSessionLocked() const;

  void UpdateTelemetry(const ConnectionTelemetry& telemetry);
  ConnectionTelemetry GetTelemetry() const;

 private:
  static std::string SessionStorePathFor(const std::string& config_path);
  static std::string SerializeTokens(const FnSessionTokens& t);
  static bool DeserializeTokens(const std::string& raw, FnSessionTokens* out);

  std::string config_path_;
  FnCredentialStore cred_store_;
  mutable std::mutex mu_;
  NasBindingConfig config_;
  FnSessionTokens session_;
  bool active_session_locked_ = false;
  ConnectionTelemetry telemetry_;
};

}  // namespace crossdesk::fnconnect

#endif  // CROSSDESK_NETWORK_FNCONNECT_RUNTIME_H_
