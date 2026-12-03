/*
 * CrossDesk x FN Connect Extension
 * Copyright (c) 2026 CrossDesk-FNConnect Contributors
 * Licensed under GPL-3.0-only (matching upstream kunkundi/crossdesk).
 */

#ifndef CROSSDESK_NETWORK_FNCONNECT_RUNTIME_H_
#define CROSSDESK_NETWORK_FNCONNECT_RUNTIME_H_

#include "fn_connect_config.h"

#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace crossdesk::fnconnect {

// SignalingTarget represents the resolved host/port passed to CrossDesk's signaling client.
// When FN Connect is disabled or strategy == UPSTREAM_ORIGINAL, ResolveSignalingTarget()
// returns the unmodified upstream host/port.
struct SignalingTarget {
  std::string host;
  int port = 9099;
  bool via_fn_connect_bridge = false;
  std::string active_path_label;
};

// FnConnectRuntime coordinates the FN Connect adapter configuration, strategy evaluation,
// active-session route locking, and unattended service health state without mutating
// MiniRTC or Windows Session 0 service core logic.
class FnConnectRuntime {
 public:
  explicit FnConnectRuntime(std::string config_path);

  bool Reload();
  bool UpdateConfig(const NasBindingConfig& cfg);
  NasBindingConfig GetConfig() const;

  // Resolves the signaling endpoint for CrossDesk Desktop / --unattended-host.
  // Returns upstream_host/upstream_port unchanged when FN Connect is OFF or UPSTREAM_ORIGINAL.
  SignalingTarget ResolveSignalingTarget(const std::string& upstream_host,
                                         int upstream_port) const;

  // Ordered media fallback list consistent with Section 5.1.
  std::vector<std::string> AllowedMediaPaths() const;

  // Locks the active route during a live remote desktop session so background probes
  // cannot cause spurious disconnects (Section 7).
  void SetActiveSessionLocked(bool locked);
  bool IsActiveSessionLocked() const;

  void UpdateTelemetry(const ConnectionTelemetry& telemetry);
  ConnectionTelemetry GetTelemetry() const;

 private:
  std::string config_path_;
  mutable std::mutex mu_;
  NasBindingConfig config_;
  bool active_session_locked_ = false;
  ConnectionTelemetry telemetry_;
};

}  // namespace crossdesk::fnconnect

#endif  // CROSSDESK_NETWORK_FNCONNECT_RUNTIME_H_
