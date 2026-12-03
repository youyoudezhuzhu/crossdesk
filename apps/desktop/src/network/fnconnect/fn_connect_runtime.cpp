/*
 * CrossDesk x FN Connect Extension
 * Copyright (c) 2026 CrossDesk-FNConnect Contributors
 * Licensed under GPL-3.0-only (matching upstream kunkundi/crossdesk).
 */

#include "fn_connect_runtime.h"

namespace crossdesk::fnconnect {

FnConnectRuntime::FnConnectRuntime(std::string config_path)
    : config_path_(std::move(config_path)) {
  Reload();
}

bool FnConnectRuntime::Reload() {
  NasBindingConfig loaded;
  if (!LoadBindingConfig(config_path_, &loaded)) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  config_ = std::move(loaded);
  telemetry_.strategy = config_.strategy;
  telemetry_.traffic_is_estimate = true;
  return true;
}

bool FnConnectRuntime::UpdateConfig(const NasBindingConfig& cfg) {
  if (!SaveBindingConfig(config_path_, cfg)) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  config_ = cfg;
  telemetry_.strategy = cfg.strategy;
  telemetry_.traffic_is_estimate = true;
  return true;
}

NasBindingConfig FnConnectRuntime::GetConfig() const {
  std::lock_guard<std::mutex> lock(mu_);
  return config_;
}

SignalingTarget FnConnectRuntime::ResolveSignalingTarget(
    const std::string& upstream_host, int upstream_port) const {
  std::lock_guard<std::mutex> lock(mu_);
  if (!IsFnConnectActive(config_)) {
    return SignalingTarget{upstream_host, upstream_port, false, "UPSTREAM_CLOUD"};
  }
  return SignalingTarget{
      config_.bridge_signal_host.empty() ? "127.0.0.1" : config_.bridge_signal_host,
      config_.bridge_signal_port > 0 ? config_.bridge_signal_port : 19881,
      true,
      config_.prefer_lan && !config_.lan_address.empty() ? "AUTO_LAN_OR_FN_CONNECT" : "FN_CONNECT",
  };
}

std::vector<std::string> FnConnectRuntime::AllowedMediaPaths() const {
  std::lock_guard<std::mutex> lock(mu_);
  if (!config_.enabled || config_.strategy == ConnectionStrategy::kUpstreamOriginal) {
    return {"LAN_DIRECT", "PUBLIC_DIRECT", "P2P_NAT_TRAVERSAL", "NATIVE_TURN"};
  }
  switch (config_.strategy) {
    case ConnectionStrategy::kDirectOnly:
      return {"LAN_DIRECT", "PUBLIC_DIRECT", "P2P_NAT_TRAVERSAL"};
    case ConnectionStrategy::kFnConnectRelay:
      return {"FN_CONNECT_RELAY"};
    case ConnectionStrategy::kNativeTurn:
      return {"NATIVE_TURN"};
    case ConnectionStrategy::kAuto:
    default:
      return {"LAN_DIRECT", "PUBLIC_DIRECT", "P2P_NAT_TRAVERSAL",
              "FN_CONNECT_RELAY", "NATIVE_TURN"};
  }
}

void FnConnectRuntime::SetActiveSessionLocked(bool locked) {
  std::lock_guard<std::mutex> lock(mu_);
  active_session_locked_ = locked;
}

bool FnConnectRuntime::IsActiveSessionLocked() const {
  std::lock_guard<std::mutex> lock(mu_);
  return active_session_locked_;
}

void FnConnectRuntime::UpdateTelemetry(const ConnectionTelemetry& telemetry) {
  std::lock_guard<std::mutex> lock(mu_);
  telemetry_ = telemetry;
  telemetry_.traffic_is_estimate = true;
}

ConnectionTelemetry FnConnectRuntime::GetTelemetry() const {
  std::lock_guard<std::mutex> lock(mu_);
  return telemetry_;
}

}  // namespace crossdesk::fnconnect
