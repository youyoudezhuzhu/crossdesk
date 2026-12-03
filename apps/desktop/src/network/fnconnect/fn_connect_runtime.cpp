/*
 * CrossDesk x FN Connect Extension
 * Copyright (c) 2026 CrossDesk-FNConnect Contributors
 * Licensed under GPL-3.0-only (matching upstream kunkundi/crossdesk).
 */

#include "fn_connect_runtime.h"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace crossdesk::fnconnect {

namespace {

std::string SanitizeLine(const std::string& v) {
  std::string out;
  out.reserve(v.size());
  for (unsigned char ch : v) {
    if (ch == '\r' || ch == '\n' || ch == 0) continue;
    out.push_back(static_cast<char>(ch));
  }
  return out;
}

}  // namespace

std::string NormalizeFnHost(const std::string& fn_id) {
  std::string s;
  for (unsigned char ch : fn_id) {
    if (ch <= 32 || ch == 127) continue;
    s.push_back(static_cast<char>(std::tolower(ch)));
  }
  if (s.rfind("https://", 0) == 0) s = s.substr(8);
  else if (s.rfind("http://", 0) == 0) s = s.substr(7);
  const auto slash = s.find('/');
  if (slash != std::string::npos) s = s.substr(0, slash);
  if (s.empty()) return "";
  if (s.find('.') != std::string::npos) return s;
  return s + ".fnos.net";
}

std::string FnConnectRuntime::SessionStorePathFor(const std::string& config_path) {
  return config_path + ".session.dat";
}

std::string FnConnectRuntime::SerializeTokens(const FnSessionTokens& t) {
  std::ostringstream oss;
  oss << "username=" << SanitizeLine(t.username) << "\n"
      << "device_id=" << SanitizeLine(t.device_id) << "\n"
      << "token=" << SanitizeLine(t.token) << "\n"
      << "long_token=" << SanitizeLine(t.long_token) << "\n"
      << "secret_b64=" << SanitizeLine(t.secret_b64) << "\n"
      << "access_code_sess=" << SanitizeLine(t.access_code_sess) << "\n";
  return oss.str();
}

bool FnConnectRuntime::DeserializeTokens(const std::string& raw, FnSessionTokens* out) {
  if (!out) return false;
  FnSessionTokens parsed;
  std::istringstream iss(raw);
  std::string line;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const auto eq = line.find('=');
    if (eq == std::string::npos) continue;
    const std::string k = line.substr(0, eq);
    const std::string v = line.substr(eq + 1);
    if (k == "username") parsed.username = v;
    else if (k == "device_id") parsed.device_id = v;
    else if (k == "token") parsed.token = v;
    else if (k == "long_token") parsed.long_token = v;
    else if (k == "secret_b64") parsed.secret_b64 = v;
    else if (k == "access_code_sess") parsed.access_code_sess = v;
  }
  *out = std::move(parsed);
  return true;
}

FnConnectRuntime::FnConnectRuntime(std::string config_path)
    : config_path_(std::move(config_path)),
      cred_store_(SessionStorePathFor(config_path_), false) {
  Reload();
}

bool FnConnectRuntime::Reload() {
  NasBindingConfig loaded;
  if (!LoadBindingConfig(config_path_, &loaded)) {
    return false;
  }
  FnSessionTokens loaded_tokens;
  std::string raw_tokens;
  if (cred_store_.LoadProtectedPayload(&raw_tokens) && !raw_tokens.empty()) {
    DeserializeTokens(raw_tokens, &loaded_tokens);
  }
  std::lock_guard<std::mutex> lock(mu_);
  config_ = std::move(loaded);
  session_ = std::move(loaded_tokens);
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

bool FnConnectRuntime::SaveSessionTokens(const FnSessionTokens& tokens) {
  if (!cred_store_.SaveProtectedPayload(SerializeTokens(tokens))) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  session_ = tokens;
  return true;
}

FnSessionTokens FnConnectRuntime::GetSessionTokens() const {
  std::lock_guard<std::mutex> lock(mu_);
  return session_;
}

bool FnConnectRuntime::HasActiveSession() const {
  std::lock_guard<std::mutex> lock(mu_);
  return session_.HasToken() && !config_.fn_id.empty();
}

std::string FnConnectRuntime::GatewayCookieHeader(bool use_relay_mode) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::string out;
  if (use_relay_mode) out += "mode=relay";
  if (!session_.access_code_sess.empty()) {
    if (!out.empty()) out += "; ";
    out += "os-access-code=" + SanitizeLine(session_.access_code_sess);
  }
  if (!session_.token.empty()) {
    if (!out.empty()) out += "; ";
    out += "fnos-token=" + SanitizeLine(session_.token);
  }
  return out;
}

bool FnConnectRuntime::ClearSessionAndDisable() {
  cred_store_.Clear();
  NasBindingConfig next;
  {
    std::lock_guard<std::mutex> lock(mu_);
    session_ = FnSessionTokens{};
    config_.enabled = false;
    config_.server_fingerprint.clear();
    next = config_;
  }
  return SaveBindingConfig(config_path_, next);
}

SignalingTarget FnConnectRuntime::ResolveSignalingTarget(
    const std::string& upstream_host, int upstream_port) const {
  std::lock_guard<std::mutex> lock(mu_);
  if (!IsFnConnectActive(config_)) {
    return SignalingTarget{upstream_host, upstream_port, false, "UPSTREAM_CLOUD", ""};
  }
  if (session_.HasToken() && !config_.fn_id.empty()) {
    const std::string host = NormalizeFnHost(config_.fn_id);
    std::string cookie = "mode=relay";
    if (!session_.access_code_sess.empty()) {
      cookie += "; os-access-code=" + SanitizeLine(session_.access_code_sess);
    }
    cookie += "; fnos-token=" + SanitizeLine(session_.token);
    return SignalingTarget{
        "https://" + host + "/app/crossdeskfnos/signal/ws",
        443,
        true,
        "FN_CONNECT_DIRECT_WSS",
        cookie,
    };
  }
  return SignalingTarget{
      config_.bridge_signal_host.empty() ? "127.0.0.1" : config_.bridge_signal_host,
      config_.bridge_signal_port > 0 ? config_.bridge_signal_port : 19881,
      true,
      config_.prefer_lan && !config_.lan_address.empty() ? "AUTO_LAN_OR_FN_CONNECT" : "FN_CONNECT",
      "",
  };
}

bool FnConnectRuntime::ShouldRunLocalTurnTunnel() const {
  std::lock_guard<std::mutex> lock(mu_);
  return IsFnConnectActive(config_) && session_.HasToken() && !config_.fn_id.empty() &&
         config_.strategy != ConnectionStrategy::kDirectOnly &&
         config_.strategy != ConnectionStrategy::kNativeTurn;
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
