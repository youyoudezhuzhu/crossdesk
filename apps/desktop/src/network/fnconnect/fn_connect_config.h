/*
 * CrossDesk x FN Connect Extension
 * Copyright (c) 2026 CrossDesk-FNConnect Contributors
 * Licensed under GPL-3.0-only (matching upstream kunkundi/crossdesk).
 */

#ifndef CROSSDESK_NETWORK_FNCONNECT_CONFIG_H_
#define CROSSDESK_NETWORK_FNCONNECT_CONFIG_H_

#include <cstdint>
#include <string>
#include <vector>

namespace crossdesk::fnconnect {

// Section 5.1: Five user-selectable connection strategies.
enum class ConnectionStrategy : int {
  kAuto = 0,              // LAN -> Public Direct -> P2P -> FN Connect Relay -> Native TURN
  kDirectOnly = 1,        // LAN / Public / P2P only; forbid all media relays
  kFnConnectRelay = 2,    // Explicit FN Connect relay media path
  kNativeTurn = 3,        // Upstream CrossDesk TURN relay
  kUpstreamOriginal = 4,  // Completely disable FN Connect features
};

// Section 9.3: Ten granular diagnostic states (never collapse into generic "Connection failed").
enum class DiagnosticCode : int {
  kOk = 0,
  kNasOffline = 1,
  kFnConnectUnavailable = 2,
  kFnLoginExpired = 3,
  kReauthRequired = 4,
  kPeerOffline = 5,
  kP2pFailed = 6,
  kTurnUnavailable = 7,
  kRelayBandwidthLimited = 8,
  kServerVersionIncompatible = 9,
  kRemoteAuthFailed = 10,
};

struct NasBindingConfig {
  bool enabled = false;  // Default OFF so stock CrossDesk behavior is 100% preserved.
  ConnectionStrategy strategy = ConnectionStrategy::kAuto;
  std::string fn_id;
  std::string lan_address;          // e.g. "http://192.168.31.50:9099"
  std::string public_address;       // optional direct public URL/domain
  std::string virtual_lan_address;  // optional ZeroTier/Tailscale IP
  std::string server_fingerprint;   // pinned SHA-256 identity across all NAS addresses
  std::string bridge_ctrl_url = "http://127.0.0.1:19880";
  std::string bridge_signal_host = "127.0.0.1";
  int bridge_signal_port = 19881;
  bool auto_login = true;
  bool auto_reconnect = true;
  bool prefer_lan = true;
  int session_check_interval_sec = 300;  // Default 5 minutes per Section 6.3
};

struct ConnectionTelemetry {
  ConnectionStrategy strategy = ConnectionStrategy::kAuto;
  std::string actual_signaling_path;  // LAN_IP | PUBLIC_DIRECT | FN_CONNECT | UPSTREAM_CLOUD
  std::string actual_media_path;      // LAN_DIRECT | PUBLIC_DIRECT | P2P | FN_CONNECT_RELAY | NATIVE_TURN
  bool is_relayed = false;
  double rtt_ms = 0.0;
  double bitrate_kbps = 0.0;
  double fps = 0.0;
  std::string resolution;
  double packet_loss_percent = 0.0;
  int64_t session_bytes_estimate = 0;
  bool traffic_is_estimate = true;  // Never misrepresent local counter as official billing
  double connected_duration_sec = 0.0;
  DiagnosticCode diagnostic_code = DiagnosticCode::kOk;
  std::string diagnostic_message;
};

const char* StrategyToString(ConnectionStrategy s);
ConnectionStrategy StrategyFromString(const std::string& raw);
const char* DiagnosticCodeToString(DiagnosticCode code);
const char* DiagnosticCodeToZhMessage(DiagnosticCode code);
std::string RedactSensitiveLog(const std::string& input);
bool IsFnConnectActive(const NasBindingConfig& cfg);

// Load/save non-secret NasBindingConfig (tokens/cookies are stored separately via FnCredentialStore).
bool SaveBindingConfig(const std::string& file_path, const NasBindingConfig& cfg);
bool LoadBindingConfig(const std::string& file_path, NasBindingConfig* out_cfg);

}  // namespace crossdesk::fnconnect

#endif  // CROSSDESK_NETWORK_FNCONNECT_CONFIG_H_
