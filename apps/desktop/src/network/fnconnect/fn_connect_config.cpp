/*
 * CrossDesk x FN Connect Extension
 * Copyright (c) 2026 CrossDesk-FNConnect Contributors
 * Licensed under GPL-3.0-only (matching upstream kunkundi/crossdesk).
 */

#include "fn_connect_config.h"
#include "fn_credential_store.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#else
#include <sys/stat.h>
#endif

namespace crossdesk::fnconnect {

const char* StrategyToString(ConnectionStrategy s) {
  switch (s) {
    case ConnectionStrategy::kAuto:
      return "AUTO";
    case ConnectionStrategy::kDirectOnly:
      return "DIRECT_ONLY";
    case ConnectionStrategy::kFnConnectRelay:
      return "FN_CONNECT_RELAY";
    case ConnectionStrategy::kNativeTurn:
      return "NATIVE_TURN";
    case ConnectionStrategy::kUpstreamOriginal:
      return "UPSTREAM_ORIGINAL";
  }
  return "AUTO";
}

ConnectionStrategy StrategyFromString(const std::string& raw) {
  std::string up = raw;
  std::transform(up.begin(), up.end(), up.begin(),
                 [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  if (up == "DIRECT_ONLY") return ConnectionStrategy::kDirectOnly;
  if (up == "FN_CONNECT_RELAY") return ConnectionStrategy::kFnConnectRelay;
  if (up == "NATIVE_TURN") return ConnectionStrategy::kNativeTurn;
  if (up == "UPSTREAM_ORIGINAL") return ConnectionStrategy::kUpstreamOriginal;
  return ConnectionStrategy::kAuto;
}

const char* DiagnosticCodeToString(DiagnosticCode code) {
  switch (code) {
    case DiagnosticCode::kOk:
      return "OK";
    case DiagnosticCode::kNasOffline:
      return "NAS_OFFLINE";
    case DiagnosticCode::kFnConnectUnavailable:
      return "FN_CONNECT_UNAVAILABLE";
    case DiagnosticCode::kFnLoginExpired:
      return "FN_LOGIN_EXPIRED";
    case DiagnosticCode::kReauthRequired:
      return "REAUTH_REQUIRED";
    case DiagnosticCode::kPeerOffline:
      return "PEER_OFFLINE";
    case DiagnosticCode::kP2pFailed:
      return "P2P_FAILED";
    case DiagnosticCode::kTurnUnavailable:
      return "TURN_UNAVAILABLE";
    case DiagnosticCode::kRelayBandwidthLimited:
      return "RELAY_BANDWIDTH_LIMITED";
    case DiagnosticCode::kServerVersionIncompatible:
      return "SERVER_VERSION_INCOMPATIBLE";
    case DiagnosticCode::kRemoteAuthFailed:
      return "REMOTE_AUTH_FAILED";
  }
  return "UNKNOWN";
}

const char* DiagnosticCodeToZhMessage(DiagnosticCode code) {
  switch (code) {
    case DiagnosticCode::kOk:
      return "连接正常";
    case DiagnosticCode::kNasOffline:
      return "飞牛 NAS 离线或 CrossDesk 服务端未运行";
    case DiagnosticCode::kFnConnectUnavailable:
      return "FN Connect 远程通道暂不可用，建议检查网络或切换直连/TURN";
    case DiagnosticCode::kFnLoginExpired:
      return "飞牛会话已过期，正在尝试自动无密恢复";
    case DiagnosticCode::kReauthRequired:
      return "需要人工重新授权（访问码、2FA 或长期令牌已失效）";
    case DiagnosticCode::kPeerOffline:
      return "目标被控设备当前离线";
    case DiagnosticCode::kP2pFailed:
      return "P2P 直连穿透失败，正在评估可用中继路径";
    case DiagnosticCode::kTurnUnavailable:
      return "原生 TURN 中继服务不可用";
    case DiagnosticCode::kRelayBandwidthLimited:
      return "中继带宽受限或已达到服务端并发上限";
    case DiagnosticCode::kServerVersionIncompatible:
      return "CrossDesk 客户端与飞牛服务端版本不兼容";
    case DiagnosticCode::kRemoteAuthFailed:
      return "远程桌面访问密码错误、设备授权已撤销或服务器身份指纹不匹配";
  }
  return "未知状态";
}

std::string RedactSensitiveLog(const std::string& input) {
  static const char* kMarkers[] = {
      "fnos-token=", "os-access-code=", "longToken", "Bearer ", "password="};
  std::string out = input;
  for (const char* marker : kMarkers) {
    const auto pos = out.find(marker);
    if (pos != std::string::npos) {
      out = out.substr(0, pos + std::char_traits<char>::length(marker)) + "[REDACTED]";
    }
  }
  return out;
}

bool IsFnConnectActive(const NasBindingConfig& cfg) {
  return cfg.enabled && cfg.strategy != ConnectionStrategy::kUpstreamOriginal &&
         (!cfg.fn_id.empty() || !cfg.lan_address.empty());
}

namespace {
std::string Trim(const std::string& s) {
  size_t b = 0;
  while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
  size_t e = s.size();
  while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
  return s.substr(b, e - b);
}
}  // namespace

bool SaveBindingConfig(const std::string& file_path, const NasBindingConfig& cfg) {
  std::error_code ec;
  const auto parent = std::filesystem::path(file_path).parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
  }
  std::ofstream out(file_path, std::ios::binary | std::ios::trunc);
  if (!out) return false;
  out << "enabled=" << (cfg.enabled ? "true" : "false") << "\n";
  out << "strategy=" << StrategyToString(cfg.strategy) << "\n";
  out << "fn_id=" << cfg.fn_id << "\n";
  out << "lan_address=" << cfg.lan_address << "\n";
  out << "public_address=" << cfg.public_address << "\n";
  out << "virtual_lan_address=" << cfg.virtual_lan_address << "\n";
  out << "server_fingerprint=" << cfg.server_fingerprint << "\n";
  out << "bridge_ctrl_url=" << cfg.bridge_ctrl_url << "\n";
  out << "bridge_signal_host=" << cfg.bridge_signal_host << "\n";
  out << "bridge_signal_port=" << cfg.bridge_signal_port << "\n";
  out << "auto_login=" << (cfg.auto_login ? "true" : "false") << "\n";
  out << "auto_reconnect=" << (cfg.auto_reconnect ? "true" : "false") << "\n";
  out << "prefer_lan=" << (cfg.prefer_lan ? "true" : "false") << "\n";
  out << "session_check_interval_sec=" << cfg.session_check_interval_sec << "\n";
  out.flush();
  return out.good();
}

bool LoadBindingConfig(const std::string& file_path, NasBindingConfig* out_cfg) {
  if (!out_cfg) return false;
  std::ifstream in(file_path);
  if (!in) return false;
  NasBindingConfig cfg;
  std::string line;
  while (std::getline(in, line)) {
    const auto eq = line.find('=');
    if (eq == std::string::npos) continue;
    const std::string k = Trim(line.substr(0, eq));
    const std::string v = Trim(line.substr(eq + 1));
    if (k == "enabled") cfg.enabled = (v == "true" || v == "1");
    else if (k == "strategy") cfg.strategy = StrategyFromString(v);
    else if (k == "fn_id") cfg.fn_id = v;
    else if (k == "lan_address") cfg.lan_address = v;
    else if (k == "public_address") cfg.public_address = v;
    else if (k == "virtual_lan_address") cfg.virtual_lan_address = v;
    else if (k == "server_fingerprint") cfg.server_fingerprint = v;
    else if (k == "bridge_ctrl_url") cfg.bridge_ctrl_url = v;
    else if (k == "bridge_signal_host") cfg.bridge_signal_host = v;
    else if (k == "bridge_signal_port") {
      try { cfg.bridge_signal_port = std::stoi(v); } catch (...) {}
    } else if (k == "auto_login") cfg.auto_login = (v == "true" || v == "1");
    else if (k == "auto_reconnect") cfg.auto_reconnect = (v == "true" || v == "1");
    else if (k == "prefer_lan") cfg.prefer_lan = (v == "true" || v == "1");
    else if (k == "session_check_interval_sec") {
      try { cfg.session_check_interval_sec = std::max(30, std::stoi(v)); } catch (...) {}
    }
  }
  *out_cfg = std::move(cfg);
  return true;
}

FnCredentialStore::FnCredentialStore(std::string storage_path, bool machine_scope)
    : storage_path_(std::move(storage_path)), machine_scope_(machine_scope) {}

bool FnCredentialStore::SaveProtectedPayload(const std::string& serialized_session_json) const {
  std::error_code ec;
  const auto parent = std::filesystem::path(storage_path_).parent_path();
  if (!parent.empty()) std::filesystem::create_directories(parent, ec);

#ifdef _WIN32
  DATA_BLOB in_blob;
  in_blob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(serialized_session_json.data()));
  in_blob.cbData = static_cast<DWORD>(serialized_session_json.size());
  DATA_BLOB out_blob{};
  const DWORD flags = CRYPTPROTECT_UI_FORBIDDEN |
                      (machine_scope_ ? CRYPTPROTECT_LOCAL_MACHINE : 0);
  if (!CryptProtectData(&in_blob, L"CrossDeskFnConnectSession", nullptr, nullptr, nullptr, flags, &out_blob)) {
    return false;
  }
  std::ofstream f(storage_path_, std::ios::binary | std::ios::trunc);
  if (!f) {
    LocalFree(out_blob.pbData);
    return false;
  }
  f.write(reinterpret_cast<const char*>(out_blob.pbData), out_blob.cbData);
  LocalFree(out_blob.pbData);
  return f.good();
#else
  std::ofstream f(storage_path_, std::ios::binary | std::ios::trunc);
  if (!f) return false;
  f.write(serialized_session_json.data(), static_cast<std::streamsize>(serialized_session_json.size()));
  f.close();
  ::chmod(storage_path_.c_str(), 0600);
  return true;
#endif
}

bool FnCredentialStore::LoadProtectedPayload(std::string* out_json) const {
  if (!out_json) return false;
  std::ifstream f(storage_path_, std::ios::binary);
  if (!f) return false;
  std::ostringstream ss;
  ss << f.rdbuf();
  const std::string raw = ss.str();
  if (raw.empty()) return false;

#ifdef _WIN32
  DATA_BLOB in_blob;
  in_blob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(raw.data()));
  in_blob.cbData = static_cast<DWORD>(raw.size());
  DATA_BLOB out_blob{};
  if (!CryptUnprotectData(&in_blob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
    return false;
  }
  out_json->assign(reinterpret_cast<const char*>(out_blob.pbData), out_blob.cbData);
  SecureZeroMemory(out_blob.pbData, out_blob.cbData);
  LocalFree(out_blob.pbData);
  return true;
#else
  *out_json = raw;
  return true;
#endif
}

bool FnCredentialStore::Clear() const {
  std::error_code ec;
  std::filesystem::remove(storage_path_, ec);
  return !ec;
}

}  // namespace crossdesk::fnconnect
