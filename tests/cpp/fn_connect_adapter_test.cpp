#include "fn_connect_config.h"
#include "fn_connect_runtime.h"
#include "fn_credential_store.h"

#include <cassert>
#include <filesystem>
#include <iostream>
#include <string>

using namespace crossdesk::fnconnect;

int main() {
  const auto tmp = std::filesystem::temp_directory_path() / "crossdesk_fnconnect_cpp_test";
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp);

  const std::string cfg_path = (tmp / "fn_connect.ini").string();
  const std::string cred_path = (tmp / "fn_cred.bin").string();

  // 1. Default OFF must preserve upstream CrossDesk untouched
  FnConnectRuntime rt(cfg_path);
  auto target = rt.ResolveSignalingTarget("api.crossdesk.cn", 9099);
  assert(!target.via_fn_connect_bridge);
  assert(target.host == "api.crossdesk.cn");
  assert(target.port == 9099);

  // 2. Enable AUTO mode with FN ID + LAN IP -> routes through loopback bridge
  NasBindingConfig cfg;
  cfg.enabled = true;
  cfg.strategy = ConnectionStrategy::kAuto;
  cfg.fn_id = "my-n150-nas";
  cfg.lan_address = "http://192.168.31.50:9099";
  cfg.prefer_lan = true;
  assert(rt.UpdateConfig(cfg));

  FnConnectRuntime rt2(cfg_path);
  auto t2 = rt2.ResolveSignalingTarget("api.crossdesk.cn", 9099);
  assert(t2.via_fn_connect_bridge);
  assert(t2.host == "127.0.0.1");
  assert(t2.port == 19881);
  auto media = rt2.AllowedMediaPaths();
  assert(media.size() == 5 && media[0] == "LAN_DIRECT" && media[3] == "FN_CONNECT_RELAY");

  // 3. UPSTREAM_ORIGINAL completely disables FN Connect even if enabled == true
  cfg.strategy = ConnectionStrategy::kUpstreamOriginal;
  assert(rt2.UpdateConfig(cfg));
  auto t3 = rt2.ResolveSignalingTarget("api.crossdesk.cn", 9099);
  assert(!t3.via_fn_connect_bridge);
  assert(t3.host == "api.crossdesk.cn");

  // 4. All 10 granular diagnostic codes must have distinct non-empty labels & Chinese messages
  for (int i = 0; i <= 10; ++i) {
    auto code = static_cast<DiagnosticCode>(i);
    assert(std::string(DiagnosticCodeToString(code)) != "UNKNOWN");
    assert(!std::string(DiagnosticCodeToZhMessage(code)).empty());
  }

  // 5. Sensitive log redaction
  const std::string redacted = RedactSensitiveLog("Cookie: fnos-token=secret999");
  assert(redacted.find("secret999") == std::string::npos);

  // 6. Protected credential store round-trip
  FnCredentialStore store(cred_path, false);
  const std::string payload = R"({"fn_id":"my-n150-nas","token":"tok1","long_token":"lt1"})";
  assert(store.SaveProtectedPayload(payload));
  std::string loaded;
  assert(store.LoadProtectedPayload(&loaded));
  assert(loaded == payload);
  assert(store.Clear());

  // 7. v0.2.0 Direct FN Connect WSS + Cookie + local TURN tunnel & logout/unbind
  cfg.enabled = true;
  cfg.strategy = ConnectionStrategy::kAuto;
  cfg.fn_id = "my-n150-nas";
  assert(rt2.UpdateConfig(cfg));
  FnSessionTokens tok;
  tok.username = "nasadmin";
  tok.device_id = "cd-win-test";
  tok.token = "fn-tok-xyz";
  tok.long_token = "fn-lt-abc";
  tok.secret_b64 = "c2VjcmV0";
  tok.access_code_sess = "ac-sess-1";
  assert(rt2.SaveSessionTokens(tok));
  assert(rt2.HasActiveSession());
  assert(rt2.ShouldRunLocalTurnTunnel());
  auto t4 = rt2.ResolveSignalingTarget("api.crossdesk.cn", 9099);
  assert(t4.via_fn_connect_bridge);
  assert(t4.host == "https://my-n150-nas.fnos.net/app/crossdeskfnos/signal/ws");
  assert(t4.port == 443);
  assert(t4.ws_cookie.find("mode=relay") != std::string::npos);
  assert(t4.ws_cookie.find("fnos-token=fn-tok-xyz") != std::string::npos);
  assert(t4.ws_cookie.find("os-access-code=ac-sess-1") != std::string::npos);
  assert(rt2.ClearSessionAndDisable());
  assert(!rt2.HasActiveSession());
  assert(!rt2.ShouldRunLocalTurnTunnel());
  auto t5 = rt2.ResolveSignalingTarget("api.crossdesk.cn", 9099);
  assert(!t5.via_fn_connect_bridge);
  assert(t5.host == "api.crossdesk.cn");
  assert(t5.ws_cookie.empty());

  std::filesystem::remove_all(tmp);
  std::cout << "ALL C++ DESKTOP FNCONNECT ADAPTER TESTS PASSED!" << std::endl;
  return 0;
}
