/*
 * CrossDesk x FN Connect Extension
 * Copyright (c) 2026 CrossDesk-FNConnect Contributors
 * Licensed under GPL-3.0-only (matching upstream kunkundi/crossdesk).
 */

#include "fn_connect_client.h"

#include <websocketpp/client.hpp>
#include <websocketpp/config/asio_client.hpp>

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <asio/ssl/host_name_verification.hpp>
#include <nlohmann/json.hpp>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#endif

#include <algorithm>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <iomanip>
#include <sstream>
#include <vector>

namespace crossdesk::fnconnect {
namespace {

using WsTlsClient = websocketpp::client<websocketpp::config::asio_tls_client>;
using json = nlohmann::json;

bool LoadSystemRoots(SSL_CTX* ctx) {
  if (!ctx) return false;
#ifdef _WIN32
  X509_STORE* store = SSL_CTX_get_cert_store(ctx);
  if (!store) return false;
  HCERTSTORE hStore = CertOpenSystemStoreA(0, "ROOT");
  if (!hStore) return false;
  PCCERT_CONTEXT pCert = nullptr;
  int added = 0;
  while ((pCert = CertEnumCertificatesInStore(hStore, pCert)) != nullptr) {
    const unsigned char* data = pCert->pbCertEncoded;
    X509* x509 = d2i_X509(nullptr, &data, static_cast<long>(pCert->cbCertEncoded));
    if (x509) {
      if (X509_STORE_add_cert(store, x509) == 1) ++added;
      X509_free(x509);
    }
  }
  CertCloseStore(hStore, 0);
  return added > 0;
#else
  bool ok = SSL_CTX_set_default_verify_paths(ctx) == 1;
  static const char* kBundles[] = {
      "/etc/ssl/certs/ca-certificates.crt",
      "/etc/pki/tls/certs/ca-bundle.crt",
      "/etc/ssl/cert.pem",
  };
  for (const char* path : kBundles) {
    if (SSL_CTX_load_verify_locations(ctx, path, nullptr) == 1) {
      ok = true;
      break;
    }
  }
  return ok;
#endif
}

std::shared_ptr<asio::ssl::context> MakeStrictTlsContext(const std::string& host) {
  auto ctx = std::make_shared<asio::ssl::context>(asio::ssl::context::tls_client);
  ctx->set_options(asio::ssl::context::default_workarounds |
                   asio::ssl::context::no_sslv2 |
                   asio::ssl::context::no_sslv3 |
                   asio::ssl::context::single_dh_use);
  LoadSystemRoots(ctx->native_handle());
  ctx->set_verify_mode(asio::ssl::verify_peer | asio::ssl::verify_fail_if_no_peer_cert);
  ctx->set_verify_callback(asio::ssl::host_name_verification(host));
  return ctx;
}

std::string RandomHex(size_t bytes) {
  std::vector<unsigned char> buf(bytes);
  RAND_bytes(buf.data(), static_cast<int>(buf.size()));
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (unsigned char b : buf) oss << std::setw(2) << static_cast<int>(b);
  return oss.str();
}

std::string RandomBase62(size_t count) {
  static constexpr char kAlpha[] =
      "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  std::vector<unsigned char> raw(count);
  RAND_bytes(raw.data(), static_cast<int>(raw.size()));
  std::string out(count, '0');
  for (size_t i = 0; i < count; ++i) {
    out[i] = kAlpha[raw[i] % 62];
  }
  return out;
}

std::string Base64Encode(const unsigned char* data, size_t len) {
  if (len == 0) return "";
  std::string out(((len + 2) / 3) * 4, '\0');
  const int written = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&out[0]),
                                      data, static_cast<int>(len));
  if (written < 0) return "";
  out.resize(static_cast<size_t>(written));
  return out;
}

bool Base64Decode(const std::string& input, std::vector<unsigned char>* out) {
  if (!out) return false;
  std::string clean;
  clean.reserve(input.size());
  for (unsigned char ch : input) {
    if (!std::isspace(ch)) clean.push_back(static_cast<char>(ch));
  }
  if (clean.empty() || (clean.size() % 4) != 0) return false;
  size_t pad = 0;
  if (clean.size() >= 1 && clean[clean.size() - 1] == '=') ++pad;
  if (clean.size() >= 2 && clean[clean.size() - 2] == '=') ++pad;
  std::vector<unsigned char> buf((clean.size() / 4) * 3);
  const int n = EVP_DecodeBlock(buf.data(),
                                reinterpret_cast<const unsigned char*>(clean.data()),
                                static_cast<int>(clean.size()));
  if (n < 0 || static_cast<size_t>(n) < pad) return false;
  buf.resize(static_cast<size_t>(n) - pad);
  *out = std::move(buf);
  return true;
}

bool Aes256CbcEncrypt(const std::string& key32,
                      const unsigned char iv16[16],
                      const std::string& plain,
                      std::vector<unsigned char>* out) {
  if (key32.size() != 32 || !out) return false;
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  std::vector<unsigned char> ct(plain.size() + 32);
  int len1 = 0, len2 = 0;
  bool ok =
      EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
                         reinterpret_cast<const unsigned char*>(key32.data()), iv16) == 1 &&
      EVP_EncryptUpdate(ctx, ct.data(), &len1,
                        reinterpret_cast<const unsigned char*>(plain.data()),
                        static_cast<int>(plain.size())) == 1 &&
      EVP_EncryptFinal_ex(ctx, ct.data() + len1, &len2) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) return false;
  ct.resize(static_cast<size_t>(len1 + len2));
  *out = std::move(ct);
  return true;
}

bool Aes256CbcDecrypt(const std::string& key32,
                      const unsigned char iv16[16],
                      const std::vector<unsigned char>& ct,
                      std::string* out) {
  if (key32.size() != 32 || !out) return false;
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  std::vector<unsigned char> pt(ct.size() + 32);
  int len1 = 0, len2 = 0;
  bool ok =
      EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
                         reinterpret_cast<const unsigned char*>(key32.data()), iv16) == 1 &&
      EVP_DecryptUpdate(ctx, pt.data(), &len1, ct.data(), static_cast<int>(ct.size())) == 1 &&
      EVP_DecryptFinal_ex(ctx, pt.data() + len1, &len2) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) return false;
  out->assign(reinterpret_cast<const char*>(pt.data()), static_cast<size_t>(len1 + len2));
  return true;
}

bool RsaEncryptPkcs1(const std::string& pub_pem,
                     const std::string& plain,
                     std::vector<unsigned char>* out) {
  if (!out) return false;
  BIO* bio = BIO_new_mem_buf(pub_pem.data(), static_cast<int>(pub_pem.size()));
  if (!bio) return false;
  EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!pkey) return false;
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new(pkey, nullptr);
  bool ok = false;
  if (pctx) {
    size_t out_len = 0;
    if (EVP_PKEY_encrypt_init(pctx) == 1 &&
        EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) == 1 &&
        EVP_PKEY_encrypt(pctx, nullptr, &out_len,
                         reinterpret_cast<const unsigned char*>(plain.data()),
                         plain.size()) == 1) {
      std::vector<unsigned char> ct(out_len);
      if (EVP_PKEY_encrypt(pctx, ct.data(), &out_len,
                           reinterpret_cast<const unsigned char*>(plain.data()),
                           plain.size()) == 1) {
        ct.resize(out_len);
        *out = std::move(ct);
        ok = true;
      }
    }
    EVP_PKEY_CTX_free(pctx);
  }
  EVP_PKEY_free(pkey);
  return ok;
}

bool SignRpcMessage(const std::string& secret_b64, const std::string& json_body,
                    std::string* out) {
  std::vector<unsigned char> key;
  if (!Base64Decode(secret_b64, &key) || key.empty()) return false;
  unsigned char mac[EVP_MAX_MD_SIZE];
  unsigned int mac_len = 0;
  if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
            reinterpret_cast<const unsigned char*>(json_body.data()),
            json_body.size(), mac, &mac_len)) {
    return false;
  }
  *out = Base64Encode(mac, mac_len) + json_body;
  return true;
}

struct HttpsResponse {
  int status = 0;
  std::string headers;
  std::string body;
};

bool SimpleHttpsRequest(const std::string& host,
                        const std::string& method,
                        const std::string& path,
                        const std::string& cookie,
                        const std::string& body,
                        HttpsResponse* resp,
                        std::string* err_out) {
  try {
    asio::io_context ioc;
    auto ssl_ctx = MakeStrictTlsContext(host);
    asio::ssl::stream<asio::ip::tcp::socket> stream(ioc, *ssl_ctx);
    SSL_set_tlsext_host_name(stream.native_handle(), host.c_str());

    asio::ip::tcp::resolver resolver(ioc);
    auto endpoints = resolver.resolve(host, "443");
    asio::connect(stream.lowest_layer(), endpoints);
    stream.handshake(asio::ssl::stream_base::client);

    std::ostringstream req;
    req << method << " " << path << " HTTP/1.1\r\n"
        << "Host: " << host << "\r\n"
        << "Connection: close\r\n";
    if (!cookie.empty()) {
      req << "Cookie: " << cookie << "\r\n";
    }
    if (!body.empty()) {
      req << "Content-Type: application/json\r\n"
          << "Content-Length: " << body.size() << "\r\n";
    }
    req << "\r\n" << body;
    const std::string req_str = req.str();
    asio::write(stream, asio::buffer(req_str));

    std::string raw;
    char buf[4096];
    asio::error_code ec;
    while (true) {
      const size_t n = stream.read_some(asio::buffer(buf), ec);
      if (n > 0) raw.append(buf, n);
      if (ec) break;
      if (raw.size() > 65536) break;
    }
    const auto sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) {
      if (err_out) *err_out = "Invalid HTTP response";
      return false;
    }
    resp->headers = raw.substr(0, sep);
    resp->body = raw.substr(sep + 4);
    const auto sp1 = resp->headers.find(' ');
    if (sp1 != std::string::npos) {
      resp->status = std::atoi(resp->headers.c_str() + sp1 + 1);
    }
    return true;
  } catch (const std::exception& e) {
    if (err_out) *err_out = RedactSensitiveLog(e.what());
    return false;
  }
}

std::string ExtractCookieFromHeaders(const std::string& headers, const std::string& name) {
  std::istringstream iss(headers);
  std::string line;
  const std::string target = name + "=";
  while (std::getline(iss, line)) {
    std::string lower = line;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.rfind("set-cookie:", 0) != 0) continue;
    const auto pos = line.find(target);
    if (pos == std::string::npos) continue;
    const auto start = pos + target.size();
    const auto end = line.find_first_of(";\r\n", start);
    return line.substr(start, end == std::string::npos ? std::string::npos : end - start);
  }
  return "";
}

bool IsSuccJson(const json& j) {
  if (j.contains("result") && j["result"].is_string()) {
    const std::string r = j["result"].get<std::string>();
    if (r == "succ" || r == "ok") return true;
  }
  if (j.contains("succ") && j["succ"].is_boolean() && j["succ"].get<bool>()) {
    return true;
  }
  return false;
}

// Synchronous helper over websocketpp::client<asio_tls_client> for /websocket?type=main RPCs
class SyncFnMainWS {
 public:
  bool Connect(const std::string& host, const std::string& cookie, std::string* err_out) {
    host_ = host;
    client_.clear_access_channels(websocketpp::log::alevel::all);
    client_.clear_error_channels(websocketpp::log::elevel::all);
    client_.init_asio();
    client_.set_tls_init_handler([this](websocketpp::connection_hdl) {
      return MakeStrictTlsContext(host_);
    });
    client_.set_open_handler([this](websocketpp::connection_hdl hdl) {
      std::lock_guard<std::mutex> lock(mu_);
      hdl_ = hdl;
      opened_ = true;
      cv_.notify_all();
    });
    client_.set_fail_handler([this](websocketpp::connection_hdl hdl) {
      std::lock_guard<std::mutex> lock(mu_);
      auto con = client_.get_con_from_hdl(hdl);
      if (con) {
        if (con->get_response_header("x-trim-safe-code-challenge") == "1") {
          fail_msg_ = "ACCESS_CODE_REQUIRED";
        } else {
          fail_msg_ = con->get_ec().message();
        }
      }
      failed_ = true;
      cv_.notify_all();
    });
    client_.set_close_handler([this](websocketpp::connection_hdl) {
      std::lock_guard<std::mutex> lock(mu_);
      closed_ = true;
      cv_.notify_all();
    });
    client_.set_message_handler([this](websocketpp::connection_hdl, WsTlsClient::message_ptr msg) {
      std::lock_guard<std::mutex> lock(mu_);
      inbox_.push_back(msg->get_payload());
      cv_.notify_all();
    });

    websocketpp::lib::error_code ec;
    const std::string uri = "wss://" + host + ":443/websocket?type=main";
    auto con = client_.get_connection(uri, ec);
    if (ec || !con) {
      if (err_out) *err_out = ec.message();
      return false;
    }
    con->append_header("Origin", "https://" + host);
    if (!cookie.empty()) {
      con->append_header("Cookie", cookie);
    }
    client_.connect(con);
    io_thread_ = std::thread([this]() { client_.run(); });

    std::unique_lock<std::mutex> lock(mu_);
    const bool ready = cv_.wait_for(lock, std::chrono::seconds(12),
                                    [this]() { return opened_ || failed_ || closed_; });
    if (!ready || !opened_) {
      if (err_out) *err_out = fail_msg_.empty() ? "WebSocket connect timeout" : fail_msg_;
      lock.unlock();
      Close();
      return false;
    }
    return true;
  }

  bool Rpc(const std::string& payload, const std::string& expected_reqid, json* out,
           std::string* err_out) {
    websocketpp::lib::error_code ec;
    client_.send(hdl_, payload, websocketpp::frame::opcode::text, ec);
    if (ec) {
      if (err_out) *err_out = ec.message();
      return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    std::unique_lock<std::mutex> lock(mu_);
    while (std::chrono::steady_clock::now() < deadline) {
      cv_.wait_until(lock, deadline, [this]() { return !inbox_.empty() || closed_ || failed_; });
      while (!inbox_.empty()) {
        std::string raw = std::move(inbox_.front());
        inbox_.pop_front();
        const auto brace = raw.find('{');
        if (brace == std::string::npos) continue;
        try {
          json j = json::parse(raw.substr(brace));
          if (!expected_reqid.empty() && j.contains("reqid") && j["reqid"].is_string() &&
              j["reqid"].get<std::string>() != expected_reqid) {
            continue;
          }
          *out = std::move(j);
          return true;
        } catch (...) {
          continue;
        }
      }
      if (closed_ || failed_) break;
    }
    if (err_out) *err_out = "RPC timeout";
    return false;
  }

  void Close() {
    websocketpp::lib::error_code ec;
    if (opened_ && !closed_) {
      client_.close(hdl_, websocketpp::close::status::normal, "done", ec);
    }
    client_.stop();
    if (io_thread_.joinable()) io_thread_.join();
  }

  ~SyncFnMainWS() { Close(); }

 private:
  std::string host_;
  WsTlsClient client_;
  websocketpp::connection_hdl hdl_;
  std::thread io_thread_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::string> inbox_;
  bool opened_ = false;
  bool failed_ = false;
  bool closed_ = false;
  std::string fail_msg_;
};

}  // namespace

FnAuthResult FnConnectAuthClient::ProbeCrossDeskIdentity(
    const std::string& fn_id,
    const std::string& cookie_header,
    const std::string& expected_fingerprint) {
  FnAuthResult res;
  const std::string host = NormalizeFnHost(fn_id);
  if (host.empty()) {
    res.code = DiagnosticCode::kNasOffline;
    res.message = "未填写 FN ID";
    return res;
  }
  HttpsResponse hr;
  std::string err;
  if (!SimpleHttpsRequest(host, "GET", "/app/crossdeskfnos/api/identity", cookie_header, "", &hr, &err)) {
    res.code = DiagnosticCode::kFnConnectUnavailable;
    res.message = "无法访问飞牛网关: " + err;
    return res;
  }
  if (hr.headers.find("x-trim-safe-code-challenge: 1") != std::string::npos ||
      hr.headers.find("X-Trim-Safe-Code-Challenge: 1") != std::string::npos) {
    res.code = DiagnosticCode::kReauthRequired;
    res.message = "需要验证飞牛远程访问码";
    return res;
  }
  if (hr.status == 401 || hr.status == 403 || hr.body.find("invalid token") != std::string::npos) {
    res.code = DiagnosticCode::kFnLoginExpired;
    res.message = "飞牛登录态已过期，请重新登录";
    return res;
  }
  if (hr.status == 404 || hr.status == 502 || hr.status == 503) {
    res.code = DiagnosticCode::kNasOffline;
    res.message = "NAS 上尚未安装或启动 CrossDesk 服务端 FPK";
    return res;
  }
  if (hr.status != 200) {
    res.code = DiagnosticCode::kFnConnectUnavailable;
    res.message = "服务端返回 HTTP " + std::to_string(hr.status);
    return res;
  }
  try {
    json j = json::parse(hr.body);
    const std::string fp = j.value("server_fingerprint", "");
    if (!expected_fingerprint.empty() && !fp.empty() && expected_fingerprint != fp) {
      res.code = DiagnosticCode::kRemoteAuthFailed;
      res.message = "服务器身份指纹不匹配，请核实 NAS 身份";
      return res;
    }
    res.ok = true;
    res.code = DiagnosticCode::kOk;
    res.server_fingerprint = fp;
    res.message = "CrossDesk 飞牛服务端连通正常";
    return res;
  } catch (...) {
    res.code = DiagnosticCode::kFnConnectUnavailable;
    res.message = "服务端响应格式无效";
    return res;
  }
}

FnAuthResult FnConnectAuthClient::Login(const std::string& fn_id,
                                        const std::string& username,
                                        const std::string& password,
                                        const std::string& access_code,
                                        const std::string& totp_code,
                                        const std::string& existing_device_id) {
  FnAuthResult res;
  const std::string host = NormalizeFnHost(fn_id);
  if (host.empty() || username.empty() || password.empty()) {
    res.code = DiagnosticCode::kRemoteAuthFailed;
    res.message = "请填写 FN ID、NAS 用户名和密码";
    return res;
  }

  const std::string device_id =
      existing_device_id.empty() ? ("cd-win-" + RandomHex(8)) : existing_device_id;

  std::string access_code_sess;
  if (!access_code.empty()) {
    HttpsResponse hr;
    std::string err;
    const std::string req_body = json{{"code", access_code}}.dump();
    if (!SimpleHttpsRequest(host, "POST", "/access-code/verify", "mode=relay", req_body, &hr, &err) ||
        hr.status >= 400) {
      res.code = DiagnosticCode::kReauthRequired;
      res.message = "飞牛访问码验证失败";
      return res;
    }
    access_code_sess = ExtractCookieFromHeaders(hr.headers, "os-access-code");
    if (access_code_sess.empty()) {
      res.code = DiagnosticCode::kReauthRequired;
      res.message = "飞牛访问码验证未返回有效会话 Cookie";
      return res;
    }
  }

  std::string cookie = "mode=relay";
  if (!access_code_sess.empty()) cookie += "; os-access-code=" + access_code_sess;

  SyncFnMainWS ws;
  std::string err;
  if (!ws.Connect(host, cookie, &err)) {
    if (err == "ACCESS_CODE_REQUIRED") {
      res.code = DiagnosticCode::kReauthRequired;
      res.message = "飞牛远程已开启访问码保护，请填写访问码后重试";
    } else {
      res.code = DiagnosticCode::kFnConnectUnavailable;
      res.message = "连接飞牛网关失败: " + RedactSensitiveLog(err);
    }
    return res;
  }

  // Step 1: util.crypto.getRSAPub
  const std::string rsa_reqid = RandomHex(12);
  json rsa_resp;
  if (!ws.Rpc(json{{"req", "util.crypto.getRSAPub"}, {"reqid", rsa_reqid}}.dump(),
              rsa_reqid, &rsa_resp, &err)) {
    res.code = DiagnosticCode::kFnConnectUnavailable;
    res.message = "获取飞牛 RSA 公钥失败: " + RedactSensitiveLog(err);
    return res;
  }
  const std::string pub_pem = rsa_resp.value("pub", "");
  std::string si = rsa_resp.value("si", "");
  if (pub_pem.empty()) {
    res.code = DiagnosticCode::kFnConnectUnavailable;
    res.message = "NAS 未返回 RSA 公钥";
    return res;
  }
  if (si.empty()) {
    const std::string si_reqid = RandomHex(12);
    json si_resp;
    if (ws.Rpc(json{{"req", "util.getSI"}, {"reqid", si_reqid}}.dump(), si_reqid, &si_resp, &err)) {
      si = si_resp.value("si", "");
    }
  }

  // Step 2: Encrypt inner user.login with AES-256-CBC + RSA-PKCS1v15
  const std::string aes_key = RandomBase62(32);
  unsigned char iv[16];
  RAND_bytes(iv, 16);

  const json inner = {
      {"req", "user.login"},
      {"reqid", RandomHex(12)},
      {"user", username},
      {"password", password},
      {"stay", 1},
      {"deviceName", "CrossDesk-Desktop"},
      {"deviceType", "Browser"},
      {"did", device_id},
      {"si", si},
  };
  std::vector<unsigned char> aes_ct, rsa_ct;
  if (!Aes256CbcEncrypt(aes_key, iv, inner.dump(), &aes_ct) ||
      !RsaEncryptPkcs1(pub_pem, aes_key, &rsa_ct)) {
    res.code = DiagnosticCode::kFnConnectUnavailable;
    res.message = "本地登录加密初始化失败";
    return res;
  }

  const json wrapper = {
      {"req", "encrypted"},
      {"iv", Base64Encode(iv, 16)},
      {"rsa", Base64Encode(rsa_ct.data(), rsa_ct.size())},
      {"aes", Base64Encode(aes_ct.data(), aes_ct.size())},
  };
  json resp;
  if (!ws.Rpc(wrapper.dump(), "", &resp, &err)) {
    res.code = DiagnosticCode::kFnConnectUnavailable;
    res.message = "飞牛登录请求超时: " + RedactSensitiveLog(err);
    return res;
  }

  // Step 3: Handle 2FA TOTP challenge if required
  std::string token = resp.value("token", "");
  const std::string access_token = resp.value("accessToken", "");
  bool encrypted_secret = true;
  if (token.empty() && !access_token.empty()) {
    if (totp_code.empty()) {
      res.code = DiagnosticCode::kReauthRequired;
      res.message = "账号已开启二次验证，请填写 6 位动态验证码后重试";
      return res;
    }
    const std::string tfa_reqid = RandomHex(12);
    const json tfa_req = {
        {"req", "user.2fa.loginVerify"},
        {"reqid", tfa_reqid},
        {"accessToken", access_token},
        {"code", totp_code},
        {"isTrustedDevice", true},
        {"stay", 1},
        {"deviceName", "CrossDesk-Desktop"},
        {"deviceType", "Browser"},
        {"did", device_id},
        {"si", si},
    };
    if (!ws.Rpc(tfa_req.dump(), tfa_reqid, &resp, &err)) {
      res.code = DiagnosticCode::kReauthRequired;
      res.message = "二次验证请求失败";
      return res;
    }
    token = resp.value("token", "");
    encrypted_secret = false;
  }

  if (!IsSuccJson(resp) || token.empty()) {
    res.code = DiagnosticCode::kRemoteAuthFailed;
    res.message = "飞牛账号、密码或验证码错误";
    return res;
  }

  std::string secret_b64 = resp.value("secret", "");
  if (encrypted_secret && !secret_b64.empty()) {
    std::vector<unsigned char> enc_sec;
    std::string dec_sec;
    if (Base64Decode(secret_b64, &enc_sec) && Aes256CbcDecrypt(aes_key, iv, enc_sec, &dec_sec) &&
        !dec_sec.empty()) {
      secret_b64 = dec_sec;
    }
  }

  res.tokens.username = username;
  res.tokens.device_id = device_id;
  res.tokens.token = token;
  res.tokens.long_token = resp.value("longToken", "");
  res.tokens.secret_b64 = secret_b64;
  res.tokens.access_code_sess = access_code_sess;

  // Verify CrossDesk for fnOS app behind Unified Gateway
  std::string full_cookie = "mode=relay";
  if (!access_code_sess.empty()) full_cookie += "; os-access-code=" + access_code_sess;
  full_cookie += "; fnos-token=" + token;
  auto probe = ProbeCrossDeskIdentity(fn_id, full_cookie, "");
  res.ok = true;
  res.code = probe.ok ? DiagnosticCode::kOk : probe.code;
  res.server_fingerprint = probe.server_fingerprint;
  res.message = probe.ok ? "飞牛登录成功，已连通 NAS CrossDesk 服务端"
                         : ("飞牛登录成功，但服务端检测提示：" + probe.message);
  return res;
}

FnAuthResult FnConnectAuthClient::RefreshWithLongToken(const std::string& fn_id,
                                                       const FnSessionTokens& existing) {
  FnAuthResult res;
  const std::string host = NormalizeFnHost(fn_id);
  if (host.empty() || existing.long_token.empty() || existing.secret_b64.empty()) {
    res.code = DiagnosticCode::kFnLoginExpired;
    res.message = "缺少自动续期凭据，请重新登录飞牛";
    return res;
  }
  std::string cookie = "mode=relay";
  if (!existing.access_code_sess.empty()) {
    cookie += "; os-access-code=" + existing.access_code_sess;
  }
  SyncFnMainWS ws;
  std::string err;
  if (!ws.Connect(host, cookie, &err)) {
    res.code = DiagnosticCode::kFnConnectUnavailable;
    res.message = "刷新登录态失败: " + RedactSensitiveLog(err);
    return res;
  }
  const std::string si_reqid = RandomHex(12);
  json si_resp;
  if (!ws.Rpc(json{{"req", "util.getSI"}, {"reqid", si_reqid}}.dump(), si_reqid, &si_resp, &err)) {
    res.code = DiagnosticCode::kFnConnectUnavailable;
    res.message = "获取会话参数失败";
    return res;
  }
  const std::string reqid = RandomHex(12);
  const json payload = {
      {"req", "user.tokenLogin"},
      {"reqid", reqid},
      {"token", existing.long_token},
      {"si", si_resp.value("si", "")},
      {"deviceType", "Browser"},
      {"deviceName", "CrossDesk-Desktop"},
      {"did", existing.device_id},
  };
  std::string signed_msg;
  if (!SignRpcMessage(existing.secret_b64, payload.dump(), &signed_msg)) {
    res.code = DiagnosticCode::kFnLoginExpired;
    res.message = "签名凭据格式无效";
    return res;
  }
  json resp;
  if (!ws.Rpc(signed_msg, reqid, &resp, &err) || !IsSuccJson(resp) ||
      resp.value("token", "").empty()) {
    res.code = DiagnosticCode::kFnLoginExpired;
    res.message = "飞牛长期凭据已失效，请重新登录";
    return res;
  }
  res.ok = true;
  res.code = DiagnosticCode::kOk;
  res.tokens = existing;
  res.tokens.token = resp.value("token", "");
  if (resp.contains("longToken") && resp["longToken"].is_string() &&
      !resp["longToken"].get<std::string>().empty()) {
    res.tokens.long_token = resp["longToken"].get<std::string>();
  }
  res.message = "飞牛登录态已自动刷新";
  return res;
}

// ============================================================================
// FnTurnTunnel: In-process loopback 127.0.0.1:13478 TURN-TCP <-> FN-Connect WSS
// ============================================================================

struct FnTurnTunnel::Impl {
  std::atomic<bool> running{false};
  std::mutex mu;
  std::string fn_host;
  std::string cookie_header;
  std::unique_ptr<asio::io_context> ioc;
  std::unique_ptr<asio::ip::tcp::acceptor> acceptor;
  std::thread accept_thread;

  void BridgeOne(std::shared_ptr<asio::ip::tcp::socket> local_sock,
                 std::string host,
                 std::string cookie) {
    WsTlsClient ws_client;
    ws_client.clear_access_channels(websocketpp::log::alevel::all);
    ws_client.clear_error_channels(websocketpp::log::elevel::all);
    ws_client.init_asio();
    ws_client.set_tls_init_handler([host](websocketpp::connection_hdl) {
      return MakeStrictTlsContext(host);
    });

    std::mutex state_mu;
    std::condition_variable state_cv;
    websocketpp::connection_hdl hdl;
    bool opened = false;
    bool done = false;

    ws_client.set_open_handler([&](websocketpp::connection_hdl h) {
      std::lock_guard<std::mutex> lock(state_mu);
      hdl = h;
      opened = true;
      state_cv.notify_all();
    });
    ws_client.set_fail_handler([&](websocketpp::connection_hdl) {
      std::lock_guard<std::mutex> lock(state_mu);
      done = true;
      state_cv.notify_all();
      asio::error_code ec;
      local_sock->close(ec);
    });
    ws_client.set_close_handler([&](websocketpp::connection_hdl) {
      std::lock_guard<std::mutex> lock(state_mu);
      done = true;
      state_cv.notify_all();
      asio::error_code ec;
      local_sock->close(ec);
    });
    ws_client.set_message_handler([&](websocketpp::connection_hdl, WsTlsClient::message_ptr msg) {
      if (msg->get_opcode() != websocketpp::frame::opcode::binary) return;
      const auto& data = msg->get_payload();
      if (data.empty()) return;
      asio::error_code ec;
      asio::write(*local_sock, asio::buffer(data), ec);
      if (ec) {
        websocketpp::lib::error_code wec;
        ws_client.close(hdl, websocketpp::close::status::normal, "local closed", wec);
      }
    });

    websocketpp::lib::error_code ec;
    auto con = ws_client.get_connection("wss://" + host + ":443/app/crossdeskfnos/turn/ws", ec);
    if (ec || !con) {
      asio::error_code sec;
      local_sock->close(sec);
      return;
    }
    con->append_header("Origin", "https://" + host);
    if (!cookie.empty()) con->append_header("Cookie", cookie);
    ws_client.connect(con);

    std::thread ws_thread([&ws_client]() { ws_client.run(); });

    {
      std::unique_lock<std::mutex> lock(state_mu);
      state_cv.wait_for(lock, std::chrono::seconds(10), [&]() { return opened || done; });
    }

    if (opened && !done) {
      std::vector<char> buf(16384);
      while (running.load()) {
        asio::error_code rec;
        const size_t n = local_sock->read_some(asio::buffer(buf), rec);
        if (rec || n == 0) break;
        websocketpp::lib::error_code wec;
        ws_client.send(hdl, buf.data(), n, websocketpp::frame::opcode::binary, wec);
        if (wec) break;
      }
    }

    websocketpp::lib::error_code wec;
    if (opened) ws_client.close(hdl, websocketpp::close::status::normal, "done", wec);
    ws_client.stop();
    asio::error_code sec;
    local_sock->close(sec);
    if (ws_thread.joinable()) ws_thread.join();
  }
};

FnTurnTunnel::FnTurnTunnel() : impl_(std::make_shared<Impl>()) {}
FnTurnTunnel::~FnTurnTunnel() { Stop(); }

bool FnTurnTunnel::Start(const std::string& fn_host, const std::string& cookie_header) {
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->fn_host = fn_host;
    impl_->cookie_header = cookie_header;
  }
  if (impl_->running.load()) return true;

  try {
    impl_->ioc = std::make_unique<asio::io_context>();
    asio::ip::tcp::endpoint ep(asio::ip::address_v4::loopback(), kLocalTurnPort);
    impl_->acceptor = std::make_unique<asio::ip::tcp::acceptor>(*impl_->ioc);
    impl_->acceptor->open(ep.protocol());
    impl_->acceptor->set_option(asio::socket_base::reuse_address(true));
    impl_->acceptor->bind(ep);
    impl_->acceptor->listen(16);
    impl_->running.store(true);

    auto impl = impl_;
    impl_->accept_thread = std::thread([impl]() {
      while (impl->running.load()) {
        auto sock = std::make_shared<asio::ip::tcp::socket>(*impl->ioc);
        asio::error_code ec;
        impl->acceptor->accept(*sock, ec);
        if (ec || !impl->running.load()) break;
        asio::error_code nd_ec;
        sock->set_option(asio::ip::tcp::no_delay(true), nd_ec);
        std::string host, cookie;
        {
          std::lock_guard<std::mutex> lock(impl->mu);
          host = impl->fn_host;
          cookie = impl->cookie_header;
        }
        std::thread([impl, sock, host, cookie]() {
          impl->BridgeOne(sock, host, cookie);
        }).detach();
      }
    });
    return true;
  } catch (...) {
    impl_->running.store(false);
    impl_->acceptor.reset();
    impl_->ioc.reset();
    return false;
  }
}

void FnTurnTunnel::Stop() {
  if (!impl_->running.exchange(false)) return;
  if (impl_->acceptor) {
    asio::error_code ec;
    impl_->acceptor->close(ec);
  }
  if (impl_->ioc) impl_->ioc->stop();
  if (impl_->accept_thread.joinable()) impl_->accept_thread.join();
  impl_->acceptor.reset();
  impl_->ioc.reset();
}

bool FnTurnTunnel::IsRunning() const { return impl_->running.load(); }

}  // namespace crossdesk::fnconnect
