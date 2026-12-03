/*
 * CrossDesk x FN Connect Extension
 * Copyright (c) 2026 CrossDesk-FNConnect Contributors
 * Licensed under GPL-3.0-only (matching upstream kunkundi/crossdesk).
 */

#ifndef CROSSDESK_NETWORK_FNCONNECT_CREDENTIAL_STORE_H_
#define CROSSDESK_NETWORK_FNCONNECT_CREDENTIAL_STORE_H_

#include <string>

namespace crossdesk::fnconnect {

// Encrypted credential storage for Windows Desktop & --unattended-host service:
//  - On Windows: uses Win32 DPAPI (CryptProtectData / CryptUnprotectData).
//    When machine_scope == true (for Windows SYSTEM unattended service), passes CRYPTPROTECT_LOCAL_MACHINE
//    so credentials survive reboots with no interactive user logged in.
//  - On Linux/macOS: stores under 0600 owner-only permissions.
// Plaintext user passwords are NEVER accepted or persisted; only refreshable session tokens/secrets.
class FnCredentialStore {
 public:
  FnCredentialStore(std::string storage_path, bool machine_scope = false);

  bool SaveProtectedPayload(const std::string& serialized_session_json) const;
  bool LoadProtectedPayload(std::string* out_json) const;
  bool Clear() const;

 private:
  std::string storage_path_;
  bool machine_scope_;
};

}  // namespace crossdesk::fnconnect

#endif  // CROSSDESK_NETWORK_FNCONNECT_CREDENTIAL_STORE_H_
