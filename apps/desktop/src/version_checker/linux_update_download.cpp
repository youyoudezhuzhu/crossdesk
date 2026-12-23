#include "linux_update_download.h"

#include <fstream>
#include <nlohmann/json.hpp>

#include "updater/update_core.h"

namespace crossdesk {

std::string LinuxUpdateDownloadUrl(const nlohmann::json& manifest,
                                   const VersionInfo& latest,
                                   const std::string& architecture,
                                   const std::filesystem::path& executable_dir) {
  const std::string fallback = updater::kReleasePageUrl;
  if ((architecture != "amd64" && architecture != "arm64") ||
      executable_dir.empty()) {
    return fallback;
  }

  std::string package_name = "crossdesk";
  const auto marker = executable_dir / "package-name";
  std::error_code error;
  const bool has_marker = std::filesystem::exists(marker, error);
  if (error) return fallback;
  if (has_marker) {
    std::ifstream file(marker);
    if (!std::getline(file, package_name)) return fallback;
  }
  std::string key = "linux-" + architecture;
  if (package_name == "crossdesk-virtual-desktop-xfce") {
    key += "-virtual-desktop-xfce";
  } else if (package_name != "crossdesk") {
    return fallback;
  }

  try {
    const auto& download = manifest.at("downloads").at(key);
    const auto version = ParseVersionInfoJSON(download.dump());
    // A partial release can leave older downloads in the merged manifest.
    if (!version || version->version != latest.version ||
        IsNewerVersionWithMetadata(version->version, latest.version,
                                   latest.release_date, latest.patch)) {
      return fallback;
    }
    const std::string filename = package_name + "-linux-" + architecture +
                                 "-v" + latest.version + ".deb";
    // GitHub release assets live under a tag directory; the manifest carries
    // the complete URL and must point at this fork's releases.
    const auto url = download.at("url").get<std::string>();
    if (download.at("filename") == filename &&
        url.rfind(std::string(updater::kDownloadOrigin) + "/", 0) == 0 &&
        url.rfind("/" + filename) == url.size() - filename.size() - 1) {
      return url;
    }
  } catch (const nlohmann::json::exception&) {
  }
  return fallback;
}

}  // namespace crossdesk
