#include "modules/HomeDeepScanModule.hpp"
#include "modules/SystemDeepScanModule.hpp"

#include <chrono>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

namespace {
bool writeLargeFile(const std::filesystem::path& path, std::size_t mebibytes) {
	std::ofstream output(path, std::ios::binary);
	if (!output) return false;
	const std::string block(1024 * 1024, 'x');
	for (std::size_t index = 0; index < mebibytes; ++index) output.write(block.data(), block.size());
	return output.good();
}

bool setAccessAge(const std::filesystem::path& path, std::chrono::hours age) {
	const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
	const auto old = now - std::chrono::duration_cast<std::chrono::seconds>(age).count();
	const timespec timestamps[2]{{old, 0}, {now, 0}};
	return ::utimensat(AT_FDCWD, path.c_str(), timestamps, 0) == 0;
}
}

int main() {
	namespace fs = std::filesystem;
	const auto stamp = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
	const auto root = fs::temp_directory_path() / ("syssweeper-deep-" + stamp);
	const auto home = root / "home";
	const auto cacheFile = home / ".cargo/cache/archive.bin";
	const auto oldDownload = home / "Downloads/old.iso";
	const auto nodePackage = home / "project/node_modules/pkg/large.js";
	const auto brokenLink = home / ".local/broken";
	const auto trashFile = home / ".local/share/Trash/files/old.cache";
	const auto trashInfo = home / ".local/share/Trash/info/old.cache.trashinfo";
	fs::create_directories(cacheFile.parent_path());
	fs::create_directories(oldDownload.parent_path());
	fs::create_directories(nodePackage.parent_path());
	fs::create_directories(brokenLink.parent_path());
	fs::create_directories(trashFile.parent_path());
	fs::create_directories(trashInfo.parent_path());
	if (!writeLargeFile(cacheFile, 3) || !writeLargeFile(oldDownload, 2) ||
		!writeLargeFile(nodePackage, 2) || !writeLargeFile(trashFile, 1)) return 1;
	std::ofstream(trashInfo) << "[Trash Info]\nPath=/tmp/old.cache\n";
	if (!setAccessAge(oldDownload, std::chrono::hours(24 * 100))) return 2;
	if (::symlink((home / ".local/missing").c_str(), brokenLink.c_str()) != 0) return 3;
	if (::setenv("HOME", home.c_str(), 1) != 0) return 4;

	syssweeper::HomeDeepScanModule module;
	syssweeper::ScanOptions options;
	options.deep = true;
	options.minSizeBytes = 1024 * 1024;
	const auto scanned = module.scan(options);
	if (!scanned) return 5;
	const auto has = [&scanned](const fs::path& path, syssweeper::RiskLevel risk,
		bool selectable, bool checked) {
		for (const auto& item : *scanned) {
			if (item.path == path && item.risk == risk && item.selectable == selectable &&
				item.checkedByDefault == checked) return true;
		}
		return false;
	};
	const bool cacheSummary = has(home / ".cargo", syssweeper::RiskLevel::Safe, true, false);
	const bool cacheFileFound = has(cacheFile, syssweeper::RiskLevel::Safe, true, true);
	const bool staleFileCaution = has(oldDownload, syssweeper::RiskLevel::Caution, true, false);
	const bool nodeModulesCaution = has(home / "project/node_modules", syssweeper::RiskLevel::Caution, true, false);
	const bool brokenLinkCaution = has(brokenLink, syssweeper::RiskLevel::Caution, true, false);
	const bool trashItemCaution = has(trashFile, syssweeper::RiskLevel::Caution, true, false);
	const std::array selectedTrash{trashFile};
	const auto purged = module.clean(selectedTrash, false);
	const bool trashPayloadRemoved = purged && !fs::exists(trashFile) && !fs::exists(trashInfo);
	syssweeper::SystemDeepScanModule systemModule;
	const std::array systemRoot{fs::path("/tmp")};
	const auto rootRejected = systemModule.clean(systemRoot, true);
	fs::remove_all(root);
	return cacheSummary && cacheFileFound && staleFileCaution && nodeModulesCaution &&
		brokenLinkCaution && trashItemCaution && trashPayloadRemoved && !rootRejected ? 0 : 6;
}