#include "core/SafetyGuard.hpp"

#include "core/PathUtil.hpp"

#include <array>
#include <string_view>
#include <system_error>

namespace syssweeper {
namespace {
constexpr std::array<std::string_view, 25> protectedRoots{
	"/", "/boot", "/etc", "/usr", "/usr/local", "/var", "/var/cache", "/var/lib", "/var/log",
	"/var/tmp", "/tmp", "/home", "/root", "/opt", "/srv", "/bin", "/sbin", "/lib", "/lib64",
	"/dev", "/proc", "/sys", "/run", "/mnt", "/media"};

constexpr std::array<std::string_view, 7> sensitiveHomeFolders{
	".ssh", ".gnupg", ".password-store", ".local/share/keyrings", ".aws", ".kube", ".pki"};

std::filesystem::path resolvedHome() {
	const auto home = homeDirectory();
	if (home.empty()) return {};
	std::error_code error;
	const auto canonical = std::filesystem::weakly_canonical(home, error);
	return error ? std::filesystem::path{} : canonical;
}
} // namespace

std::vector<std::filesystem::path> SafetyGuard::sensitiveHomeRoots() {
	std::vector<std::filesystem::path> roots;
	const auto home = resolvedHome();
	if (home.empty()) return roots;
	for (const auto folder : sensitiveHomeFolders) roots.push_back(home / folder);
	return roots;
}

bool SafetyGuard::isSensitiveHomePath(const std::filesystem::path& candidate) {
	for (const auto& root : sensitiveHomeRoots()) {
		if (isWithinOrEqual(candidate, root)) return true;
	}
	return false;
}

bool SafetyGuard::isSafeToDelete(const std::filesystem::path& candidate,
								const std::filesystem::path& allowedRoot) {
	std::error_code error;
	const auto canonicalRoot = std::filesystem::canonical(allowedRoot, error);
	if (error || canonicalRoot.empty() || canonicalRoot == canonicalRoot.root_path()) return false;

	auto absoluteCandidate = std::filesystem::absolute(candidate, error).lexically_normal();
	if (error) return false;
	if (!absoluteCandidate.has_filename()) absoluteCandidate = absoluteCandidate.parent_path(); // "dir/"
	if (absoluteCandidate.filename().empty()) return false;
	const auto canonicalParent = std::filesystem::canonical(absoluteCandidate.parent_path(), error);
	if (error) return false;
	const auto entryPath = canonicalParent / absoluteCandidate.filename();
	if (!isWithinOrEqual(entryPath, canonicalRoot)) return false;

	const auto status = std::filesystem::symlink_status(absoluteCandidate, error);
	if (error) return false;
	if (std::filesystem::is_symlink(status)) {
		const auto target = std::filesystem::canonical(absoluteCandidate, error);
		if (!error && !isWithinOrEqual(target, canonicalRoot)) return false;
		if (error) {
			error.clear();
			const auto danglingPath = std::filesystem::weakly_canonical(absoluteCandidate, error);
			if (error || !isWithinOrEqual(danglingPath, canonicalRoot)) return false;
		}
	} else {
		const auto canonicalCandidate = std::filesystem::canonical(absoluteCandidate, error);
		if (error || !isWithinOrEqual(canonicalCandidate, canonicalRoot)) return false;
	}

	for (const auto root : protectedRoots) {
		if (entryPath == std::filesystem::path(root)) return false;
	}
	if (const auto home = resolvedHome(); !home.empty()) {
		if (entryPath == home) return false;
		constexpr std::array<std::string_view, 3> protectedHomePaths{
			".config", ".local/share", "Documents"};
		for (const auto relative : protectedHomePaths) {
			if (entryPath == home / relative) return false;
		}
		if (SafetyGuard::isSensitiveHomePath(entryPath)) return false;
	}
	return true;
}
} // namespace syssweeper
