#include "TestSupport.hpp"

#include "core/SafetyGuard.hpp"

int main() {
	namespace fs = std::filesystem;
	using syssweeper::SafetyGuard;
	const auto root = testing::makeRoot("safety");
	const auto home = root / "home";
	const auto cache = home / ".cache/tool";
	const auto outside = root / "outside";
	fs::create_directories(cache);
	fs::create_directories(outside);
	fs::create_directories(home / ".config/app/cache");
	fs::create_directories(home / ".local/share");
	fs::create_directories(home / "Documents");
	fs::create_directories(home / ".ssh");
	fs::create_directories(home / ".gnupg");
	fs::create_directories(home / ".password-store");
	fs::create_directories(root / "cache2");
	testing::writeText(cache / "safe.dat", "safe");
	testing::writeText(outside / "outside.dat", "outside");
	testing::writeText(home / ".ssh/id_ed25519", "private key");
	testing::writeText(home / ".password-store/site.gpg", "secret");
	testing::writeText(root / "cache2/file", "x");
	fs::create_symlink(outside / "outside.dat", cache / "escape.dat");
	fs::create_symlink(cache / "missing.dat", cache / "broken.dat");
	::setenv("HOME", home.c_str(), 1);

	CHECK(SafetyGuard::isSafeToDelete(cache, cache));
	CHECK(SafetyGuard::isSafeToDelete(cache / "safe.dat", cache));
	CHECK(!SafetyGuard::isSafeToDelete(cache / "escape.dat", cache));          // symlink leaving the root
	CHECK(SafetyGuard::isSafeToDelete(cache / "broken.dat", cache));           // dangling link inside the root
	CHECK(!SafetyGuard::isSafeToDelete(home, home));
	CHECK(!SafetyGuard::isSafeToDelete(home / ".config", home));
	CHECK(!SafetyGuard::isSafeToDelete(home / ".local/share", home));
	CHECK(!SafetyGuard::isSafeToDelete(home / "Documents", home));
	CHECK(SafetyGuard::isSafeToDelete(home / ".config/app/cache", home));
	CHECK(!SafetyGuard::isSafeToDelete("/etc", "/etc"));

	// A sibling whose name merely starts with the root's name is not inside the root.
	CHECK(!SafetyGuard::isSafeToDelete(root / "cache2/file", root / "cache"));
	// A trailing slash does not change what is meant.
	CHECK(SafetyGuard::isSafeToDelete(cache.string() + "/", cache));

	// Credentials are never offered or deleted, even when the home folder is the allowed root.
	CHECK(!SafetyGuard::isSafeToDelete(home / ".ssh/id_ed25519", home));
	CHECK(!SafetyGuard::isSafeToDelete(home / ".ssh", home));
	CHECK(!SafetyGuard::isSafeToDelete(home / ".password-store/site.gpg", home));
	CHECK(SafetyGuard::isSensitiveHomePath(home / ".gnupg"));
	CHECK(SafetyGuard::isSensitiveHomePath(home / ".gnupg/private-keys-v1.d/key"));
	CHECK(!SafetyGuard::isSensitiveHomePath(home / ".cache/tool"));

	// System folders may never be removed themselves, whatever root the caller passes.
	CHECK(!SafetyGuard::isSafeToDelete("/tmp", "/tmp"));
	CHECK(!SafetyGuard::isSafeToDelete("/var/tmp", "/var/tmp"));
	CHECK(!SafetyGuard::isSafeToDelete("/usr/local", "/usr/local"));

	fs::remove_all(root);
	return testing::finish("safety-guard");
}
