#include "ui/CLI.hpp"
#include "ui/GUI.hpp"

#include <cstdlib>
#include <clocale>
#include <cstring>

int main(int argc, char** argv) {
	std::setlocale(LC_ALL, "");
	const char* characterLocale = std::setlocale(LC_CTYPE, nullptr);
	if (characterLocale != nullptr &&
		(std::strcmp(characterLocale, "C") == 0 || std::strcmp(characterLocale, "POSIX") == 0)) {
		if (std::setlocale(LC_CTYPE, "C.UTF-8") != nullptr) {
			const char* allLocale = std::getenv("LC_ALL");
			if (allLocale != nullptr &&
				(std::strcmp(allLocale, "C") == 0 || std::strcmp(allLocale, "POSIX") == 0)) {
				::unsetenv("LC_ALL");
				::setenv("LC_CTYPE", "C.UTF-8", 1);
			}
		}
	}
	if (argc == 1) {
		const char* xDisplay = std::getenv("DISPLAY");
		const char* waylandDisplay = std::getenv("WAYLAND_DISPLAY");
		const bool hasDisplay = (xDisplay != nullptr && *xDisplay != '\0') ||
								(waylandDisplay != nullptr && *waylandDisplay != '\0');
#ifdef SYSSWEEPER_WITH_GUI
		if (hasDisplay) {
			return syssweeper::runGui(argc, argv);
		}
#else
		(void)hasDisplay;
#endif
	}
	return syssweeper::runCli(argc, argv);
}
