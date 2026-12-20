cmake_minimum_required(VERSION 3.28)
set(SYSSWEEPER_VERSION "1.0.0" CACHE STRING "SysSweeper release version")
project(SysSweeper VERSION ${SYSSWEEPER_VERSION} LANGUAGES CXX)

# The code uses C++23 (std::expected, <print>, <format>): GCC 14+ or Clang 18+ (with libc++ 18+).
# CMake 3.28 does not know C++26 for GCC 14, so asking for it would break configuration there.
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BUILD_GUI "Build the Qt graphical interface" ON)
include(CTest)
include(FetchContent)

find_package(CLI11 CONFIG QUIET)
if(NOT CLI11_FOUND)
	FetchContent_Declare(CLI11
		GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
		GIT_TAG v2.5.0
		GIT_SHALLOW TRUE)
	FetchContent_MakeAvailable(CLI11)
endif()

set(CPACK_PACKAGE_NAME "syssweeper")
set(CPACK_PACKAGE_VENDOR "Mohamed TechTurf")
set(CPACK_PACKAGE_CONTACT "Mohamed TechTurf")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Linux cache and system-cleanup utility")
set(CPACK_PACKAGE_DESCRIPTION "A modular Linux cache and system-cleanup utility with Qt 6 and CLI interfaces.")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_RELEASE "1")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/mohamedtechturf/SysSweeper")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_DEBIAN_PACKAGE_DEPENDS "qt6-base, libc6")
set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
set(CPACK_RPM_PACKAGE_LICENSE "GPLv3")
set(CPACK_RPM_PACKAGE_REQUIRES "qt6-qtbase")
include(CPack)

find_package(nlohmann_json CONFIG QUIET)
if(NOT nlohmann_json_FOUND)
	FetchContent_Declare(nlohmann_json
		GIT_REPOSITORY https://github.com/nlohmann/json.git
		GIT_TAG v3.12.0
		GIT_SHALLOW TRUE)
	FetchContent_MakeAvailable(nlohmann_json)
endif()

add_library(syssweeper-core STATIC
	src/core/Process.cpp
	src/core/Report.cpp
	src/core/DeepScanSupport.cpp
	src/core/SysProbe.cpp
	src/core/SafetyGuard.cpp
	src/core/TrashManager.cpp
	src/core/Engine.cpp
	src/modules/RulesModule.cpp
	src/modules/PacmanModule.cpp
	src/modules/FlatpakModule.cpp
	src/modules/SteamModule.cpp
	src/modules/JournalModule.cpp
	src/modules/BtrfsModule.cpp
	src/modules/HomeDeepScanModule.cpp
	src/modules/SystemDeepScanModule.cpp)
add_library(SysSweeper::core ALIAS syssweeper-core)
target_compile_features(syssweeper-core PUBLIC cxx_std_23)
target_include_directories(syssweeper-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(syssweeper-core PUBLIC nlohmann_json::nlohmann_json)
target_compile_definitions(syssweeper-core PRIVATE
	SYSSWEEPER_RULES_DIR="${CMAKE_INSTALL_PREFIX}/share/syssweeper/rules"
	SYSSWEEPER_BUILTIN_RULES_DIR="${PROJECT_SOURCE_DIR}/rules")
target_compile_options(syssweeper-core PRIVATE -Wall -Wextra -Wpedantic)

add_executable(syssweeper src/main.cpp ui/CLI.cpp)
target_compile_features(syssweeper PRIVATE cxx_std_23)
target_compile_definitions(syssweeper PRIVATE SYSSWEEPER_VERSION="${PROJECT_VERSION}")
target_include_directories(syssweeper PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(syssweeper PRIVATE SysSweeper::core CLI11::CLI11)
target_compile_options(syssweeper PRIVATE -Wall -Wextra -Wpedantic)

if(BUILD_GUI)
	find_package(Qt6 REQUIRED COMPONENTS Widgets Concurrent)
	add_library(syssweeper-gui STATIC ui/MainWindow.cpp ui/Theme.cpp ui/GUI.cpp ui/resources.qrc)
	set_target_properties(syssweeper-gui PROPERTIES AUTORCC ON)
	target_compile_features(syssweeper-gui PUBLIC cxx_std_23)
	target_include_directories(syssweeper-gui PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
	target_link_libraries(syssweeper-gui PUBLIC SysSweeper::core Qt6::Widgets Qt6::Concurrent)
	target_compile_options(syssweeper-gui PRIVATE -Wall -Wextra -Wpedantic)
	target_link_libraries(syssweeper PRIVATE syssweeper-gui)
	target_compile_definitions(syssweeper PRIVATE SYSSWEEPER_WITH_GUI=1)
	install(FILES src/syssweep.png DESTINATION share/icons/hicolor/512x512/apps RENAME syssweeper.png)
	install(FILES packaging/syssweeper.desktop DESTINATION share/applications)
endif()

install(TARGETS syssweeper syssweeper-core)
install(DIRECTORY include/ DESTINATION include)
install(DIRECTORY rules/ DESTINATION share/syssweeper/rules)

if(BUILD_TESTING)
	foreach(test IN ITEMS SafetyGuard DeepScan Report Cleaning)
		string(TOLOWER "${test}" test_id)
		add_executable(syssweeper-${test_id}-test tests/${test}Test.cpp)
		target_compile_features(syssweeper-${test_id}-test PRIVATE cxx_std_23)
		target_link_libraries(syssweeper-${test_id}-test PRIVATE SysSweeper::core)
		target_compile_options(syssweeper-${test_id}-test PRIVATE -Wall -Wextra)
		add_test(NAME ${test_id} COMMAND syssweeper-${test_id}-test)
	endforeach()
	if(BUILD_GUI)
		add_executable(syssweeper-gui-test tests/GuiTest.cpp)
		target_compile_features(syssweeper-gui-test PRIVATE cxx_std_23)
		target_link_libraries(syssweeper-gui-test PRIVATE syssweeper-gui)
		add_test(NAME gui COMMAND syssweeper-gui-test)
		set_tests_properties(gui PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
		add_executable(syssweeper-gui-stress-test tests/GuiStressTest.cpp)
		target_compile_features(syssweeper-gui-stress-test PRIVATE cxx_std_23)
		target_link_libraries(syssweeper-gui-stress-test PRIVATE syssweeper-gui)
		add_test(NAME gui-stress COMMAND syssweeper-gui-stress-test)
		set_tests_properties(gui-stress PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 240)
	endif()
endif()
