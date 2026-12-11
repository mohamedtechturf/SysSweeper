cmake_minimum_required(VERSION 3.28)
project(SysSweeper VERSION 0.1.0 LANGUAGES CXX)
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

find_package(nlohmann_json CONFIG QUIET)
if(NOT nlohmann_json_FOUND)
	FetchContent_Declare(nlohmann_json
		GIT_REPOSITORY https://github.com/nlohmann/json.git
		GIT_TAG v3.12.0
		GIT_SHALLOW TRUE)
	FetchContent_MakeAvailable(nlohmann_json)
endif()

add_library(syssweeper-core STATIC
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
target_compile_features(syssweeper-core PUBLIC cxx_std_26)
target_include_directories(syssweeper-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(syssweeper-core PUBLIC nlohmann_json::nlohmann_json)
target_compile_definitions(syssweeper-core PRIVATE
	SYSSWEEPER_RULES_DIR="${CMAKE_INSTALL_PREFIX}/share/syssweeper/rules"
	SYSSWEEPER_BUILTIN_RULES_DIR="${PROJECT_SOURCE_DIR}/rules")
target_compile_options(syssweeper-core PRIVATE -Wall -Wextra -Wpedantic)

add_executable(syssweeper src/main.cpp ui/CLI.cpp)
target_compile_features(syssweeper PRIVATE cxx_std_26)
target_include_directories(syssweeper PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(syssweeper PRIVATE SysSweeper::core CLI11::CLI11)

if(BUILD_GUI)
	find_package(Qt6 REQUIRED COMPONENTS Widgets Concurrent)
	target_sources(syssweeper PRIVATE ui/GUI.cpp ui/resources.qrc)
	set_target_properties(syssweeper PROPERTIES AUTORCC ON)
	target_link_libraries(syssweeper PRIVATE Qt6::Widgets Qt6::Concurrent)
	target_compile_definitions(syssweeper PRIVATE SYSSWEEPER_WITH_GUI=1)
	install(FILES src/syssweep.png DESTINATION share/icons/hicolor/512x512/apps RENAME syssweeper.png)
	install(FILES packaging/syssweeper.desktop DESTINATION share/applications)
endif()

install(TARGETS syssweeper syssweeper-core)
install(DIRECTORY include/ DESTINATION include)
install(DIRECTORY rules/ DESTINATION share/syssweeper/rules)

if(BUILD_TESTING)
	add_executable(syssweeper-safety-test tests/SafetyGuardTest.cpp)
	target_compile_features(syssweeper-safety-test PRIVATE cxx_std_26)
	target_link_libraries(syssweeper-safety-test PRIVATE SysSweeper::core)
	add_test(NAME safety-guard COMMAND syssweeper-safety-test)
	add_executable(syssweeper-deep-scan-test tests/DeepScanTest.cpp)
	target_compile_features(syssweeper-deep-scan-test PRIVATE cxx_std_26)
	target_link_libraries(syssweeper-deep-scan-test PRIVATE SysSweeper::core)
	add_test(NAME deep-scan COMMAND syssweeper-deep-scan-test)
endif()
