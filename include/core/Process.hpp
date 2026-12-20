#pragma once

#include <functional>
#include <string>
#include <vector>

namespace syssweeper {

enum class ProcessOutput {
	Discard,       // stdout and stderr are thrown away
	CaptureStdout, // stdout is returned, stderr is thrown away
	CaptureAll     // stdout and stderr are returned together
};

struct ProcessResult {
	bool started{};
	int exitCode{-1}; // -1 when the process could not be started or did not exit normally
	std::string output;
};

struct ProcessOptions {
	ProcessOutput output{ProcessOutput::Discard};
	std::string input;          // written to the child's standard input
	bool inheritStderr{false};  // let the child's stderr reach our terminal (overrides `output`)
	// Called for every complete line of output while the child runs (requires a capture mode).
	std::function<void(const std::string& line)> onLine;
};

// Runs a program without a shell (argv[0] is looked up on PATH) and waits for it to finish.
[[nodiscard]] ProcessResult runProcess(const std::vector<std::string>& argv, const ProcessOptions& options);
[[nodiscard]] ProcessResult runProcess(const std::vector<std::string>& argv,
	ProcessOutput output = ProcessOutput::Discard);

} // namespace syssweeper
