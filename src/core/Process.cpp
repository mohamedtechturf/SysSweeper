#include "core/Process.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace syssweeper {
namespace {
constexpr std::size_t maxCapturedBytes = 4U * 1024U * 1024U;

class FileActions {
public:
	FileActions() { ::posix_spawn_file_actions_init(&actions_); }
	~FileActions() { ::posix_spawn_file_actions_destroy(&actions_); }
	FileActions(const FileActions&) = delete;
	FileActions& operator=(const FileActions&) = delete;
	posix_spawn_file_actions_t* get() { return &actions_; }

private:
	posix_spawn_file_actions_t actions_{};
};

void closeDescriptor(int& descriptor) {
	if (descriptor >= 0) ::close(descriptor);
	descriptor = -1;
}
} // namespace

ProcessResult runProcess(const std::vector<std::string>& argv, const ProcessOptions& options) {
	ProcessResult result;
	if (argv.empty()) return result;

	std::vector<char*> arguments;
	arguments.reserve(argv.size() + 1);
	for (const auto& argument : argv) arguments.push_back(const_cast<char*>(argument.c_str()));
	arguments.push_back(nullptr);

	const bool capture = options.output != ProcessOutput::Discard;
	const bool feedInput = !options.input.empty();
	std::array<int, 2> outputPipe{-1, -1};
	std::array<int, 2> inputPipe{-1, -1};
	if (capture && ::pipe2(outputPipe.data(), O_CLOEXEC) != 0) return result;
	if (feedInput && ::pipe2(inputPipe.data(), O_CLOEXEC) != 0) {
		closeDescriptor(outputPipe[0]);
		closeDescriptor(outputPipe[1]);
		return result;
	}

	FileActions actions;
	if (feedInput) ::posix_spawn_file_actions_adddup2(actions.get(), inputPipe[0], STDIN_FILENO);
	else ::posix_spawn_file_actions_addopen(actions.get(), STDIN_FILENO, "/dev/null", O_RDONLY, 0);
	if (capture) {
		::posix_spawn_file_actions_adddup2(actions.get(), outputPipe[1], STDOUT_FILENO);
		if (options.inheritStderr) {
			// stderr stays connected to our own
		} else if (options.output == ProcessOutput::CaptureAll) {
			::posix_spawn_file_actions_adddup2(actions.get(), outputPipe[1], STDERR_FILENO);
		} else {
			::posix_spawn_file_actions_addopen(actions.get(), STDERR_FILENO, "/dev/null", O_WRONLY, 0);
		}
	} else {
		::posix_spawn_file_actions_addopen(actions.get(), STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
		if (!options.inheritStderr)
			::posix_spawn_file_actions_addopen(actions.get(), STDERR_FILENO, "/dev/null", O_WRONLY, 0);
	}

	pid_t child = 0;
	const int spawnStatus = ::posix_spawnp(&child, arguments[0], actions.get(), nullptr,
		arguments.data(), environ);
	closeDescriptor(outputPipe[1]);
	closeDescriptor(inputPipe[0]);
	if (spawnStatus != 0) {
		closeDescriptor(outputPipe[0]);
		closeDescriptor(inputPipe[1]);
		return result;
	}
	result.started = true;

	// Feed standard input and drain standard output together so neither side can block the other.
	std::size_t written = 0;
	std::string pendingLine;
	if (feedInput) {
		const int flags = ::fcntl(inputPipe[1], F_GETFL, 0);
		::fcntl(inputPipe[1], F_SETFL, flags | O_NONBLOCK);
		::signal(SIGPIPE, SIG_IGN);
	}
	while (outputPipe[0] >= 0 || inputPipe[1] >= 0) {
		std::array<pollfd, 2> descriptors{};
		nfds_t count = 0;
		int outputIndex = -1;
		int inputIndex = -1;
		if (outputPipe[0] >= 0) {
			outputIndex = static_cast<int>(count);
			descriptors[count++] = pollfd{outputPipe[0], POLLIN, 0};
		}
		if (inputPipe[1] >= 0) {
			inputIndex = static_cast<int>(count);
			descriptors[count++] = pollfd{inputPipe[1], POLLOUT, 0};
		}
		if (::poll(descriptors.data(), count, -1) < 0) {
			if (errno == EINTR) continue;
			break;
		}
		if (inputIndex >= 0 && (descriptors[inputIndex].revents & (POLLOUT | POLLERR | POLLHUP)) != 0) {
			const ssize_t sent = ::write(inputPipe[1], options.input.data() + written, options.input.size() - written);
			if (sent > 0) written += static_cast<std::size_t>(sent);
			if (written >= options.input.size() || (sent < 0 && errno != EAGAIN && errno != EINTR))
				closeDescriptor(inputPipe[1]);
		}
		if (outputIndex >= 0 && (descriptors[outputIndex].revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
			std::array<char, 4096> buffer{};
			const ssize_t received = ::read(outputPipe[0], buffer.data(), buffer.size());
			if (received > 0) {
				if (result.output.size() < maxCapturedBytes)
					result.output.append(buffer.data(), static_cast<std::size_t>(received));
				if (options.onLine) {
					pendingLine.append(buffer.data(), static_cast<std::size_t>(received));
					for (auto newline = pendingLine.find('\n'); newline != std::string::npos;
						newline = pendingLine.find('\n')) {
						options.onLine(pendingLine.substr(0, newline));
						pendingLine.erase(0, newline + 1);
					}
				}
			} else if (received == 0 || (errno != EINTR && errno != EAGAIN)) {
				closeDescriptor(outputPipe[0]);
			}
		}
	}
	if (options.onLine && !pendingLine.empty()) options.onLine(pendingLine);
	closeDescriptor(outputPipe[0]);
	closeDescriptor(inputPipe[1]);

	int status = 0;
	while (::waitpid(child, &status, 0) == -1) {
		if (errno != EINTR) return result;
	}
	if (WIFEXITED(status)) result.exitCode = WEXITSTATUS(status);
	return result;
}

ProcessResult runProcess(const std::vector<std::string>& argv, ProcessOutput output) {
	ProcessOptions options;
	options.output = output;
	return runProcess(argv, options);
}

} // namespace syssweeper
