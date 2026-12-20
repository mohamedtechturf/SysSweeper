#include "ui/GUI.hpp"

#include "core/Engine.hpp"
#include "ui/MainWindow.hpp"
#include "ui/Theme.hpp"

#include <QApplication>

namespace syssweeper {

int runGui(int argc, char** argv) {
	QApplication application(argc, argv);
	QApplication::setApplicationName("SysSweeper");
	QApplication::setDesktopFileName("syssweeper");
	theme::apply(application);

	Engine engine;
	MainWindow window(engine);
	window.show();
	return application.exec();
}

} // namespace syssweeper
