cmake_minimum_required(VERSION 3.21)
project(wirewatch LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Network Qml Quick QuickControls2 DBus Test)
find_path(PCAP_INCLUDE_DIR pcap/pcap.h REQUIRED)
find_library(PCAP_LIBRARY pcap REQUIRED)

# Everything but main.cpp, shared by the app and the tests, so each source
# compiles once and a new file in src/ needs no line here.
file(GLOB wirewatch_sources CONFIGURE_DEPENDS src/*.cpp src/*.h)
list(REMOVE_ITEM wirewatch_sources ${CMAKE_SOURCE_DIR}/src/main.cpp)
add_library(wirewatch_core STATIC ${wirewatch_sources})
target_include_directories(wirewatch_core PUBLIC src ${PCAP_INCLUDE_DIR})
target_link_libraries(wirewatch_core PUBLIC
  Qt6::Core Qt6::Gui Qt6::Network Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::DBus ${PCAP_LIBRARY})
target_compile_options(wirewatch_core PUBLIC -Wall -Wextra)

add_executable(wirewatch src/main.cpp src/resources.qrc)
target_link_libraries(wirewatch PRIVATE wirewatch_core)

# The tests load the real Main.qml, so they carry the resources too.
enable_testing()
add_executable(wirewatch_tests tests/wirewatch_tests.cpp src/resources.qrc)
target_link_libraries(wirewatch_tests PRIVATE wirewatch_core Qt6::Test)
add_test(NAME wirewatch_tests COMMAND wirewatch_tests)
set_tests_properties(wirewatch_tests PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)

# `cmake --install build --prefix ~/.local` puts the app in the launcher
# before it is packaged; a package installs the same files under /usr.
include(GNUInstallDirs)
install(TARGETS wirewatch RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES share/wirewatch.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES share/wirewatch.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/wirewatch)
