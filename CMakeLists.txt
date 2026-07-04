cmake_minimum_required(VERSION 3.27)

project(IDABitfieldsForPseudocode LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT DEFINED ENV{IDASDK} OR "$ENV{IDASDK}" STREQUAL "")
  message(FATAL_ERROR "Set IDASDK to the IDA SDK root before configuring.")
endif()

include("$ENV{IDASDK}/src/cmake/bootstrap.cmake")
find_package(idasdk REQUIRED)

ida_add_plugin(IDABitfieldsForPseudocode
  SOURCES
    src/bitfield_pseudocode.cpp
  METADATA_JSON
    ida-plugin.json
)

set(IDA_INSTALL_PLUGIN_DIR "C:/Program Files/IDA Professional 9.3/plugins/IDABitfieldsForPseudocode"
  CACHE PATH "IDA installation plugin directory")

if(WIN32)
  add_custom_command(TARGET IDABitfieldsForPseudocode POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E make_directory
      "${IDA_INSTALL_PLUGIN_DIR}"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
      "$<TARGET_FILE:IDABitfieldsForPseudocode>"
      "${IDA_INSTALL_PLUGIN_DIR}/$<TARGET_FILE_NAME:IDABitfieldsForPseudocode>"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
      "${CMAKE_CURRENT_SOURCE_DIR}/ida-plugin.json"
      "${IDA_INSTALL_PLUGIN_DIR}/ida-plugin.json"
    COMMENT "Installing IDABitfieldsForPseudocode in the IDA installation plugin directory"
  )
endif()

add_executable(bitfield_demo
  demo/bitfield_demo.cpp
)

set_target_properties(bitfield_demo PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/demo"
  RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_CURRENT_SOURCE_DIR}/demo"
  RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_SOURCE_DIR}/demo"
)

if(MSVC)
  target_compile_options(bitfield_demo PRIVATE /Od /GS-)
  target_link_options(bitfield_demo PRIVATE
    "/MAP:${CMAKE_CURRENT_SOURCE_DIR}/demo/bitfield_demo.map"
    "/OPT:NOICF")
endif()
