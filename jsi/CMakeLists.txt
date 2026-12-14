cmake_minimum_required(VERSION 3.10.2)
project(MtseaxEngineJSI)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Find JSI
find_path(JSI_INCLUDE_DIR jsi/jsi.h
  PATHS ${CMAKE_SOURCE_DIR}/../../node_modules/react-native/ReactCommon/jsi
  NO_DEFAULT_PATH
)

find_library(JSI_LIBRARY jsi
  PATHS ${CMAKE_SOURCE_DIR}/../../node_modules/react-native/ReactCommon/jsi
  NO_DEFAULT_PATH
)

if (NOT JSI_INCLUDE_DIR OR NOT JSI_LIBRARY)
  message(FATAL_ERROR "JSI not found. Run 'npm install' first.")
endif()

# Rust library
find_library(MTSEAX_ENGINE_LIB mtseax_engine
  PATHS ${CMAKE_SOURCE_DIR}/../../rust-engine/target/${ANDROID_ABI}/release
  NO_DEFAULT_PATH
)

if (NOT MTSEAX_ENGINE_LIB)
  message(WARNING "Rust library not found at ${CMAKE_SOURCE_DIR}/../../rust-engine/target/${ANDROID_ABI}/release")
endif()

include_directories(${JSI_INCLUDE_DIR})
include_directories(${CMAKE_CURRENT_SOURCE_DIR})

add_library(mtseax_engine_jsi SHARED
  MtseaxEngineJSI.cpp
)

target_link_libraries(mtseax_engine_jsi
  ${JSI_LIBRARY}
  ${MTSEAX_ENGINE_LIB}
  log
  dl
)

set_target_properties(mtseax_engine_jsi PROPERTIES
  OUTPUT_NAME "mtseax_engine_jsi"
  PREFIX ""
  SUFFIX ".so"
)
