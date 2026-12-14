cmake_minimum_required(VERSION 3.10.2)
project(MtseaxEngineJSI)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# React Native JSI
find_path(JSI_INCLUDE_DIR jsi/jsi.h
  PATHS ${CMAKE_SOURCE_DIR}/../../../../node_modules/react-native/ReactCommon/jsi
  ${CMAKE_SOURCE_DIR}/../../../ReactAndroid/src/main/jni/third-party/jsi
  NO_DEFAULT_PATH
)

find_library(JSI_LIBRARY jsi
  PATHS ${CMAKE_SOURCE_DIR}/../../../../node_modules/react-native/ReactCommon/jsi
  ${CMAKE_SOURCE_DIR}/../../../ReactAndroid/build/react-*/jni
  NO_DEFAULT_PATH
)

# Herkmse
find_library(HERMES_LIBRARY hermes
  PATHS ${CMAKE_SOURCE_DIR}/../../../../node_modules/hermes-engine/android
  NO_DEFAULT_PATH
)

# Rust library - will be copied by Gradle
set(RUST_LIB_DIR ${CMAKE_SOURCE_DIR}/../jniLibs/${ANDROID_ABI})
find_library(MTSEAX_ENGINE_LIB mtseax_engine
  PATHS ${RUST_LIB_DIR}
  NO_DEFAULT_PATH
)

if (NOT JSI_INCLUDE_DIR)
  message(FATAL_ERROR "JSI headers not found. Run 'npm install' first.")
endif()

if (NOT JSI_LIBRARY)
  message(WARNING "JSI library not found, will try to link via React Native")
endif()

if (NOT MTSEAX_ENGINE_LIB)
  message(WARNING "Rust library not found at ${RUST_LIB_DIR}")
endif()

include_directories(${JSI_INCLUDE_DIR})
include_directories(${CMAKE_CURRENT_SOURCE_DIR})

add_library(mtseax_engine_jsi SHARED
  MtseaxEngineJSI.cpp
)

target_link_libraries(mtseax_engine_jsi
  ${JSI_LIBRARY}
  ${HERMES_LIBRARY}
  ${MTSEAX_ENGINE_LIB}
  log
  dl
  android
)

set_target_properties(mtseax_engine_jsi PROPERTIES
  OUTPUT_NAME "mtseax_engine_jsi"
  PREFIX ""
  SUFFIX ".so"
)
