cmake_minimum_required(VERSION 3.25)

# Policies newer than the minimum version: set only where CMake knows them.
if(POLICY CMP0144)
    cmake_policy(SET CMP0144 NEW)  # honour Boost_ROOT / OPENSSL_ROOT
endif()
if(POLICY CMP0167)
    cmake_policy(SET CMP0167 NEW)  # BoostConfig instead of FindBoost
endif()

project(monitor LANGUAGES CXX)
set(APP dsp)

option(USE_SSL "Slack notifications over HTTPS (needs OpenSSL)" OFF)
option(STATIC "One file for any Linux; for musl only, glibc cannot resolve names when static" OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# The agent spends its time waiting, and -O3 needs over 1.5 GB of memory to compile it with g++.
set(CMAKE_CXX_FLAGS_RELEASE "-O1 -DNDEBUG")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Only header-only parts of Boost are used (asio, beast, algorithm, unordered).
find_package(Boost REQUIRED CONFIG)
find_package(Threads REQUIRED)

add_executable(${APP} sys_monitor_agent.cpp boost_json.cpp)
target_compile_options(${APP} PRIVATE -Wall -Wextra)
target_link_libraries(${APP} PRIVATE Boost::headers Threads::Threads)

if(STATIC)
    set(OPENSSL_USE_STATIC_LIBS ON)
    # musl gives threads 128 KB of stack unless told otherwise
    target_link_options(${APP} PRIVATE -static -s "LINKER:-z,stack-size=1048576")
endif()

if(USE_SSL)
    if(APPLE AND NOT DEFINED OPENSSL_ROOT_DIR)
        if(EXISTS "/usr/local/opt/openssl@3")
            set(OPENSSL_ROOT_DIR "/usr/local/opt/openssl@3")
        elseif(EXISTS "/opt/homebrew/opt/openssl@3")
            set(OPENSSL_ROOT_DIR "/opt/homebrew/opt/openssl@3")
        endif()
    endif()
    find_package(OpenSSL REQUIRED)
    target_compile_definitions(${APP} PRIVATE USESSL)
    target_link_libraries(${APP} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

message(STATUS "Boost ${Boost_VERSION}, build type ${CMAKE_BUILD_TYPE}, USE_SSL=${USE_SSL}")
