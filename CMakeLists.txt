cmake_minimum_required(VERSION 3.20)
project(sealdesk_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_compile_options(-Wall -Wextra -Wpedantic)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/main.cpp")
    add_executable(sealdesk main.cpp)
    target_include_directories(sealdesk PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(sealdesk PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_sealdesk.cpp")
    enable_testing()
    add_executable(test_sealdesk tests/test_sealdesk.cpp)
    target_include_directories(test_sealdesk PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(test_sealdesk PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    add_test(NAME sealdesk_tests COMMAND test_sealdesk)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/bench/bench_sealdesk.cpp")
    add_executable(bench_sealdesk bench/bench_sealdesk.cpp)
    target_include_directories(bench_sealdesk PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(bench_sealdesk PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
endif()
