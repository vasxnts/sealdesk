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
    target_link_libraries(sealdesk PRIVATE OpenSSL::Crypto Threads::Threads)
endif()
