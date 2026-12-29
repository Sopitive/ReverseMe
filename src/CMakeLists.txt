cmake_minimum_required(VERSION 3.20)
project(MinHookCLI LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# --- MinHook (vendored) ---
add_library(minhook STATIC
    third_party/minhook/src/buffer.c
    third_party/minhook/src/hook.c
    third_party/minhook/src/trampoline.c
    third_party/minhook/src/hde/hde32.c
    third_party/minhook/src/hde/hde64.c
)

target_include_directories(minhook PUBLIC
    third_party/minhook/include
    third_party/minhook/src
)

# MinHook uses WinAPI
target_compile_definitions(minhook PRIVATE _CRT_SECURE_NO_WARNINGS)
target_link_libraries(minhook PRIVATE)

# --- Your CLI ---
add_executable(MinHookCLI
    src/main.cpp
    src/HookManager.h
    src/HookManager.cpp
)

target_link_libraries(MinHookCLI PRIVATE minhook)

# Windows: make sure we’re building for the right platform
if (WIN32)
  target_compile_definitions(MinHookCLI PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
endif()
