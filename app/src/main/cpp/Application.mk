# OpenPhone Phase 2 (M2.3) — ndk-build application settings.
# This is the SOLE source of these settings: app/build.gradle does
# not pass them (NdkBuildOptions has no `arguments` method in this
# AGP version). APP_STL=c++_static is required — the engine uses
# std::string/vector/mutex, and the ndk-build default STL ("system")
# has no C++ standard library.
APP_STL := c++_static
APP_ABI := arm64-v8a
APP_PLATFORM := android-29
