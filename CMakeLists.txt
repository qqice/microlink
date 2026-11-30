# MicroLink v2 - Top-level project CMakeLists
# This is not a standalone project - examples include this as a component
cmake_minimum_required(VERSION 3.16)

# This repository is vendored beneath components/.  Register its root as an
# empty component so ESP-IDF does not attempt to treat this project file as a
# malformed component while the two real components are supplied explicitly.
idf_component_register()
