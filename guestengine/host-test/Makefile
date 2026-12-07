# OpenPhone Phase 2 (M2.2) — host test build.
# Runs on x86_64 Linux (this VM). Builds the guest test programs and the
# host test harness, then runs it. No Android SDK/Gradle needed.
CXX ?= g++
CC ?= gcc
CXXFLAGS ?= -std=c++17 -Wall -Wextra -g -O1
NATIVE := ../native

all: test

test_guest: test_guest.c
	$(CC) -pie -fPIE -O1 -o $@ $<

test_guest_staticpie: test_guest.c
	$(CC) -static-pie -O1 -o $@ $<

test_guest_sleep: test_guest_sleep.c
	$(CC) -static-pie -O1 -o $@ $<

test_guest_mount: test_guest_mount.c
	$(CC) -pie -fPIE -O1 -o $@ $<

guest_init: ../native/guest_init.c
	$(CC) -pie -fPIE -O1 -o $@ $<

libtest_lib.so: test_lib.c
	$(CC) -shared -fPIC -O1 -o $@ $<

libtest_interpose.so: test_interpose.c test_binder_common.h
	$(CC) -shared -fPIC -O1 -o $@ $<

libtest_prop.so: test_prop.c
	$(CC) -shared -fPIC -O1 -o $@ $<

test_guest_interpose: test_guest_interpose.c test_binder_common.h libtest_prop.so
	$(CC) -pie -fPIE -O1 -o $@ $< -L. -ltest_prop -Wl,-rpath,'$$ORIGIN'

host_test: main.cpp $(NATIVE)/elf_loader.cpp $(NATIVE)/binder.cpp $(NATIVE)/virt_devices.cpp $(NATIVE)/vfs.cpp $(NATIVE)/syscall_trap.cpp $(NATIVE)/trampoline.S
	$(CXX) $(CXXFLAGS) -o $@ main.cpp $(NATIVE)/elf_loader.cpp $(NATIVE)/binder.cpp $(NATIVE)/virt_devices.cpp $(NATIVE)/vfs.cpp $(NATIVE)/syscall_trap.cpp $(NATIVE)/trampoline.S -pthread -ldl

guest_runner: run_guest.cpp $(NATIVE)/elf_loader.cpp $(NATIVE)/trampoline.S
	$(CXX) $(CXXFLAGS) -o $@ run_guest.cpp $(NATIVE)/elf_loader.cpp $(NATIVE)/trampoline.S -pthread

test: test_guest test_guest_staticpie test_guest_sleep test_guest_mount guest_init libtest_lib.so libtest_interpose.so libtest_prop.so test_guest_interpose host_test
	./host_test

clean:
	rm -f test_guest test_guest_staticpie test_guest_sleep guest_init libtest_lib.so libtest_interpose.so libtest_prop.so test_guest_interpose host_test

.PHONY: all test clean
