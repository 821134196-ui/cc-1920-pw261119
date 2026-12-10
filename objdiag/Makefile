# objdiag build. Toolchain is taken from the environment (SYSROOT optional).
CXX      ?= g++
SYSROOT  ?=
CXXFLAGS ?= -std=c++17 -O2 -g -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion
CPPFLAGS ?= -Iinclude -Isrc
ifneq ($(SYSROOT),)
CXXFLAGS += --sysroot=$(SYSROOT)
endif

BUILD := build
SRC_LIB := src/mem_reader.cpp src/elf_image.cpp src/module_cache.cpp src/rtti.cpp \
           src/thunk.cpp src/diagnostics.cpp
OBJ_LIB := $(patsubst src/%.cpp,$(BUILD)/%.o,$(SRC_LIB))

.PHONY: all clean
all: $(BUILD)/libobjdiag.a $(BUILD)/objdiag

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -c $< -o $@

$(BUILD)/libobjdiag.a: $(OBJ_LIB)
	ar rcs $@ $^

$(BUILD)/objdiag: $(OBJ_LIB) $(BUILD)/objdiag_cli.o
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/objdiag_cli.o: src/objdiag_cli.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -c $< -o $@

clean:
	rm -rf $(BUILD)
