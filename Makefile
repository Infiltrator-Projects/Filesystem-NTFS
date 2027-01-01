# SPDX-License-Identifier: GPL-3.0-or-later
SHELL := /bin/bash
.DELETE_ON_ERROR:
NAME := NTFS
ID := ntfs
B ?= $(if $(filter aggressive,$(PROFILE)),build/native,build)
PROFILE ?= portable
INCLUDES := -Iinclude -Imodule
WARN := -Wall -Wextra -Wpedantic -Werror -Wno-missing-field-initializers
# Production uses repository headers and the compiler's freestanding
# headers only. Hosted tools and test oracles keep their own include paths.
BUILTINS := $(shell $(CXX) -print-file-name=include)
FLAGS := -nostdinc -isystem "$(BUILTINS)" -std=c++20 $(WARN) $(INCLUDES) -ffreestanding -fcf-protection=none -mno-red-zone -fPIC -fno-stack-protector -fno-tree-loop-distribute-patterns -fno-builtin -fvisibility=hidden -fno-exceptions -fno-rtti -fno-asynchronous-unwind-tables -fno-unwind-tables
LINK := -shared -nostdlib -Wl,--version-script=module/v2-only.map,-z,defs,-z,now,-z,relro,-z,noexecstack,--gc-sections
ifeq ($(PROFILE),portable)
OPT := -O2 -march=x86-64 -mtune=generic
else ifeq ($(PROFILE),aggressive)
OPT := -O3 -march=native -mtune=native -flto=auto
else
$(error Unknown build profile)
endif
SO := $(B)/$(NAME).so
.PHONY: all check clean audit deb native-deb sanitise
all: $(SO)
$(B):
	mkdir -p $@
$(SO): $(wildcard src/*) module/v2-only.map include/infiltratr/filesystem_module_v2.h module/filesystem_partition_v2.h Makefile | $(B)
	$(CXX) $(FLAGS) $(OPT) $(LINK) src/provider.cpp -o "$@"
	strip --strip-unneeded "$@"
	bash tests/check-single-driver.sh "$@"
$(B)/test_%: tests/test_%.c $(SO)
	$(CC) -std=c11 -O2 $(INCLUDES) "$<" $(if $(filter test_module test_probe,$(@F)),"$(abspath $(SO))") -ldl -o "$@"
clean:
	rm -rf build

.PHONY: benchmark exchange packages run
$(B)/test_contract: tests/test_contract.cpp tests/log-write.hpp tests/log-eof.hpp tests/log-allocation.hpp tests/bad-clusters.hpp tests/resize.hpp tests/shrink-gaps.hpp tests/historical.hpp tests/continuations.hpp tests/native_metadata.hpp tests/maintenance.hpp tests/host.hpp tests/encoding.hpp tests/mirror.hpp tests/namespace.hpp tests/windows-names.hpp tests/point-edits.hpp tests/mixed-streams.hpp tests/readlinks.hpp tests/path-limit.hpp tests/mirror-extended.hpp tests/boot-recovery.hpp tests/early-windows.hpp tests/checkpoint.hpp tests/log_v10.hpp tests/space.hpp tests/shortnames.hpp tests/posix-names.hpp tests/large-sparse.hpp tests/usn.hpp tests/quotas.hpp tests/creator.hpp tests/legacy_attrs.hpp tests/objects.hpp tests/object-recovery.hpp tests/handles.hpp tests/delay-atime.hpp tests/share-delete.hpp $(SO)
	$(CXX) -std=c++20 -O2 $(WARN) $(INCLUDES) "$<" -ldl -o "$@"
$(B)/vhd-exchange: tests/vhd-exchange.cpp tests/host.hpp $(SO)
	$(CXX) -std=c++20 -O2 $(WARN) $(INCLUDES) "$<" -ldl -o "$@"
$(B)/benchmark: tests/benchmark.cpp tests/host.hpp $(SO)
	$(CXX) -std=c++20 -O2 $(WARN) $(INCLUDES) "$<" -ldl -o "$@"
$(B)/abi: tests/common_v2_abi_audit.c $(SO)
	$(CC) -std=c11 -O2 $(INCLUDES) "$<" -ldl -o "$@"
audit: $(B)/abi
	bash tests/check-audit.sh
	sha256sum -c tools/contracts.sha256
	bash tests/check-single-driver.sh "$(SO)"
	"$(B)/abi" "$(abspath $(SO))"
ifeq ($(ID),ufs1)
MEDIA_TESTS := $(B)/test_format $(B)/test_module
else
MEDIA_TESTS := $(B)/test_probe
endif
check: audit $(B)/test_contract $(B)/test_lifecycle $(MEDIA_TESTS)
	bash tests/check.sh "$(B)" "$(NAME)"
sanitise:
	bash tests/sanitise.sh "$(NAME)"
benchmark exchange: $(B)/benchmark
	@test -f "$(BASELINE)" || { echo 'Set BASELINE to the trusted release .so path' >&2; exit 2; }
	@"$(B)/benchmark" "$(abspath $(BASELINE))" "$(abspath $(SO))" "$(ID)" $(if $(filter exchange,$@),exchange)
deb: $(SO)
	sha256sum -c tools/contracts.sha256
	bash packaging/deb.sh "$(NAME)" "$(SO)" "$(PROFILE)" "$(OPT)"
native-deb:
	$(MAKE) B=build/native PROFILE=aggressive deb
run:
	bash packaging/source.sh "$(NAME)"
packages: deb native-deb $(B)/test_contract
	bash tests/packages.sh "$(NAME)"
