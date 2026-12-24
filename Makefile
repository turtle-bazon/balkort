LISP            ?= sbcl
QUICKLISP_SETUP ?= $(HOME)/quicklisp/setup.lisp
# Use the shell so a Lisp path containing spaces is not split by basename.
LISP_NAME       := $(shell basename "$(LISP)")

# Portable invocation flags per implementation. CCL and ECL reject SBCL's
# --dynamic-space-size, and the batch flag differs on every implementation.
ifneq (,$(filter sbcl sbcl.exe,$(LISP_NAME)))
LISP_BATCH_FLAGS ?= --non-interactive
LISP_HEAP_FLAGS  ?= --dynamic-space-size 4096
else ifneq (,$(filter ecl ecl.exe,$(LISP_NAME)))
LISP_BATCH_FLAGS ?= --norc
LISP_HEAP_FLAGS  ?=
else ifneq (,$(filter ccl lx86cl lx86cl64 lx86cl64.exe lx86cl.exe wx86cl wx86cl64 wx86cl64.exe wx86cl.exe darm64cl,$(LISP_NAME)))
# Kernel binaries carry their image beside themselves; the FreeBSD/Homebrew
# `ccl` wrapper sets its own image directory.
ifneq (,$(filter lx86cl lx86cl64 lx86cl64.exe lx86cl.exe wx86cl wx86cl64 wx86cl64.exe wx86cl.exe darm64cl,$(LISP_NAME)))
CCL_DEFAULT_DIRECTORY ?= $(dir $(abspath $(LISP)))
export CCL_DEFAULT_DIRECTORY
endif
LISP_BATCH_FLAGS ?= -n --batch
LISP_HEAP_FLAGS  ?=
else
LISP_BATCH_FLAGS ?= --non-interactive
LISP_HEAP_FLAGS  ?=
endif

# Disable Quicklisp's local-projects searcher: tests resolve systems from the
# checkouts through tests/pnet-backend.lisp and from dists.  ECL on Windows
# returns NIL for file-write-date on a directory, which breaks the local
# projects index freshness check.
QL_INIT = --load "$(QUICKLISP_SETUP)" --eval '(setf ql:*local-project-directories* nil)'

LISP_FLAGS ?= $(LISP_HEAP_FLAGS)
PNET_BACKEND ?= puma
SSL_BACKEND  ?= lisp
export PNET_BACKEND
export SSL_BACKEND
VALID_PNET_BACKENDS := libev libuv puma
VALID_SSL_BACKENDS  := lisp ffi
ifeq ($(filter $(PNET_BACKEND),$(VALID_PNET_BACKENDS)),)
$(error PNET_BACKEND='$(PNET_BACKEND)' is not one of: $(VALID_PNET_BACKENDS))
endif
ifeq ($(filter $(SSL_BACKEND),$(VALID_SSL_BACKENDS)),)
$(error SSL_BACKEND='$(SSL_BACKEND)' is not one of: $(VALID_SSL_BACKENDS))
endif

# One cache per repository, implementation and (backend, TLS) cell. ASDF
# output translations keep dependencies and balkort out of the shared
# ~/.cache/common-lisp and put the implementation in the path, so switching
# cells or Lisps never reuses fasls compiled with another feature set.
BUILD_DIR ?= $(CURDIR)/_build
FASL_CACHE ?= $(BUILD_DIR)/fasl/$(PNET_BACKEND)-$(SSL_BACKEND)
ASDF_OUTPUT_TRANSLATIONS := (:output-translations (t ("$(FASL_CACHE)/" :implementation :**/ :*.*.*)) :ignore-inherited-configuration)
export ASDF_OUTPUT_TRANSLATIONS

# balkort is its own checkout; its tests use the pesekey sibling's cert
# fixtures and server code. Locally the default is ../pesekey; CI checks out
# the sibling and names it explicitly.
BALKORT_ROOT ?= $(CURDIR)
PESEKEY_ROOT ?= $(abspath $(CURDIR)/../pesekey)
export BALKORT_ROOT
export PESEKEY_ROOT

RUN = "$(LISP)" $(LISP_FLAGS) $(LISP_BATCH_FLAGS) \
      $(QL_INIT) \
      --load tests/pnet-backend.lisp

.DEFAULT_GOAL := test

.PHONY: test clean-cache clean

test:
	$(RUN) --eval '(ql:quickload :balkort-tests)' \
	  --eval '(uiop:quit (balkort/tests:run-tests))'

clean-cache:
	rm -rf "$(FASL_CACHE)"

clean:
	rm -rf "$(BUILD_DIR)"
