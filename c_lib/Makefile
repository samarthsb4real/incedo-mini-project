CC ?= gcc
CFLAGS := -std=c99 -O2 -Wall -Wextra -Werror -fPIC -Iinclude
LDFLAGS := -lm

SRCS := src/calllog_parser.c src/calllog_analyzer.c src/calllog_investigator.c
OBJS := $(SRCS:src/%.c=build/%.o)

.PHONY: all clean test

all: build libcalllog.so libcalllog.a calllog_cli

build:
	mkdir -p build

build/%.o: src/%.c include/calllog.h | build
	$(CC) $(CFLAGS) -c $< -o $@

libcalllog.so: $(OBJS)
	$(CC) -shared $(OBJS) -o $@ $(LDFLAGS)

libcalllog.a: $(OBJS)
	ar rcs $@ $(OBJS)

calllog_cli: src/cli.c libcalllog.a
	$(CC) $(CFLAGS) src/cli.c libcalllog.a -o $@ $(LDFLAGS)

test_calllog: tests/test_calllog.c libcalllog.a
	$(CC) $(CFLAGS) tests/test_calllog.c libcalllog.a -o $@ $(LDFLAGS)

test: test_calllog
	./test_calllog

clean:
	rm -rf build libcalllog.so libcalllog.a calllog_cli test_calllog
