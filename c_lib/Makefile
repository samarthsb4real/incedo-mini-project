CC ?= gcc
CFLAGS := -std=c99 -O2 -Wall -Wextra -Werror -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Iinclude
LDFLAGS := -lm

.PHONY: all clean test

all: libcalllog.so calllog_cli

libcalllog.so: src/calllog.c include/calllog.h
	$(CC) $(CFLAGS) -shared src/calllog.c -o $@ $(LDFLAGS)

calllog_cli: src/cli.c src/calllog.c include/calllog.h
	$(CC) $(CFLAGS) src/cli.c src/calllog.c -o $@ $(LDFLAGS)

test_calllog: tests/test_calllog.c src/calllog.c include/calllog.h
	$(CC) $(CFLAGS) tests/test_calllog.c src/calllog.c -o $@ $(LDFLAGS)

test: test_calllog
	./test_calllog

clean:
	rm -f libcalllog.so calllog_cli test_calllog
