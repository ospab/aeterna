# SPDX-License-Identifier: AGPL-3.0-only
CC = tcc

.PHONY: all test test-failure clean
all: dev-tally

dev-tally: main.o tally.o parse.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c tally.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

dev-tally-test: test.o tally.o parse.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: dev-tally dev-tally-test
	./dev-tally-test
	./dev-tally 4 2 9

test-failure: dev-tally
	./dev-tally 2 x

clean:
	rm -f dev-tally dev-tally-test main.o test.o tally.o parse.o
