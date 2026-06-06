CC	= gcc
CWARN	= -W -Wall
COPT	= -g -O2
CREQ	=
CFLAGS	= $(CWARN) $(COPT) $(CREQ)
LDFLAGS	=
LIBS	=
X	=
O	= o

.SUFFIXES: .c .$(O) .S .s .i

.c.$(O):
	$(CC) $(CFLAGS) -c -o $@ $<
.c.s:
	$(CC) $(CFLAGS) -S -o $@ $<
.c.i:
	$(CC) $(CFLAGS) -E -o $@ $<
.S.$(O):
	$(CC) $(CFLAGS) -c -o $@ $<
.S.s:
	$(CC) $(CFLAGS) -E -o $@ $<

all: ipxrelay$(X)

ipxrelay$(X): ipxrelay.$(O)
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)

ipxrelay.$(O): ipxrelay.c ipx.h trunk.h siphash.h

# ipxinject is a test-only tool; it lives in tests/ and is built by "check".
tests/ipxinject$(X): tests/ipxinject.c ipx.h trunk.h siphash.h
	$(CC) $(CFLAGS) -I. $(LDFLAGS) -o $@ tests/ipxinject.c $(LIBS)

check: ipxrelay$(X) tests/ipxinject$(X)
	sh tests/test-a.sh
	sh tests/test-b.sh
	sh tests/test-c.sh
	sh tests/test-d.sh

clean:
	rm -f ipxrelay$(X) tests/ipxinject$(X) *.$(O)

spotless: clean
	rm -f *~ \#*

win32:
	$(MAKE) CC=i686-w64-mingw32-gcc LIBS=-lws2_32 X=.exe O=obj all

win64:
	$(MAKE) CC=x86_64-w64-mingw32-gcc LIBS=-lws2_32 X=.exe O=obj all
