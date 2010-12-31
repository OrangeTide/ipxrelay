CC	= gcc
CWARN	= -W -Wall
COPT	= -g -O2
CREQ	=
CFLAGS	= $(CWARN) $(COPT) $(CREQ)
LDFLAGS	=

.SUFFIXES: .c .o .S .s .i

.c.o:
	$(CC) $(CFLAGS) -c -o $@ $<
.c.s:
	$(CC) $(CFLAGS) -S -o $@ $<
.c.i:
	$(CC) $(CFLAGS) -E -o $@ $<
.S.o:
	$(CC) $(CFLAGS) -c -o $@ $<
.S.s:
	$(CC) $(CFLAGS) -E -o $@ $<

all: ipxrelay

ipxrelay: ipxrelay.o
	$(CC) $(LDFLAGS) -o $@ $^

clean:
	rm -f ipxrelay *.o

spotless: clean
	rm -f *~ \#*
