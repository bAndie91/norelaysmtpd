PACKAGENAME = norelaysmtpd
VERSION ?= $(shell git describe --tags)

DESTDIR=/
PREFIX=$(DESTDIR)usr/local
SBINDIR=$(PREFIX)/sbin
SYSCONFDIR=/etc
MANDIR=$(PREFIX)/share/man

CC=cc
DEBUG = 0
ifeq ($(MAKECMDGOALS),run-local)
override DEBUG = 1
endif
ENABLE_SQLITE=0

DFLT_CFLAGS = -Wall -DVERSION=$(VERSION)
CFLAGS=
LDFLAGS=

ifeq ($(DEBUG),1)
 DFLT_CFLAGS += -g -DSYSLOG_IS_STDERR
endif

ifeq ($(ENABLE_SQLITE),1)
 DFLT_CFLAGS += -DSQLITE
 LDFLAGS += -lsqlite3
endif

OBJS = smtpd.o
SRCS = $(OBJS:.o=.c)

.PHONY: all
#all: $(PACKAGENAME) $(PACKAGENAME).8
all: $(PACKAGENAME)

.c.o:
	$(CC) $(DFLT_CFLAGS) $(CFLAGS) -c $< -o $@

$(PACKAGENAME): $(OBJS)
	$(CC) $(DFLT_CFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(LIBS) $^

.PHONY: clean
clean:
	rm -f $(OBJS) $(PACKAGENAME) core Makefile.bak manpage.links manpage.refs

.timestamp:
	date --utc +%Y%m%d%H%M%S > $@

.PHONY: depend
depend:
	@makedepend -Y $(SRCS) 2> /dev/null > /dev/null

# DO NOT DELETE

popdns.o: config.h

.PHONY: install-local
install-local: $(SBINDIR)/$(PACKAGENAME) $(SYSCONFDIR)/$(PACKAGENAME).conf $(MANDIR)/man8/$(PACKAGENAME).8.gz

$(SBINDIR)/$(PACKAGENAME): $(PACKAGENAME)
	mkdir -p $(dir $@)
	install $< $@

$(MANDIR)/man8/$(PACKAGENAME).8.gz: smtpd.8
	mkdir -p $(dir $@)
	cat $< | gzip > $@~
	mv $@~ $@

# do not overwrite config file if already exists
$(SYSCONFDIR)/$(PACKAGENAME).conf:
	mkdir -p $(dir $@)
	cp smtpd.conf $@

.PHONY: uninstall-local
uninstall-local:
	-rm $(SBINDIR)/$(PACKAGENAME) \
	    $(SYSCONFDIR)/$(PACKAGENAME).conf \
	    $(MANDIR)/man8/$(PACKAGENAME).8.gz

.PHONY: run-local
run-local: clean $(PACKAGENAME)
	REMOTE_HOST=127.0.0.1 rlwrap ./$(PACKAGENAME) -c smtpd-run-local.conf
