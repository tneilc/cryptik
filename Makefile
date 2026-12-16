PREFIX ?= /usr/local
DESTDIR ?=

# Packagers: pass Go build flags through the GOFLAGS environment variable.

.PHONY: all build test install uninstall dev clean

all: build

build:
	go build -o bin/cryptik ./cmd/cryptik
	go build -o bin/cryptikd ./cmd/cryptikd

test:
	go test ./cmd/... ./internal/...

install:
	install -Dm755 bin/cryptik  $(DESTDIR)$(PREFIX)/bin/cryptik
	install -Dm755 bin/cryptikd $(DESTDIR)$(PREFIX)/bin/cryptikd
	install -Dm644 data/cryptikd.service $(DESTDIR)$(PREFIX)/lib/systemd/user/cryptikd.service
	install -Dm644 data/io.github.tneilc.Cryptik.service $(DESTDIR)$(PREFIX)/share/dbus-1/services/io.github.tneilc.Cryptik.service
	install -Dm644 nautilus/cryptik.py $(DESTDIR)$(PREFIX)/share/nautilus-python/extensions/cryptik.py
	install -Dm644 data/config.example.toml $(DESTDIR)$(PREFIX)/share/doc/cryptik/config.example.toml
	install -Dm644 README.md $(DESTDIR)$(PREFIX)/share/doc/cryptik/README.md
	@if [ "$(PREFIX)" != /usr ]; then \
		sed -i 's#/usr/bin/cryptikd#$(PREFIX)/bin/cryptikd#' \
			$(DESTDIR)$(PREFIX)/lib/systemd/user/cryptikd.service \
			$(DESTDIR)$(PREFIX)/share/dbus-1/services/io.github.tneilc.Cryptik.service; \
	fi

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/cryptik $(DESTDIR)$(PREFIX)/bin/cryptikd \
		$(DESTDIR)$(PREFIX)/lib/systemd/user/cryptikd.service \
		$(DESTDIR)$(PREFIX)/share/dbus-1/services/io.github.tneilc.Cryptik.service \
		$(DESTDIR)$(PREFIX)/share/nautilus-python/extensions/cryptik.py
	rm -rf $(DESTDIR)$(PREFIX)/share/doc/cryptik

# Run from the source tree without installing (see scripts/dev.sh).
dev:
	scripts/dev.sh

clean:
	rm -rf bin
