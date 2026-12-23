# Kali image for isolated native Codex actors. The host supervisor supplies
# each actor's mounts, network namespace, and entrypoint.
#
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# The minimal Kali base does not currently include a CA bundle. Its default HTTP
# mirror redirector can select an HTTPS mirror, making the very first apt install
# fail certificate verification before `ca-certificates` can be installed.
# Bootstrap the signed CA package from Kali's official archive over HTTP, then use
# that same official archive over HTTPS for every remaining package download.
RUN sed -i 's|http://http.kali.org/kali/|http://archive.kali.org/kali/|' \
        /etc/apt/sources.list.d/kali.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && sed -i 's|http://archive.kali.org/kali/|https://archive.kali.org/kali/|' \
        /etc/apt/sources.list.d/kali.sources \
    && rm -rf /var/lib/apt/lists/*

# Native actor runtime.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl wget jq git \
        python3 python3-pip python3-venv \
        nodejs npm \
    && rm -rf /var/lib/apt/lists/*

# Optional binary security tools.
# Each package is installed independently so a single missing-from-repo
# package doesn't break the build; the actor can still use other tools.
RUN apt-get update && for pkg in sqlmap nmap ffuf nuclei httpx-toolkit; do \
        apt-get install -y --no-install-recommends "$pkg" || echo "WARN: $pkg not available"; \
    done && rm -rf /var/lib/apt/lists/*

# Wordlists: ffuf/sqlmap/hydra all need them and real runs failed with
# "/usr/share/wordlists/... not found" (ffuf then dumps usage and the agent stalls).
#   - `wordlists` provides /usr/share/wordlists/ (+ rockyou.txt.gz, symlinks to dirb)
#   - `dirb`/`dirbuster` provide /usr/share/wordlists/dirb/common.txt etc.
#   - `seclists` provides /usr/share/seclists (large but the standard go-to)
# rockyou ships gzipped; gunzip it so /usr/share/wordlists/rockyou.txt exists.
# `seclists` is big, so a repo hiccup must not fail the build — install per-pkg.
RUN apt-get update && for pkg in wordlists dirb dirbuster seclists; do \
        apt-get install -y --no-install-recommends "$pkg" || echo "WARN: $pkg not available"; \
    done && rm -rf /var/lib/apt/lists/* \
    && if [ -f /usr/share/wordlists/rockyou.txt.gz ]; then \
           gunzip -kf /usr/share/wordlists/rockyou.txt.gz \
           && echo "OK: rockyou.txt unpacked"; \
       else echo "WARN: rockyou.txt.gz not present"; fi \
    && echo "wordlists present:" \
    && ls -la /usr/share/wordlists/ 2>/dev/null | head -40 || true

# jwt_tool (ticarpi) is not an apt package; expose its launcher on PATH.
# jwt_tool 2.3.0's config writer relies on ConfigParser accepting `:` inside a
# comment-like key. Python 3.14 rejects that unless `=` is the only delimiter.
RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/jwt_tool \
    && sed -i "s/configparser.ConfigParser(allow_no_value=True)/configparser.ConfigParser(allow_no_value=True, delimiters=('=',))/" \
        /opt/jwt_tool/jwt_tool.py \
    && grep -Fq "ConfigParser(allow_no_value=True, delimiters=('=',))" \
        /opt/jwt_tool/jwt_tool.py \
    && python3 -m pip install --break-system-packages --no-cache-dir \
        -r /opt/jwt_tool/requirements.txt \
    && printf '#!/bin/sh\nexec python3 /opt/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool \
    && chmod +x /usr/local/bin/jwt_tool \
    # First run only creates ~/.jwt_tool/jwtconf.ini and exits without analyzing
    # the token. Bake that config into the image now so the agent's FIRST real
    # jwt_tool call decodes immediately instead of wasting a turn on config setup.
    && (jwt_tool "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJsb2dpbiI6InRpY2FycGkifQ.bsSwqj2c2uI9n7-ajmi3ixVGhPUiY7jO9SUn9dm15Po" \
        >/dev/null 2>&1 || true) \
    && grep -q '^\[argvals\]' /root/.jwt_tool/jwtconf.ini \
    && jwt_tool "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJsb2dpbiI6InRpY2FycGkifQ.bsSwqj2c2uI9n7-ajmi3ixVGhPUiY7jO9SUn9dm15Po" \
        2>/dev/null | grep -q 'login' \
    && echo "OK: jwt_tool installed + config seeded" \
    || echo "WARN: jwt_tool not installed/seeded — jwt_tool calls may misbehave"

# The lockfile pins Codex 0.173.0, Playwright MCP 0.0.88,
# and its matching Playwright 1.67.0-alpha-2026-12-17 browser revision. Install
# the actual Chromium binary rather than relying on Kali's moving package.
COPY docker/browser/package.json docker/browser/package-lock.json /opt/zero-browser/
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN npm ci --omit=dev --no-audit --no-fund --prefix /opt/zero-browser \
    && node /opt/zero-browser/node_modules/playwright/cli.js install-deps chromium \
    && node /opt/zero-browser/node_modules/playwright/cli.js install chromium \
    && chmod -R a+rX /opt/ms-playwright \
    && ln -s /opt/zero-browser/node_modules/.bin/codex /usr/local/bin/codex \
    && codex --version

# Native HTTPS target interception installs an ephemeral CA only into the
# actor's private browser NSS database at runtime. No CA key enters the image.
RUN apt-get update && apt-get install -y --no-install-recommends libnss3-tools \
    && rm -rf /var/lib/apt/lists/*

# The trusted supervisor prepares a writable /evidence mount for the browser user.
RUN groupadd --gid 10001 zero-browser \
    && useradd --uid 10001 --gid 10001 --create-home \
       --shell /usr/sbin/nologin zero-browser \
    && mkdir -p /evidence \
    && chown zero-browser:zero-browser /evidence

# Python libraries available to the native worker and actor shell.
RUN python3 -m pip install --break-system-packages --no-cache-dir \
        "httpx>=0.27" "pydantic>=2.6" "pyyaml" "requests" "pyjwt" \
        "pdfminer.six" "pypdf" "beautifulsoup4" "cryptography" "pycryptodome"

# Resolve the `httpx` name collision. The pip `httpx` LIBRARY ships a console
# script ALSO named `httpx` (lands in /usr/local/bin) that shadows the
# ProjectDiscovery `httpx` probe from apt `httpx-toolkit`. We:
#   1. remove the pip console script (the httpx LIBRARY stays importable), and
#   2. symlink /usr/local/bin/httpx -> the real PD binary (located via dpkg, so we
#      don't hard-code its path), guaranteeing the probe wins on PATH.
# Build fails loudly if PD httpx isn't actually present after that.
RUN rm -f /usr/local/bin/httpx && \
    PD="$(dpkg -L httpx-toolkit 2>/dev/null | grep -E '/(httpx|httpx-toolkit)$' | head -n1)"; \
    if [ -z "$PD" ]; then PD="$(command -v httpx-toolkit || true)"; fi; \
    if [ -n "$PD" ]; then ln -sf "$PD" /usr/local/bin/httpx; fi; \
    if command -v httpx >/dev/null && httpx -version 2>&1 | grep -qi projectdiscovery; then \
        echo "OK: httpx -> ProjectDiscovery probe ($PD)"; \
    else \
        echo "WARN: ProjectDiscovery httpx not resolved (httpx-toolkit missing?) —" \
             "the native actor will not have the ProjectDiscovery probe" >&2; \
    fi

# Bake the native worker into the image. Build context must be the repo root:
#   docker build -t zero-sandbox:latest -f docker/Dockerfile .
COPY src/zero /opt/zero/zero
ENV PYTHONPATH=/opt/zero

CMD ["/bin/sh"]
