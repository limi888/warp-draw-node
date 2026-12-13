FROM node:20-alpine

RUN apk add --no-cache ca-certificates curl tar

# wgcf: registers free Cloudflare WARP accounts (pinned version)
RUN curl -fsSL "https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_linux_amd64" -o /usr/local/bin/wgcf \
 && chmod +x /usr/local/bin/wgcf

# wireproxy: userspace WireGuard -> local SOCKS5 (no TUN/root needed)
RUN WIREPROXY_URL=$(curl -fsSL https://api.github.com/repos/pufferffish/wireproxy/releases/latest \
      | grep -oE 'https://[^"]*wireproxy_linux_amd64\.tar\.gz' | head -1) \
 && curl -fsSL "$WIREPROXY_URL" -o /tmp/wireproxy.tar.gz \
 && tar -xzf /tmp/wireproxy.tar.gz -C /usr/local/bin wireproxy \
 && chmod +x /usr/local/bin/wireproxy \
 && rm /tmp/wireproxy.tar.gz

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY app.js ./

CMD ["node", "app.js"]
