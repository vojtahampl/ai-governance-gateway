#!/usr/bin/env bash
# Domain comes from the environment — no real hostname lives in the repo.
DOMAIN="${DOMAIN}"
# BOOTSTRAP PRO NOVY HOST. NESPOUSTET na hostu, kde uz gateway bezi.
#
# Tenhle skript PREPISE /etc/nginx/sites-available/gateway svou verzi (8443, certifikat
# Let's Encrypt, bez identitni proxy). Produkcni perimetr je k 27. 10. 2026 jiny: 443,
# originalni certifikat Cloudflare, oauth2-proxy pred vsemi cestami mimo /v1/*, /health
# a /metrics. Spusteni tady by tedy byla zmena perimetru vydavajici se za instalaci.
#
# Co skutecne bezi, je v `nginx/deployed-gateway-site.conf` (vcetne vysvetleni, proc je
# /etc/nginx/sites-enabled/gateway regularni soubor a ne symlink).
#
# Run with sudo on a FRESH host: sudo bash nginx/setup-system-nginx.sh
set -euo pipefail

SITE_CONF=/etc/nginx/sites-available/gateway

# Step 1: temporary HTTP-only config so certbot can validate the domain
cat > "$SITE_CONF" << 'NGINX'
server {
    listen 80;
    server_name __DOMAIN__;

    location /.well-known/acme-challenge/ {
        root /var/www/html;
    }

    location / {
        return 444;
    }
}
NGINX
sed -i "s/__DOMAIN__/${DOMAIN}/g" "$SITE_CONF"

ln -sf "$SITE_CONF" /etc/nginx/sites-enabled/gateway
nginx -t && systemctl reload nginx

# Step 2: obtain Let's Encrypt certificate
certbot certonly --webroot -w /var/www/html \
    -d ${DOMAIN} \
    --non-interactive --agree-tos

# Step 3a: omezeni frekvence na perimetru. Musi byt v `http` kontextu, takze jde
# do conf.d, nikoli do site configu.
install -m 0644 "$(dirname "$0")/ratelimit.conf" /etc/nginx/conf.d/gateway-ratelimit.conf

# Step 3: real config — HTTPS on port 8443 only (firewall restricts who can reach it)
cat > "$SITE_CONF" << 'NGINX'
server {
    listen 8443 ssl;
    server_name __DOMAIN__;

    ssl_certificate     /etc/letsencrypt/live/__DOMAIN__/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/__DOMAIN__/privkey.pem;
    include             /etc/letsencrypt/options-ssl-nginx.conf;
    ssl_dhparam         /etc/letsencrypt/ssl-dhparams.pem;

    client_max_body_size 50M;

    # Soucasne otevrenych spojeni z jedne IP. Streamovani drzi spojeni dlouho,
    # takze bez tohohle staci par desitek spojeni na vycerpani workeru — a to se
    # v "pozadavcich za minutu" vubec neprojevi.
    limit_conn gw_conn 20;

    # Tenhle bootstrap config nema oauth2-proxy, takze NEPROCHAZI `auth_request`
    # a NESMI predat zadnou identitni hlavicku od klienta: gateway veri
    # `X-Auth-Request-Email`/`X-Auth-Request-User` od duveryhodne proxy (sebe),
    # takze podvrzena hlavicka od klienta = cizi (klidne admin) identita.
    # Proto se v KAZDEM bloku mirícim na gateway obe hlavicky vynuluji na "".

    # Chat je nejdrazsi cesta (tokeny = penize), proto vlastni nizsi limit.
    location = /v1/chat/completions {
        limit_req zone=gw_chat burst=10 nodelay;
        proxy_set_header   X-Auth-Request-Email "";
        proxy_set_header   X-Auth-Request-User  "";
        proxy_pass         http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header   Host              $host;
        proxy_set_header   X-Real-IP         $remote_addr;
        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
        proxy_buffering    off;
        proxy_read_timeout 300s;
        proxy_connect_timeout 10s;
        proxy_send_timeout 300s;
    }

    # Zdravotni cesta zamerne BEZ `limit_req`: odmitnuty healthcheck by vypadal
    # jako porucha sluzby. (`limit_req off` nginx nezna — vyjimka se dela tim,
    # ze se direktiva nepouzije.)
    location = /health {
        proxy_set_header X-Auth-Request-Email "";
        proxy_set_header X-Auth-Request-User  "";
        proxy_pass       http://127.0.0.1:8000;
        proxy_set_header Host $host;
    }

    location / {
        limit_req zone=gw_general burst=20 nodelay;
        proxy_set_header   X-Auth-Request-Email "";
        proxy_set_header   X-Auth-Request-User  "";
        proxy_pass         http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header   Host              $host;
        proxy_set_header   X-Real-IP         $remote_addr;
        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
        proxy_connect_timeout 10s;
        proxy_send_timeout 300s;
    }
}
NGINX
sed -i "s/__DOMAIN__/${DOMAIN}/g" "$SITE_CONF"

nginx -t && systemctl reload nginx

echo ""
echo "Done. Gateway is available at https://${DOMAIN}:8443"
echo "Remember to allow port 8443 only for your IP in the firewall."
