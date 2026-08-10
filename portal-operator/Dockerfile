# syntax=docker/dockerfile:1

# --- Build stage ---
FROM node:24-alpine AS builder

WORKDIR /src

COPY package.json package-lock.json ./
RUN npm ci

COPY . .

# Vite bakes VITE_* vars into the bundle at build time (not readable at container
# runtime), so they must be supplied as build args, e.g.:
#   docker build --build-arg VITE_OIDC_AUTHORITY=... --build-arg VITE_OIDC_CLIENT_ID=... .
# Note the redirect URIs must point under /operator/ for this bundle.
ARG VITE_OIDC_AUTHORITY
ARG VITE_OIDC_CLIENT_ID
ARG VITE_OIDC_REDIRECT_URI
ARG VITE_OIDC_SILENT_REDIRECT_URI
ENV VITE_OIDC_AUTHORITY=${VITE_OIDC_AUTHORITY} \
    VITE_OIDC_CLIENT_ID=${VITE_OIDC_CLIENT_ID} \
    VITE_OIDC_REDIRECT_URI=${VITE_OIDC_REDIRECT_URI} \
    VITE_OIDC_SILENT_REDIRECT_URI=${VITE_OIDC_SILENT_REDIRECT_URI}

RUN npm run build

# --- Runtime stage ---
FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime

# The bundle is built with base: '/operator/', so its asset URLs are absolute
# (/operator/assets/...). Serving it from a matching subdirectory keeps nginx's
# root/try_files trivial and makes deep links resolve.
COPY --from=builder /src/dist-operator /usr/share/nginx/html/operator
COPY nginx.conf.template /etc/nginx/templates/default.conf.template

ENV BACKEND_SERVICE_HOST=portal-backend \
    BACKEND_SERVICE_PORT=8080

EXPOSE 8080

USER nginx
