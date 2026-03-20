# SHARD MVP Frontend — Docker image
# Multi-stage build: Stage 1 builds the app, Stage 2 runs it.
#
# For local development: this image runs Vite's dev server with hot reload.
# For production: swap the CMD to use `npm run preview` to serve built assets.

# =============================================================================
# Stage 1: Build
# =============================================================================
FROM node:22-alpine AS builder

WORKDIR /app

# Copy package files (works with or without lockfile)
COPY frontend/package.json ./
RUN npm install

# Copy source and build
COPY frontend/ ./
RUN npm run build

# =============================================================================
# Stage 2: Runtime (Vite dev server for MVP)
# =============================================================================
FROM node:22-alpine

WORKDIR /app

# Install all dependencies (including devDependencies for Vite)
COPY frontend/package.json ./
RUN npm install

# Copy source for hot reload
COPY --from=builder /app/dist ./dist
COPY frontend/ ./

EXPOSE 5173

# Vite dev server with hot reload — suitable for local dev and demos
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0", "--port", "5173"]

# For production preview (serves built dist/):
# CMD ["npm", "run", "preview", "--", "--host", "0.0.0.0", "--port", "4173"]
